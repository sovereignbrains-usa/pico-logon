#include "credential.h"

#include <ntstatus.h>
#include <shlguid.h>
#include <shlwapi.h>

#include <new>

#include "../core/crypto.h"
#include "../core/log.h"
#include "icon.h"
#include "logon_pack.h"

#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "user32.lib")

namespace pl {

const FieldInfo kFields[kFieldCount] = {
    {CPFT_TILE_IMAGE, L"Значок", CPFG_CREDENTIAL_PROVIDER_LOGO},
    {CPFT_SMALL_TEXT, L"Ключ", CPFG_CREDENTIAL_PROVIDER_LABEL},
    {CPFT_LARGE_TEXT, L"Состояние", GUID_NULL},
    {CPFT_SMALL_TEXT, L"Подсказка", GUID_NULL},
    {CPFT_PASSWORD_TEXT, L"PIN ключа", GUID_NULL},
    {CPFT_SUBMIT_BUTTON, L"Войти", GUID_NULL},
};

namespace {

constexpr ULONGLONG kReadyMs = 20'000;

DWORD IdleMs() {
    LASTINPUTINFO info{sizeof info, 0};
    return GetLastInputInfo(&info) ? GetTickCount() - info.dwTime : 0;
}

std::wstring Attempts(int n) {
    const int d = n % 10, h = n % 100;
    const wchar_t* word = d == 1 && h != 11                            ? L" попытка"
                          : d >= 2 && d <= 4 && (h < 12 || h > 14) ? L" попытки"
                                                                       : L" попыток";
    return std::to_wstring(n) + word;
}

}  // namespace

void Notifier::Set(ICredentialProviderEvents* events, UINT_PTR context) {
    ICredentialProviderEvents* old = nullptr;
    if (events) events->AddRef();
    {
        std::lock_guard g(lock_);
        old = events_;
        events_ = events;
        context_ = context;
    }
    if (old) old->Release();
}

void Notifier::Changed() {
    ICredentialProviderEvents* events = nullptr;
    UINT_PTR context = 0;
    {
        std::lock_guard g(lock_);
        events = events_;
        context = context_;
        if (events) events->AddRef();
    }
    if (!events) return;
    events->CredentialsChanged(context);
    events->Release();
}

// Одно ожидание ключа. Отменённое ожидание никто не ждёт: поток доживает сам и ничего не показывает.
struct Credential::Job {
    HANDLE cancel = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::wstring pin;
    HMODULE self = nullptr;
    Credential* owner = nullptr;
    Job() = default;
    Job(const Job&) = delete;
    Job& operator=(const Job&) = delete;
    ~Job() {
        Wipe(pin);
        if (cancel) CloseHandle(cancel);
    }
};

Credential::Credential(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, Binding binding, bool sessionExists,
                       std::shared_ptr<Notifier> notifier)
    : scenario_(scenario), binding_(std::move(binding)), notifier_(std::move(notifier)) {
    // Без PIN только разблокировка: ПК включён, сеанс открыт и PIN после включения уже вводили.
    if (!sessionExists) store::DropPin(binding_.sid);
    auto pin = store::LoadPin(binding_.sid);
    askPin_ = !pin;
    if (pin) Wipe(*pin);
    status_ = askPin_ ? L"Введи PIN ключа" : L"Нажми кнопку на плате";
    Log(askPin_ ? L"tile: pin" : L"tile: touch");
}

Credential::~Credential() {
    if (events_) events_->Release();
    Wipe(pin_);
    Wipe(password_);
}

IFACEMETHODIMP Credential::QueryInterface(REFIID riid, void** out) {
    static const QITAB table[] = {
        QITABENT(Credential, ICredentialProviderCredential),
        QITABENT(Credential, ICredentialProviderCredential2),
        {},
    };
    return QISearch(this, table, riid, out);
}

IFACEMETHODIMP_(ULONG) Credential::AddRef() { return static_cast<ULONG>(InterlockedIncrement(&refs_)); }

IFACEMETHODIMP_(ULONG) Credential::Release() {
    const LONG n = InterlockedDecrement(&refs_);
    if (!n) delete this;
    return static_cast<ULONG>(n);
}

bool Credential::Ready() {
    std::lock_guard g(lock_);
    if (!password_.empty() && GetTickCount64() > readyUntil_) Wipe(password_);
    return !password_.empty();
}

IFACEMETHODIMP Credential::Advise(ICredentialProviderCredentialEvents* events) {
    if (events) events->AddRef();
    ICredentialProviderCredentialEvents* old = nullptr;
    {
        std::lock_guard g(lock_);
        old = events_;
        events_ = events;
    }
    if (old) old->Release();
    return S_OK;
}

IFACEMETHODIMP Credential::UnAdvise() {
    Stop();
    return Advise(nullptr);
}

IFACEMETHODIMP Credential::SetSelected(BOOL* autoLogon) {
    if (!autoLogon) return E_POINTER;
    *autoLogon = FALSE;
    if (Ready()) {
        *autoLogon = TRUE;
        return S_OK;
    }
    bool wait = false;
    {
        std::lock_guard g(lock_);
        wait = !askPin_ && !stale_ && !job_;
    }
    if (wait) {
        if (auto pin = store::LoadPin(binding_.sid)) Start(std::move(*pin));
        else AskPin(nullptr, L"Введи PIN ключа", L"");
    }
    return S_OK;
}

IFACEMETHODIMP Credential::SetDeselected() {
    Stop();
    ICredentialProviderCredentialEvents* events = nullptr;
    {
        std::lock_guard g(lock_);
        Wipe(pin_);
        events = events_;
        if (events) events->AddRef();
    }
    if (events) {
        events->SetFieldString(this, kFieldPin, L"");
        events->Release();
    }
    return S_OK;
}

IFACEMETHODIMP Credential::GetFieldState(DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE* state,
                                         CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* interactive) {
    if (id >= kFieldCount || !state || !interactive) return E_INVALIDARG;
    std::lock_guard g(lock_);
    *interactive = CPFIS_NONE;
    switch (id) {
        case kFieldIcon: *state = CPFS_DISPLAY_IN_BOTH; break;
        case kFieldLabel: *state = CPFS_HIDDEN; break;
        case kFieldStatus:
        case kFieldHint: *state = CPFS_DISPLAY_IN_SELECTED_TILE; break;
        case kFieldPin:
            *state = askPin_ ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
            if (askPin_) *interactive = CPFIS_FOCUSED;
            break;
        default: *state = askPin_ ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN; break;
    }
    return S_OK;
}

IFACEMETHODIMP Credential::GetStringValue(DWORD id, LPWSTR* value) {
    if (!value) return E_POINTER;
    *value = nullptr;
    std::lock_guard g(lock_);
    switch (id) {
        case kFieldLabel: return SHStrDupW(L"Ключ", value);
        case kFieldStatus: return SHStrDupW(status_.c_str(), value);
        case kFieldHint: return SHStrDupW(hint_.c_str(), value);
        case kFieldPin: return SHStrDupW(L"", value);
        case kFieldSubmit: return SHStrDupW(L"Войти", value);
        default: return E_INVALIDARG;
    }
}

IFACEMETHODIMP Credential::GetBitmapValue(DWORD id, HBITMAP* bitmap) {
    if (id != kFieldIcon || !bitmap) return E_INVALIDARG;
    *bitmap = DrawKeyBitmap(192, true);
    return *bitmap ? S_OK : E_OUTOFMEMORY;
}

IFACEMETHODIMP Credential::GetSubmitButtonValue(DWORD id, DWORD* adjacentTo) {
    if (id != kFieldSubmit || !adjacentTo) return E_INVALIDARG;
    *adjacentTo = kFieldPin;
    return S_OK;
}

IFACEMETHODIMP Credential::SetStringValue(DWORD id, LPCWSTR value) {
    if (id != kFieldPin || !value) return E_INVALIDARG;
    std::lock_guard g(lock_);
    Wipe(pin_);
    pin_ = value;
    return S_OK;
}

IFACEMETHODIMP Credential::GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* response,
                                            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* out, LPWSTR* statusText,
                                            CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon) {
    if (!response || !out) return E_POINTER;
    *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    ZeroMemory(out, sizeof *out);
    if (statusText) *statusText = nullptr;
    if (statusIcon) *statusIcon = CPSI_NONE;

    if (Ready()) {
        std::wstring password;
        {
            std::lock_guard g(lock_);
            password.swap(password_);
        }
        const HRESULT hr = PackLogon(binding_.sid, password, scenario_, out);
        Wipe(password);
        Log(SUCCEEDED(hr) ? L"credentials handed over" : L"pack failed", static_cast<DWORD>(hr));
        if (SUCCEEDED(hr)) {
            *response = CPGSR_RETURN_CREDENTIAL_FINISHED;
            store::GuardClear();
        }
        return hr;
    }

    std::wstring pin;
    {
        std::lock_guard g(lock_);
        if (!askPin_ || stale_) return S_OK;
        if (pin_.empty() && job_) return S_OK;  // второй Enter, пока плата уже ждёт кнопку
        pin.swap(pin_);
    }
    if (pin.empty()) {
        Show(L"Введи PIN ключа", L"");
        return S_OK;
    }
    Start(std::move(pin));
    return S_OK;
}

IFACEMETHODIMP Credential::ReportResult(NTSTATUS status, NTSTATUS substatus, LPWSTR* statusText,
                                        CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon) {
    if (statusText) *statusText = nullptr;
    if (statusIcon) *statusIcon = CPSI_NONE;
    Log(L"logon result", static_cast<DWORD>(status), static_cast<DWORD>(substatus));
    if (status >= 0) return S_OK;
    if (status == STATUS_LOGON_FAILURE || status == STATUS_WRONG_PASSWORD) {
        // Повторять нельзя: десяток неверных паролей подряд блокирует учётку.
        {
            std::lock_guard g(lock_);
            stale_ = true;
        }
        Show(L"Пароль Windows изменился", L"Войди по паролю и привяжи плату заново");
        if (statusText) SHStrDupW(L"Пароль Windows изменился. Войди по паролю и привяжи плату заново.", statusText);
        if (statusIcon) *statusIcon = CPSI_ERROR;
    }
    return S_OK;
}

IFACEMETHODIMP Credential::GetUserSid(LPWSTR* sid) {
    if (!sid) return E_POINTER;
    return SHStrDupW(binding_.sid.c_str(), sid);
}

void Credential::Start(std::wstring pin) {
    Stop();
    std::shared_ptr<Job> job;
    try {
        job = std::make_shared<Job>();
    } catch (const std::bad_alloc&) {
        return;
    }
    job->pin.swap(pin);
    job->owner = this;
    if (!job->cancel) return;
    // Поток держит и плитку, и саму DLL: LogonUI может отпустить их раньше, чем он закончит.
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(&Credential::Worker),
                       &job->self);
    AddRef();
    {
        std::lock_guard g(lock_);
        job_ = job;
    }
    auto* param = new (std::nothrow) std::shared_ptr<Job>(job);
    HANDLE thread = param ? CreateThread(nullptr, 0, Worker, param, 0, nullptr) : nullptr;
    if (thread) {
        CloseHandle(thread);
        return;
    }
    delete param;
    Stop();
    if (job->self) FreeLibrary(job->self);
    Release();
}

void Credential::Stop() {
    std::shared_ptr<Job> job;
    {
        std::lock_guard g(lock_);
        job.swap(job_);
    }
    if (job) SetEvent(job->cancel);
}

bool Credential::IsCurrent(const Job& job) {
    std::lock_guard g(lock_);
    return job_.get() == &job;
}

DWORD WINAPI Credential::Worker(void* param) {
    HMODULE self = nullptr;
    {
        std::unique_ptr<std::shared_ptr<Job>> holder(static_cast<std::shared_ptr<Job>*>(param));
        const std::shared_ptr<Job> job = *holder;
        self = job->self;
        const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        Credential* owner = job->owner;
        try {
            owner->Work(*job);
        } catch (...) {
            Log(L"worker exception");
        }
        {
            std::lock_guard g(owner->lock_);
            if (owner->job_ == job) owner->job_.reset();
        }
        owner->Release();
        if (SUCCEEDED(com)) CoUninitialize();
    }
    if (self) FreeLibraryAndExitThread(self, 0);
    return 0;
}

void Credential::Work(Job& job) {
    UnlockHooks hooks;
    hooks.idleMs = IdleMs;
    hooks.stage = [&](UnlockStage s) {
        switch (s) {
            case UnlockStage::WaitDevice: ShowIfCurrent(job, L"Вставь плату", L""); break;
            case UnlockStage::Touch: ShowIfCurrent(job, L"Нажми кнопку на плате", L""); break;
            case UnlockStage::Sleeping: break;  // надпись та же: шевельнёшь мышь, и плата снова ждёт
        }
    };
    UnlockResult r = RunUnlock(binding_, job.pin, job.cancel, hooks);
    Log(L"unlock", static_cast<DWORD>(r.err));
    if (r.err == FidoError::Cancelled || !IsCurrent(job)) {
        Wipe(r.password);
        return;
    }
    switch (r.err) {
        case FidoError::None: {
            store::SavePin(binding_.sid, job.pin);
            {
                std::lock_guard g(lock_);
                password_.swap(r.password);
                readyUntil_ = GetTickCount64() + kReadyMs;
                job_.reset();
            }
            Show(L"Вхожу", L"");
            notifier_->Changed();
            return;
        }
        case FidoError::PinInvalid: {
            store::DropPin(binding_.sid);
            std::wstring hint;
            if (r.pinRetries >= 0) hint = L"Осталось: " + Attempts(r.pinRetries);
            AskPin(&job, L"Неверный PIN", hint.c_str());
            return;
        }
        case FidoError::PinAuthBlocked:
            store::DropPin(binding_.sid);
            AskPin(&job, L"Три ошибки подряд", L"Вынь плату, вставь снова и введи PIN");
            return;
        case FidoError::PinBlocked:
            store::DropPin(binding_.sid);
            AskPin(&job, L"PIN заблокирован", L"Попытки кончились. Войди по паролю");
            return;
        case FidoError::PinNotSet:
            store::DropPin(binding_.sid);
            AskPin(&job, L"На плате нет PIN", L"Войди по паролю и привяжи плату заново");
            return;
        case FidoError::NoCredential:
            AskPin(&job, L"Это другая плата", L"Вставь привязанную или войди по паролю");
            return;
        default:
            AskPin(&job, L"Плата не отвечает", L"Вынь её, вставь снова и введи PIN");
            return;
    }
}

void Credential::Show(const wchar_t* status, const wchar_t* hint) {
    ICredentialProviderCredentialEvents* events = nullptr;
    {
        std::lock_guard g(lock_);
        status_ = status;
        hint_ = hint;
        events = events_;
        if (events) events->AddRef();
    }
    if (!events) return;
    events->SetFieldString(this, kFieldStatus, status);
    events->SetFieldString(this, kFieldHint, hint);
    events->Release();
}

void Credential::ShowIfCurrent(const Job& job, const wchar_t* status, const wchar_t* hint) {
    if (IsCurrent(job)) Show(status, hint);
}

void Credential::AskPin(const Job* job, const wchar_t* status, const wchar_t* hint) {
    if (job && !IsCurrent(*job)) return;
    ICredentialProviderCredentialEvents* events = nullptr;
    {
        std::lock_guard g(lock_);
        askPin_ = true;
        Wipe(pin_);
        events = events_;
        if (events) events->AddRef();
    }
    Show(status, hint);
    if (!events) return;
    events->SetFieldString(this, kFieldPin, L"");
    events->SetFieldState(this, kFieldPin, CPFS_DISPLAY_IN_SELECTED_TILE);
    events->SetFieldState(this, kFieldSubmit, CPFS_DISPLAY_IN_SELECTED_TILE);
    events->SetFieldInteractiveState(this, kFieldPin, CPFIS_FOCUSED);
    events->Release();
}

}  // namespace pl
