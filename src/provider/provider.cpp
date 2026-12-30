#include "provider.h"

#include <sddl.h>
#include <shlwapi.h>
#include <wtsapi32.h>

#include "../core/log.h"

#pragma comment(lib, "wtsapi32.lib")

namespace pl {

namespace {
constexpr int kGuardLimit = 4;
constexpr DWORD kGuardAliveMs = 10'000;

// Модуль прожил 10 секунд и ничего не уронил: счётчик падений обнуляем.
VOID CALLBACK GuardAlive(PTP_CALLBACK_INSTANCE instance, PVOID module, PTP_TIMER timer) {
    store::GuardClear();
    CloseThreadpoolTimer(timer);
    if (module) FreeLibraryWhenCallbackReturns(instance, static_cast<HMODULE>(module));
}

void ArmGuard() {
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(&GuardAlive), &self);
    PTP_TIMER timer = CreateThreadpoolTimer(GuardAlive, self, nullptr);
    if (!timer) {
        if (self) FreeLibrary(self);
        return;
    }
    ULARGE_INTEGER due;
    due.QuadPart = static_cast<ULONGLONG>(-(static_cast<LONGLONG>(kGuardAliveMs) * 10'000));
    FILETIME ft{due.LowPart, due.HighPart};
    SetThreadpoolTimer(timer, &ft, 0, 0);
}
}  // namespace

bool HasSession(const std::wstring& sid) {
    PSID psid = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &psid)) return false;
    wchar_t name[256], domain[256];
    DWORD nameLen = 256, domainLen = 256;
    SID_NAME_USE use{};
    const BOOL known = LookupAccountSidW(nullptr, psid, name, &nameLen, domain, &domainLen, &use);
    LocalFree(psid);
    if (!known) return false;

    WTS_SESSION_INFOW* sessions = nullptr;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) return false;
    bool found = false;
    for (DWORD i = 0; i < count && !found; ++i) {
        const auto state = sessions[i].State;
        if (state != WTSActive && state != WTSConnected && state != WTSDisconnected) continue;
        LPWSTR user = nullptr;
        LPWSTR dom = nullptr;
        DWORD bytes = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[i].SessionId, WTSUserName, &user,
                                        &bytes) &&
            WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[i].SessionId, WTSDomainName, &dom,
                                        &bytes))
            found = user && dom && !_wcsicmp(user, name) && !_wcsicmp(dom, domain);
        if (user) WTSFreeMemory(user);
        if (dom) WTSFreeMemory(dom);
    }
    WTSFreeMemory(sessions);
    return found;
}

Provider::Provider() : notifier_(std::make_shared<Notifier>()) {}

Provider::~Provider() {
    notifier_->Set(nullptr, 0);
    Clear();
}

void Provider::Clear() {
    for (auto* c : credentials_) {
        c->UnAdvise();
        c->Release();
    }
    credentials_.clear();
}

IFACEMETHODIMP Provider::QueryInterface(REFIID riid, void** out) {
    static const QITAB table[] = {
        QITABENT(Provider, ICredentialProvider),
        QITABENT(Provider, ICredentialProviderSetUserArray),
        {},
    };
    return QISearch(this, table, riid, out);
}

IFACEMETHODIMP_(ULONG) Provider::AddRef() { return static_cast<ULONG>(InterlockedIncrement(&refs_)); }

IFACEMETHODIMP_(ULONG) Provider::Release() {
    const LONG n = InterlockedDecrement(&refs_);
    if (!n) delete this;
    return static_cast<ULONG>(n);
}

IFACEMETHODIMP Provider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD) {
    // Только вход и разблокировка; смена пароля и окна UAC остаются штатными.
    if (scenario != CPUS_LOGON && scenario != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
    scenario_ = scenario;
    const int starts = store::GuardEnter();
    disabled_ = starts > kGuardLimit;
    Log(disabled_ ? L"scenario, disabled by guard" : L"scenario", static_cast<DWORD>(scenario),
        static_cast<DWORD>(starts));
    if (!disabled_) ArmGuard();
    return S_OK;
}

IFACEMETHODIMP Provider::Advise(ICredentialProviderEvents* events, UINT_PTR context) {
    notifier_->Set(events, context);
    return S_OK;
}

IFACEMETHODIMP Provider::UnAdvise() {
    notifier_->Set(nullptr, 0);
    return S_OK;
}

IFACEMETHODIMP Provider::GetFieldDescriptorCount(DWORD* count) {
    if (!count) return E_POINTER;
    *count = kFieldCount;
    return S_OK;
}

IFACEMETHODIMP Provider::GetFieldDescriptorAt(DWORD index, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** out) {
    if (index >= kFieldCount || !out) return E_INVALIDARG;
    *out = nullptr;
    auto* d = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof **out));
    if (!d) return E_OUTOFMEMORY;
    ZeroMemory(d, sizeof *d);
    d->dwFieldID = index;
    d->cpft = kFields[index].type;
    d->guidFieldType = kFields[index].guid;
    const HRESULT hr = SHStrDupW(kFields[index].label, &d->pszLabel);
    if (FAILED(hr)) {
        CoTaskMemFree(d);
        return hr;
    }
    *out = d;
    return S_OK;
}

IFACEMETHODIMP Provider::SetUserArray(ICredentialProviderUserArray* users) {
    Clear();
    if (disabled_ || !users) return S_OK;
    DWORD count = 0;
    if (FAILED(users->GetCount(&count))) return S_OK;
    try {
        for (DWORD i = 0; i < count; ++i) {
            ICredentialProviderUser* user = nullptr;
            if (FAILED(users->GetAt(i, &user)) || !user) continue;
            LPWSTR sid = nullptr;
            if (SUCCEEDED(user->GetSid(&sid)) && sid) {
                if (auto binding = store::Load(sid)) {
                    auto c = std::make_unique<Credential*>(nullptr);
                    *c = new Credential(scenario_, std::move(*binding), HasSession(sid), notifier_);
                    credentials_.push_back(*c);
                }
                CoTaskMemFree(sid);
            }
            user->Release();
        }
    } catch (...) {
        // Без нашей плитки экран входа обойдётся, а исключение наружу его уронит.
        Log(L"SetUserArray exception");
    }
    Log(L"users, bound", count, static_cast<DWORD>(credentials_.size()));
    return S_OK;
}

IFACEMETHODIMP Provider::GetCredentialCount(DWORD* count, DWORD* defaultIndex, BOOL* autoLogon) {
    if (!count || !defaultIndex || !autoLogon) return E_POINTER;
    *count = static_cast<DWORD>(credentials_.size());
    *defaultIndex = CREDENTIAL_PROVIDER_NO_DEFAULT;
    *autoLogon = FALSE;
    for (DWORD i = 0; i < *count; ++i) {
        if (!credentials_[i]->Ready()) continue;
        *defaultIndex = i;
        *autoLogon = TRUE;
        break;
    }
    return S_OK;
}

IFACEMETHODIMP Provider::GetCredentialAt(DWORD index, ICredentialProviderCredential** out) {
    if (!out || index >= credentials_.size()) return E_INVALIDARG;
    return credentials_[index]->QueryInterface(IID_PPV_ARGS(out));
}

}  // namespace pl
