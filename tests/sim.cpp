// Играет роль LogonUI: гоняет плитку по сценариям с поддельным ключом. Экран входа не трогает.
#include <windows.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <ntstatus.h>
#include <shlwapi.h>
#include <wincred.h>

#include <cstdio>
#include <functional>
#include <mutex>
#include <string>

#include "../src/core/crypto.h"
#include "../src/core/log.h"
#include "../src/core/store.h"
#include "../src/provider/provider.h"
#include "fido_fake.h"

using namespace pl;

static int failed = 0;
#define CHECK(x)                                    \
    do {                                            \
        if (!(x)) {                                 \
            printf("FAIL line %d  %s\n", __LINE__, #x); \
            ++failed;                               \
        }                                           \
    } while (0)

static bool Wait(const std::function<bool()>& f, DWORD ms = 4000) {
    for (const ULONGLONG end = GetTickCount64() + ms; GetTickCount64() < end; Sleep(10))
        if (f()) return true;
    return f();
}

template <class I>
struct Stub : I {
    LONG refs = 1;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** out) override {
        if (riid == IID_IUnknown || riid == __uuidof(I)) {
            *out = this;
            this->AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs); }
    IFACEMETHODIMP_(ULONG) Release() override { return InterlockedDecrement(&refs); }  // живут на стеке
};

struct User : Stub<ICredentialProviderUser> {
    std::wstring sid;
    IFACEMETHODIMP GetSid(LPWSTR* out) override { return SHStrDupW(sid.c_str(), out); }
    IFACEMETHODIMP GetProviderID(GUID*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetStringValue(REFPROPERTYKEY, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetValue(REFPROPERTYKEY, PROPVARIANT*) override { return E_NOTIMPL; }
};

struct Users : Stub<ICredentialProviderUserArray> {
    User user;
    IFACEMETHODIMP SetProviderFilter(REFGUID) override { return S_OK; }
    IFACEMETHODIMP GetAccountOptions(CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetCount(DWORD* n) override {
        *n = 1;
        return S_OK;
    }
    IFACEMETHODIMP GetAt(DWORD, ICredentialProviderUser** out) override {
        user.AddRef();
        *out = &user;
        return S_OK;
    }
};

struct Events : Stub<ICredentialProviderEvents> {
    std::atomic<int> changed{0};
    IFACEMETHODIMP CredentialsChanged(UINT_PTR) override {
        ++changed;
        return S_OK;
    }
};

struct TileEvents : Stub<ICredentialProviderCredentialEvents> {
    std::mutex lock;
    std::wstring text[kFieldCount];
    std::atomic<int> state[kFieldCount]{};
    std::wstring Text(DWORD id) {
        std::lock_guard g(lock);
        return text[id];
    }
    IFACEMETHODIMP SetFieldState(ICredentialProviderCredential*, DWORD id,
                                 CREDENTIAL_PROVIDER_FIELD_STATE s) override {
        state[id] = s;
        return S_OK;
    }
    IFACEMETHODIMP SetFieldInteractiveState(ICredentialProviderCredential*, DWORD,
                                            CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE) override {
        return S_OK;
    }
    IFACEMETHODIMP SetFieldString(ICredentialProviderCredential*, DWORD id, LPCWSTR s) override {
        std::lock_guard g(lock);
        text[id] = s;
        return S_OK;
    }
    IFACEMETHODIMP SetFieldCheckbox(ICredentialProviderCredential*, DWORD, BOOL, LPCWSTR) override { return S_OK; }
    IFACEMETHODIMP SetFieldBitmap(ICredentialProviderCredential*, DWORD, HBITMAP) override { return S_OK; }
    IFACEMETHODIMP SetFieldComboBoxSelectedItem(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
    IFACEMETHODIMP DeleteFieldComboBoxItem(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
    IFACEMETHODIMP AppendFieldComboBoxItem(ICredentialProviderCredential*, DWORD, LPCWSTR) override { return S_OK; }
    IFACEMETHODIMP SetFieldSubmitButton(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
    IFACEMETHODIMP OnCreatingWindow(HWND*) override { return E_NOTIMPL; }
};

// Один показ экрана входа.
struct Screen {
    Provider* provider = new Provider();
    ICredentialProviderCredential* tile = nullptr;
    Users users;
    Events events;
    TileEvents tileEvents;
    DWORD count = 0;

    Screen(const std::wstring& sid, CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario) {
        users.user.sid = sid;
        CHECK(provider->SetUsageScenario(scenario, 0) == S_OK);
        provider->Advise(&events, 1);
        provider->SetUserArray(&users);
        DWORD def = 0;
        BOOL autoLogon = TRUE;
        provider->GetCredentialCount(&count, &def, &autoLogon);
        CHECK(!autoLogon);
        if (!count) return;
        provider->GetCredentialAt(0, &tile);
        tile->Advise(&tileEvents);
        BOOL a = FALSE;
        tile->SetSelected(&a);
        CHECK(!a);
    }
    ~Screen() {
        if (tile) {
            tile->SetDeselected();
            tile->UnAdvise();
            tile->Release();
        }
        provider->UnAdvise();
        provider->Release();
    }
    bool PinShown() {
        CREDENTIAL_PROVIDER_FIELD_STATE s{};
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE i{};
        tile->GetFieldState(kFieldPin, &s, &i);
        return s == CPFS_DISPLAY_IN_SELECTED_TILE;
    }
    std::wstring Status() {
        LPWSTR s = nullptr;
        tile->GetStringValue(kFieldStatus, &s);
        std::wstring out = s ? s : L"";
        CoTaskMemFree(s);
        return out;
    }
    // Как LogonUI после CredentialsChanged: опрос и попытка войти. Возвращает переданный пароль.
    std::wstring Submit(std::wstring* user = nullptr) {
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE r{};
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION cs{};
        LPWSTR text = nullptr;
        CREDENTIAL_PROVIDER_STATUS_ICON icon{};
        tile->GetSerialization(&r, &cs, &text, &icon);
        CoTaskMemFree(text);
        if (r != CPGSR_RETURN_CREDENTIAL_FINISHED) return {};
        const auto* logon = reinterpret_cast<const KERB_INTERACTIVE_UNLOCK_LOGON*>(cs.rgbSerialization);
        auto field = [&](const UNICODE_STRING& u) {
            const auto at = reinterpret_cast<size_t>(u.Buffer);
            CHECK(at + u.Length <= cs.cbSerialization);
            return std::wstring(reinterpret_cast<const wchar_t*>(cs.rgbSerialization + at), u.Length / 2);
        };
        std::wstring pass = field(logon->Logon.Password);
        if (user) *user = field(logon->Logon.UserName);
        CRED_PROTECTION_TYPE type{};
        if (CredIsProtectedW(pass.data(), &type) && type != CredUnprotected) {
            wchar_t plain[256];
            DWORD n = 256;
            if (CredUnprotectW(FALSE, pass.data(), static_cast<DWORD>(pass.size() + 1), plain, &n)) pass = plain;
        }
        CoTaskMemFree(cs.rgbSerialization);
        return pass;
    }
    bool AutoLogon() {
        DWORD c = 0, d = 0;
        BOOL a = FALSE;
        provider->GetCredentialCount(&c, &d, &a);
        return a && d == 0;
    }
};

int main() {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    store::UseTestRoot();
    const std::wstring sid = CurrentUserSid();
    store::Remove(sid);
    store::GuardClear();
    CHECK(!sid.empty() && HasSession(sid));
    CHECK(!HasSession(L"S-1-5-21-1-2-3-500"));

    {  // не привязан: плитки нет
        Screen s(sid, CPUS_LOGON);
        CHECK(s.count == 0);
    }

    Binding b;
    b.sid = sid;
    b.credentialId.assign(48, 3);
    b.salt = RandomBytes(32);
    const std::wstring password = L"Пароль с пробелом 1!";
    b.sealed = *SealPassword(HmacSha256(fake::seed, b.salt), b, password);
    CHECK(store::Save(b));
    CHECK(store::Load(sid) && OpenPassword(HmacSha256(fake::seed, b.salt), *store::Load(sid)) == password);

    {  // PIN ещё не вводили: сперва ошибка, потом верный, потом кнопка
        Screen s(sid, CPUS_LOGON);
        CHECK(s.count == 1 && s.PinShown() && s.Status() == L"Введи PIN ключа");
        CHECK(s.Submit().empty());
        CHECK(fake::pinChecks == 0);
        s.tile->SetStringValue(kFieldPin, L"000000");
        CHECK(s.Submit().empty());
        CHECK(Wait([&] { return s.Status() == L"Неверный PIN"; }));
        CHECK(s.tileEvents.Text(kFieldHint) == L"Осталось: 7 попыток");
        CHECK(!store::LoadPin(sid));
        s.tile->SetStringValue(kFieldPin, L"123456");
        CHECK(s.Submit().empty());
        CHECK(Wait([&] { return s.Status() == L"Нажми кнопку на плате"; }));
        const int checks = fake::pinChecks;
        CHECK(s.Submit().empty());  // второй Enter ничего не ломает
        Sleep(200);
        CHECK(fake::pinChecks == checks && s.Status() == L"Нажми кнопку на плате");
        CHECK(!s.AutoLogon());
        fake::touch = true;
        CHECK(Wait([&] { return s.events.changed == 1; }));
        CHECK(s.AutoLogon());
        std::wstring user;
        CHECK(s.Submit(&user) == password);
        CHECK(!user.empty());
        CHECK(!s.AutoLogon());
        CHECK(s.Submit().empty());  // пароль отдаётся один раз
    }
    CHECK(store::LoadPin(sid) == L"123456");

    {  // разблокировка: только кнопка; ожидание длиннее таймаута кнопки не тратит проверки PIN
        Screen s(sid, CPUS_UNLOCK_WORKSTATION);
        CHECK(!s.PinShown());
        CHECK(Wait([&] { return s.Status() == L"Нажми кнопку на плате"; }));
        const int checks = fake::pinChecks, timeouts = fake::touchTimeouts;
        CHECK(Wait([&] { return fake::touchTimeouts >= timeouts + 2; }));
        CHECK(fake::pinChecks <= checks + 1);
        fake::touch = true;
        CHECK(Wait([&] { return s.events.changed == 1; }));
        CHECK(s.Submit() == password);
    }

    {  // платы нет, потом вставили, выдернули и вставили снова
        fake::present = false;
        Screen s(sid, CPUS_LOGON);
        CHECK(Wait([&] { return s.Status() == L"Вставь плату"; }));
        fake::present = true;
        CHECK(Wait([&] { return s.Status() == L"Нажми кнопку на плате"; }));
        fake::present = false;
        CHECK(Wait([&] { return s.Status() == L"Вставь плату"; }));
        fake::present = true;
        CHECK(Wait([&] { return s.Status() == L"Нажми кнопку на плате"; }));
        fake::touch = true;
        CHECK(Wait([&] { return s.events.changed == 1; }));
        CHECK(s.Submit() == password);
        // Пароль Windows сменили: второй раз сам не пробует.
        LPWSTR text = nullptr;
        CREDENTIAL_PROVIDER_STATUS_ICON icon{};
        s.tile->ReportResult(STATUS_LOGON_FAILURE, 0, &text, &icon);
        CHECK(text && icon == CPSI_ERROR);
        CoTaskMemFree(text);
        BOOL a = FALSE;
        s.tile->SetSelected(&a);
        Sleep(200);
        fake::touch = true;
        Sleep(300);
        CHECK(!a && s.events.changed == 1 && s.Status() == L"Пароль Windows изменился");
        fake::touch = false;
    }

    {  // PIN сменили на другом ПК: запомненный пробуем один раз, потом спрашиваем
        fake::pin = L"654321";
        fake::retries = 8;
        Screen s(sid, CPUS_LOGON);
        CHECK(Wait([&] { return s.Status() == L"Неверный PIN"; }));
        CHECK(s.PinShown() && fake::retries == 7 && !store::LoadPin(sid));
        CHECK(s.tileEvents.state[kFieldPin] == CPFS_DISPLAY_IN_SELECTED_TILE);
        fake::pin = L"123456";
    }

    {  // чужая плата
        store::SavePin(sid, L"123456");
        fake::otherKey = true;
        Screen s(sid, CPUS_LOGON);
        CHECK(Wait([&] { return s.Status() == L"Это другая плата"; }));
        fake::otherKey = false;
    }

    for (int i = 0; i < 200; ++i) {  // экран закрывают посреди ожидания; дважды шлют выбор
        store::GuardClear();
        store::SavePin(sid, L"123456");
        Screen s(sid, CPUS_LOGON);
        BOOL a = FALSE;
        s.tile->SetSelected(&a);
        if (i % 3 == 0) fake::touch = true;
        if (i % 2) Sleep(static_cast<DWORD>(i % 7));
    }
    Sleep(300);
    fake::touch = false;

    // Экран входа падает раз за разом: на пятый запуск модуль уходит с дороги.
    store::GuardClear();
    store::DropPin(sid);
    for (int i = 0; i < 4; ++i) {
        Screen s(sid, CPUS_LOGON);
        CHECK(s.count == 1);
    }
    {
        Screen s(sid, CPUS_LOGON);
        CHECK(s.count == 0);
    }
    store::GuardClear();

    CHECK(store::Remove(sid) && !store::Load(sid) && !store::LoadPin(sid));
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\PicoLogonTest");
    printf(failed ? "sim: %d failed\n" : "sim: ok\n", failed);
    fflush(stdout);
    return failed ? 1 : 0;
}
