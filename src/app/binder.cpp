#include "binder.h"

#include <sddl.h>
#include <shellapi.h>

#include "../core/crypto.h"
#include "../core/store.h"
#include "../core/unlock.h"
#include "../provider/guid.h"
#include "agent.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace pl {

namespace {

constexpr wchar_t kUserTile[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI\\UserTile";
constexpr wchar_t kPasswordTile[] = L"{60B78E88-EAD8-445C-9CFD-0B87F74EA6CD}";
constexpr wchar_t kProviders[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\";
constexpr wchar_t kRun[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunName[] = L"PicoLogon";

bool AccountOf(const std::wstring& sid, std::wstring& domain, std::wstring& user) {
    PSID psid = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &psid)) return false;
    wchar_t name[256], dom[256];
    DWORD nameLen = 256, domLen = 256;
    SID_NAME_USE use{};
    const BOOL ok = LookupAccountSidW(nullptr, psid, name, &nameLen, dom, &domLen, &use);
    LocalFree(psid);
    if (!ok) return false;
    user = name;
    domain = dom;
    return true;
}

#ifdef PICO_FAKE
DWORD CheckPassword(const std::wstring&, const std::wstring&, const std::wstring& password) {
    return password == L"bad" ? ERROR_LOGON_FAILURE : ERROR_SUCCESS;
}
void SetTile(const std::wstring&, bool) {}
#else
DWORD CheckPassword(const std::wstring& domain, const std::wstring& user, const std::wstring& password) {
    HANDLE token = nullptr;
    if (!LogonUserW(user.c_str(), domain.c_str(), password.c_str(), LOGON32_LOGON_INTERACTIVE,
                    LOGON32_PROVIDER_DEFAULT, &token))
        return GetLastError();
    CloseHandle(token);
    return ERROR_SUCCESS;
}

// Какую плитку экран входа выбирает сам. После входа по паролю Windows снова запомнит пароль.
void SetTile(const std::wstring& sid, bool ours) {
    if (!ours) {
        wchar_t now[64] = {};
        DWORD size = sizeof now;
        RegGetValueW(HKEY_LOCAL_MACHINE, kUserTile, sid.c_str(), RRF_RT_REG_SZ, nullptr, now, &size);
        if (_wcsicmp(now, kClsidText)) return;
    }
    const wchar_t* value = ours ? kClsidText : kPasswordTile;
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, kUserTile, sid.c_str(), REG_SZ, value,
                    static_cast<DWORD>((wcslen(value) + 1) * sizeof(wchar_t)));
}
#endif

std::string Utf8(const std::wstring& s) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

}  // namespace

BindResult Bind(const std::wstring& sid, const std::wstring& pin, const std::wstring& password, HANDLE cancel,
                const std::function<void(BindProgress)>& progress) {
    BindResult result;
    auto fail = [&](BindError e, DWORD code = 0) {
        result.err = e;
        result.code = code;
        return result;
    };
    auto keyFail = [&](FidoError e, FidoDevice* dev = nullptr) {
        if (e == FidoError::Cancelled) return fail(BindError::Cancelled);
        if (e == FidoError::PinInvalid && dev) {
            int left = 0;
            if (dev->PinRetries(left) == FidoError::None) result.pinRetries = left;
        }
        result.fido = e;
        return fail(BindError::Key, dev ? dev->LastStatus() : 0);
    };

    progress({});
    std::wstring domain, user;
    if (!AccountOf(sid, domain, user)) return fail(BindError::PasswordRefused, GetLastError());
    if (const DWORD e = CheckPassword(domain, user, password); e != ERROR_SUCCESS)
        return fail(e == ERROR_LOGON_FAILURE        ? BindError::WrongPassword
                    : e == ERROR_ACCOUNT_LOCKED_OUT ? BindError::AccountLocked
                                                    : BindError::PasswordRefused,
                    e);

    FidoError e{};
    auto dev = FidoDevice::OpenFirst(cancel, e);
    if (!dev) return keyFail(e);
    FidoInfo info;
    if (e = dev->GetInfo(info); e != FidoError::None) return keyFail(e, dev.get());
    if (!info.hmacSecret || !info.pinProtocol1) return keyFail(FidoError::Unsupported);
    if (!info.pinSet) return keyFail(FidoError::PinNotSet);

    // Плата гасит токен PIN после каждой операции, поэтому на каждое нажатие берём новый.
    Bytes token;
    Binding b;
    b.sid = sid;
    b.salt = RandomBytes(32);
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    b.created = (uint64_t{now.dwHighDateTime} << 32) | now.dwLowDateTime;

    if (e = dev->GetPinToken(pin, token); e != FidoError::None) return keyFail(e, dev.get());
    progress({1, false});
    e = dev->MakeCredential(b.rpId, Utf8(user), token, b.credentialId);
    Wipe(token);
    if (e != FidoError::None) return keyFail(e, dev.get());

    if (e = dev->GetPinToken(pin, token); e != FidoError::None) return keyFail(e, dev.get());
    progress({2, false});
    Bytes secret;
    e = dev->HmacSecret(b.rpId, b.credentialId, b.salt, &token, secret);
    Wipe(token);
    if (e != FidoError::None) return keyFail(e, dev.get());
    auto sealed = SealPassword(secret, b, password);
    Wipe(secret);
    if (!sealed) return fail(BindError::Store);
    b.sealed = std::move(*sealed);
    dev.reset();

    // Третье нажатие: тот же путь, которым пойдёт экран входа. Не сошлось, значит, ничего не сохраняем.
    UnlockHooks hooks;
    hooks.stage = [&](UnlockStage s) { progress({3, s == UnlockStage::WaitDevice}); };
    UnlockResult check = RunUnlock(b, pin, cancel, hooks);
    const bool same = check.password == password;
    Wipe(check.password);
    if (check.err == FidoError::NoCredential || (check.err == FidoError::None && !same))
        return fail(BindError::NotStable);
    if (check.err != FidoError::None) return keyFail(check.err);

    if (!store::Save(b)) return fail(BindError::Store, GetLastError());
    const auto saved = store::Load(sid);
    if (!saved || saved->sealed != b.sealed || saved->credentialId != b.credentialId || saved->salt != b.salt) {
        store::Remove(sid);
        return fail(BindError::Store);
    }
    store::DropPin(sid);  // запомненный PIN мог остаться от прошлой платы
    store::GuardClear();
    if (ProviderInstalled()) SetTile(sid, true);  // иначе плитку выберет install.ps1
    return result;
}

bool Unbind(const std::wstring& sid) {
    if (!store::Remove(sid)) return false;
    SetTile(sid, false);
    EnableAgent(false);
    return true;
}

bool ProviderInstalled() {
#ifdef PICO_FAKE
    return true;
#else
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (std::wstring(kProviders) + kClsidText).c_str(), 0, KEY_READ, &k))
        return false;
    RegCloseKey(k);
    return true;
#endif
}

#ifdef PICO_FAKE
static bool g_agent = true;
bool AgentEnabled() { return g_agent; }
bool EnableAgent(bool on) {
    g_agent = on;
    return true;
}
#else
bool AgentEnabled() {
    return RegGetValueW(HKEY_CURRENT_USER, kRun, kRunName, RRF_RT_REG_SZ, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}

bool EnableAgent(bool on) {
    if (!on) {
        StopAgent();
        const LSTATUS s = RegDeleteKeyValueW(HKEY_CURRENT_USER, kRun, kRunName);
        return s == ERROR_SUCCESS || s == ERROR_FILE_NOT_FOUND;
    }
    wchar_t exe[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (!n || n >= MAX_PATH) return false;
    const std::wstring line = L"\"" + std::wstring(exe, n) + L"\" --agent";
    if (RegSetKeyValueW(HKEY_CURRENT_USER, kRun, kRunName, REG_SZ, line.c_str(),
                        static_cast<DWORD>((line.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS)
        return false;
    return StartAgent();
}
#endif

}  // namespace pl
