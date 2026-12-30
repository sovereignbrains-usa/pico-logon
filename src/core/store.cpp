#include "store.h"

#include <dpapi.h>
#include <sddl.h>

#include <cstring>

#include "crypto.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace pl {

namespace {

HKEY g_root = HKEY_LOCAL_MACHINE;
const wchar_t* g_path = L"SOFTWARE\\PicoLogon";
constexpr wchar_t kUsers[] = L"\\Users\\";
constexpr wchar_t kSession[] = L"\\Session";

struct Key {
    HKEY h = nullptr;
    Key() = default;
    ~Key() {
        if (h) RegCloseKey(h);
    }
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
};

bool OpenKey(Key& k, const std::wstring& path, REGSAM access) {
    return RegOpenKeyExW(g_root, path.c_str(), 0, access | KEY_WOW64_64KEY, &k.h) == ERROR_SUCCESS;
}

bool CreateKey(Key& k, const std::wstring& path, bool isVolatile) {
    // Без наследования: обычные программы не видят даже зашифрованное.
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)", SDDL_REVISION_1,
                                                              &sd, nullptr))
        return false;
    SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
    const LSTATUS s = RegCreateKeyExW(g_root, path.c_str(), 0, nullptr,
                                      isVolatile ? REG_OPTION_VOLATILE : REG_OPTION_NON_VOLATILE,
                                      KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &sa, &k.h, nullptr);
    LocalFree(sd);
    return s == ERROR_SUCCESS;
}

bool SetBytes(HKEY h, const wchar_t* name, const Bytes& b) {
    return RegSetValueExW(h, name, 0, REG_BINARY, b.data(), static_cast<DWORD>(b.size())) == ERROR_SUCCESS;
}

Bytes GetBytes(HKEY h, const wchar_t* name) {
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(h, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS || type != REG_BINARY ||
        !size || size > 65536)
        return {};
    Bytes b(size);
    if (RegQueryValueExW(h, name, nullptr, &type, b.data(), &size) != ERROR_SUCCESS || size != b.size()) return {};
    return b;
}

Bytes Aad(const Binding& b) {
    const auto* p = reinterpret_cast<const uint8_t*>(b.sid.data());
    Bytes aad(p, p + b.sid.size() * sizeof(wchar_t));
    aad.insert(aad.end(), b.rpId.begin(), b.rpId.end());
    return aad;
}

Bytes PasswordKey(const Bytes& secret) {
    static constexpr char kLabel[] = "pico-logon password v1";
    return HmacSha256(secret, Bytes(kLabel, kLabel + sizeof kLabel - 1));
}

}  // namespace

namespace store {

void UseTestRoot() {
    g_root = HKEY_CURRENT_USER;
    g_path = L"Software\\PicoLogonTest";
}

bool Save(const Binding& b) {
    if (b.sid.empty() || b.credentialId.empty() || b.salt.size() != 32 || b.sealed.empty()) return false;
    Key root, k;
    if (!CreateKey(root, g_path, false) || !CreateKey(k, g_path + (kUsers + b.sid), false)) return false;
    return SetBytes(k.h, L"Credential", b.credentialId) && SetBytes(k.h, L"Salt", b.salt) &&
           SetBytes(k.h, L"Password", b.sealed) &&
           RegSetValueExW(k.h, L"Created", 0, REG_QWORD, reinterpret_cast<const BYTE*>(&b.created),
                          sizeof b.created) == ERROR_SUCCESS;
}

std::optional<Binding> Load(const std::wstring& sid) {
    Key k;
    if (sid.empty() || !OpenKey(k, g_path + (kUsers + sid), KEY_READ)) return std::nullopt;
    Binding b;
    b.sid = sid;
    b.credentialId = GetBytes(k.h, L"Credential");
    b.salt = GetBytes(k.h, L"Salt");
    b.sealed = GetBytes(k.h, L"Password");
    DWORD size = sizeof b.created;
    RegGetValueW(k.h, nullptr, L"Created", RRF_RT_REG_QWORD, nullptr, &b.created, &size);
    if (b.credentialId.empty() || b.salt.size() != 32 || b.sealed.empty()) return std::nullopt;
    return b;
}

bool Remove(const std::wstring& sid) {
    if (sid.empty()) return false;
    DropPin(sid);
    const LSTATUS s = RegDeleteKeyExW(g_root, (g_path + (kUsers + sid)).c_str(), KEY_WOW64_64KEY, 0);
    return s == ERROR_SUCCESS || s == ERROR_FILE_NOT_FOUND;
}

bool SavePin(const std::wstring& sid, const std::wstring& pin) {
    Key root, k;
    if (!CreateKey(root, g_path, false) || !CreateKey(k, std::wstring(g_path) + kSession, true)) return false;
    DATA_BLOB in{static_cast<DWORD>(pin.size() * sizeof(wchar_t)),
                 reinterpret_cast<BYTE*>(const_cast<wchar_t*>(pin.data()))};
    DATA_BLOB out{};
    if (!CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
    const bool ok = RegSetValueExW(k.h, sid.c_str(), 0, REG_BINARY, out.pbData, out.cbData) == ERROR_SUCCESS;
    LocalFree(out.pbData);
    return ok;
}

std::optional<std::wstring> LoadPin(const std::wstring& sid) {
    Key k;
    if (!OpenKey(k, std::wstring(g_path) + kSession, KEY_READ)) return std::nullopt;
    Bytes b = GetBytes(k.h, sid.c_str());
    if (b.empty()) return std::nullopt;
    DATA_BLOB in{static_cast<DWORD>(b.size()), b.data()};
    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
        return std::nullopt;
    std::wstring pin(reinterpret_cast<const wchar_t*>(out.pbData), out.cbData / sizeof(wchar_t));
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    if (pin.empty()) return std::nullopt;
    return pin;
}

void DropPin(const std::wstring& sid) {
    Key k;
    if (OpenKey(k, std::wstring(g_path) + kSession, KEY_WRITE)) RegDeleteValueW(k.h, sid.c_str());
}

int GuardEnter() {
    Key k;
    if (!OpenKey(k, g_path, KEY_READ | KEY_WRITE)) return 0;
    DWORD n = 0, size = sizeof n;
    RegGetValueW(k.h, nullptr, L"Guard", RRF_RT_REG_DWORD, nullptr, &n, &size);
    ++n;
    RegSetValueExW(k.h, L"Guard", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&n), sizeof n);
    return static_cast<int>(n);
}

void GuardClear() {
    Key k;
    if (OpenKey(k, g_path, KEY_WRITE)) RegDeleteValueW(k.h, L"Guard");
}

}  // namespace store

std::optional<Bytes> SealPassword(const Bytes& secret, const Binding& b, const std::wstring& password) {
    if (secret.size() != 32 || password.empty()) return std::nullopt;
    const auto* p = reinterpret_cast<const uint8_t*>(password.data());
    Bytes plain(p, p + password.size() * sizeof(wchar_t));
    Bytes key = PasswordKey(secret);
    auto sealed = Seal(key, plain, Aad(b));
    Wipe(plain);
    Wipe(key);
    return sealed;
}

std::optional<std::wstring> OpenPassword(const Bytes& secret, const Binding& b) {
    if (secret.size() != 32) return std::nullopt;
    Bytes key = PasswordKey(secret);
    auto plain = Open(key, b.sealed, Aad(b));
    Wipe(key);
    if (!plain || plain->empty() || plain->size() % sizeof(wchar_t)) return std::nullopt;
    std::wstring password(plain->size() / sizeof(wchar_t), L'\0');
    memcpy(password.data(), plain->data(), plain->size());
    Wipe(*plain);
    return password;
}

std::wstring CurrentUserSid() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD got = 0;
    std::wstring sid;
    if (GetTokenInformation(token, TokenUser, buf, sizeof buf, &got)) {
        LPWSTR s = nullptr;
        if (ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &s)) {
            sid = s;
            LocalFree(s);
        }
    }
    CloseHandle(token);
    return sid;
}

}  // namespace pl
