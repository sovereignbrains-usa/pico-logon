#include "logon_pack.h"

#include <ntsecapi.h>
#define SECURITY_WIN32
#include <sddl.h>
#include <security.h>
#include <wincred.h>

#include <cstring>

#include "../core/crypto.h"
#include "guid.h"

#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "credui.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

namespace pl {

namespace {

HRESULT NegotiatePackage(ULONG& package) {
    HANDLE lsa = nullptr;
    NTSTATUS s = LsaConnectUntrusted(&lsa);
    if (s < 0) return HRESULT_FROM_NT(s);
    char name[] = NEGOSSP_NAME_A;
    LSA_STRING str{static_cast<USHORT>(sizeof name - 1), static_cast<USHORT>(sizeof name), name};
    s = LsaLookupAuthenticationPackage(lsa, &str, &package);
    LsaDeregisterLogonProcess(lsa);
    return s < 0 ? HRESULT_FROM_NT(s) : S_OK;
}

HRESULT AccountOf(const std::wstring& sid, std::wstring& domain, std::wstring& user) {
    PSID psid = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &psid)) return HRESULT_FROM_WIN32(GetLastError());
    wchar_t name[256], dom[256];
    DWORD nameLen = 256, domLen = 256;
    SID_NAME_USE use{};
    const BOOL ok = LookupAccountSidW(nullptr, psid, name, &nameLen, dom, &domLen, &use);
    const DWORD e = GetLastError();
    LocalFree(psid);
    if (!ok) return HRESULT_FROM_WIN32(e);
    user = name;
    domain = dom;
    return S_OK;
}

// Пароль едет в winlogon в защищённом виде, как у штатной плитки пароля.
std::wstring Protect(const std::wstring& password) {
    std::wstring copy = password;
    DWORD chars = 0;
    CRED_PROTECTION_TYPE type{};
    CredProtectW(FALSE, copy.data(), static_cast<DWORD>(copy.size() + 1), nullptr, &chars, &type);
    std::wstring out;
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && chars) {
        out.resize(chars);
        if (CredProtectW(FALSE, copy.data(), static_cast<DWORD>(copy.size() + 1), out.data(), &chars, &type))
            out.resize(wcslen(out.c_str()));
        else
            out.clear();
    }
    if (out.empty()) return copy;
    Wipe(copy);
    return out;
}

}  // namespace

HRESULT PackLogon(const std::wstring& sid, const std::wstring& password,
                  CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* out) {
    ULONG package = 0;
    HRESULT hr = NegotiatePackage(package);
    if (FAILED(hr)) return hr;
    std::wstring domain, user;
    hr = AccountOf(sid, domain, user);
    if (FAILED(hr)) return hr;
    std::wstring secret = Protect(password);

    const size_t bytes = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) +
                         (domain.size() + user.size() + secret.size()) * sizeof(wchar_t);
    auto* buf = static_cast<BYTE*>(CoTaskMemAlloc(bytes));
    if (!buf) {
        Wipe(secret);
        return E_OUTOFMEMORY;
    }
    ZeroMemory(buf, bytes);
    auto* logon = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(buf);
    logon->Logon.MessageType =
        scenario == CPUS_UNLOCK_WORKSTATION ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;
    size_t at = sizeof *logon;
    // Вместо указателей смещения от начала буфера: он уезжает в другой процесс.
    auto put = [&](UNICODE_STRING& field, const std::wstring& s) {
        const auto len = static_cast<USHORT>(s.size() * sizeof(wchar_t));
        field.Length = field.MaximumLength = len;
        field.Buffer = reinterpret_cast<PWSTR>(at);
        memcpy(buf + at, s.data(), len);
        at += len;
    };
    put(logon->Logon.LogonDomainName, domain);
    put(logon->Logon.UserName, user);
    put(logon->Logon.Password, secret);
    Wipe(secret);

    out->ulAuthenticationPackage = package;
    out->clsidCredentialProvider = CLSID_PicoLogon;
    out->cbSerialization = static_cast<ULONG>(bytes);
    out->rgbSerialization = buf;
    return S_OK;
}

}  // namespace pl
