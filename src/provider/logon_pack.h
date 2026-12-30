// Упаковка имени и пароля в вид, который ждёт winlogon.
#pragma once
#include <windows.h>
#include <credentialprovider.h>

#include <string>

namespace pl {

HRESULT PackLogon(const std::wstring& sid, const std::wstring& password,
                  CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* out);

}  // namespace pl
