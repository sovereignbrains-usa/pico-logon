// Точка входа для LogonUI: отдаёт плитку «Ключ» тем, у кого привязана плата.
#pragma once
#include <windows.h>
#include <credentialprovider.h>

#include <memory>
#include <string>
#include <vector>

#include "credential.h"

namespace pl {

class Provider final : public ICredentialProvider, public ICredentialProviderSetUserArray {
public:
    Provider();

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** out) override;
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags) override;
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override {
        return E_NOTIMPL;
    }
    IFACEMETHODIMP Advise(ICredentialProviderEvents* events, UINT_PTR context) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* count) override;
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD index, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** out) override;
    IFACEMETHODIMP GetCredentialCount(DWORD* count, DWORD* defaultIndex, BOOL* autoLogon) override;
    IFACEMETHODIMP GetCredentialAt(DWORD index, ICredentialProviderCredential** out) override;

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

private:
    ~Provider();
    void Clear();

    LONG refs_ = 1;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario_ = CPUS_INVALID;
    bool disabled_ = false;
    std::shared_ptr<Notifier> notifier_;
    std::vector<Credential*> credentials_;
};

// Открыт ли сеанс этого пользователя (в том числе заблокированный).
bool HasSession(const std::wstring& sid);

}  // namespace pl
