// Плитка «Ключ» под именем пользователя на экране входа.
#pragma once
#include <windows.h>
#include <credentialprovider.h>

#include <memory>
#include <mutex>
#include <string>

#include "../core/store.h"
#include "../core/unlock.h"

namespace pl {

enum Field : DWORD { kFieldIcon, kFieldLabel, kFieldStatus, kFieldHint, kFieldPin, kFieldSubmit, kFieldCount };

struct FieldInfo {
    CREDENTIAL_PROVIDER_FIELD_TYPE type;
    const wchar_t* label;
    GUID guid;
};
extern const FieldInfo kFields[kFieldCount];

// Связь с LogonUI: просит заново опросить плитки, когда пароль расшифрован.
class Notifier {
public:
    void Set(ICredentialProviderEvents* events, UINT_PTR context);
    void Changed();

private:
    std::mutex lock_;
    ICredentialProviderEvents* events_ = nullptr;
    UINT_PTR context_ = 0;
};

class Credential final : public ICredentialProviderCredential2 {
public:
    Credential(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, Binding binding, bool sessionExists,
               std::shared_ptr<Notifier> notifier);

    bool Ready();

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** out) override;
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* events) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP SetSelected(BOOL* autoLogon) override;
    IFACEMETHODIMP SetDeselected() override;
    IFACEMETHODIMP GetFieldState(DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE* state,
                                 CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* interactive) override;
    IFACEMETHODIMP GetStringValue(DWORD id, LPWSTR* value) override;
    IFACEMETHODIMP GetBitmapValue(DWORD id, HBITMAP* bitmap) override;
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD id, DWORD* adjacentTo) override;
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD id, LPCWSTR value) override;
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* response,
                                    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* out, LPWSTR* statusText,
                                    CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon) override;
    IFACEMETHODIMP ReportResult(NTSTATUS status, NTSTATUS substatus, LPWSTR* statusText,
                                CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon) override;

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(LPWSTR* sid) override;

private:
    struct Job;
    ~Credential();
    static DWORD WINAPI Worker(void* param);
    void Work(Job& job);
    void Start(std::wstring pin);
    void Stop();
    bool IsCurrent(const Job& job);
    void Show(const wchar_t* status, const wchar_t* hint);
    void ShowIfCurrent(const Job& job, const wchar_t* status, const wchar_t* hint);
    void AskPin(const Job* job, const wchar_t* status, const wchar_t* hint);

    LONG refs_ = 1;
    const CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario_;
    const Binding binding_;
    const std::shared_ptr<Notifier> notifier_;

    // Всё ниже под lock_: к плитке ходят и LogonUI, и рабочий поток. Наружу вызываем без замка.
    std::mutex lock_;
    ICredentialProviderCredentialEvents* events_ = nullptr;
    std::shared_ptr<Job> job_;
    bool askPin_ = true;
    bool stale_ = false;  // пароль Windows сменили, привязка больше не подходит
    std::wstring status_, hint_;
    std::wstring pin_;
    std::wstring password_;
    ULONGLONG readyUntil_ = 0;
};

}  // namespace pl
