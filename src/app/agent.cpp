#include "agent.h"

#include <windows.h>
#include <cfgmgr32.h>
#include <hidclass.h>
#include <hidsdi.h>
#include <sddl.h>

#include <string>

#include "../core/fido.h"

#pragma comment(lib, "hid.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace pl {

namespace {
constexpr wchar_t kMutex[] = L"Local\\PicoLogonAgent";
constexpr wchar_t kStop[] = L"Local\\PicoLogonAgentStop";
constexpr DWORD kDebounceMs = 1500;  // USB иногда теряет устройство на мгновение

DWORD CALLBACK OnHid(HCMNOTIFICATION, void* changed, CM_NOTIFY_ACTION, PCM_NOTIFY_EVENT_DATA, DWORD) {
    SetEvent(static_cast<HANDLE>(changed));
    return ERROR_SUCCESS;
}
}  // namespace

int RunAgent() {
    HANDLE mutex = CreateMutexW(nullptr, TRUE, kMutex);
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, kStop);
    HANDLE changed = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!stop || !changed) return 1;
    ResetEvent(stop);

    CM_NOTIFY_FILTER filter{};
    filter.cbSize = sizeof filter;
    filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
    HidD_GetHidGuid(&filter.u.DeviceInterface.ClassGuid);
    HCMNOTIFICATION notify = nullptr;
    if (CM_Register_Notification(&filter, changed, OnHid, &notify) != CR_SUCCESS) return 1;

    bool present = FidoDevice::AnyPresent();
    const HANDLE waits[2] = {stop, changed};
    while (WaitForMultipleObjects(2, waits, FALSE, INFINITE) == WAIT_OBJECT_0 + 1) {
        if (FidoDevice::AnyPresent()) {
            present = true;
            continue;
        }
        if (!present) continue;
        if (WaitForSingleObject(stop, kDebounceMs) == WAIT_OBJECT_0) break;
        if (FidoDevice::AnyPresent()) continue;
        present = false;
        LockWorkStation();
    }
    CM_Unregister_Notification(notify);
    return 0;
}

void StopAgent() {
    HANDLE stop = OpenEventW(EVENT_MODIFY_STATE, FALSE, kStop);
    if (!stop) return;
    SetEvent(stop);
    CloseHandle(stop);
    // Дождаться выхода: следом может прийти StartAgent.
    for (int i = 0; i < 40; ++i) {
        HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, kMutex);
        if (!m) return;
        CloseHandle(m);
        Sleep(50);
    }
}

bool StartAgent() {
    wchar_t exe[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (!n || n >= MAX_PATH) return false;
    std::wstring line = L"\"" + std::wstring(exe, n) + L"\" --agent";
    // Окно привязки работает от администратора, агенту эти права не нужны: берём токен у Проводника.
    DWORD pid = 0;
    GetWindowThreadProcessId(GetShellWindow(), &pid);
    HANDLE shell = pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr;
    HANDLE token = nullptr, primary = nullptr;
    bool ok = false;
    if (shell && OpenProcessToken(shell, TOKEN_DUPLICATE, &token) &&
        DuplicateTokenEx(token, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT |
                                    TOKEN_ADJUST_SESSIONID,
                         nullptr, SecurityImpersonation, TokenPrimary, &primary)) {
        STARTUPINFOW si{sizeof si};
        PROCESS_INFORMATION pi{};
        ok = CreateProcessWithTokenW(primary, 0, exe, line.data(), 0, nullptr, nullptr, &si, &pi);
        if (ok) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    if (primary) CloseHandle(primary);
    if (token) CloseHandle(token);
    if (shell) CloseHandle(shell);
    return ok;
}

}  // namespace pl
