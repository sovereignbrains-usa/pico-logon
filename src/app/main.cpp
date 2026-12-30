#include <windows.h>
#include <shellapi.h>

#include <string>

#include "agent.h"
#include "window.h"

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef PICO_FAKE
namespace {

bool Elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION e{};
    DWORD got = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &e, sizeof e, &got);
    CloseHandle(token);
    return ok && e.TokenIsElevated;
}

}  // namespace
#endif

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR args, int) {
    std::wstring arg = args;
    arg.erase(arg.find_last_not_of(L' ') + 1);  // Start-Process оставляет пробел в конце
#ifdef PICO_FAKE
    if (arg.starts_with(L"--shots ")) return pl::RunShots(arg.substr(8));
    return pl::RunWindow();
#else
    if (arg == L"--agent") return pl::RunAgent();
    if (arg == L"--stop-agent") {
        pl::StopAgent();
        return 0;
    }
    if (arg == L"--start-agent") return pl::StartAgent() ? 0 : 1;  // после обновления
    if (pl::RaiseExisting()) return 0;
    if (!Elevated()) {
        // Прямой доступ к плате и раздел с привязкой открыты только администратору.
        wchar_t exe[MAX_PATH];
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        SHELLEXECUTEINFOW info{sizeof info};
        info.lpVerb = L"runas";
        info.lpFile = exe;
        info.nShow = SW_SHOWNORMAL;
        return ShellExecuteExW(&info) ? 0 : 1;
    }
    return pl::RunWindow();
#endif
}
