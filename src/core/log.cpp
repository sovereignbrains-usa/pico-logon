#include "log.h"

#include <cstdio>
#include <mutex>
#include <string>

namespace pl {

namespace {
std::mutex g_lock;
std::wstring g_path;
constexpr LONGLONG kMaxSize = 256 * 1024;

void Write(const wchar_t* text) {
    std::lock_guard g(g_lock);
    if (g_path.empty()) return;
    HANDLE f = CreateFileW(g_path.c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(f, &size) && size.QuadPart > kMaxSize) {
        CloseHandle(f);
        MoveFileExW(g_path.c_str(), (g_path + L".old").c_str(), MOVEFILE_REPLACE_EXISTING);
        f = CreateFileW(g_path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) return;
    }
    SYSTEMTIME t;
    GetLocalTime(&t);
    char line[512];
    const int n = snprintf(line, sizeof line, "%04u-%02u-%02u %02u:%02u:%02u.%03u [%lu] %ls\r\n", t.wYear, t.wMonth,
                           t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, GetCurrentProcessId(), text);
    DWORD done = 0;
    if (n > 0) WriteFile(f, line, static_cast<DWORD>(n < static_cast<int>(sizeof line) ? n : sizeof line - 1), &done, nullptr);
    CloseHandle(f);
}
}  // namespace

void LogTo(const wchar_t* path) {
    std::lock_guard g(g_lock);
    g_path = path;
}

void Log(const wchar_t* what) { Write(what); }

void Log(const wchar_t* what, DWORD code) {
    wchar_t buf[300];
    swprintf_s(buf, L"%ls: 0x%lX", what, code);
    Write(buf);
}

void Log(const wchar_t* what, DWORD code, DWORD code2) {
    wchar_t buf[300];
    swprintf_s(buf, L"%ls: 0x%lX 0x%lX", what, code, code2);
    Write(buf);
}

}  // namespace pl
