// Журнал рядом с DLL: только события и коды, без PIN и пароля.
#pragma once
#include <windows.h>

namespace pl {

// Папка Program Files доступна на запись только SYSTEM и админам, подсунуть туда ссылку некому.
void LogTo(const wchar_t* path);
void Log(const wchar_t* what);
void Log(const wchar_t* what, DWORD code);
void Log(const wchar_t* what, DWORD code, DWORD code2);

}  // namespace pl
