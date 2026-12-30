#pragma once
#include <string>

namespace pl {

int RunWindow();
bool RaiseExisting();  // окно уже открыто: поднять его
#ifdef PICO_FAKE
int RunShots(const std::wstring& dir);  // снимки всех состояний в PNG, окно за краем экрана
#endif

}  // namespace pl
