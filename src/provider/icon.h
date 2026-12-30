// Значок-ключ, нарисованный формулой: чёткий в любом размере, без файлов рядом с DLL.
#pragma once
#include <windows.h>

#include <cstdint>
#include <vector>

namespace pl {

// BGRA, прозрачность прямая, строки сверху вниз. tile: белый ключ на синей плашке, иначе только ключ.
std::vector<uint32_t> DrawKeyPixels(int size, bool tile, bool rounded);
HBITMAP DrawKeyBitmap(int size, bool tile);

}  // namespace pl
