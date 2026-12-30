// Собирает app.ico из той же формулы, что и значок на экране входа.
#include <cstdio>

#include "../src/provider/icon.h"

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) return 1;
    const int sizes[] = {16, 20, 24, 32, 40, 48, 64, 256};
    std::vector<uint8_t> file;
    auto u16 = [&](uint32_t v) {
        file.push_back(static_cast<uint8_t>(v));
        file.push_back(static_cast<uint8_t>(v >> 8));
    };
    auto u32 = [&](uint32_t v) {
        u16(v & 0xFFFF);
        u16(v >> 16);
    };
    u16(0);
    u16(1);
    u16(static_cast<uint32_t>(std::size(sizes)));
    uint32_t at = 6 + 16 * static_cast<uint32_t>(std::size(sizes));
    auto maskSize = [](int s) { return static_cast<uint32_t>((s + 31) / 32 * 4 * s); };
    for (int s : sizes) {
        const uint32_t bytes = 40 + static_cast<uint32_t>(s * s * 4) + maskSize(s);
        file.push_back(static_cast<uint8_t>(s));
        file.push_back(static_cast<uint8_t>(s));
        u16(0);
        u16(1);
        u16(32);
        u32(bytes);
        u32(at);
        at += bytes;
    }
    for (int s : sizes) {
        u32(40);
        u32(static_cast<uint32_t>(s));
        u32(static_cast<uint32_t>(s * 2));
        u16(1);
        u16(32);
        for (int i = 0; i < 6; ++i) u32(0);
        const auto px = pl::DrawKeyPixels(s, true, true);
        for (int y = s - 1; y >= 0; --y)
            for (int x = 0; x < s; ++x) u32(px[static_cast<size_t>(y) * s + x]);
        file.insert(file.end(), maskSize(s), 0);
    }
    FILE* f = nullptr;
    if (_wfopen_s(&f, argv[1], L"wb") || !f) return 1;
    const bool ok = fwrite(file.data(), 1, file.size(), f) == file.size();
    return fclose(f) == 0 && ok ? 0 : 1;
}
