#include "icon.h"

#include <algorithm>
#include <cmath>

#pragma comment(lib, "gdi32.lib")

namespace pl {

namespace {

// Расстояние до скруглённого прямоугольника с центром (cx, cy).
float Box(float x, float y, float cx, float cy, float hw, float hh, float r) {
    const float dx = std::fabs(x - cx) - hw + r, dy = std::fabs(y - cy) - hh + r;
    const float ax = std::max(dx, 0.f), ay = std::max(dy, 0.f);
    return std::sqrt(ax * ax + ay * ay) + std::min(std::max(dx, dy), 0.f) - r;
}

// Ключ в квадрате 0..1, повёрнутый на 45°: кольцо сверху справа, бородка снизу слева.
float KeyShape(float px, float py) {
    constexpr float c = 0.70710678f;
    const float ox = px - 0.5f, oy = py - 0.5f;
    const float x = (ox - oy) * c, y = (ox + oy) * c;  // ось ключа вдоль x
    const float ring = std::fabs(std::hypot(x - 0.185f, y) - 0.125f) - 0.0425f;
    const float shaft = Box(x, y, -0.135f, 0.f, 0.215f, 0.0425f, 0.03f);
    const float tooth1 = Box(x, y, -0.300f, 0.075f, 0.040f, 0.090f, 0.025f);
    const float tooth2 = Box(x, y, -0.165f, 0.060f, 0.040f, 0.075f, 0.025f);
    return std::min({ring, shaft, tooth1, tooth2});
}

}  // namespace

std::vector<uint32_t> DrawKeyPixels(int size, bool tile, bool rounded) {
    std::vector<uint32_t> px(static_cast<size_t>(size) * size);
    const float scale = static_cast<float>(size);
    // На мелких размерах ключ крупнее, иначе он превращается в точку.
    const float zoom = !tile ? 1.18f : size <= 24 ? 1.12f : size <= 48 ? 0.98f : 0.86f;
    constexpr int kSub = 4;
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            int key = 0, back = 0;
            for (int s = 0; s < kSub * kSub; ++s) {
                const float fx = (x + (s % kSub + 0.5f) / kSub) / scale;
                const float fy = (y + (s / kSub + 0.5f) / kSub) / scale;
                if (KeyShape((fx - 0.5f) / zoom + 0.5f, (fy - 0.5f) / zoom + 0.5f) < 0) ++key;
                if (tile && (!rounded || Box(fx, fy, 0.5f, 0.5f, 0.5f, 0.5f, 0.22f) < 0)) ++back;
            }
            constexpr int kAll = kSub * kSub;
            const float k = static_cast<float>(key) / kAll;
            auto mix = [&](int from) { return static_cast<uint32_t>(std::lround(from + (255 - from) * k)); };
            uint32_t a = 0, r = 255, g = 255, b = 255;
            if (tile) {
                a = static_cast<uint32_t>(back * 255 / kAll);
                r = mix(0x2F);
                g = mix(0x6F);
                b = mix(0xEB);
            } else {
                a = static_cast<uint32_t>(key * 255 / kAll);
            }
            px[static_cast<size_t>(y) * size + x] = (a << 24) | (r << 16) | (g << 8) | b;
        }
    }
    return px;
}

HBITMAP DrawKeyBitmap(int size, bool tile) {
    const auto px = DrawKeyPixels(size, tile, false);
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = size;
    bi.bmiHeader.biHeight = -size;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(nullptr, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (bmp && bits) memcpy(bits, px.data(), px.size() * sizeof(uint32_t));
    return bmp;
}

}  // namespace pl
