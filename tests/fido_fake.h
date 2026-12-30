#pragma once
#include <atomic>
#include <string>

#include "../src/core/fido.h"

namespace fake {
extern std::atomic<bool> present, touch, otherKey;
extern std::atomic<int> retries, pinChecks, touchTimeouts;
extern std::wstring pin;
extern pl::Bytes seed;
}  // namespace fake
