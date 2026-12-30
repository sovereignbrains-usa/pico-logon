// Ожидание ключа и кнопки до победы: общий цикл для экрана входа.
#pragma once
#include <functional>
#include <string>

#include "fido.h"
#include "store.h"

namespace pl {

enum class UnlockStage {
    WaitDevice,  // ключ не воткнут
    Touch,       // ключ мигает, ждёт кнопку
    Sleeping,    // за ПК никого нет, ключ не дёргаем
};

struct UnlockResult {
    FidoError err = FidoError::Protocol;
    std::wstring password;
    int pinRetries = -1;  // при PinInvalid
};

struct UnlockHooks {
    std::function<void(UnlockStage)> stage;
    std::function<DWORD()> idleMs;  // сколько миллисекунд нет мыши и клавиатуры
};

// Возвращается с паролем, с отказом, который повтором не лечится, или по cancel.
UnlockResult RunUnlock(const Binding& b, const std::wstring& pin, HANDLE cancel, const UnlockHooks& hooks);

}  // namespace pl
