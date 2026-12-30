// Привязка платы: пароль Windows шифруется секретом ключа и тут же проверяется расшифровкой.
#pragma once
#include <windows.h>

#include <functional>
#include <string>

#include "../core/fido.h"

namespace pl {

enum class BindError {
    None,
    Cancelled,
    WrongPassword,
    AccountLocked,
    PasswordRefused,  // Windows отказала по другой причине, код в BindResult::code
    Key,              // отказ платы, подробности в BindResult::fido
    NotStable,        // плата дала другой секрет, чем минуту назад
    Store,            // не записалось в реестр
};

struct BindResult {
    BindError err = BindError::None;
    FidoError fido = FidoError::None;
    int pinRetries = -1;
    DWORD code = 0;
};

inline constexpr int kBindTouches = 3;

struct BindProgress {
    int touch = 0;  // какое нажатие ждём, с 1; 0: проверка пароля и PIN
    bool waitDevice = false;
};

BindResult Bind(const std::wstring& sid, const std::wstring& pin, const std::wstring& password, HANDLE cancel,
                const std::function<void(BindProgress)>& progress);
bool Unbind(const std::wstring& sid);

// Подключён ли модуль к экрану входа (install.ps1).
bool ProviderInstalled();

// Блокировка ПК, когда плату вынули: автозапуск --agent у текущего пользователя.
bool AgentEnabled();
bool EnableAgent(bool on);

}  // namespace pl
