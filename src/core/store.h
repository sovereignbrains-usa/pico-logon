// Привязки в HKLM\SOFTWARE\PicoLogon (доступ только SYSTEM и админам) и PIN до перезагрузки.
#pragma once
#include <windows.h>

#include <optional>
#include <string>
#include <vector>

#include "cbor.h"

namespace pl {

inline constexpr char kRpId[] = "pico-logon.local";

struct Binding {
    std::wstring sid;
    std::string rpId = kRpId;
    Bytes credentialId;
    Bytes salt;
    Bytes sealed;          // пароль Windows, зашифрованный секретом ключа
    uint64_t created = 0;  // FILETIME, UTC
};

namespace store {

// Тесты пишут в HKCU, чтобы не трогать настоящую привязку.
void UseTestRoot();

bool Save(const Binding& b);
std::optional<Binding> Load(const std::wstring& sid);
bool Remove(const std::wstring& sid);

// PIN лежит в volatile-ключе: он живёт только в памяти и пропадает при перезагрузке.
bool SavePin(const std::wstring& sid, const std::wstring& pin);
std::optional<std::wstring> LoadPin(const std::wstring& sid);
void DropPin(const std::wstring& sid);

// Предохранитель: если экран входа несколько раз подряд упал с нашим модулем, модуль отключает себя.
int GuardEnter();
void GuardClear();

}  // namespace store

// Шифрование пароля секретом ключа.
std::optional<Bytes> SealPassword(const Bytes& secret, const Binding& b, const std::wstring& password);
std::optional<std::wstring> OpenPassword(const Bytes& secret, const Binding& b);

std::wstring CurrentUserSid();

}  // namespace pl
