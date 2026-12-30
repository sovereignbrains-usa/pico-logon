// FIDO2-ключ по USB HID напрямую (CTAPHID + CTAP2). webauthn.dll на экране входа не годится:
// он показывает своё окно, а здесь рисует LogonUI. Прямой доступ к HID ключа есть только у админа и SYSTEM.
#pragma once
#include <windows.h>

#include <atomic>
#include <memory>
#include <optional>
#include <string>

#include "cbor.h"

namespace pl {

enum class FidoError {
    None,
    NoDevice,      // ключ не воткнут или вынут посреди работы
    Cancelled,     // отменили мы сами
    TouchTimeout,  // кнопку не нажали вовремя
    Denied,        // ключ отказал
    NoCredential,  // ключ не знает эту привязку (другой ключ или его сбросили)
    PinInvalid,
    PinAuthBlocked,  // три ошибки подряд: нужно передёрнуть ключ
    PinBlocked,      // попытки кончились, поможет только сброс ключа
    PinNotSet,
    PinRequired,
    TokenExpired,  // токен PIN устарел, нужен новый
    Unsupported,  // нет hmac-secret или PIN-протокола 1
    Protocol,     // непонятный ответ
};

struct FidoInfo {
    std::vector<std::string> versions;
    bool hmacSecret = false;
    bool pinSet = false;
    bool alwaysUv = false;
    bool pinProtocol1 = false;
};

class FidoDevice {
public:
    // Первый FIDO-ключ в системе. cancel (ручное событие, может быть nullptr) прерывает любое ожидание.
    static std::unique_ptr<FidoDevice> OpenFirst(HANDLE cancel, FidoError& err);
    static bool AnyPresent();
    ~FidoDevice();

    FidoError GetInfo(FidoInfo& info);
    FidoError PinRetries(int& retries);
    // Токен PIN на одну сессию работы с ключом.
    FidoError GetPinToken(const std::wstring& pin, Bytes& token);
    // Новая привязка с hmac-secret; на самом ключе место не занимает.
    FidoError MakeCredential(const std::string& rpId, const std::string& userName, const Bytes& pinToken,
                             Bytes& credentialId);
    // 32 байта секрета для соли. С pinToken и без него ключ отдаёт разные секреты.
    FidoError HmacSecret(const std::string& rpId, const Bytes& credentialId, const Bytes& salt,
                         const Bytes* pinToken, Bytes& secret);

    uint8_t LastStatus() const { return lastStatus_; }
    const std::wstring& Path() const { return path_; }

private:
    FidoDevice() = default;
    FidoError Connect();
    FidoError SendFrame(const uint8_t* frame64);
    FidoError ReadFrame(uint8_t* frame64, DWORD timeoutMs);
    FidoError Exchange(uint8_t cmd, const Bytes& payload, Bytes& reply, bool cancellable);
    FidoError Cbor(uint8_t command, const Bytes& params, CborValue& reply);
    FidoError KeyAgreement(Bytes& platformKeyCose, Bytes& shared);
    FidoError FromStatus(uint8_t status) const;

    std::wstring path_;
    HANDLE file_ = INVALID_HANDLE_VALUE;
    HANDLE ioEvent_ = nullptr;
    HANDLE cancel_ = nullptr;
    uint32_t cid_ = 0xFFFFFFFF;
    uint8_t lastStatus_ = 0;
};

}  // namespace pl
