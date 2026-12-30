// Криптография через BCrypt (CNG): без сторонних библиотек, DLL живёт внутри LogonUI.
#pragma once
#include <windows.h>
#include <bcrypt.h>

#include <optional>
#include <string>

#include "cbor.h"

namespace pl {

void Wipe(Bytes& b);
void Wipe(std::wstring& s);
void Wipe(std::string& s);

bool Random(uint8_t* p, size_t n);
Bytes RandomBytes(size_t n);
Bytes Sha256(const uint8_t* p, size_t n);
inline Bytes Sha256(const Bytes& b) { return Sha256(b.data(), b.size()); }
Bytes HmacSha256(const Bytes& key, const Bytes& data);

// AES-256-CBC с нулевым IV и без выравнивания: так шифрует PIN-протокол 1.
std::optional<Bytes> AesCbcZeroIv(const Bytes& key, const Bytes& in, bool encrypt);

// AES-256-GCM: nonce(12) | tag(16) | шифртекст.
std::optional<Bytes> Seal(const Bytes& key, const Bytes& plain, const Bytes& aad);
std::optional<Bytes> Open(const Bytes& key, const Bytes& sealed, const Bytes& aad);

// Одноразовая пара P-256 и общий секрет SHA-256(Z).
class EcdhKey {
public:
    EcdhKey();
    ~EcdhKey();
    EcdhKey(const EcdhKey&) = delete;
    EcdhKey& operator=(const EcdhKey&) = delete;
    bool Ok() const { return key_ != nullptr; }
    const Bytes& X() const { return x_; }
    const Bytes& Y() const { return y_; }
    std::optional<Bytes> Shared(const Bytes& peerX, const Bytes& peerY) const;

private:
    BCRYPT_KEY_HANDLE key_ = nullptr;
    Bytes x_, y_;
};

}  // namespace pl
