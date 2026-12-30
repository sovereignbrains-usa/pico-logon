#include "crypto.h"

#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace pl {

namespace {

bool Good(NTSTATUS s) { return s >= 0; }

struct AesKey {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;

    AesKey(const Bytes& secret, const wchar_t* mode) {
        if (secret.size() != 32) return;
        if (!Good(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0))) return;
        if (!Good(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(mode)),
                                    static_cast<ULONG>((wcslen(mode) + 1) * sizeof(wchar_t)), 0)))
            return;
        if (!Good(BCryptGenerateSymmetricKey(alg, &key, nullptr, 0, const_cast<PUCHAR>(secret.data()),
                                             static_cast<ULONG>(secret.size()), 0)))
            key = nullptr;
    }
    ~AesKey() {
        if (key) BCryptDestroyKey(key);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
    AesKey(const AesKey&) = delete;
    AesKey& operator=(const AesKey&) = delete;
};

constexpr size_t kNonce = 12;
constexpr size_t kTag = 16;

}  // namespace

void Wipe(Bytes& b) {
    if (!b.empty()) SecureZeroMemory(b.data(), b.size());
    b.clear();
}

void Wipe(std::wstring& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
}

void Wipe(std::string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size());
    s.clear();
}

bool Random(uint8_t* p, size_t n) {
    return Good(BCryptGenRandom(nullptr, p, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

Bytes RandomBytes(size_t n) {
    Bytes b(n);
    // Без случайных чисел продолжать нельзя: лучше упасть, чем зашифровать предсказуемым ключом.
    if (!Random(b.data(), n)) __fastfail(FAST_FAIL_FATAL_APP_EXIT);
    return b;
}

Bytes Sha256(const uint8_t* p, size_t n) {
    Bytes out(32);
    if (!Good(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(p), static_cast<ULONG>(n),
                         out.data(), 32)))
        out.clear();
    return out;
}

Bytes HmacSha256(const Bytes& key, const Bytes& data) {
    Bytes out(32);
    if (!Good(BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, const_cast<PUCHAR>(key.data()),
                         static_cast<ULONG>(key.size()), const_cast<PUCHAR>(data.data()),
                         static_cast<ULONG>(data.size()), out.data(), 32)))
        out.clear();
    return out;
}

std::optional<Bytes> AesCbcZeroIv(const Bytes& key, const Bytes& in, bool encrypt) {
    if (in.empty() || in.size() % 16) return std::nullopt;
    AesKey aes(key, BCRYPT_CHAIN_MODE_CBC);
    if (!aes.key) return std::nullopt;
    uint8_t iv[16] = {};
    Bytes out(in.size());
    ULONG done = 0;
    const auto src = const_cast<PUCHAR>(in.data());
    const auto len = static_cast<ULONG>(in.size());
    const NTSTATUS s = encrypt ? BCryptEncrypt(aes.key, src, len, nullptr, iv, 16, out.data(), len, &done, 0)
                               : BCryptDecrypt(aes.key, src, len, nullptr, iv, 16, out.data(), len, &done, 0);
    if (!Good(s) || done != len) return std::nullopt;
    return out;
}

std::optional<Bytes> Seal(const Bytes& key, const Bytes& plain, const Bytes& aad) {
    AesKey aes(key, BCRYPT_CHAIN_MODE_GCM);
    if (!aes.key) return std::nullopt;
    Bytes out(kNonce + kTag + plain.size());
    if (!Random(out.data(), kNonce)) return std::nullopt;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = out.data();
    info.cbNonce = kNonce;
    info.pbTag = out.data() + kNonce;
    info.cbTag = kTag;
    info.pbAuthData = const_cast<PUCHAR>(aad.data());
    info.cbAuthData = static_cast<ULONG>(aad.size());
    ULONG done = 0;
    const auto len = static_cast<ULONG>(plain.size());
    if (!Good(BCryptEncrypt(aes.key, const_cast<PUCHAR>(plain.data()), len, &info, nullptr, 0,
                            out.data() + kNonce + kTag, len, &done, 0)) ||
        done != len)
        return std::nullopt;
    return out;
}

std::optional<Bytes> Open(const Bytes& key, const Bytes& sealed, const Bytes& aad) {
    if (sealed.size() < kNonce + kTag) return std::nullopt;
    AesKey aes(key, BCRYPT_CHAIN_MODE_GCM);
    if (!aes.key) return std::nullopt;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(sealed.data());
    info.cbNonce = kNonce;
    info.pbTag = const_cast<PUCHAR>(sealed.data() + kNonce);
    info.cbTag = kTag;
    info.pbAuthData = const_cast<PUCHAR>(aad.data());
    info.cbAuthData = static_cast<ULONG>(aad.size());
    const auto len = static_cast<ULONG>(sealed.size() - kNonce - kTag);
    Bytes out(len);
    ULONG done = 0;
    if (!Good(BCryptDecrypt(aes.key, const_cast<PUCHAR>(sealed.data() + kNonce + kTag), len, &info, nullptr, 0,
                            out.data(), len, &done, 0)) ||
        done != len) {
        Wipe(out);
        return std::nullopt;
    }
    return out;
}

EcdhKey::EcdhKey() {
    if (!Good(BCryptGenerateKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, &key_, 256, 0))) {
        key_ = nullptr;
        return;
    }
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    ULONG got = 0;
    if (!Good(BCryptFinalizeKeyPair(key_, 0)) ||
        !Good(BCryptExportKey(key_, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof blob, &got, 0)) ||
        got != sizeof blob) {
        BCryptDestroyKey(key_);
        key_ = nullptr;
        return;
    }
    const uint8_t* xy = blob + sizeof(BCRYPT_ECCKEY_BLOB);
    x_.assign(xy, xy + 32);
    y_.assign(xy + 32, xy + 64);
}

EcdhKey::~EcdhKey() {
    if (key_) BCryptDestroyKey(key_);
}

std::optional<Bytes> EcdhKey::Shared(const Bytes& peerX, const Bytes& peerY) const {
    if (!key_ || peerX.size() != 32 || peerY.size() != 32) return std::nullopt;
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    auto* head = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob);
    head->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    head->cbKey = 32;
    memcpy(blob + sizeof *head, peerX.data(), 32);
    memcpy(blob + sizeof *head + 32, peerY.data(), 32);
    BCRYPT_KEY_HANDLE peer = nullptr;
    if (!Good(BCryptImportKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, nullptr, BCRYPT_ECCPUBLIC_BLOB, &peer, blob,
                                  sizeof blob, 0)))
        return std::nullopt;
    BCRYPT_SECRET_HANDLE secret = nullptr;
    const NTSTATUS agreed = BCryptSecretAgreement(key_, peer, &secret, 0);
    BCryptDestroyKey(peer);
    if (!Good(agreed)) return std::nullopt;
    wchar_t sha[] = BCRYPT_SHA256_ALGORITHM;
    BCryptBuffer buf{sizeof sha, KDF_HASH_ALGORITHM, sha};
    BCryptBufferDesc desc{BCRYPTBUFFER_VERSION, 1, &buf};
    Bytes out(32);
    ULONG got = 0;
    const NTSTATUS derived = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &desc, out.data(), 32, &got, 0);
    BCryptDestroySecret(secret);
    if (!Good(derived) || got != 32) return std::nullopt;
    return out;
}

}  // namespace pl
