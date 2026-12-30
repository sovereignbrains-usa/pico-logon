// Поддельный ключ для проверки плитки без платы: те же методы, поведение задают глобальные ручки.
#include "fido_fake.h"

#include "../src/core/crypto.h"

namespace fake {
std::atomic<bool> present{true};
std::atomic<bool> touch{false};
std::atomic<bool> otherKey{false};
std::atomic<int> retries{8};
std::atomic<int> pinChecks{0};
std::atomic<int> touchTimeouts{0};
std::wstring pin = L"123456";
pl::Bytes seed(32, 7);
}  // namespace fake

namespace pl {

bool FidoDevice::AnyPresent() { return fake::present; }

std::unique_ptr<FidoDevice> FidoDevice::OpenFirst(HANDLE cancel, FidoError& err) {
    if (!fake::present) {
        err = FidoError::NoDevice;
        return nullptr;
    }
    err = FidoError::None;
    std::unique_ptr<FidoDevice> d(new FidoDevice());
    d->cancel_ = cancel;
    return d;
}

FidoDevice::~FidoDevice() = default;

FidoError FidoDevice::GetInfo(FidoInfo& info) {
    info = {};
    info.hmacSecret = info.pinSet = info.pinProtocol1 = info.alwaysUv = true;
    return FidoError::None;
}

FidoError FidoDevice::PinRetries(int& r) {
    r = fake::retries;
    return FidoError::None;
}

FidoError FidoDevice::GetPinToken(const std::wstring& pin, Bytes& token) {
    if (!fake::present) return FidoError::NoDevice;
    ++fake::pinChecks;
    if (pin != fake::pin) {
        --fake::retries;
        return FidoError::PinInvalid;
    }
    fake::retries = 8;
    token.assign(32, 1);
    return FidoError::None;
}

FidoError FidoDevice::MakeCredential(const std::string&, const std::string&, const Bytes&, Bytes& id) {
    id.assign(48, 3);
    return FidoError::None;
}

FidoError FidoDevice::HmacSecret(const std::string&, const Bytes&, const Bytes& salt, const Bytes* token,
                                 Bytes& secret) {
    if (!token) return FidoError::PinRequired;
    if (fake::otherKey) return FidoError::NoCredential;
    for (int i = 0; i < 40; ++i) {
        if (cancel_ && WaitForSingleObject(cancel_, 25) == WAIT_OBJECT_0) return FidoError::Cancelled;
        if (!cancel_) Sleep(25);
        if (!fake::present) return FidoError::NoDevice;
        if (fake::touch.exchange(false)) {
            secret = HmacSha256(fake::seed, salt);
            return FidoError::None;
        }
    }
    ++fake::touchTimeouts;
    return FidoError::TouchTimeout;
}

}  // namespace pl
