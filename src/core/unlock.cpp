#include "unlock.h"

#include "crypto.h"

namespace pl {

namespace {
// Каждая проверка PIN пишет счётчик попыток во флеш платы. Поэтому ключ ждёт кнопку, только пока
// за ПК кто-то есть: минуту после последнего движения мыши, нажатия или подключения платы.
constexpr ULONGLONG kArmedMs = 60'000;
constexpr int kMaxGlitches = 8;
}  // namespace

UnlockResult RunUnlock(const Binding& b, const std::wstring& pin, HANDLE cancel, const UnlockHooks& hooks) {
    UnlockResult result;
    auto cancelled = [&](DWORD ms) { return WaitForSingleObject(cancel, ms) == WAIT_OBJECT_0; };
    int lastStage = -1;
    auto stage = [&](UnlockStage s) {
        if (static_cast<int>(s) == lastStage) return;
        lastStage = static_cast<int>(s);
        if (hooks.stage) hooks.stage(s);
    };
    auto finish = [&](FidoError e) {
        result.err = e;
        return result;
    };

    ULONGLONG armedUntil = GetTickCount64() + kArmedMs;
    auto armed = [&] {
        return GetTickCount64() < armedUntil || !hooks.idleMs || hooks.idleMs() < kArmedMs;
    };
    std::unique_ptr<FidoDevice> dev;
    Bytes token;
    int glitches = 0;

    for (;;) {
        if (cancelled(0)) return finish(FidoError::Cancelled);
        if (!dev) {
            Wipe(token);
            FidoError err{};
            dev = FidoDevice::OpenFirst(cancel, err);
            if (!dev) {
                if (err == FidoError::Cancelled) return finish(err);
                stage(UnlockStage::WaitDevice);
                armedUntil = GetTickCount64() + kArmedMs;  // воткнул плату, значит, ты здесь
                if (cancelled(500)) return finish(FidoError::Cancelled);
                continue;
            }
        }
        if (!armed()) {
            stage(UnlockStage::Sleeping);
            dev.reset();
            while (!armed()) {
                if (cancelled(300)) return finish(FidoError::Cancelled);
                if (!FidoDevice::AnyPresent()) break;
            }
            continue;
        }
        if (token.empty()) {
            const FidoError e = dev->GetPinToken(pin, token);
            if (e == FidoError::PinInvalid) {
                int left = 0;
                if (dev->PinRetries(left) == FidoError::None) result.pinRetries = left;
                return finish(e);
            }
            if (e == FidoError::PinAuthBlocked || e == FidoError::PinBlocked || e == FidoError::PinNotSet ||
                e == FidoError::Cancelled)
                return finish(e);
            if (e != FidoError::None) {
                dev.reset();
                if (++glitches > kMaxGlitches) return finish(e);
                if (cancelled(300)) return finish(FidoError::Cancelled);
                continue;
            }
        }
        stage(UnlockStage::Touch);
        Bytes secret;
        const FidoError e = dev->HmacSecret(b.rpId, b.credentialId, b.salt, &token, secret);
        switch (e) {
            case FidoError::None: {
                auto password = OpenPassword(secret, b);
                Wipe(secret);
                Wipe(token);
                if (!password) return finish(FidoError::NoCredential);
                result.password = std::move(*password);
                return finish(FidoError::None);
            }
            case FidoError::Cancelled:
            case FidoError::NoCredential:
            case FidoError::Unsupported:
                Wipe(token);
                return finish(e);
            case FidoError::TouchTimeout:
            case FidoError::Denied:
                if (cancelled(200)) return finish(FidoError::Cancelled);
                break;  // ждём кнопку дальше с тем же токеном
            case FidoError::TokenExpired:
                Wipe(token);
                if (++glitches > kMaxGlitches) return finish(e);
                break;
            default:  // плату выдернули или она ответила ерундой
                dev.reset();
                if (++glitches > kMaxGlitches && e != FidoError::NoDevice) return finish(e);
                if (cancelled(300)) return finish(FidoError::Cancelled);
                break;
        }
    }
}

}  // namespace pl
