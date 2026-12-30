#include "fido.h"

#include <cfgmgr32.h>
#include <hidclass.h>
#include <hidsdi.h>
#include <initguid.h>

#include <algorithm>
#include <cstring>

#include "crypto.h"

#pragma comment(lib, "hid.lib")
#pragma comment(lib, "cfgmgr32.lib")

namespace pl {

namespace {

constexpr uint8_t kCmdInit = 0x86;
constexpr uint8_t kCmdCbor = 0x90;
constexpr uint8_t kCmdCancel = 0x91;
constexpr uint8_t kCmdKeepalive = 0xBB;
constexpr uint8_t kCmdError = 0xBF;

constexpr uint8_t kMakeCredential = 0x01;
constexpr uint8_t kGetAssertion = 0x02;
constexpr uint8_t kGetInfo = 0x04;
constexpr uint8_t kClientPin = 0x06;

constexpr DWORD kReplyTimeoutMs = 5000;  // между кадрами; пока ключ ждёт кнопку, он шлёт keepalive

std::vector<std::wstring> HidPaths() {
    GUID hid;
    HidD_GetHidGuid(&hid);
    for (int attempt = 0; attempt < 4; ++attempt) {
        ULONG len = 0;
        if (CM_Get_Device_Interface_List_SizeW(&len, &hid, nullptr, CM_GET_DEVICE_INTERFACE_LIST_PRESENT) !=
                CR_SUCCESS ||
            len < 2)
            return {};
        std::vector<wchar_t> list(len);
        const CONFIGRET r =
            CM_Get_Device_Interface_ListW(&hid, nullptr, list.data(), len, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
        if (r == CR_BUFFER_SMALL) continue;  // список вырос между вызовами
        if (r != CR_SUCCESS) return {};
        std::vector<std::wstring> out;
        for (const wchar_t* p = list.data(); *p; p += wcslen(p) + 1) out.emplace_back(p);
        return out;
    }
    return {};
}

bool IsFido(const std::wstring& path) {
    // Доступ 0: только свойства, поэтому клавиатуры и мыши не трогаем.
    HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool fido = false;
    PHIDP_PREPARSED_DATA data = nullptr;
    if (HidD_GetPreparsedData(h, &data)) {
        HIDP_CAPS caps{};
        if (HidP_GetCaps(data, &caps) == HIDP_STATUS_SUCCESS)
            fido = caps.UsagePage == 0xF1D0 && caps.Usage == 0x01 && caps.InputReportByteLength == 65 &&
                   caps.OutputReportByteLength == 65;
        HidD_FreePreparsedData(data);
    }
    CloseHandle(h);
    return fido;
}

std::string Utf8(const std::wstring& s) {
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

}  // namespace

bool FidoDevice::AnyPresent() {
    for (const auto& p : HidPaths())
        if (IsFido(p)) return true;
    return false;
}

std::unique_ptr<FidoDevice> FidoDevice::OpenFirst(HANDLE cancel, FidoError& err) {
    err = FidoError::NoDevice;
    for (const auto& path : HidPaths()) {
        if (!IsFido(path)) continue;
        std::unique_ptr<FidoDevice> dev(new FidoDevice());
        dev->path_ = path;
        dev->cancel_ = cancel;
        dev->file_ = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (dev->file_ == INVALID_HANDLE_VALUE) {
            err = GetLastError() == ERROR_ACCESS_DENIED ? FidoError::Denied : FidoError::NoDevice;
            continue;
        }
        dev->ioEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        err = dev->Connect();
        if (err == FidoError::None) return dev;
    }
    return nullptr;
}

FidoDevice::~FidoDevice() {
    if (file_ != INVALID_HANDLE_VALUE) {
        CancelIoEx(file_, nullptr);
        CloseHandle(file_);
    }
    if (ioEvent_) CloseHandle(ioEvent_);
}

FidoError FidoDevice::SendFrame(const uint8_t* frame64) {
    uint8_t report[65] = {};
    memcpy(report + 1, frame64, 64);
    OVERLAPPED ov{};
    ov.hEvent = ioEvent_;
    ResetEvent(ioEvent_);
    DWORD done = 0;
    if (!WriteFile(file_, report, sizeof report, nullptr, &ov) && GetLastError() != ERROR_IO_PENDING)
        return FidoError::NoDevice;
    if (WaitForSingleObject(ioEvent_, 2000) != WAIT_OBJECT_0) CancelIoEx(file_, &ov);
    // Ждать до конца обязательно: ov и report лежат на стеке.
    return GetOverlappedResult(file_, &ov, &done, TRUE) ? FidoError::None : FidoError::NoDevice;
}

FidoError FidoDevice::ReadFrame(uint8_t* frame64, DWORD timeoutMs) {
    uint8_t report[65] = {};
    OVERLAPPED ov{};
    ov.hEvent = ioEvent_;
    ResetEvent(ioEvent_);
    DWORD done = 0;
    if (!ReadFile(file_, report, sizeof report, nullptr, &ov) && GetLastError() != ERROR_IO_PENDING)
        return FidoError::NoDevice;
    HANDLE waits[2] = {ioEvent_, cancel_};
    const DWORD w = WaitForMultipleObjects(cancel_ ? 2 : 1, waits, FALSE, timeoutMs);
    if (w != WAIT_OBJECT_0) CancelIoEx(file_, &ov);
    const BOOL ok = GetOverlappedResult(file_, &ov, &done, TRUE);
    if (ok && done == sizeof report) {
        memcpy(frame64, report + 1, 64);
        return FidoError::None;
    }
    if (w == WAIT_OBJECT_0 + 1) return FidoError::Cancelled;
    if (w == WAIT_TIMEOUT) return FidoError::Protocol;
    return FidoError::NoDevice;
}

FidoError FidoDevice::Exchange(uint8_t cmd, const Bytes& payload, Bytes& reply, bool cancellable) {
    if (payload.size() > 7609) return FidoError::Protocol;
    uint8_t frame[64] = {};
    auto putCid = [&](uint8_t* f) {
        for (int i = 0; i < 4; ++i) f[i] = static_cast<uint8_t>(cid_ >> (24 - 8 * i));
    };
    putCid(frame);
    frame[4] = cmd;
    frame[5] = static_cast<uint8_t>(payload.size() >> 8);
    frame[6] = static_cast<uint8_t>(payload.size());
    size_t sent = std::min<size_t>(payload.size(), 57);
    if (sent) memcpy(frame + 7, payload.data(), sent);
    if (auto e = SendFrame(frame); e != FidoError::None) return e;
    for (uint8_t seq = 0; sent < payload.size(); ++seq) {
        memset(frame, 0, sizeof frame);
        putCid(frame);
        frame[4] = seq;
        const size_t part = std::min<size_t>(payload.size() - sent, 59);
        memcpy(frame + 5, payload.data() + sent, part);
        sent += part;
        if (auto e = SendFrame(frame); e != FidoError::None) return e;
    }

    const HANDLE cancel = cancel_;
    bool cancelSent = false;
    size_t total = 0;
    uint8_t seq = 0;
    bool started = false;
    reply.clear();
    FidoError result = FidoError::Protocol;
    for (;;) {
        FidoError e = ReadFrame(frame, kReplyTimeoutMs);
        if (e == FidoError::Cancelled && cancellable && !cancelSent) {
            // Без CANCEL ключ ждал бы кнопку до своего таймаута и не принимал новых команд.
            uint8_t stop[64] = {};
            putCid(stop);
            stop[4] = kCmdCancel;
            cancelSent = true;
            cancel_ = nullptr;  // дочитываем ответ ключа, больше не прерываясь
            if (SendFrame(stop) != FidoError::None) {
                result = FidoError::Cancelled;
                break;
            }
            continue;
        }
        if (e != FidoError::None) {
            result = cancelSent ? FidoError::Cancelled : e;
            break;
        }
        const uint32_t from = (uint32_t{frame[0]} << 24) | (uint32_t{frame[1]} << 16) | (uint32_t{frame[2]} << 8) |
                              uint32_t{frame[3]};
        if (from != cid_) continue;  // чужой разговор с тем же ключом
        if (!started) {
            if (frame[4] == kCmdKeepalive) continue;
            if (frame[4] == kCmdError) {
                lastStatus_ = frame[7];
                result = FidoError::Protocol;
                break;
            }
            if (frame[4] != cmd) continue;
            total = (size_t{frame[5]} << 8) | frame[6];
            const size_t part = std::min<size_t>(total, 57);
            reply.assign(frame + 7, frame + 7 + part);
            started = true;
        } else {
            if (frame[4] != seq++) break;
            const size_t part = std::min<size_t>(total - reply.size(), 59);
            reply.insert(reply.end(), frame + 5, frame + 5 + part);
        }
        if (reply.size() >= total) {
            result = cancelSent ? FidoError::Cancelled : FidoError::None;
            break;
        }
    }
    cancel_ = cancel;
    return result;
}

FidoError FidoDevice::Connect() {
    cid_ = 0xFFFFFFFF;
    const Bytes nonce = RandomBytes(8);
    Bytes reply;
    // Чужой ответ на широковещательный INIT отличаем по nonce.
    for (int i = 0; i < 3; ++i) {
        if (auto e = Exchange(kCmdInit, nonce, reply, false); e != FidoError::None) return e;
        if (reply.size() >= 17 && std::equal(nonce.begin(), nonce.end(), reply.begin())) {
            cid_ = (uint32_t{reply[8]} << 24) | (uint32_t{reply[9]} << 16) | (uint32_t{reply[10]} << 8) |
                   uint32_t{reply[11]};
            return FidoError::None;
        }
    }
    return FidoError::Protocol;
}

FidoError FidoDevice::FromStatus(uint8_t s) const {
    switch (s) {
        case 0x00: return FidoError::None;
        case 0x2D: return FidoError::Cancelled;     // KEEPALIVE_CANCEL
        case 0x2E: return FidoError::NoCredential;  // NO_CREDENTIALS
        case 0x22: return FidoError::NoCredential;  // INVALID_CREDENTIAL
        case 0x2F:                                  // USER_ACTION_TIMEOUT
        case 0x3A:                                  // ACTION_TIMEOUT
        case 0x05: return FidoError::TouchTimeout;  // TIMEOUT
        case 0x27: return FidoError::Denied;        // OPERATION_DENIED
        case 0x31: return FidoError::PinInvalid;
        case 0x32: return FidoError::PinBlocked;
        case 0x33: return FidoError::TokenExpired;  // PIN_AUTH_INVALID
        case 0x34: return FidoError::PinAuthBlocked;
        case 0x35: return FidoError::PinNotSet;
        case 0x36: return FidoError::PinRequired;
        default: return FidoError::Protocol;
    }
}

FidoError FidoDevice::Cbor(uint8_t command, const Bytes& params, CborValue& reply) {
    Bytes payload;
    payload.reserve(params.size() + 1);
    payload.push_back(command);
    payload.insert(payload.end(), params.begin(), params.end());
    Bytes raw;
    if (auto e = Exchange(kCmdCbor, payload, raw, true); e != FidoError::None) return e;
    if (raw.empty()) return FidoError::Protocol;
    lastStatus_ = raw[0];
    if (raw[0]) return FromStatus(raw[0]);
    if (raw.size() == 1) {
        reply = {};
        return FidoError::None;
    }
    auto v = ParseCbor(raw.data() + 1, raw.size() - 1);
    if (!v || !v->IsMap()) return FidoError::Protocol;
    reply = std::move(*v);
    return FidoError::None;
}

FidoError FidoDevice::GetInfo(FidoInfo& info) {
    CborValue r;
    if (auto e = Cbor(kGetInfo, {}, r); e != FidoError::None) return e;
    info = {};
    if (const auto* v = r.Get(1))
        for (const auto& s : v->items) info.versions.push_back(s.text);
    if (const auto* v = r.Get(2))
        for (const auto& s : v->items) info.hmacSecret |= s.text == "hmac-secret";
    if (const auto* v = r.Get(4)) {
        if (const auto* o = v->Get("clientPin")) info.pinSet = o->i != 0;
        if (const auto* o = v->Get("alwaysUv")) info.alwaysUv = o->i != 0;
    }
    if (const auto* v = r.Get(6))
        for (const auto& p : v->items) info.pinProtocol1 |= p.i == 1;
    return FidoError::None;
}

FidoError FidoDevice::PinRetries(int& retries) {
    CborValue r;
    CborWriter w;
    w.Map(2).Int(1).Int(1).Int(2).Int(1);
    if (auto e = Cbor(kClientPin, w.Out(), r); e != FidoError::None) return e;
    const auto* v = r.Get(3);
    if (!v) return FidoError::Protocol;
    retries = static_cast<int>(v->i);
    return FidoError::None;
}

FidoError FidoDevice::KeyAgreement(Bytes& platformKeyCose, Bytes& shared) {
    CborValue r;
    CborWriter w;
    w.Map(2).Int(1).Int(1).Int(2).Int(2);
    if (auto e = Cbor(kClientPin, w.Out(), r); e != FidoError::None) return e;
    const auto* key = r.Get(1);
    const auto* x = key ? key->Get(-2) : nullptr;
    const auto* y = key ? key->Get(-3) : nullptr;
    if (!x || !y) return FidoError::Protocol;
    EcdhKey mine;
    auto z = mine.Shared(x->bytes, y->bytes);
    if (!z) return FidoError::Protocol;
    shared = std::move(*z);
    CborWriter c;
    c.Map(5).Int(1).Int(2).Int(3).Int(-25).Int(-1).Int(1).Int(-2).Data(mine.X()).Int(-3).Data(mine.Y());
    platformKeyCose = c.Out();
    return FidoError::None;
}

FidoError FidoDevice::GetPinToken(const std::wstring& pin, Bytes& token) {
    Bytes cose, shared;
    if (auto e = KeyAgreement(cose, shared); e != FidoError::None) return e;
    std::string utf8 = Utf8(pin);
    Bytes hash = Sha256(reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size());
    Wipe(utf8);
    if (hash.size() != 32) return FidoError::Protocol;
    SecureZeroMemory(hash.data() + 16, 16);
    hash.resize(16);
    auto enc = AesCbcZeroIv(shared, hash, true);
    Wipe(hash);
    if (!enc) return FidoError::Protocol;
    CborWriter w;
    w.Map(4).Int(1).Int(1).Int(2).Int(5).Int(3).Raw(cose).Int(6).Data(*enc);
    CborValue r;
    const auto e = Cbor(kClientPin, w.Out(), r);
    if (e != FidoError::None) {
        Wipe(shared);
        return e;
    }
    const auto* t = r.Get(2);
    auto plain = t && t->IsBytes() ? AesCbcZeroIv(shared, t->bytes, false) : std::nullopt;
    Wipe(shared);
    if (!plain) return FidoError::Protocol;
    token = std::move(*plain);
    return FidoError::None;
}

FidoError FidoDevice::MakeCredential(const std::string& rpId, const std::string& userName, const Bytes& pinToken,
                                     Bytes& credentialId) {
    const Bytes challenge = RandomBytes(32);  // подпись не проверяем, нужен только credential
    const Bytes userId = RandomBytes(16);
    Bytes auth = HmacSha256(pinToken, challenge);
    auth.resize(16);
    CborWriter w;
    w.Map(7);
    w.Int(1).Data(challenge);
    w.Int(2).Map(2).Text("id").Text(rpId).Text("name").Text("Windows");
    w.Int(3).Map(3).Text("id").Data(userId).Text("name").Text(userName).Text("displayName").Text(userName);
    w.Int(4).Array(1).Map(2).Text("alg").Int(-7).Text("type").Text("public-key");
    w.Int(6).Map(1).Text("hmac-secret").Bool(true);
    w.Int(8).Data(auth);
    w.Int(9).Int(1);
    CborValue r;
    if (auto e = Cbor(kMakeCredential, w.Out(), r); e != FidoError::None) return e;
    const auto* data = r.Get(2);
    if (!data || data->bytes.size() < 55 || !(data->bytes[32] & 0x40)) return FidoError::Protocol;
    const Bytes& a = data->bytes;
    const size_t len = (size_t{a[53]} << 8) | a[54];
    if (!len || a.size() < 55 + len) return FidoError::Protocol;
    // Расширение должно быть подтверждено, иначе секрета потом не будет.
    size_t used = 0;
    const auto pub = ParseCbor(a.data() + 55 + len, a.size() - 55 - len, &used);
    if (!pub || !(a[32] & 0x80)) return FidoError::Unsupported;
    const size_t extAt = 55 + len + used;
    const auto ext = ParseCbor(a.data() + extAt, a.size() - extAt);
    const auto* on = ext ? ext->Get("hmac-secret") : nullptr;
    if (!on || !on->i) return FidoError::Unsupported;
    credentialId.assign(a.begin() + 55, a.begin() + 55 + static_cast<ptrdiff_t>(len));
    return FidoError::None;
}

FidoError FidoDevice::HmacSecret(const std::string& rpId, const Bytes& credentialId, const Bytes& salt,
                                 const Bytes* pinToken, Bytes& secret) {
    if (salt.size() != 32) return FidoError::Protocol;
    Bytes cose, shared;
    if (auto e = KeyAgreement(cose, shared); e != FidoError::None) return e;
    const auto saltEnc = AesCbcZeroIv(shared, salt, true);
    if (!saltEnc) return FidoError::Protocol;
    Bytes saltAuth = HmacSha256(shared, *saltEnc);
    saltAuth.resize(16);
    const Bytes challenge = RandomBytes(32);

    CborWriter w;
    w.Map(pinToken ? 7 : 5);
    w.Int(1).Text(rpId);
    w.Int(2).Data(challenge);
    w.Int(3).Array(1).Map(2).Text("id").Data(credentialId).Text("type").Text("public-key");
    w.Int(4).Map(1).Text("hmac-secret").Map(3).Int(1).Raw(cose).Int(2).Data(*saltEnc).Int(3).Data(saltAuth);
    w.Int(5).Map(1).Text("up").Bool(true);
    if (pinToken) {
        Bytes auth = HmacSha256(*pinToken, challenge);
        auth.resize(16);
        w.Int(6).Data(auth);
        w.Int(7).Int(1);
    }
    CborValue r;
    if (auto e = Cbor(kGetAssertion, w.Out(), r); e != FidoError::None) {
        Wipe(shared);
        return e;
    }
    FidoError result = FidoError::Protocol;
    const auto* data = r.Get(2);
    if (data && data->bytes.size() > 37) {
        const uint8_t flags = data->bytes[32];
        const bool uvOk = !pinToken || (flags & 0x04);
        if ((flags & 0x01) && (flags & 0x80) && uvOk) {
            const auto ext = ParseCbor(data->bytes.data() + 37, data->bytes.size() - 37);
            const auto* enc = ext ? ext->Get("hmac-secret") : nullptr;
            if (enc && enc->bytes.size() == 32) {
                if (auto plain = AesCbcZeroIv(shared, enc->bytes, false)) {
                    secret = std::move(*plain);
                    result = FidoError::None;
                }
            }
        }
    }
    Wipe(shared);
    return result;
}

}  // namespace pl
