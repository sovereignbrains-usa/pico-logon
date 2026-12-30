// Проверка платы без экрана входа. Без аргументов только спрашивает ключ, ничего не пишет.
#include <cstdio>

#include "../src/core/crypto.h"
#include "../src/core/fido.h"

int wmain() {
    pl::FidoError err{};
    auto dev = pl::FidoDevice::OpenFirst(nullptr, err);
    if (!dev) {
        printf("open: error %d\n", static_cast<int>(err));
        return 1;
    }
    pl::FidoInfo info;
    err = dev->GetInfo(info);
    printf("getInfo: %d (status 0x%02X)\n", static_cast<int>(err), dev->LastStatus());
    for (const auto& v : info.versions) printf("  version %s\n", v.c_str());
    printf("  hmac-secret=%d pinSet=%d alwaysUv=%d pinProtocol1=%d\n", info.hmacSecret, info.pinSet, info.alwaysUv,
           info.pinProtocol1);
    int retries = 0;
    err = dev->PinRetries(retries);
    printf("pinRetries: %d (status 0x%02X) -> %d\n", static_cast<int>(err), dev->LastStatus(), retries);
    return 0;
}
