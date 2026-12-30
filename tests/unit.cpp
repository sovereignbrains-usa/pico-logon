// Тесты без платы: CBOR, криптография. Векторы из RFC 8949, FIPS 180-4, RFC 4231.
#include <cstdio>
#include <cstring>

#include "../src/core/crypto.h"

using namespace pl;

static int failed = 0;
#define CHECK(x)                                          \
    do {                                                  \
        if (!(x)) {                                       \
            printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #x); \
            ++failed;                                     \
        }                                                 \
    } while (0)

static Bytes Hex(const char* s) {
    Bytes b;
    for (; s[0] && s[1]; s += 2) {
        unsigned v = 0;
        sscanf_s(s, "%2x", &v);
        b.push_back(static_cast<uint8_t>(v));
    }
    return b;
}

int main() {
    CHECK(CborWriter().Int(23).Out() == Hex("17"));
    CHECK(CborWriter().Int(24).Out() == Hex("1818"));
    CHECK(CborWriter().Int(1000).Out() == Hex("1903e8"));
    CHECK(CborWriter().Int(-25).Out() == Hex("3818"));
    CHECK(CborWriter().Int(-7).Out() == Hex("26"));
    CHECK(CborWriter().Text("IETF").Out() == Hex("6449455446"));
    CHECK(CborWriter().Map(1).Int(1).Array(2).Bool(true).Bool(false).Out() == Hex("a10182f5f4"));

    const Bytes m = Hex("a2018263666f6f200243010203");
    size_t used = 0;
    const auto v = ParseCbor(m.data(), m.size(), &used);
    CHECK(v && v->IsMap() && used == m.size());
    CHECK(v && v->Get(1) && v->Get(1)->items.size() == 2 && v->Get(1)->items[0].text == "foo" &&
          v->Get(1)->items[1].i == -1);
    CHECK(v && v->Get(2) && v->Get(2)->bytes == Hex("010203"));
    // Обрезанное, раздутое и глубокое не должно ни падать, ни съедать память.
    for (size_t n = 0; n < m.size(); ++n) CHECK(!ParseCbor(m.data(), n));
    const Bytes huge = Hex("9bffffffffffffffff");
    CHECK(!ParseCbor(huge.data(), huge.size()));
    const Bytes hugeMap = Hex("bb7fffffffffffffff00");
    CHECK(!ParseCbor(hugeMap.data(), hugeMap.size()));
    const Bytes deep(64, 0x81);
    CHECK(!ParseCbor(deep.data(), deep.size()));

    CHECK(Sha256(reinterpret_cast<const uint8_t*>("abc"), 3) ==
          Hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    const char* what = "what do ya want for nothing?";
    CHECK(HmacSha256(Hex("4a656665"), Bytes(what, what + strlen(what))) ==
          Hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    EcdhKey a, b;
    CHECK(a.Ok() && b.Ok());
    const auto s1 = a.Shared(b.X(), b.Y());
    const auto s2 = b.Shared(a.X(), a.Y());
    CHECK(s1 && s2 && *s1 == *s2);

    const Bytes key = RandomBytes(32), aad = Hex("aabb"), text = Hex("00112233445566");
    const auto sealed = Seal(key, text, aad);
    CHECK(sealed && sealed->size() == text.size() + 28);
    CHECK(sealed && Open(key, *sealed, aad) == text);
    CHECK(sealed && !Open(key, *sealed, Hex("aabc")));
    CHECK(sealed && !Open(RandomBytes(32), *sealed, aad));
    if (sealed) {
        for (size_t i = 0; i < sealed->size(); ++i) {
            Bytes bad = *sealed;
            bad[i] ^= 1;
            CHECK(!Open(key, bad, aad));
        }
    }
    const Bytes block = RandomBytes(32);
    const auto enc = AesCbcZeroIv(key, block, true);
    CHECK(enc && AesCbcZeroIv(key, *enc, false) == block);
    CHECK(!AesCbcZeroIv(key, Hex("00"), true));

    printf(failed ? "unit: %d failed\n" : "unit: ok\n", failed);
    return failed ? 1 : 0;
}
