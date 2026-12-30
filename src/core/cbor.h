// Минимальный CBOR для CTAP2: только то, что нужно ключу (целые, байты, строки, массивы, словари, bool).
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pl {

using Bytes = std::vector<uint8_t>;

class CborWriter {
public:
    CborWriter& Int(int64_t v);
    CborWriter& Data(const uint8_t* p, size_t n);
    CborWriter& Data(const Bytes& b) { return Data(b.data(), b.size()); }
    CborWriter& Text(std::string_view s);
    CborWriter& Bool(bool b);
    CborWriter& Array(size_t n);
    CborWriter& Map(size_t n);
    // Готовый кусок CBOR как есть.
    CborWriter& Raw(const Bytes& b);
    const Bytes& Out() const { return out_; }

private:
    void Head(uint8_t major, uint64_t v);
    Bytes out_;
};

struct CborValue {
    enum class Type { Null, Int, Bytes, Text, Array, Map, Bool };
    Type type = Type::Null;
    int64_t i = 0;  // Int и Bool
    Bytes bytes;
    std::string text;
    std::vector<CborValue> items;                          // Array
    std::vector<std::pair<CborValue, CborValue>> entries;  // Map

    const CborValue* Get(int64_t key) const;
    const CborValue* Get(std::string_view key) const;
    bool IsBytes() const { return type == Type::Bytes; }
    bool IsMap() const { return type == Type::Map; }
};

// Разбирает одно значение с начала буфера. used получает число прочитанных байтов.
std::optional<CborValue> ParseCbor(const uint8_t* p, size_t n, size_t* used = nullptr);

}  // namespace pl
