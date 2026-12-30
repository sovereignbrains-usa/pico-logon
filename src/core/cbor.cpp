#include "cbor.h"

namespace pl {

void CborWriter::Head(uint8_t major, uint64_t v) {
    const uint8_t m = static_cast<uint8_t>(major << 5);
    int size = 0;
    if (v < 24) {
        out_.push_back(static_cast<uint8_t>(m | v));
        return;
    }
    if (v <= 0xFF) {
        out_.push_back(m | 24);
        size = 1;
    } else if (v <= 0xFFFF) {
        out_.push_back(m | 25);
        size = 2;
    } else if (v <= 0xFFFFFFFFull) {
        out_.push_back(m | 26);
        size = 4;
    } else {
        out_.push_back(m | 27);
        size = 8;
    }
    for (int i = size - 1; i >= 0; --i) out_.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

CborWriter& CborWriter::Int(int64_t v) {
    if (v >= 0) Head(0, static_cast<uint64_t>(v));
    else Head(1, static_cast<uint64_t>(-1 - v));
    return *this;
}

CborWriter& CborWriter::Data(const uint8_t* p, size_t n) {
    Head(2, n);
    out_.insert(out_.end(), p, p + n);
    return *this;
}

CborWriter& CborWriter::Text(std::string_view s) {
    Head(3, s.size());
    out_.insert(out_.end(), s.begin(), s.end());
    return *this;
}

CborWriter& CborWriter::Bool(bool b) {
    out_.push_back(b ? 0xF5 : 0xF4);
    return *this;
}

CborWriter& CborWriter::Array(size_t n) {
    Head(4, n);
    return *this;
}

CborWriter& CborWriter::Map(size_t n) {
    Head(5, n);
    return *this;
}

CborWriter& CborWriter::Raw(const Bytes& b) {
    out_.insert(out_.end(), b.begin(), b.end());
    return *this;
}

const CborValue* CborValue::Get(int64_t key) const {
    for (const auto& [k, v] : entries)
        if (k.type == Type::Int && k.i == key) return &v;
    return nullptr;
}

const CborValue* CborValue::Get(std::string_view key) const {
    for (const auto& [k, v] : entries)
        if (k.type == Type::Text && k.text == key) return &v;
    return nullptr;
}

namespace {

struct Reader {
    const uint8_t* p;
    size_t n;
    size_t pos = 0;

    bool Head(uint8_t& major, uint8_t& info, uint64_t& v) {
        if (pos >= n) return false;
        const uint8_t b = p[pos++];
        major = b >> 5;
        info = b & 0x1F;
        if (info < 24) {
            v = info;
            return true;
        }
        if (info > 27) return false;  // неопределённую длину CTAP2 запрещает
        const size_t size = size_t{1} << (info - 24);
        if (n - pos < size) return false;
        v = 0;
        for (size_t i = 0; i < size; ++i) v = (v << 8) | p[pos++];
        return true;
    }

    bool Value(CborValue& out, int depth) {
        if (depth > 8) return false;
        uint8_t major = 0, info = 0;
        uint64_t v = 0;
        if (!Head(major, info, v)) return false;
        switch (major) {
            case 0:
            case 1:
                if (v > INT64_MAX) return false;
                out.type = CborValue::Type::Int;
                out.i = major == 0 ? static_cast<int64_t>(v) : -1 - static_cast<int64_t>(v);
                return true;
            case 2:
            case 3:
                if (v > n - pos) return false;
                if (major == 2) {
                    out.type = CborValue::Type::Bytes;
                    out.bytes.assign(p + pos, p + pos + v);
                } else {
                    out.type = CborValue::Type::Text;
                    out.text.assign(reinterpret_cast<const char*>(p + pos), static_cast<size_t>(v));
                }
                pos += static_cast<size_t>(v);
                return true;
            case 4:
                if (v > n - pos) return false;
                out.type = CborValue::Type::Array;
                out.items.resize(static_cast<size_t>(v));
                for (auto& item : out.items)
                    if (!Value(item, depth + 1)) return false;
                return true;
            case 5:
                if (v > (n - pos) / 2) return false;
                out.type = CborValue::Type::Map;
                out.entries.resize(static_cast<size_t>(v));
                for (auto& [k, val] : out.entries)
                    if (!Value(k, depth + 1) || !Value(val, depth + 1)) return false;
                return true;
            case 7:
                if (info == 20 || info == 21) {
                    out.type = CborValue::Type::Bool;
                    out.i = info == 21;
                    return true;
                }
                if (info == 22 || info == 23) return true;  // null, undefined
                return false;
            default:
                return false;  // теги в CTAP2 не встречаются
        }
    }
};

}  // namespace

std::optional<CborValue> ParseCbor(const uint8_t* p, size_t n, size_t* used) {
    Reader r{p, n};
    CborValue v;
    if (!r.Value(v, 0)) return std::nullopt;
    if (used) *used = r.pos;
    return v;
}

}  // namespace pl
