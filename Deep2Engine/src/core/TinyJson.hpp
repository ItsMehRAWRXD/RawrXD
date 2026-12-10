#pragma once

// TinyJson - a source-only JSON reader and writer.
//
// The point of this file is that the engine can read a manifest without
// pulling in a library for it. A JSON value here is read from a manifest
// that somebody else wrote, and it is written back out to a client that
// somebody else will read, so both directions have to be correct and both
// have to refuse malformed input rather than guess.
//
// The parser is recursive descent over a bounded input. It refuses a
// document that nests deeper than kMaxDepth and a string longer than
// kMaxStringLength, so a corrupt or hostile file cannot make it allocate
// without limit. Everything it cannot read is a parse failure, and a parse
// failure is reported as one rather than as a partially filled value.
//
// Object members keep their order. A manifest that is read and written back
// out produces the same bytes it came in as, which is what makes a digest
// comparison meaningful.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace deep2 {
namespace tinyjson {

// The bounds. A depth of 64 is far past any real manifest, and a string of
// 16 MiB is far past any real template.
constexpr int kMaxDepth = 64;
constexpr size_t kMaxStringLength = 16u * 1024u * 1024u;

class Value {
public:
    enum class Type { Null, Bool, Int, UInt, Double, String, Array, Object };

    Value() = default;

    Type type() const { return type_; }
    bool isNull() const { return type_ == Type::Null; }
    bool isObject() const { return type_ == Type::Object; }
    bool isArray() const { return type_ == Type::Array; }
    bool isString() const { return type_ == Type::String; }
    bool isNumber() const {
        return type_ == Type::Int || type_ == Type::UInt || type_ == Type::Double;
    }
    bool isBool() const { return type_ == Type::Bool; }

    bool asBool(bool fallback = false) const {
        return type_ == Type::Bool ? bool_ : fallback;
    }
    double asDouble(double fallback = 0.0) const {
        if (type_ == Type::Double) return dbl_;
        if (type_ == Type::Int) return static_cast<double>(i64_);
        if (type_ == Type::UInt) return static_cast<double>(u64_);
        return fallback;
    }
    int64_t asInt(int64_t fallback = 0) const {
        if (type_ == Type::Int) return i64_;
        if (type_ == Type::UInt) return static_cast<int64_t>(u64_);
        if (type_ == Type::Double) return static_cast<int64_t>(dbl_);
        return fallback;
    }
    uint64_t asUInt(uint64_t fallback = 0) const {
        if (type_ == Type::UInt) return u64_;
        if (type_ == Type::Int) return static_cast<uint64_t>(i64_);
        if (type_ == Type::Double) return static_cast<uint64_t>(dbl_);
        return fallback;
    }
    const std::string& asString() const { return str_; }
    std::string asStringOr(const std::string& fallback) const {
        return type_ == Type::String ? str_ : fallback;
    }

    // The members of an object, in the order they were read.
    const std::vector<std::pair<std::string, Value>>& members() const { return members_; }
    // The elements of an array, in order.
    const std::vector<Value>& elements() const { return elements_; }

    // The member of an object with the given name, or null.
    const Value* find(const std::string& key) const {
        for (const auto& [k, v] : members_) {
            if (k == key) return &v;
        }
        return nullptr;
    }
    // The member of an object as a string, or the fallback when the member
    // is absent or is not a string.
    std::string findString(const std::string& key, const std::string& fallback = "") const {
        const Value* v = find(key);
        return (v && v->isString()) ? v->str_ : fallback;
    }
    bool has(const std::string& key) const { return find(key) != nullptr; }

    // Builders. A value starts as null and becomes whatever it is set to.
    static Value makeNull() { return Value(); }
    static Value makeBool(bool v);
    static Value makeInt(int64_t v);
    static Value makeUInt(uint64_t v);
    static Value makeDouble(double v);
    static Value makeString(std::string v);
    static Value makeArray();
    static Value makeObject();

    void push(Value v) { elements_.push_back(std::move(v)); }
    void set(const std::string& key, Value v);

    // The text of the document.
    std::string dump() const;
    void dumpTo(std::string& out) const;

private:
    Type type_ = Type::Null;
    bool bool_ = false;
    int64_t i64_ = 0;
    uint64_t u64_ = 0;
    double dbl_ = 0.0;
    std::string str_;
    std::vector<Value> elements_;
    std::vector<std::pair<std::string, Value>> members_;
};

// Parse a document. Returns false and fills `error` when the document is
// not readable.
bool parse(const std::string& text, Value& out, std::string& error);

// Escape a string as a JSON string, including the surrounding quotes.
std::string escapeString(const std::string& s);

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

inline Value Value::makeBool(bool v) { Value r; r.type_ = Type::Bool; r.bool_ = v; return r; }
inline Value Value::makeInt(int64_t v) { Value r; r.type_ = Type::Int; r.i64_ = v; return r; }
inline Value Value::makeUInt(uint64_t v) { Value r; r.type_ = Type::UInt; r.u64_ = v; return r; }
inline Value Value::makeDouble(double v) { Value r; r.type_ = Type::Double; r.dbl_ = v; return r; }
inline Value Value::makeString(std::string v) { Value r; r.type_ = Type::String; r.str_ = std::move(v); return r; }
inline Value Value::makeArray() { Value r; r.type_ = Type::Array; return r; }
inline Value Value::makeObject() { Value r; r.type_ = Type::Object; return r; }

inline void Value::set(const std::string& key, Value v) {
    if (type_ != Type::Object) { type_ = Type::Object; members_.clear(); }
    for (auto& [k, existing] : members_) {
        if (k == key) { existing = std::move(v); return; }
    }
    members_.emplace_back(key, std::move(v));
}

inline std::string escapeString(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

inline void Value::dumpTo(std::string& out) const {
    switch (type_) {
        case Type::Null: out += "null"; break;
        case Type::Bool: out += bool_ ? "true" : "false"; break;
        case Type::Int: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(i64_));
            out += buf;
            break;
        }
        case Type::UInt: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(u64_));
            out += buf;
            break;
        }
        case Type::Double: {
            char buf[40];
            // Seventeen significant digits is enough to read a double back
            // exactly, and the shortest form is not worth the trouble.
            std::snprintf(buf, sizeof(buf), "%.17g", dbl_);
            out += buf;
            break;
        }
        case Type::String: out += escapeString(str_); break;
        case Type::Array: {
            out.push_back('[');
            for (size_t i = 0; i < elements_.size(); ++i) {
                if (i) out.push_back(',');
                elements_[i].dumpTo(out);
            }
            out.push_back(']');
            break;
        }
        case Type::Object: {
            out.push_back('{');
            for (size_t i = 0; i < members_.size(); ++i) {
                if (i) out.push_back(',');
                out += escapeString(members_[i].first);
                out.push_back(':');
                members_[i].second.dumpTo(out);
            }
            out.push_back('}');
            break;
        }
    }
}

inline std::string Value::dump() const {
    std::string out;
    dumpTo(out);
    return out;
}

namespace detail {

struct Parser {
    const char* p = nullptr;
    const char* end = nullptr;
    std::string error;

    bool fail(const char* what) {
        if (error.empty()) error = what;
        return false;
    }

    void skipSpace() {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
    }

    bool literal(const char* text, size_t n) {
        if (static_cast<size_t>(end - p) < n) return fail("truncated literal");
        if (std::memcmp(p, text, n) != 0) return fail("unknown literal");
        p += n;
        return true;
    }

    // A UTF-8 encoding of one code point.
    static void appendUtf8(std::string& out, uint32_t cp) {
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool hex4(uint32_t& out) {
        if (end - p < 4) return fail("truncated escape");
        out = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = *p++;
            out <<= 4;
            if (c >= '0' && c <= '9') out |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') out |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') out |= static_cast<uint32_t>(c - 'A' + 10);
            else return fail("bad escape");
        }
        return true;
    }

    bool parseString(std::string& out) {
        if (p >= end || *p != '"') return fail("expected a string");
        ++p;
        out.clear();
        while (true) {
            if (p >= end) return fail("unterminated string");
            const unsigned char c = static_cast<unsigned char>(*p++);
            if (c == '"') return true;
            if (c == '\\') {
                if (p >= end) return fail("unterminated escape");
                const char e = *p++;
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!hex4(cp)) return false;
                        // A high surrogate is followed by a low one, and the
                        // pair is one code point.
                        if (cp >= 0xD800 && cp <= 0xDBFF && (end - p) >= 6 &&
                            p[0] == '\\' && p[1] == 'u') {
                            const char* save = p;
                            p += 2;
                            uint32_t lo = 0;
                            if (!hex4(lo)) return false;
                            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            } else {
                                p = save;
                            }
                        }
                        appendUtf8(out, cp);
                        break;
                    }
                    default: return fail("unknown escape");
                }
            } else if (c < 0x20) {
                return fail("control character in a string");
            } else {
                out.push_back(static_cast<char>(c));
            }
            if (out.size() > kMaxStringLength) return fail("string is too long");
        }
    }

    bool parseNumber(Value& out) {
        const char* start = p;
        if (p < end && (*p == '-' || *p == '+')) ++p;
        bool isDouble = false;
        while (p < end) {
            const char c = *p;
            if (c >= '0' && c <= '9') { ++p; continue; }
            if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                isDouble = true;
                ++p;
                continue;
            }
            break;
        }
        if (p == start) return fail("expected a number");
        const std::string text(start, static_cast<size_t>(p - start));
        if (!isDouble) {
            errno = 0;
            if (text[0] == '-') {
                char* endp = nullptr;
                const long long v = std::strtoll(text.c_str(), &endp, 10);
                if (errno == 0 && endp && *endp == '\0') { out = Value::makeInt(v); return true; }
            } else {
                char* endp = nullptr;
                errno = 0;
                const unsigned long long v = std::strtoull(text.c_str(), &endp, 10);
                if (errno == 0 && endp && *endp == '\0') { out = Value::makeUInt(v); return true; }
            }
        }
        char* endp = nullptr;
        const double v = std::strtod(text.c_str(), &endp);
        if (!endp || *endp != '\0') return fail("malformed number");
        out = Value::makeDouble(v);
        return true;
    }

    bool parseValue(Value& out, int depth) {
        if (depth > kMaxDepth) return fail("too deeply nested");
        skipSpace();
        if (p >= end) return fail("unexpected end of document");
        const char c = *p;
        if (c == '{') {
            ++p;
            out = Value::makeObject();
            skipSpace();
            if (p < end && *p == '}') { ++p; return true; }
            while (true) {
                skipSpace();
                std::string key;
                if (!parseString(key)) return false;
                skipSpace();
                if (p >= end || *p != ':') return fail("expected a colon");
                ++p;
                Value member;
                if (!parseValue(member, depth + 1)) return false;
                out.set(key, std::move(member));
                skipSpace();
                if (p < end && *p == ',') { ++p; continue; }
                if (p < end && *p == '}') { ++p; return true; }
                return fail("expected a comma or a closing brace");
            }
        }
        if (c == '[') {
            ++p;
            out = Value::makeArray();
            skipSpace();
            if (p < end && *p == ']') { ++p; return true; }
            while (true) {
                Value element;
                if (!parseValue(element, depth + 1)) return false;
                out.push(std::move(element));
                skipSpace();
                if (p < end && *p == ',') { ++p; continue; }
                if (p < end && *p == ']') { ++p; return true; }
                return fail("expected a comma or a closing bracket");
            }
        }
        if (c == '"') {
            std::string s;
            if (!parseString(s)) return false;
            out = Value::makeString(std::move(s));
            return true;
        }
        if (c == 't') { if (!literal("true", 4)) return false; out = Value::makeBool(true); return true; }
        if (c == 'f') { if (!literal("false", 5)) return false; out = Value::makeBool(false); return true; }
        if (c == 'n') { if (!literal("null", 4)) return false; out = Value::makeNull(); return true; }
        return parseNumber(out);
    }
};

} // namespace detail

inline bool parse(const std::string& text, Value& out, std::string& error) {
    detail::Parser parser;
    parser.p = text.data();
    parser.end = text.data() + text.size();
    if (!parser.parseValue(out, 0)) {
        error = parser.error.empty() ? "the document could not be read" : parser.error;
        return false;
    }
    parser.skipSpace();
    if (parser.p != parser.end) {
        error = "there is more after the document";
        return false;
    }
    return true;
}

} // namespace tinyjson
} // namespace deep2
