#pragma once
#include <cstdint>
#include <string>

namespace Deep2 {

// Strict RFC 3629 validation: reject overlong sequences, UTF-16 surrogates,
// code points above U+10FFFF, isolated continuation bytes, and truncation.
inline bool IsValidUtf8(const std::string& s) {
    const auto* p = reinterpret_cast<const unsigned char*>(s.data());
    const size_t n = s.size();
    for (size_t i = 0; i < n;) {
        const unsigned char c = p[i];
        if (c <= 0x7f) { ++i; continue; }
        size_t length = 0;
        uint32_t codepoint = 0;
        uint32_t minCodepoint = 0;
        if (c >= 0xc2 && c <= 0xdf) {
            length = 2; codepoint = c & 0x1f; minCodepoint = 0x80;
        } else if (c >= 0xe0 && c <= 0xef) {
            length = 3; codepoint = c & 0x0f; minCodepoint = 0x800;
        } else if (c >= 0xf0 && c <= 0xf4) {
            length = 4; codepoint = c & 0x07; minCodepoint = 0x10000;
        } else {
            return false;
        }
        if (length > n - i) return false;
        for (size_t k = 1; k < length; ++k) {
            const unsigned char d = p[i + k];
            if ((d & 0xc0) != 0x80) return false;
            codepoint = (codepoint << 6) | (d & 0x3f);
        }
        if (codepoint < minCodepoint || codepoint > 0x10ffff ||
            (codepoint >= 0xd800 && codepoint <= 0xdfff)) return false;
        i += length;
    }
    return true;
}

} // namespace Deep2
