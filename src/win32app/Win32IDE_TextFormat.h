#pragma once
// On-disk text format of one document. The editor works with CRLF; the
// detected style is applied only when the document is written.
#include <windows.h>
#include <climits>
#include <memory>
#include <string>
#include <string_view>

namespace rawrxd::textformat {

enum class Eol { Crlf, Lf, Cr };

inline constexpr std::string_view kBom = "\xEF\xBB\xBF";

inline std::string_view eolBytes(Eol eol) {
    switch (eol) {
        case Eol::Lf: return "\n";
        case Eol::Cr: return "\r";
        default: return "\r\n";
    }
}

struct Format {
    Eol eol = Eol::Crlf;
    bool bom = false;
    bool ansi = false;  // not valid UTF-8, so the editor decoded it as ANSI
    std::string original;  // bytes last read from or written to disk
    std::string baseline;  // those bytes as the editor represents them, CRLF
};

// Length of the line break at i, or 0.
inline size_t breakAt(std::string_view s, size_t i) {
    if (s[i] == '\n') return 1;
    if (s[i] != '\r') return 0;
    return i + 1 < s.size() && s[i + 1] == '\n' ? 2 : 1;
}

inline std::string withEol(std::string_view s, Eol eol) {
    const std::string_view to = eolBytes(eol);
    std::string out;
    out.reserve(s.size() + (eol == Eol::Crlf ? s.size() / 16 : 0));
    size_t i = 0;
    while (i < s.size()) {
        const size_t next = s.find_first_of("\r\n", i);
        if (next == std::string_view::npos) { out.append(s.substr(i)); break; }
        out.append(s.substr(i, next - i));
        out.append(to);
        i = next + breakAt(s, next);
    }
    return out;
}

// Most frequent style. Ties go to the style seen first.
inline Eol detectEol(std::string_view s, Eol fallback = Eol::Crlf) {
    size_t counts[3] = {};
    int first = -1;
    for (size_t i = s.find_first_of("\r\n"); i != std::string_view::npos; i = s.find_first_of("\r\n", i)) {
        const size_t n = breakAt(s, i);
        const int kind = static_cast<int>(n == 2 ? Eol::Crlf : s[i] == '\n' ? Eol::Lf : Eol::Cr);
        if (first < 0) first = kind;
        ++counts[kind];
        i += n;
    }
    if (first < 0) return fallback;
    int best = first;
    for (int k = 0; k < 3; ++k) if (counts[k] > counts[best]) best = k;
    return static_cast<Eol>(best);
}

inline bool transcode(std::string_view s, UINT from, UINT to, std::string& out) {
    out.clear();
    if (s.empty()) return true;
    if (s.size() > INT_MAX) return false;
    const int len = static_cast<int>(s.size());
    const int wn = MultiByteToWideChar(from, 0, s.data(), len, nullptr, 0);
    if (wn <= 0) return false;
    std::wstring wide(static_cast<size_t>(wn), L'\0');
    MultiByteToWideChar(from, 0, s.data(), len, wide.data(), wn);
    const bool strict = to != CP_UTF8 && GetACP() != CP_UTF8;
    const DWORD flags = strict ? WC_NO_BEST_FIT_CHARS : 0;
    BOOL lossy = FALSE;
    const int n = WideCharToMultiByte(to, flags, wide.data(), wn, nullptr, 0, nullptr, strict ? &lossy : nullptr);
    if (n <= 0 || lossy) return false;
    out.resize(static_cast<size_t>(n));
    WideCharToMultiByte(to, flags, wide.data(), wn, out.data(), n, nullptr, nullptr);
    return true;
}

inline bool validUtf8(std::string_view s) {
    return s.empty() || s.size() > INT_MAX ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0) != 0;
}

inline bool hasBom(std::string_view s) { return s.substr(0, kBom.size()) == kBom && validUtf8(s); }

// File bytes as given to the editor. The byte order mark stays in Format,
// where typing at the start of the document cannot displace it.
inline std::string body(const std::string& bytes) { return hasBom(bytes) ? bytes.substr(kBom.size()) : bytes; }

inline std::shared_ptr<const Format> detect(const std::string& bytes, Eol fallback = Eol::Crlf) {
    auto f = std::make_shared<Format>();
    f->eol = detectEol(bytes, fallback);
    f->original = bytes;
    std::string decoded;
    if (!validUtf8(bytes) && transcode(bytes, CP_ACP, CP_UTF8, decoded)) {
        f->ansi = true;
        f->baseline = withEol(decoded, Eol::Crlf);
    } else {
        f->bom = hasBom(bytes);
        f->baseline = withEol(std::string_view(bytes).substr(f->bom ? kBom.size() : 0), Eol::Crlf);
    }
    return f;
}

// Adopts what the editor actually holds when it differs from the decoded
// bytes, so saving untouched text still reproduces the file.
inline std::shared_ptr<const Format> withBaseline(std::shared_ptr<const Format> f, const std::string& editorText) {
    std::string text = withEol(editorText, Eol::Crlf);
    if (!f || text == f->baseline || (text.empty() && !f->baseline.empty())) return f;
    auto adjusted = std::make_shared<Format>(*f);
    adjusted->baseline = std::move(text);
    return adjusted;
}

// Bytes to write for editor text. Unchanged text returns the original bytes.
inline std::string encode(const Format& f, const std::string& editorText) {
    std::string text = withEol(editorText, Eol::Crlf);
    if (text == f.baseline) return f.original;
    if (f.bom) text.insert(0, kBom);
    std::string out = f.eol == Eol::Crlf ? std::move(text) : withEol(text, f.eol);
    if (f.ansi) {
        std::string legacy;
        if (transcode(out, CP_UTF8, CP_ACP, legacy)) return legacy;
    }
    return out;
}

} // namespace rawrxd::textformat
