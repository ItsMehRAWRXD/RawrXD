#include "Tokenizer.hpp"

#include "GgufModel.hpp"
#include "fabric_model.h"

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <utility>

namespace fabric_infer {
namespace {

const uint32_t kClasses[] = {
#include "UnicodeClasses.inc"
};

enum : uint32_t { OTHER = 0, LETTER = 1, NUMBER = 2, MARK = 3, PUNCT = 4, SPACE = 5, UPPER = 6, LOWER = 7 };

uint32_t cls(uint32_t cp) {
    const uint32_t* it = std::upper_bound(std::begin(kClasses), std::end(kClasses), (cp << 3) | 7u);
    return *(it - 1) & 7u;
}
bool isL(uint32_t c) { return c == LETTER || c == UPPER || c == LOWER; }
bool isHan(uint32_t cp) {
    return (cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0x3400 && cp <= 0x4DBF) || (cp >= 0x20000 && cp <= 0x2FA1F) ||
           (cp >= 0xF900 && cp <= 0xFAFF) || (cp >= 0x2E80 && cp <= 0x2FDF) || cp == 0x3005 || cp == 0x3007 ||
           (cp >= 0x3021 && cp <= 0x3029) || (cp >= 0x3038 && cp <= 0x303B) || (cp >= 0x30000 && cp <= 0x323AF);
}
bool isCjkKana(uint32_t cp) { return (cp >= 0x4E00 && cp <= 0x9FA5) || (cp >= 0x3040 && cp <= 0x30FF); }
bool nl(uint32_t cp) { return cp == '\r' || cp == '\n'; }
bool asciiPunct(uint32_t cp) { return cp < 128 && cls(cp) == PUNCT; }
bool asciiAlpha(uint32_t cp) { return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z'); }

std::vector<uint32_t> decodeUtf8(const std::string& s) {
    std::vector<uint32_t> out;
    for (size_t i = 0; i < s.size();) {
        const uint8_t b = uint8_t(s[i]);
        int n = b < 0x80 ? 0 : b < 0xE0 ? 1 : b < 0xF0 ? 2 : 3;
        uint32_t cp = n == 0 ? b : b & (0x3F >> n);
        ++i;
        for (; n > 0 && i < s.size(); --n, ++i) cp = (cp << 6) | (uint8_t(s[i]) & 0x3F);
        out.push_back(cp);
    }
    return out;
}

void appendUtf8(std::string& s, uint32_t cp) {
    if (cp < 0x80) s.push_back(char(cp));
    else if (cp < 0x800) { s.push_back(char(0xC0 | (cp >> 6))); s.push_back(char(0x80 | (cp & 0x3F))); }
    else if (cp < 0x10000) {
        s.push_back(char(0xE0 | (cp >> 12))); s.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
        s.push_back(char(0x80 | (cp & 0x3F)));
    } else {
        s.push_back(char(0xF0 | (cp >> 18))); s.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
        s.push_back(char(0x80 | ((cp >> 6) & 0x3F))); s.push_back(char(0x80 | (cp & 0x3F)));
    }
}

using Span = std::pair<size_t, size_t>;

// \s*[\r\n]+ | \s+(?!\S) | \s+
size_t whitespaceRun(const std::vector<uint32_t>& c, size_t p, size_t end) {
    size_t q = p, lastNl = 0;
    while (q < end && cls(c[q]) == SPACE) {
        if (nl(c[q])) lastNl = q + 1;
        ++q;
    }
    if (lastNl) return lastNl;
    if (q - p > 1 && q < end) return q - 1;
    return q;
}

void splitDeepseek(const std::vector<uint32_t>& c, std::vector<Span>& out) {
    // Stage 1 and 2 isolate digit groups and CJK/kana runs.
    std::vector<Span> stage;
    size_t p = 0, start = 0;
    while (p < c.size()) {
        if (cls(c[p]) == NUMBER || isCjkKana(c[p])) {
            if (p > start) stage.emplace_back(start, p);
            size_t q = p;
            if (cls(c[p]) == NUMBER) while (q < c.size() && q - p < 3 && cls(c[q]) == NUMBER) ++q;
            else while (q < c.size() && isCjkKana(c[q])) ++q;
            stage.emplace_back(p, q);
            p = start = q;
        } else ++p;
    }
    if (p > start) stage.emplace_back(start, p);

    for (auto [b, e] : stage) {
        size_t i = b;
        while (i < e) {
            const uint32_t k = cls(c[i]);
            size_t j = i;
            auto lm = [&](size_t x) { return x < e && (isL(cls(c[x])) || cls(c[x]) == MARK); };
            if (asciiPunct(c[i]) && i + 1 < e && asciiAlpha(c[i + 1])) {
                j = i + 1;
                while (j < e && asciiAlpha(c[j])) ++j;
            } else if (lm(i) || (!nl(c[i]) && !isL(k) && k != PUNCT && lm(i + 1))) {
                j = lm(i) ? i : i + 1;
                while (lm(j)) ++j;
            } else if (k == PUNCT || (c[i] == ' ' && i + 1 < e && cls(c[i + 1]) == PUNCT)) {
                j = k == PUNCT ? i : i + 1;
                while (j < e && cls(c[j]) == PUNCT) ++j;
                while (j < e && nl(c[j])) ++j;
            } else if (k == SPACE) {
                j = whitespaceRun(c, i, e);
            } else {
                j = i + 1;
                while (j < e && (cls(c[j]) == OTHER || cls(c[j]) == NUMBER)) ++j;
            }
            out.emplace_back(i, j);
            i = j;
        }
    }
}

void splitKimi(const std::vector<uint32_t>& c, std::vector<Span>& out) {
    const size_t e = c.size();
    auto word = [&](size_t x) { return x < e && !isHan(c[x]) && (isL(cls(c[x])) || cls(c[x]) == MARK); };
    auto upperish = [&](size_t x) { return word(x) && cls(c[x]) != LOWER; };
    auto lowerish = [&](size_t x) { return word(x) && cls(c[x]) != UPPER; };
    auto contraction = [&](size_t x) {
        if (x + 1 >= e || c[x] != '\'') return x;
        auto lo = [&](size_t y) { return c[y] >= 'A' && c[y] <= 'Z' ? c[y] + 32 : c[y]; };
        const uint32_t a = lo(x + 1);
        if (a == 's' || a == 't' || a == 'm' || a == 'd') return x + 2;
        if (x + 2 < e) {
            const uint32_t b = lo(x + 2);
            if ((a == 'r' && b == 'e') || (a == 'v' && b == 'e') || (a == 'l' && b == 'l')) return x + 3;
        }
        return x;
    };
    size_t i = 0;
    while (i < e) {
        const uint32_t k = cls(c[i]);
        size_t j = i;
        if (isHan(c[i])) {
            while (j < e && isHan(c[j])) ++j;
        } else if (word(i) || (!nl(c[i]) && !isL(k) && k != NUMBER && word(i + 1))) {
            j = word(i) ? i : i + 1;
            const size_t w0 = j;
            while (upperish(j)) ++j;
            if (lowerish(j)) {
                while (lowerish(j)) ++j;
            } else {
                // Backtrack so the lower-case alternative can match a caseless letter.
                size_t r = j;
                while (r > w0 && !lowerish(r - 1)) --r;
                if (r > w0) j = r;
            }
            j = contraction(j);
        } else if (k == NUMBER) {
            while (j < e && j - i < 3 && cls(c[j]) == NUMBER) ++j;
        } else {
            auto sym = [&](size_t x) {
                if (x >= e) return false;
                const uint32_t q = cls(c[x]);
                return q != SPACE && !isL(q) && q != NUMBER;
            };
            if (sym(i) || (c[i] == ' ' && sym(i + 1))) {
                j = sym(i) ? i : i + 1;
                while (sym(j)) ++j;
                while (j < e && nl(c[j])) ++j;
            } else if (k == SPACE) {
                j = whitespaceRun(c, i, e);
            } else {
                j = i + 1;
            }
        }
        out.emplace_back(i, j);
        i = j;
    }
}

}  // namespace

Tokenizer::~Tokenizer() { FabricTokenizerFree(static_cast<FabricTokenizer*>(native_)); }

bool Tokenizer::load(const GgufModel& m, std::string& error) {
    if (m.native()) {
        uint32_t code = 0;
        FabricTokenizer* t = FabricTokenizerLoad(static_cast<const FabricModel*>(m.native()), &code);
        if (!t) {
            static const char* const names[] = {"", "unsupported tokenizer model", "unsupported pre-tokenizer",
                                                "incomplete tokenizer metadata", "out of memory"};
            error = code < std::size(names) ? names[code] : "tokenizer load failed";
            return false;
        }
        FabricTokenizerFree(static_cast<FabricTokenizer*>(native_));
        native_ = t;
        FabricTokenizerInfoBlock info{};
        FabricTokenizerInfo(t, &info);
        nativeVocab_ = size_t(info.vocab_size);
        pre_ = info.pre;
        bos_ = info.bos;
        eos_ = info.eos;
        return true;
    }
    if (m.str("tokenizer.ggml.model") != "gpt2") { error = "unsupported tokenizer model"; return false; }
    pre_ = m.str("tokenizer.ggml.pre");
    if (pre_ != "deepseek-v3" && pre_ != "kimi-k2") { error = "unsupported pre-tokenizer " + pre_; return false; }
    kimi_ = pre_ == "kimi-k2";
    const MetaValue* t = m.value("tokenizer.ggml.tokens");
    const MetaValue* mg = m.value("tokenizer.ggml.merges");
    const MetaValue* ty = m.value("tokenizer.ggml.token_type");
    if (!t || !mg || !ty || ty->numbers.size() != t->strings.size()) { error = "incomplete tokenizer metadata"; return false; }
    tokens_ = t->strings;
    for (double d : ty->numbers) types_.push_back(int32_t(d));
    ids_.reserve(tokens_.size());
    for (size_t i = 0; i < tokens_.size(); ++i) {
        ids_.emplace(tokens_[i], int32_t(i));
        if ((types_[i] == 3 || types_[i] == 4) && !tokens_[i].empty()) special_.push_back(int32_t(i));
    }
    std::sort(special_.begin(), special_.end(),
              [&](int32_t a, int32_t b) { return tokens_[a].size() > tokens_[b].size(); });
    for (size_t i = 0; i < mg->strings.size(); ++i) ranks_.emplace(mg->strings[i], int32_t(i));

    uint32_t extra = 256;
    for (uint32_t b = 0; b < 256; ++b) {
        const bool printable = (b >= 33 && b <= 126) || (b >= 161 && b <= 172) || b >= 174;
        const uint32_t cp = printable ? b : extra++;
        appendUtf8(byteToStr_[b], cp);
        cpToByte_[cp] = uint8_t(b);
    }
    bos_ = int32_t(m.num("tokenizer.ggml.bos_token_id", -1));
    eos_ = int32_t(m.num("tokenizer.ggml.eos_token_id", -1));
    addBos_ = m.num("tokenizer.ggml.add_bos_token", 0) != 0;
    stops_.push_back(eos_);
    for (const char* s : {"[EOS]", "<|im_end|>"}) {
        auto it = ids_.find(s);
        if (it != ids_.end() && types_[it->second] == 3) stops_.push_back(it->second);
    }
    return true;
}

bool Tokenizer::isStop(int32_t id) const {
    if (native_) return FabricTokenizerIsStop(static_cast<const FabricTokenizer*>(native_), id) != 0;
    return std::find(stops_.begin(), stops_.end(), id) != stops_.end();
}

void Tokenizer::bpe(const std::string& word, std::vector<int32_t>& out) const {
    std::vector<std::string> parts;
    parts.reserve(word.size());
    for (unsigned char b : word) parts.push_back(byteToStr_[b]);
    while (parts.size() > 1) {
        int32_t best = INT32_MAX;
        size_t at = 0;
        for (size_t i = 0; i + 1 < parts.size(); ++i) {
            auto it = ranks_.find(parts[i] + ' ' + parts[i + 1]);
            if (it != ranks_.end() && it->second < best) { best = it->second; at = i; }
        }
        if (best == INT32_MAX) break;
        parts[at] += parts[at + 1];
        parts.erase(parts.begin() + ptrdiff_t(at) + 1);
    }
    for (const auto& p : parts) {
        auto it = ids_.find(p);
        if (it != ids_.end()) { out.push_back(it->second); continue; }
        for (uint32_t cp : decodeUtf8(p)) {
            std::string s;
            appendUtf8(s, cp);
            auto f = ids_.find(s);
            if (f != ids_.end()) out.push_back(f->second);
        }
    }
}

void Tokenizer::encodePlain(const std::string& text, std::vector<int32_t>& out) const {
    if (text.empty()) return;
    const auto cps = decodeUtf8(text);
    std::vector<Span> spans;
    if (kimi_) splitKimi(cps, spans);
    else splitDeepseek(cps, spans);
    for (auto [b, e] : spans) {
        std::string w;
        for (size_t i = b; i < e; ++i) appendUtf8(w, cps[i]);
        bpe(w, out);
    }
}

std::vector<int32_t> Tokenizer::encode(const std::string& text) const {
    std::vector<int32_t> out;
    if (native_) {
        out.resize(text.size() + 1);
        const uint64_t n = FabricTokenizerEncode(static_cast<const FabricTokenizer*>(native_), text.data(),
                                                 text.size(), out.data());
        out.resize(n == UINT64_MAX ? 0 : size_t(n));
        return out;
    }
    if (addBos_ && bos_ >= 0) out.push_back(bos_);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t hit = std::string::npos;
        int32_t id = -1;
        for (int32_t s : special_) {
            const size_t f = text.find(tokens_[s], pos);
            if (f != std::string::npos && f < hit) { hit = f; id = s; }
        }
        if (id < 0) { encodePlain(text.substr(pos), out); break; }
        encodePlain(text.substr(pos, hit - pos), out);
        out.push_back(id);
        pos = hit + tokens_[id].size();
    }
    return out;
}

std::string Tokenizer::decode(int32_t id) const {
    if (native_) {
        const auto* t = static_cast<const FabricTokenizer*>(native_);
        std::string s(size_t(FabricTokenizerDecode(t, id, nullptr, 0)), '\0');
        FabricTokenizerDecode(t, id, s.data(), s.size());
        return s;
    }
    if (id < 0 || size_t(id) >= tokens_.size()) return {};
    if (types_[id] == 3 || types_[id] == 4) return tokens_[id];
    std::string out;
    for (uint32_t cp : decodeUtf8(tokens_[id])) {
        auto it = cpToByte_.find(cp);
        if (it != cpToByte_.end()) out.push_back(char(it->second));
        else appendUtf8(out, cp);
    }
    return out;
}

}  // namespace fabric_infer
