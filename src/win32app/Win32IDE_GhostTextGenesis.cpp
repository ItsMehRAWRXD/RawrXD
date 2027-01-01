#include "Win32IDE_GhostTextGenesis.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

bool isIdentStart(unsigned char c) {
    return std::isalpha(c) || c == '_' || c == '$';
}

bool isIdentCont(unsigned char c) {
    return std::isalnum(c) || c == '_' || c == '$';
}

bool isSpace(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

std::string toLower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trimCopy(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && isSpace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && isSpace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

bool endsWith(const std::string& s, const std::string& tail) {
    return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0;
}

bool startsWith(const std::string& s, const std::string& head) {
    return s.size() >= head.size() && s.compare(0, head.size(), head) == 0;
}

std::string extensionOf(const std::string& path) {
    const size_t slash = path.find_last_of("\\/");
    const size_t dot = path.find_last_of('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return {};
    return toLower(path.substr(dot + 1));
}

enum class Lang { Unknown, Cpp, Masm, Script, Unwired };

Lang detectLanguage(const GhostTextGenesisRequest& req) {
    const std::string hint = toLower(req.languageHint);
    if (hint == "cpp" || hint == "c" || hint == "c++") return Lang::Cpp;
    if (hint == "assembly" || hint == "masm" || hint == "asm") return Lang::Masm;
    if (hint == "python" || hint == "javascript" || hint == "powershell" ||
        hint == "json" || hint == "markdown") {
        return Lang::Unwired;
    }
    const std::string ext = extensionOf(req.currentFile);
    if (ext == "c" || ext == "h" || ext == "cc" || ext == "cpp" || ext == "cxx" ||
        ext == "hpp" || ext == "hh" || ext == "hxx" || ext == "inl" || ext == "ipp") {
        return Lang::Cpp;
    }
    if (ext == "asm" || ext == "masm" || ext == "s" || ext == "inc") return Lang::Masm;

    const std::string& src = req.prefix + req.suffix;
    const std::string lower = toLower(src);
    if (lower.find(".code") != std::string::npos || lower.find(" endp") != std::string::npos ||
        lower.find(" proc") != std::string::npos) {
        return Lang::Masm;
    }
    if (src.find("#include") != std::string::npos || src.find("class ") != std::string::npos ||
        src.find("struct ") != std::string::npos || src.find("::") != std::string::npos ||
        src.find("namespace ") != std::string::npos) {
        return Lang::Cpp;
    }
    return Lang::Unknown;
}

// Replace comments and string/char literals with spaces so brace and identifier
// scans cannot be fooled by text inside them. Length is preserved.
std::string maskNonCode(const std::string& src, bool masm) {
    std::string out = src;
    const size_t n = src.size();
    size_t i = 0;
    while (i < n) {
        if (masm && src[i] == ';') {
            while (i < n && src[i] != '\n' && src[i] != '\r') { out[i] = ' '; ++i; }
            continue;
        }
        if (!masm && i + 1 < n && src[i] == '/' && src[i + 1] == '/') {
            while (i < n && src[i] != '\n' && src[i] != '\r') { out[i] = ' '; ++i; }
            continue;
        }
        if (!masm && i + 1 < n && src[i] == '/' && src[i + 1] == '*') {
            out[i] = ' '; out[i + 1] = ' '; i += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) {
                if (src[i] != '\n') out[i] = ' ';
                ++i;
            }
            if (i < n) { out[i] = ' '; ++i; }
            if (i < n) { out[i] = ' '; ++i; }
            continue;
        }
        if (src[i] == '"' || src[i] == '\'') {
            const char q = src[i];
            out[i] = ' ';
            ++i;
            while (i < n && src[i] != q) {
                if (src[i] == '\\' && i + 1 < n) {
                    out[i] = ' ';
                    ++i;
                    if (src[i] != '\n') out[i] = ' ';
                    ++i;
                    continue;
                }
                if (src[i] != '\n') out[i] = ' ';
                ++i;
            }
            if (i < n) { out[i] = ' '; ++i; }
            continue;
        }
        ++i;
    }
    return out;
}

struct Ident {
    std::string name;
    size_t start = 0;
    size_t end = 0;
};

std::vector<Ident> collectIdents(const std::string& masked) {
    std::vector<Ident> out;
    const size_t n = masked.size();
    size_t i = 0;
    while (i < n) {
        if (!isIdentStart(static_cast<unsigned char>(masked[i]))) { ++i; continue; }
        Ident id;
        id.start = i;
        while (i < n && isIdentCont(static_cast<unsigned char>(masked[i]))) ++i;
        id.end = i;
        id.name = masked.substr(id.start, id.end - id.start);
        out.push_back(std::move(id));
    }
    return out;
}

bool isCppKeyword(const std::string& name) {
    static const char* kWords[] = {
        "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor",
        "bool", "break", "case", "catch", "char", "char8_t", "char16_t", "char32_t",
        "class", "compl", "concept", "const", "consteval", "constexpr", "constinit",
        "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype",
        "default", "delete", "do", "double", "dynamic_cast", "else", "enum",
        "explicit", "export", "extern", "false", "float", "for", "friend", "goto",
        "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept",
        "not", "not_eq", "nullptr", "operator", "or", "or_eq", "private",
        "protected", "public", "register", "reinterpret_cast", "requires", "return",
        "short", "signed", "sizeof", "static", "static_assert", "static_cast",
        "struct", "switch", "template", "this", "thread_local", "throw", "true",
        "try", "typedef", "typeid", "typename", "union", "unsigned", "using",
        "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq",
        "override", "final", "int8_t", "int16_t", "int32_t", "int64_t",
        "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "std"
    };
    for (const char* w : kWords) if (name == w) return true;
    return false;
}

bool isNumericType(const std::string& type) {
    const std::string t = toLower(type);
    return t == "float" || t == "double" || t == "int" || t == "long" ||
           t == "short" || t == "unsigned" || t == "signed" || t == "auto" ||
           t.find("int") != std::string::npos || t.find("float") != std::string::npos ||
           t.find("double") != std::string::npos || t == "real" || t == "scalar";
}

struct Field {
    std::string type;
    std::string name;
};

struct FunctionInfo {
    std::string returnType;
    std::string className;
    std::string name;
    std::string params;
    std::string comments;
    bool isConst = false;
    size_t bodyOpen = std::string::npos;
    size_t headerStart = 0;
};

struct ScopeInfo {
    std::string className;
    std::vector<Field> members;
    std::vector<Field> locals;
    std::vector<Field> params;
    FunctionInfo function;
    std::string indent;
    std::string statement;
    std::string identPrefix;
    bool afterReturn = false;
    bool emptyBody = false;
};

int findMatchingOpen(const std::string& masked, size_t closePos, char open, char close) {
    int depth = 0;
    for (size_t i = closePos + 1; i-- > 0;) {
        if (masked[i] == close) ++depth;
        else if (masked[i] == open) {
            --depth;
            if (depth == 0) return static_cast<int>(i);
        }
        if (i == 0) break;
    }
    return -1;
}

std::string lineIndentAt(const std::string& src, size_t pos) {
    size_t line = pos;
    while (line > 0 && src[line - 1] != '\n' && src[line - 1] != '\r') --line;
    size_t i = line;
    while (i < src.size() && (src[i] == ' ' || src[i] == '\t')) ++i;
    return src.substr(line, i - line);
}

std::string detectBodyIndent(const std::string& src, size_t bodyOpen) {
    const std::string outer = lineIndentAt(src, bodyOpen);
    size_t i = bodyOpen + 1;
    while (i < src.size() && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n')) {
        if (src[i] == '\n' || src[i] == '\r') {
            size_t j = i + 1;
            if (src[i] == '\r' && j < src.size() && src[j] == '\n') ++j;
            while (j < src.size() && (src[j] == ' ' || src[j] == '\t')) ++j;
            if (j < src.size() && src[j] != '\n' && src[j] != '\r') {
                return src.substr((src[i] == '\r' && i + 1 < src.size() && src[i + 1] == '\n') ? i + 2 : i + 1,
                                  j - ((src[i] == '\r' && i + 1 < src.size() && src[i + 1] == '\n') ? i + 2 : i + 1));
            }
        }
        ++i;
    }
    if (!outer.empty() && outer[0] == '\t') return outer + "\t";
    return outer + "    ";
}

std::string commentsBefore(const std::string& src, size_t headerStart) {
    if (headerStart == 0) return {};
    size_t line = headerStart;
    while (line > 0 && src[line - 1] != '\n' && src[line - 1] != '\r') --line;
    std::string collected;
    int lines = 0;
    while (line > 0 && lines < 8) {
        size_t prevEnd = line;
        if (prevEnd > 0 && (src[prevEnd - 1] == '\n' || src[prevEnd - 1] == '\r')) --prevEnd;
        if (prevEnd > 0 && src[prevEnd - 1] == '\r') --prevEnd;
        size_t prevStart = prevEnd;
        while (prevStart > 0 && src[prevStart - 1] != '\n' && src[prevStart - 1] != '\r') --prevStart;
        const std::string text = trimCopy(src.substr(prevStart, prevEnd - prevStart));
        if (text.empty()) {
            if (collected.empty()) { line = prevStart; ++lines; continue; }
            break;
        }
        if (startsWith(text, "//") || startsWith(text, "/*") || startsWith(text, "*") ||
            endsWith(text, "*/")) {
            collected = src.substr(prevStart, prevEnd - prevStart) + "\n" + collected;
            line = prevStart;
            ++lines;
            continue;
        }
        break;
    }
    return collected;
}

std::vector<Field> parseParamList(const std::string& params) {
    std::vector<Field> out;
    std::string cur;
    int depth = 0;
    auto flush = [&]() {
        std::string p = trimCopy(cur);
        cur.clear();
        if (p.empty() || p == "void") return;
        // Drop default argument.
        const size_t eq = p.find('=');
        if (eq != std::string::npos) p = trimCopy(p.substr(0, eq));
        // Last identifier is the name.
        size_t i = p.size();
        while (i > 0 && isSpace(static_cast<unsigned char>(p[i - 1]))) --i;
        size_t end = i;
        while (i > 0 && isIdentCont(static_cast<unsigned char>(p[i - 1]))) --i;
        if (i == end || !isIdentStart(static_cast<unsigned char>(p[i]))) return;
        Field f;
        f.name = p.substr(i, end - i);
        f.type = trimCopy(p.substr(0, i));
        if (!f.name.empty() && !isCppKeyword(f.name)) out.push_back(std::move(f));
    };
    for (char c : params) {
        if (c == '<' || c == '(' || c == '[') ++depth;
        else if (c == '>' || c == ')' || c == ']') { if (depth > 0) --depth; }
        if (c == ',' && depth == 0) flush();
        else cur.push_back(c);
    }
    flush();
    return out;
}

std::vector<Field> parseMembersFromBody(const std::string& maskedBody) {
    std::vector<Field> out;
    std::string stmt;
    int depth = 0;
    auto consider = [&](std::string s) {
        s = trimCopy(s);
        if (s.empty()) return;
        if (startsWith(s, "public") || startsWith(s, "private") || startsWith(s, "protected") ||
            startsWith(s, "using ") || startsWith(s, "typedef ") || startsWith(s, "friend ") ||
            startsWith(s, "template") || startsWith(s, "static_assert")) {
            // Access labels may prefix a declaration: "public: float x;"
            const size_t colon = s.find(':');
            if (colon != std::string::npos && s.find('(') == std::string::npos) {
                s = trimCopy(s.substr(colon + 1));
            } else {
                return;
            }
        }
        if (s.find('(') != std::string::npos) return; // method or function pointer — skip unless clearly a field with no call
        if (s.find('{') != std::string::npos) return;
        // Drop trailing default.
        const size_t eq = s.find('=');
        if (eq != std::string::npos) s = trimCopy(s.substr(0, eq));
        // Split comma-separated declarators sharing a type: float x, y, z;
        // Find first identifier sequence that can start a type.
        std::vector<std::string> parts;
        std::string cur;
        int d = 0;
        for (char c : s) {
            if (c == '<') ++d;
            else if (c == '>') { if (d > 0) --d; }
            if (c == ',' && d == 0) { parts.push_back(trimCopy(cur)); cur.clear(); }
            else cur.push_back(c);
        }
        parts.push_back(trimCopy(cur));
        if (parts.empty()) return;
        // First part includes the type.
        std::string first = parts[0];
        size_t i = first.size();
        while (i > 0 && isSpace(static_cast<unsigned char>(first[i - 1]))) --i;
        size_t end = i;
        while (i > 0 && (isIdentCont(static_cast<unsigned char>(first[i - 1])) || first[i - 1] == ']')) --i;
        // Skip array suffix already handled poorly; require identifier end.
        while (end > 0 && first[end - 1] == ']') {
            while (end > 0 && first[end - 1] != '[') --end;
            if (end > 0) --end;
            while (end > 0 && isSpace(static_cast<unsigned char>(first[end - 1]))) --end;
        }
        size_t nameEnd = end;
        size_t nameStart = nameEnd;
        while (nameStart > 0 && isIdentCont(static_cast<unsigned char>(first[nameStart - 1]))) --nameStart;
        if (nameStart == nameEnd || !isIdentStart(static_cast<unsigned char>(first[nameStart]))) return;
        Field proto;
        proto.name = first.substr(nameStart, nameEnd - nameStart);
        proto.type = trimCopy(first.substr(0, nameStart));
        if (proto.type.empty() || isCppKeyword(proto.name)) return;
        if (proto.type == "return") return;
        out.push_back(proto);
        for (size_t p = 1; p < parts.size(); ++p) {
            std::string n = parts[p];
            size_t a = 0;
            while (a < n.size() && (n[a] == '*' || n[a] == '&' || isSpace(static_cast<unsigned char>(n[a])))) ++a;
            size_t b = a;
            if (b < n.size() && isIdentStart(static_cast<unsigned char>(n[b]))) {
                ++b;
                while (b < n.size() && isIdentCont(static_cast<unsigned char>(n[b]))) ++b;
                Field f;
                f.type = proto.type;
                f.name = n.substr(a, b - a);
                if (!isCppKeyword(f.name)) out.push_back(std::move(f));
            }
        }
    };
    for (char c : maskedBody) {
        if (c == '{') { ++depth; stmt.push_back(c); continue; }
        if (c == '}') { if (depth > 0) --depth; stmt.push_back(c); continue; }
        if (c == ';' && depth == 0) {
            consider(stmt);
            stmt.clear();
            continue;
        }
        stmt.push_back(c);
    }
    return out;
}

bool parseFunctionHeader(const std::string& src, const std::string& masked,
                         size_t bodyOpen, FunctionInfo& fn) {
    if (bodyOpen == 0 || bodyOpen > masked.size()) return false;
    size_t i = bodyOpen;
    while (i > 0 && isSpace(static_cast<unsigned char>(masked[i - 1]))) --i;
    if (i > 0 && masked[i - 1] == 't') {
        // possible trailing 'const'
        size_t k = i;
        // handled below
        (void)k;
    }
    fn.isConst = false;
    if (i >= 5 && masked.compare(i - 5, 5, "const") == 0 &&
        (i == 5 || !isIdentCont(static_cast<unsigned char>(masked[i - 6])))) {
        fn.isConst = true;
        i -= 5;
        while (i > 0 && isSpace(static_cast<unsigned char>(masked[i - 1]))) --i;
    }
    if (i == 0 || masked[i - 1] != ')') return false;
    const int openParen = findMatchingOpen(masked, i - 1, '(', ')');
    if (openParen < 0) return false;
    fn.params = src.substr(static_cast<size_t>(openParen) + 1,
                           (i - 1) - static_cast<size_t>(openParen) - 1);
    size_t nameEnd = static_cast<size_t>(openParen);
    while (nameEnd > 0 && isSpace(static_cast<unsigned char>(masked[nameEnd - 1]))) --nameEnd;
    size_t nameStart = nameEnd;
    while (nameStart > 0 && isIdentCont(static_cast<unsigned char>(masked[nameStart - 1]))) --nameStart;
    if (nameStart == nameEnd || !isIdentStart(static_cast<unsigned char>(masked[nameStart]))) return false;
    fn.name = src.substr(nameStart, nameEnd - nameStart);
    size_t before = nameStart;
    while (before > 0 && isSpace(static_cast<unsigned char>(masked[before - 1]))) --before;
    if (before >= 2 && masked[before - 1] == ':' && masked[before - 2] == ':') {
        before -= 2;
        while (before > 0 && isSpace(static_cast<unsigned char>(masked[before - 1]))) --before;
        size_t classEnd = before;
        size_t classStart = classEnd;
        while (classStart > 0 && isIdentCont(static_cast<unsigned char>(masked[classStart - 1]))) --classStart;
        if (classStart < classEnd) fn.className = src.substr(classStart, classEnd - classStart);
        before = classStart;
    }
    // Return type: previous tokens on this header, stopping at ';', '}', '{', or start.
    size_t header = before;
    while (header > 0) {
        const char c = masked[header - 1];
        if (c == ';' || c == '{' || c == '}') break;
        --header;
    }
    // `masked` blanks comments, so the header walk can cross comment lines.
    // Advance to the first real declaration token before reading comments.
    fn.headerStart = header;
    while (fn.headerStart < masked.size() &&
           (masked[fn.headerStart] == ' ' || masked[fn.headerStart] == '\t' ||
            masked[fn.headerStart] == '\r' || masked[fn.headerStart] == '\n' ||
            masked[fn.headerStart] == '\f' || masked[fn.headerStart] == '\v')) {
        ++fn.headerStart;
    }
    fn.returnType = trimCopy(src.substr(fn.headerStart, before > fn.headerStart ? before - fn.headerStart : 0));
    fn.bodyOpen = bodyOpen;
    fn.comments = commentsBefore(src, fn.headerStart);
    return !fn.name.empty();
}

const Field* findField(const std::vector<Field>& fields, const std::string& name) {
    for (const Field& f : fields) if (f.name == name) return &f;
    return nullptr;
}

std::string stripMemberPrefix(const std::string& name) {
    std::string n = name;
    if (startsWith(n, "m_")) n = n.substr(2);
    else if (!n.empty() && n[0] == '_' && n.size() > 1) n = n.substr(1);
    if (!n.empty() && n.back() == '_') n.pop_back();
    return n;
}

bool parseNumberedAxis(const std::string& stripped, std::string& prefix, int& index) {
    prefix.clear();
    index = -1;
    if (stripped.size() < 2) return false;
    size_t i = stripped.size();
    while (i > 0 && std::isdigit(static_cast<unsigned char>(stripped[i - 1]))) --i;
    if (i == 0 || i == stripped.size()) return false;
    prefix = stripped.substr(0, i);
    int value = 0;
    for (size_t d = i; d < stripped.size(); ++d) {
        value = value * 10 + (stripped[d] - '0');
        if (value > 64) return false;
    }
    index = value;
    return !prefix.empty();
}

bool numberedCartesianMembers(const std::vector<Field>& members, std::vector<std::string>& axes) {
    axes.clear();
    std::vector<const Field*> numeric;
    for (const Field& m : members) {
        if (isNumericType(m.type)) numeric.push_back(&m);
    }
    if (numeric.size() < 2) return false;

    std::string prefix;
    int minIndex = 64;
    int maxIndex = -1;
    std::vector<const Field*> numbered(static_cast<size_t>(65), nullptr);
    for (const Field* m : numeric) {
        std::string p;
        int idx = -1;
        if (!parseNumberedAxis(stripMemberPrefix(m->name), p, idx)) return false;
        if (prefix.empty()) prefix = p;
        else if (toLower(prefix) != toLower(p)) return false;
        if (numbered[static_cast<size_t>(idx)]) return false;
        numbered[static_cast<size_t>(idx)] = m;
        if (idx < minIndex) minIndex = idx;
        if (idx > maxIndex) maxIndex = idx;
    }
    if (minIndex != 0 && minIndex != 1) return false;
    if (maxIndex - minIndex + 1 != static_cast<int>(numeric.size())) return false;
    for (int idx = minIndex; idx <= maxIndex; ++idx) {
        const Field* m = numbered[static_cast<size_t>(idx)];
        if (!m) return false;
        axes.push_back(m->name);
    }
    return axes.size() >= 2;
}

// Choose a unique cartesian axis set from members. Names must reconstruct from
// actual fields; 2D vs 3D vs 4D is decided only when the set is unambiguous.
// Named x/y/z remain preferred. Numbered axes such as n0..n3 are recovered when
// every numeric member belongs to one consecutive sequence.
bool cartesianMembers(const std::vector<Field>& members, std::vector<std::string>& axes) {
    axes.clear();
    auto lookup = [&](const std::string& axis) -> const Field* {
        if (const Field* f = findField(members, axis)) return f;
        for (const Field& m : members) {
            if (toLower(stripMemberPrefix(m.name)) == toLower(axis) && isNumericType(m.type)) return &m;
        }
        return nullptr;
    };
    std::vector<std::string> xyz;
    for (const char* a : {"x", "y", "z"}) {
        if (const Field* f = lookup(a)) xyz.push_back(f->name);
    }
    if (xyz.size() == 3) {
        if (const Field* w = lookup("w")) xyz.push_back(w->name);
        axes = xyz;
        return true;
    }
    if (xyz.size() == 2 && lookup("x") && lookup("y") && !lookup("z")) {
        axes = {lookup("x")->name, lookup("y")->name};
        return true;
    }
    return numberedCartesianMembers(members, axes);
}

std::string joinSquared(const std::vector<std::string>& axes) {
    std::string out;
    for (size_t i = 0; i < axes.size(); ++i) {
        if (i) out += " + ";
        out += axes[i] + " * " + axes[i];
    }
    return out;
}

std::string sqrtCall(const std::string& returnType, const std::string& expr) {
    const std::string t = toLower(returnType);
    if (t.find("float") != std::string::npos && t.find("double") == std::string::npos) {
        return "std::sqrt(" + expr + ")";
    }
    return "std::sqrt(" + expr + ")";
}

std::string maybeQualifySqrt(const std::string& src, const std::string& call) {
    if (src.find("std::sqrt") != std::string::npos || src.find("#include <cmath>") != std::string::npos) {
        return call;
    }
    if (src.find("sqrtf(") != std::string::npos) {
        std::string c = call;
        const size_t p = c.find("std::sqrt");
        if (p != std::string::npos) c.replace(p, 9, "sqrtf");
        return c;
    }
    if (src.find("sqrt(") != std::string::npos || src.find("#include <math.h>") != std::string::npos) {
        std::string c = call;
        const size_t p = c.find("std::sqrt");
        if (p != std::string::npos) c.replace(p, 9, "sqrt");
        return c;
    }
    return call;
}

std::string currentStatement(const std::string& prefix) {
    size_t i = prefix.size();
    while (i > 0) {
        const char c = prefix[i - 1];
        if (c == ';' || c == '{' || c == '}' || c == '\n' || c == '\r') break;
        --i;
    }
    return prefix.substr(i);
}

std::string identPrefixAtCaret(const std::string& prefix) {
    size_t i = prefix.size();
    while (i > 0 && isIdentCont(static_cast<unsigned char>(prefix[i - 1]))) --i;
    if (i < prefix.size() && isIdentStart(static_cast<unsigned char>(prefix[i]))) {
        return prefix.substr(i);
    }
    return {};
}

void collectLocalsInBody(const std::string& masked, size_t bodyOpen, size_t caret,
                         std::vector<Field>& locals) {
    if (bodyOpen == std::string::npos || caret <= bodyOpen) return;
    const std::string body = masked.substr(bodyOpen + 1, caret - bodyOpen - 1);
    std::vector<Field> parsed = parseMembersFromBody(body);
    for (Field& f : parsed) locals.push_back(std::move(f));
}

bool suffixStartsWithCompletion(const std::string& suffix, const std::string& completion) {
    size_t i = 0;
    while (i < suffix.size() && (suffix[i] == ' ' || suffix[i] == '\t')) ++i;
    std::string c = completion;
    size_t k = 0;
    while (k < c.size() && (c[k] == ' ' || c[k] == '\t')) ++k;
    c = c.substr(k);
    return !c.empty() && suffix.compare(i, c.size(), c) == 0;
}

struct Candidate {
    std::string text;
    std::string mechanism;
    int score = 0;
};

void addCandidate(std::vector<Candidate>& out, std::string text, std::string mechanism, int score) {
    text.erase(std::find_if(text.rbegin(), text.rend(), [](unsigned char c) {
        return c != ' ' && c != '\t';
    }).base(), text.end());
    if (text.empty()) return;
    for (const Candidate& c : out) {
        if (c.text == text) return;
    }
    out.push_back(Candidate{std::move(text), std::move(mechanism), score});
}

bool identifierRemainderMechanism(const std::string& mechanism) {
    return mechanism.find("identifier_prefix") != std::string::npos ||
           mechanism.find("member_access") != std::string::npos;
}

bool completeTokenKeyword(const std::string& idp) {
    static const char* kWords[] = {
        "alignas", "alignof", "auto", "bool", "break", "case", "catch", "char", "class",
        "const", "constexpr", "continue", "decltype", "default", "delete", "do", "double",
        "else", "enum", "explicit", "export", "extern", "false", "float", "for", "friend",
        "goto", "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept",
        "nullptr", "operator", "private", "protected", "public", "register", "return",
        "short", "signed", "sizeof", "static", "struct", "switch", "template", "this",
        "throw", "true", "try", "typedef", "typename", "union", "unsigned", "using",
        "virtual", "void", "volatile", "while"
    };
    for (const char* word : kWords) {
        if (idp == word) return true;
    }
    return false;
}

std::string leadingInsertSpace(const std::string& prefix, const std::string& body,
                               const std::string& mechanism) {
    if (body.empty()) return body;
    if (prefix.empty()) return body;
    const unsigned char last = static_cast<unsigned char>(prefix.back());
    if (isSpace(last) || last == '(' || last == '[' || last == '{' || last == ',') return body;
    if (body.front() == ' ' || body.front() == '\n' || body.front() == ';' || body.front() == ')') return body;
    // Identifier remainders stay inside the current token: ret+urn => return, Len+gth => Length.
    if (identifierRemainderMechanism(mechanism) &&
        isIdentCont(static_cast<unsigned char>(body.front()))) {
        return body;
    }
    {
        const std::string idp = identPrefixAtCaret(prefix);
        if (!idp.empty() && !completeTokenKeyword(idp) &&
            isIdentCont(static_cast<unsigned char>(body.front()))) {
            return body;
        }
    }
    if (isIdentCont(last) && (isIdentStart(static_cast<unsigned char>(body.front())) || body.front() == ':')) {
        return std::string(" ") + body;
    }
    if (last == ')' || last == ']' ) return body;
    return body;
}

bool extractClassMembers(const std::string& src, const std::string& masked,
                         const std::string& className, std::vector<Field>& members) {
    members.clear();
    if (className.empty()) return false;
    const std::string key1 = "class " + className;
    const std::string key2 = "struct " + className;
    size_t pos = std::string::npos;
    size_t search = 0;
    while (search < masked.size()) {
        const size_t a = masked.find(key1, search);
        const size_t b = masked.find(key2, search);
        size_t hit = std::string::npos;
        if (a != std::string::npos && (b == std::string::npos || a < b)) hit = a;
        else hit = b;
        if (hit == std::string::npos) break;
        const size_t after = hit + (hit == a ? key1.size() : key2.size());
        if (after < masked.size() && isIdentCont(static_cast<unsigned char>(masked[after]))) {
            search = after;
            continue;
        }
        pos = hit;
        break;
    }
    if (pos == std::string::npos) {
        // Out-of-line method: members may still be declared in this buffer.
        return false;
    }
    size_t brace = masked.find('{', pos);
    if (brace == std::string::npos) return false;
    int depth = 0;
    size_t end = brace;
    for (; end < masked.size(); ++end) {
        if (masked[end] == '{') ++depth;
        else if (masked[end] == '}') {
            --depth;
            if (depth == 0) break;
        }
    }
    if (end >= masked.size()) end = masked.size() - 1;
    members = parseMembersFromBody(masked.substr(brace + 1, end - brace - 1));
    (void)src;
    return !members.empty();
}

bool fillCppScope(const std::string& src, const std::string& masked, size_t caret, ScopeInfo& scope) {
    scope = {};
    int depth = 0;
    int bodyOpen = -1;
    for (size_t i = caret; i-- > 0;) {
        if (masked[i] == '}') ++depth;
        else if (masked[i] == '{') {
            if (depth == 0) { bodyOpen = static_cast<int>(i); break; }
            --depth;
        }
        if (i == 0) break;
    }
    // Walk out of nested blocks until a function header is found.
    while (bodyOpen >= 0) {
        FunctionInfo fn;
        if (parseFunctionHeader(src, masked, static_cast<size_t>(bodyOpen), fn)) {
            scope.function = fn;
            break;
        }
        // Nested block: continue searching before this '{'.
        depth = 0;
        int next = -1;
        for (size_t i = static_cast<size_t>(bodyOpen); i-- > 0;) {
            if (masked[i] == '}') ++depth;
            else if (masked[i] == '{') {
                if (depth == 0) { next = static_cast<int>(i); break; }
                --depth;
            }
            if (i == 0) break;
        }
        bodyOpen = next;
    }
    if (scope.function.bodyOpen == std::string::npos) return false;
    scope.className = scope.function.className;
    if (scope.className.empty()) {
        // Method may be in-class.
        // Search backward for class/struct containing the function header.
        int d = 0;
        for (size_t i = scope.function.headerStart; i-- > 0;) {
            if (masked[i] == '}') ++d;
            else if (masked[i] == '{') {
                if (d == 0) {
                    size_t h = i;
                    while (h > 0 && isSpace(static_cast<unsigned char>(masked[h - 1]))) --h;
                    size_t end = h;
                    while (h > 0 && isIdentCont(static_cast<unsigned char>(masked[h - 1]))) --h;
                    // walk back over possible inheritance
                    size_t scan = i;
                    while (scan > 0 && masked[scan - 1] != ';' && masked[scan - 1] != '}' &&
                           masked[scan - 1] != '{') --scan;
                    const std::string header = masked.substr(scan, i - scan);
                    const size_t cpos = header.find("class ");
                    const size_t spos = header.find("struct ");
                    size_t k = std::string::npos;
                    size_t skip = 0;
                    if (cpos != std::string::npos) { k = cpos; skip = 6; }
                    if (spos != std::string::npos && (k == std::string::npos || spos < k)) { k = spos; skip = 7; }
                    if (k != std::string::npos) {
                        size_t n = k + skip;
                        while (n < header.size() && isSpace(static_cast<unsigned char>(header[n]))) ++n;
                        size_t e = n;
                        while (e < header.size() && isIdentCont(static_cast<unsigned char>(header[e]))) ++e;
                        scope.className = header.substr(n, e - n);
                    }
                    (void)end;
                    break;
                }
                --d;
            }
            if (i == 0) break;
        }
    }
    extractClassMembers(src, masked, scope.className, scope.members);
    scope.params = parseParamList(scope.function.params);
    collectLocalsInBody(masked, scope.function.bodyOpen, caret, scope.locals);
    scope.indent = detectBodyIndent(src, scope.function.bodyOpen);
    const std::string prefix = src.substr(0, caret);
    scope.statement = currentStatement(prefix);
    scope.identPrefix = identPrefixAtCaret(prefix);
    std::string stmtTrim = trimCopy(scope.statement);
    // Caret on a blank/whitespace line immediately after `return` is still the
    // return expression site. Trailing spaces on that blank line must not
    // hide the previous `return`.
    if (stmtTrim.empty() && !prefix.empty()) {
        size_t endPrev = prefix.size();
        while (endPrev > 0 && (prefix[endPrev - 1] == '\n' || prefix[endPrev - 1] == '\r' ||
                               prefix[endPrev - 1] == ' ' || prefix[endPrev - 1] == '\t')) {
            --endPrev;
        }
        if (endPrev < prefix.size()) {
            size_t startPrev = endPrev;
            while (startPrev > 0 && prefix[startPrev - 1] != '\n' && prefix[startPrev - 1] != '\r') --startPrev;
            const std::string prevTrim = trimCopy(prefix.substr(startPrev, endPrev - startPrev));
            if (!prevTrim.empty()) {
                stmtTrim = prevTrim;
                scope.statement = prevTrim;
            }
        }
    }
    scope.afterReturn = startsWith(stmtTrim, "return") &&
        (stmtTrim.size() == 6 || !isIdentCont(static_cast<unsigned char>(stmtTrim[6])));
    if (!scope.afterReturn) {
        const size_t rp = stmtTrim.rfind("return");
        if (rp != std::string::npos) {
            const bool leftOk = rp == 0 || !isIdentCont(static_cast<unsigned char>(stmtTrim[rp - 1]));
            const bool rightOk = rp + 6 == stmtTrim.size() ||
                !isIdentCont(static_cast<unsigned char>(stmtTrim[rp + 6]));
            if (leftOk && rightOk) {
                const std::string afterRet = trimCopy(stmtTrim.substr(rp + 6));
                if (afterRet.empty()) {
                    scope.afterReturn = true;
                    stmtTrim = "return";
                    scope.statement = "return";
                }
            }
        }
    }
    const std::string bodySoFar = trimCopy(masked.substr(scope.function.bodyOpen + 1,
        caret > scope.function.bodyOpen + 1 ? caret - scope.function.bodyOpen - 1 : 0));
    scope.emptyBody = bodySoFar.empty();
    return true;
}

std::string commentLower(const FunctionInfo& fn) {
    return toLower(fn.comments + " " + fn.name);
}

bool nameLooksLike(const std::string& name, const char* const* keys, size_t n) {
    const std::string l = toLower(name);
    for (size_t i = 0; i < n; ++i) {
        if (l == keys[i] || l.find(keys[i]) != std::string::npos) return true;
    }
    return false;
}

void reconstructReturn(const std::string& src, const ScopeInfo& scope, std::vector<Candidate>& cands) {
    const FunctionInfo& fn = scope.function;
    const std::string lname = toLower(fn.name);
    const std::string comments = commentLower(fn);
    std::vector<std::string> axes;
    const bool cart = cartesianMembers(scope.members, axes);

    const char* lengthNames[] = {"length", "magnitude", "mag", "norm", "euclidean"};
    const bool lengthIntent = nameLooksLike(fn.name, lengthNames, 5) ||
        comments.find("length") != std::string::npos ||
        comments.find("magnitude") != std::string::npos ||
        comments.find("euclidean") != std::string::npos;
    const bool squaredIntent = lname.find("squared") != std::string::npos ||
        lname.find("lengthsq") != std::string::npos ||
        lname.find("mag2") != std::string::npos ||
        comments.find("squared") != std::string::npos;

    if (cart && lengthIntent && !squaredIntent) {
        const std::string expr = joinSquared(axes);
        std::string call = maybeQualifySqrt(src, sqrtCall(fn.returnType, expr));
        addCandidate(cands, call + ";", "euclidean_length_from_members", 95);
    }
    if (cart && squaredIntent) {
        addCandidate(cands, joinSquared(axes) + ";", "squared_length_from_members", 95);
    }

    // Getter: unique member matching the function name or Get/get prefix.
    std::string getterKey = fn.name;
    if (startsWith(toLower(getterKey), "get") && getterKey.size() > 3) getterKey = getterKey.substr(3);
    if (!getterKey.empty() && getterKey[0] == '_') getterKey = getterKey.substr(1);
    std::vector<const Field*> getterHits;
    for (const Field& m : scope.members) {
        const std::string stripped = stripMemberPrefix(m.name);
        if (toLower(stripped) == toLower(getterKey) || toLower(m.name) == toLower(fn.name)) {
            getterHits.push_back(&m);
        }
    }
    const bool getterName = startsWith(lname, "get") ||
        (getterHits.size() == 1 &&
         toLower(stripMemberPrefix(getterHits[0]->name)) == lname);
    if (getterHits.size() == 1 && getterName && !lengthIntent && !squaredIntent) {
        addCandidate(cands, getterHits[0]->name + ";", "unique_getter_member", 88);
    }

    // Size / count
    const char* sizeNames[] = {"size", "count", "length", "len"};
    if (nameLooksLike(fn.name, sizeNames, 4) && lname.find("length") == std::string::npos) {
        std::vector<const Field*> hits;
        for (const Field& m : scope.members) {
            const std::string s = toLower(stripMemberPrefix(m.name));
            if (s == "size" || s == "count" || s == "length" || s == "len" || s == "n") hits.push_back(&m);
        }
        if (hits.size() == 1) addCandidate(cands, hits[0]->name + ";", "unique_size_member", 86);
    }

    // Empty predicate
    if (lname.find("empty") != std::string::npos || lname.find("isempty") != std::string::npos) {
        std::vector<const Field*> hits;
        for (const Field& m : scope.members) {
            const std::string s = toLower(stripMemberPrefix(m.name));
            if (s == "size" || s == "count" || s == "length" || s == "len" || s == "empty") hits.push_back(&m);
        }
        if (hits.size() == 1) {
            if (toLower(stripMemberPrefix(hits[0]->name)) == "empty") {
                addCandidate(cands, hits[0]->name + ";", "unique_empty_member", 86);
            } else {
                addCandidate(cands, hits[0]->name + " == 0;", "empty_from_size_member", 86);
            }
        }
    }

    // Dot product: two operands, cartesian members, function name Dot.
    if (cart && (lname == "dot" || lname.find("dot") != std::string::npos) && scope.params.size() == 1) {
        const std::string p = scope.params[0].name;
        std::string expr;
        for (size_t i = 0; i < axes.size(); ++i) {
            if (i) expr += " + ";
            expr += axes[i] + " * " + p + "." + stripMemberPrefix(axes[i]);
            // Prefer the actual other-member name if present as x/y/z on the same class.
        }
        // Rebuild with this-member names and other.member using the same member identifiers.
        expr.clear();
        for (size_t i = 0; i < axes.size(); ++i) {
            if (i) expr += " + ";
            expr += axes[i] + " * " + p + "." + axes[i];
        }
        addCandidate(cands, expr + ";", "dot_from_members_and_param", 90);
    }

    // operator+ / add of same class with cartesian members.
    if (cart && (fn.name == "operator+" || lname == "add" || lname == "plus") && scope.params.size() == 1) {
        const std::string p = scope.params[0].name;
        std::string expr = fn.className.empty() ? scope.className : fn.className;
        if (expr.empty()) expr = scope.className;
        if (!expr.empty()) {
            expr += "{";
            for (size_t i = 0; i < axes.size(); ++i) {
                if (i) expr += ", ";
                expr += axes[i] + " + " + p + "." + axes[i];
            }
            expr += "};";
            addCandidate(cands, expr, "sum_from_members_and_param", 84);
        }
    }

    // Boolean equality of cartesian members against one param.
    if (cart && (fn.name == "operator==" || lname == "equals" || lname == "equal") &&
        scope.params.size() == 1) {
        const std::string p = scope.params[0].name;
        std::string expr;
        for (size_t i = 0; i < axes.size(); ++i) {
            if (i) expr += " && ";
            expr += axes[i] + " == " + p + "." + axes[i];
        }
        addCandidate(cands, expr + ";", "equality_from_members", 84);
    }
}

void reconstructSetter(const ScopeInfo& scope, std::vector<Candidate>& cands) {
    const FunctionInfo& fn = scope.function;
    std::string key = fn.name;
    const std::string lk = toLower(key);
    if (startsWith(lk, "set") && key.size() > 3) key = key.substr(3);
    else return;
    std::vector<const Field*> hits;
    for (const Field& m : scope.members) {
        if (toLower(stripMemberPrefix(m.name)) == toLower(key)) hits.push_back(&m);
    }
    if (hits.size() != 1) return;
    std::string rhs;
    if (scope.params.size() == 1) rhs = scope.params[0].name;
    else {
        // Unique parameter whose stripped name matches.
        int n = 0;
        for (const Field& p : scope.params) {
            if (toLower(stripMemberPrefix(p.name)) == toLower(key) ||
                toLower(p.name) == toLower(key)) {
                rhs = p.name;
                ++n;
            }
        }
        if (n != 1) return;
    }
    if (rhs.empty()) return;
    addCandidate(cands, hits.front()->name + " = " + rhs + ";", "unique_setter_assign", 90);
}

void reconstructEmptyBody(const ScopeInfo& scope, const std::string& suffix,
                          std::vector<Candidate>& cands) {
    std::vector<Candidate> inner;
    reconstructReturn(std::string(), scope, inner);
    reconstructSetter(scope, inner);
    if (inner.size() != 1) {
        // Try return-only uniqueness.
        std::vector<Candidate> ret;
        reconstructReturn(std::string(), scope, ret);
        if (ret.size() == 1) inner = ret;
        else return;
    }
    const bool suffixCloses = trimCopy(suffix).find('}') == 0 ||
        (!suffix.empty() && trimCopy(suffix)[0] == '}');
    std::string text = "\n" + scope.indent;
    const std::string lk = toLower(scope.function.name);
    if (startsWith(lk, "set") && inner.front().mechanism == "unique_setter_assign") {
        text += inner.front().text;
    } else {
        text += "return " + inner.front().text;
    }
    if (!suffixCloses) {
        std::string outer = scope.indent;
        if (outer.size() >= 4 && outer.substr(outer.size() - 4) == "    ") outer.resize(outer.size() - 4);
        else if (!outer.empty() && outer.back() == '\t') outer.pop_back();
        text += "\n" + outer + "}";
    }
    addCandidate(cands, text, "empty_body_" + inner.front().mechanism, inner.front().score - 2);
}

std::string suffixIdentHead(const std::string& suffix) {
    size_t i = 0;
    while (i < suffix.size() && isSpace(static_cast<unsigned char>(suffix[i]))) ++i;
    size_t j = i;
    while (j < suffix.size() && isIdentCont(static_cast<unsigned char>(suffix[j]))) ++j;
    return suffix.substr(i, j - i);
}

bool suffixContinuesName(const std::string& suffix, const std::string& name,
                         const std::string& typedPrefix) {
    if (name.size() <= typedPrefix.size()) return false;
    const std::string rest = name.substr(typedPrefix.size());
    size_t i = 0;
    while (i < suffix.size() && (suffix[i] == ' ' || suffix[i] == '\t')) ++i;
    return suffix.size() >= i + rest.size() && suffix.compare(i, rest.size(), rest) == 0;
}

bool inFieldList(const std::vector<Field>& fields, const std::string& name) {
    for (const Field& f : fields) if (f.name == name) return true;
    return false;
}

int scoreIdentifierCandidate(const std::string& name, const std::string& masked,
                             const ScopeInfo* scope, size_t caret,
                             const std::string& suffix, const std::string& typedPrefix) {
    int score = 20;
    if (scope) {
        if (inFieldList(scope->locals, name)) score += 36;
        else if (inFieldList(scope->params, name)) score += 30;
        else if (inFieldList(scope->members, name)) score += 24;
        if (scope->function.name == name) score += 12;
        if (scope->className == name) score += 10;
        if (!scope->statement.empty() && scope->statement.find(name) != std::string::npos) {
            score += 6;
        }
    }
    if (isCppKeyword(name) || name == "include" || name == "define") score += 8;
    const std::vector<Ident> ids = collectIdents(masked);
    int freq = 0;
    size_t lastBefore = 0;
    bool sawBefore = false;
    for (const Ident& id : ids) {
        if (id.name != name) continue;
        ++freq;
        if (id.end <= caret) {
            lastBefore = id.end;
            sawBefore = true;
        }
    }
    score += freq > 6 ? 6 : freq;
    if (sawBefore) {
        const size_t dist = caret - lastBefore;
        if (dist < 24) score += 10;
        else if (dist < 80) score += 6;
        else if (dist < 200) score += 3;
    }
    if (suffixContinuesName(suffix, name, typedPrefix)) score += 48;
    const std::string sufHead = suffixIdentHead(suffix);
    if (!sufHead.empty() && name.size() > typedPrefix.size() &&
        startsWith(name.substr(typedPrefix.size()), sufHead)) {
        score += 12;
    }
    return score;
}

void rankIdentifierPool(const std::vector<std::string>& pool, const std::string& masked,
                        const ScopeInfo* scope, size_t caret, const std::string& suffix,
                        const std::string& typedPrefix, std::vector<Candidate>& cands,
                        const char* uniqueMechanism, const char* rankedMechanism) {
    if (pool.empty()) return;
    std::vector<std::string> suffixHits;
    for (const std::string& name : pool) {
        if (suffixContinuesName(suffix, name, typedPrefix)) suffixHits.push_back(name);
    }
    if (suffixHits.size() == 1) {
        addCandidate(cands, suffixHits[0].substr(typedPrefix.size()), uniqueMechanism, 92);
        return;
    }
    if (pool.size() == 1) {
        addCandidate(cands, pool[0].substr(typedPrefix.size()), uniqueMechanism, 80);
        return;
    }
    struct Ranked {
        std::string name;
        int score = 0;
    };
    std::vector<Ranked> ranked;
    ranked.reserve(pool.size());
    for (const std::string& name : pool) {
        Ranked item;
        item.name = name;
        item.score = scoreIdentifierCandidate(name, masked, scope, caret, suffix, typedPrefix);
        ranked.push_back(std::move(item));
    }
    std::sort(ranked.begin(), ranked.end(), [](const Ranked& a, const Ranked& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.name < b.name;
    });
    if (ranked.size() > 1 && ranked[0].score - ranked[1].score < 8) return;
    addCandidate(cands, ranked[0].name.substr(typedPrefix.size()), rankedMechanism, ranked[0].score);
}

std::string bareTypeName(std::string type) {
    type = trimCopy(type);
    while (startsWith(type, "const ")) type = trimCopy(type.substr(6));
    while (startsWith(type, "struct ")) type = trimCopy(type.substr(7));
    while (startsWith(type, "class ")) type = trimCopy(type.substr(6));
    while (!type.empty() && (type.back() == '&' || type.back() == '*' ||
                             isSpace(static_cast<unsigned char>(type.back())))) {
        type.pop_back();
    }
    const size_t cut = type.find_last_of(" \t*&");
    if (cut != std::string::npos) type = trimCopy(type.substr(cut + 1));
    const size_t tmpl = type.find('<');
    if (tmpl != std::string::npos) type = type.substr(0, tmpl);
    return type;
}

void collectClassCallables(const std::string& masked, const std::string& className,
                           std::vector<std::string>& names) {
    names.clear();
    if (className.empty()) return;
    const std::string key1 = "class " + className;
    const std::string key2 = "struct " + className;
    size_t pos = std::string::npos;
    size_t search = 0;
    while (search < masked.size()) {
        const size_t a = masked.find(key1, search);
        const size_t b = masked.find(key2, search);
        size_t hit = std::string::npos;
        if (a != std::string::npos && (b == std::string::npos || a < b)) hit = a;
        else hit = b;
        if (hit == std::string::npos) break;
        const size_t after = hit + (hit == a ? key1.size() : key2.size());
        if (after < masked.size() && isIdentCont(static_cast<unsigned char>(masked[after]))) {
            search = after;
            continue;
        }
        pos = hit;
        break;
    }
    if (pos == std::string::npos) return;
    const size_t brace = masked.find('{', pos);
    if (brace == std::string::npos) return;
    int depth = 0;
    size_t end = brace;
    for (; end < masked.size(); ++end) {
        if (masked[end] == '{') ++depth;
        else if (masked[end] == '}') {
            --depth;
            if (depth == 0) break;
        }
    }
    if (end > masked.size()) end = masked.size();
    const std::string body = masked.substr(brace + 1, end > brace + 1 ? end - brace - 1 : 0);
    const std::vector<Ident> ids = collectIdents(body);
    for (const Ident& id : ids) {
        size_t k = id.end;
        while (k < body.size() && isSpace(static_cast<unsigned char>(body[k]))) ++k;
        if (k < body.size() && body[k] == '(') {
            if (id.name == className) continue;
            if (std::find(names.begin(), names.end(), id.name) == names.end()) {
                names.push_back(id.name);
            }
        }
    }
    std::vector<Field> fields = parseMembersFromBody(body);
    for (const Field& f : fields) {
        if (std::find(names.begin(), names.end(), f.name) == names.end()) names.push_back(f.name);
    }
}

const Field* resolveObjectField(const ScopeInfo* scope, const std::string& object) {
    if (!scope || object.empty()) return nullptr;
    if (const Field* f = findField(scope->locals, object)) return f;
    if (const Field* f = findField(scope->params, object)) return f;
    if (const Field* f = findField(scope->members, object)) return f;
    return nullptr;
}

bool memberAccessAtCaret(const std::string& prefix, std::string& object, std::string& memberPrefix) {
    size_t i = prefix.size();
    while (i > 0 && isIdentCont(static_cast<unsigned char>(prefix[i - 1]))) --i;
    memberPrefix = prefix.substr(i);
    if (i >= 2 && prefix[i - 1] == '>' && prefix[i - 2] == '-') i -= 2;
    else if (i >= 1 && prefix[i - 1] == '.') i -= 1;
    else return false;
    size_t end = i;
    while (end > 0 && isSpace(static_cast<unsigned char>(prefix[end - 1]))) --end;
    size_t start = end;
    while (start > 0 && isIdentCont(static_cast<unsigned char>(prefix[start - 1]))) --start;
    if (start == end || !isIdentStart(static_cast<unsigned char>(prefix[start]))) return false;
    object = prefix.substr(start, end - start);
    return true;
}

void reconstructMemberAccess(const std::string& masked, const ScopeInfo* scope,
                             const std::string& prefix, const std::string& suffix,
                             std::vector<Candidate>& cands) {
    std::string object, memberPrefix;
    if (!memberAccessAtCaret(prefix, object, memberPrefix)) return;
    std::string typeName;
    if (object == "this" && scope) typeName = scope->className;
    else if (scope && object == scope->className) typeName = scope->className;
    else if (const Field* f = resolveObjectField(scope, object)) typeName = bareTypeName(f->type);
    if (typeName.empty()) return;
    std::vector<std::string> members;
    collectClassCallables(masked, typeName, members);
    std::vector<std::string> pool;
    for (const std::string& n : members) {
        if (n.empty() || n == memberPrefix) continue;
        if (!memberPrefix.empty() &&
            (n.size() < memberPrefix.size() || n.compare(0, memberPrefix.size(), memberPrefix) != 0)) {
            continue;
        }
        if (std::find(pool.begin(), pool.end(), n) == pool.end()) pool.push_back(n);
    }
    rankIdentifierPool(pool, masked, scope, prefix.size(), suffix, memberPrefix, cands,
                       "unique_member_access", "ranked_member_access");
}

bool suffixLooksLikePreprocessor(const std::string& suffix) {
    size_t i = 0;
    while (i < suffix.size() && (suffix[i] == ' ' || suffix[i] == '\t')) ++i;
    if (i >= suffix.size() || suffix[i] != '#') return false;
    ++i;
    while (i < suffix.size() && (suffix[i] == ' ' || suffix[i] == '\t')) ++i;
    return i < suffix.size() && isIdentStart(static_cast<unsigned char>(suffix[i]));
}

bool prefixAtLineStart(const std::string& prefix) {
    size_t i = prefix.size();
    while (i > 0 && (prefix[i - 1] == ' ' || prefix[i - 1] == '\t')) --i;
    return i == 0 || prefix[i - 1] == '\n' || prefix[i - 1] == '\r';
}

void reconstructPreprocessorLine(const std::string& prefix, const std::string& suffix,
                                 std::vector<Candidate>& cands) {
    if (!suffixLooksLikePreprocessor(suffix)) return;
    if (prefixAtLineStart(prefix)) return;
    const std::string stmt = trimCopy(currentStatement(prefix));
    if (!stmt.empty() && stmt[0] == '#') return;
    addCandidate(cands, "\n", "preprocessor_needs_line_start", 74);
}

void reconstructIdentifier(const std::string& src, const std::string& masked,
                           const ScopeInfo* scope, const std::string& prefix,
                           const std::string& suffix, std::vector<Candidate>& cands) {
    const std::string idp = identPrefixAtCaret(prefix);
    if (idp.empty()) return;
    std::string object, memberPrefix;
    if (memberAccessAtCaret(prefix, object, memberPrefix)) return;
    std::vector<std::string> pool;
    auto addName = [&](const std::string& n) {
        if (n.empty() || n == idp) return;
        if (n.size() < idp.size()) return;
        if (n.compare(0, idp.size(), idp) != 0) return;
        if (std::find(pool.begin(), pool.end(), n) == pool.end()) pool.push_back(n);
    };
    if (scope) {
        for (const Field& f : scope->locals) addName(f.name);
        for (const Field& f : scope->params) addName(f.name);
        for (const Field& f : scope->members) addName(f.name);
        addName(scope->function.name);
        addName(scope->className);
        std::vector<std::string> callables;
        collectClassCallables(masked, scope->className, callables);
        for (const std::string& n : callables) addName(n);
    }
    for (const Ident& id : collectIdents(masked)) addName(id.name);
    if (src.find("sqrt") != std::string::npos) {
        addName("sqrt");
        addName("sqrtf");
    }
    static const char* kKeywords[] = {
        "return", "struct", "class", "const", "static", "sizeof", "switch",
        "while", "namespace", "template", "typename", "constexpr", "nullptr",
        "include", "define", "public", "private", "protected", "virtual",
        "override", "unsigned", "continue", "default", "volatile"
    };
    for (const char* kw : kKeywords) addName(kw);
    addName("std");
    rankIdentifierPool(pool, masked, scope, prefix.size(), suffix, idp, cands,
                       "unique_identifier_prefix", "ranked_identifier_prefix");
}

void reconstructMasm(const GhostTextGenesisRequest& req, GhostTextGenesisResult& result) {
    result.language = "masm";
    const std::string src = req.prefix + req.suffix;
    const std::string masked = maskNonCode(src, true);
    const size_t caret = req.prefix.size();
    const std::string prefixLower = toLower(req.prefix);
    const std::string suffixLower = toLower(req.suffix);

    // Identifier completion. Unique matches emit immediately. Multiple matches
    // are ranked from recency, frequency and suffix; a close score abstains.
    const std::string idp = identPrefixAtCaret(req.prefix);
    if (!idp.empty()) {
        std::vector<std::string> pool;
        for (const Ident& id : collectIdents(masked)) {
            if (id.name.size() >= idp.size() && id.name.compare(0, idp.size(), idp) == 0 &&
                id.name != idp) {
                if (std::find(pool.begin(), pool.end(), id.name) == pool.end()) pool.push_back(id.name);
            }
        }
        if (pool.size() == 1) {
            result.emitted = true;
            result.text = pool[0].substr(idp.size());
            result.mechanism = "masm_unique_identifier_prefix";
            return;
        }
        if (pool.size() > 1) {
            std::vector<Candidate> ranked;
            rankIdentifierPool(pool, masked, nullptr, caret, req.suffix, idp, ranked,
                               "masm_unique_identifier_prefix", "masm_ranked_identifier_prefix");
            if (ranked.size() == 1) {
                result.emitted = true;
                result.text = ranked[0].text;
                result.mechanism = ranked[0].mechanism;
                return;
            }
            result.abstainReason = "AMBIGUOUS_IDENTIFIER";
            return;
        }
    }

    // If we are inside PROC and the next directive in suffix is ENDP with no RET
    // between caret and ENDP, and the current line is blank, emit ret.
    const size_t procPos = prefixLower.rfind(" proc");
    const size_t endpInPrefix = prefixLower.rfind(" endp");
    const bool insideProc = procPos != std::string::npos &&
        (endpInPrefix == std::string::npos || endpInPrefix < procPos);
    if (insideProc) {
        const size_t endp = suffixLower.find("endp");
        const std::string between = endp == std::string::npos ? suffixLower : suffixLower.substr(0, endp);
        const bool hasRet = prefixLower.rfind("\nret") != std::string::npos ||
            prefixLower.rfind("\n ret") != std::string::npos ||
            between.find("ret") != std::string::npos;
        const std::string stmt = trimCopy(currentStatement(req.prefix));
        if (!hasRet && stmt.empty()) {
            result.emitted = true;
            result.text = "ret";
            result.mechanism = "masm_missing_ret_before_endp";
            return;
        }
    }
    (void)caret;
    result.abstainReason = "MASM_INTENT_NOT_UNIQUE";
}

bool parseLengthPrefixed(const std::string& prompt, GhostTextGenesisRequest& req) {
    const std::string marker = "GHOSTTEXT/1\n";
    const size_t at = prompt.find(marker);
    if (at == std::string::npos) return false;
    size_t i = at + marker.size();
    auto readLine = [&](std::string& line) -> bool {
        if (i >= prompt.size()) return false;
        const size_t nl = prompt.find('\n', i);
        if (nl == std::string::npos) return false;
        line = prompt.substr(i, nl - i);
        i = nl + 1;
        return true;
    };
    size_t prefixBytes = 0, suffixBytes = 0;
    bool sawPrefix = false, sawSuffix = false;
    for (;;) {
        const size_t save = i;
        std::string line;
        if (!readLine(line)) break;
        if (startsWith(line, "file=")) req.currentFile = line.substr(5);
        else if (startsWith(line, "lang=")) req.languageHint = line.substr(5);
        else if (startsWith(line, "prefix_bytes=")) {
            prefixBytes = static_cast<size_t>(std::strtoull(line.c_str() + 13, nullptr, 10));
            sawPrefix = true;
        } else if (startsWith(line, "suffix_bytes=")) {
            suffixBytes = static_cast<size_t>(std::strtoull(line.c_str() + 13, nullptr, 10));
            sawSuffix = true;
            break;
        } else {
            i = save;
            break;
        }
    }
    if (!sawPrefix || !sawSuffix) return false;
    if (i + prefixBytes + suffixBytes > prompt.size()) return false;
    req.prefix = prompt.substr(i, prefixBytes);
    req.suffix = prompt.substr(i + prefixBytes, suffixBytes);
    return true;
}

}  // namespace

bool parseGhostTextGenesisPrompt(const std::string& prompt, GhostTextGenesisRequest& request) {
    request = {};
    if (parseLengthPrefixed(prompt, request)) return true;
    // Legacy controller prompt: treat the last document body as prefix with an
    // empty suffix (caret at end).
    const std::string tag = "do not use markdown:\n";
    const size_t at = prompt.find(tag);
    if (at != std::string::npos) {
        request.prefix = prompt.substr(at + tag.size());
        return true;
    }
    request.prefix = prompt;
    return !request.prefix.empty();
}

namespace {

std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string identPrefixAtCaretLocal(const std::string& prefix) {
    size_t i = prefix.size();
    while (i > 0) {
        const unsigned char c = static_cast<unsigned char>(prefix[i - 1]);
        if (!(std::isalnum(c) || c == '_' || c == '$')) break;
        --i;
    }
    if (i < prefix.size() && (std::isalpha(static_cast<unsigned char>(prefix[i])) || prefix[i] == '_' || prefix[i] == '$'))
        return prefix.substr(i);
    return {};
}

bool fileExistsW(const std::wstring& path) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring findGenesisExe() {
    wchar_t buf[4096] = {};
    const DWORD n = GetEnvironmentVariableW(L"RAWRXD_GENESIS_EXE", buf, 4096);
    if (n > 0 && n < 4096 && fileExistsW(buf)) return buf;
    const DWORD len = GetModuleFileNameW(nullptr, buf, 4096);
    if (!len || len >= 4096) return {};
    std::wstring dir(buf);
    const size_t slash = dir.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    dir.resize(slash);
    const std::wstring cand[] = {
        dir + L"\\genesis.exe",
        dir + L"\\genesis\\genesis.exe",
        dir + L"\\genesis\\Release\\genesis.exe"
    };
    for (const auto& c : cand) if (fileExistsW(c)) return c;
    return {};
}

std::wstring genesisMindRoot() {
    wchar_t buf[4096] = {};
    const DWORD n = GetEnvironmentVariableW(L"RAWRXD_GENESIS_MIND", buf, 4096);
    if (n > 0 && n < 4096) {
        CreateDirectoryW(buf, nullptr);
        return buf;
    }
    wchar_t tmp[MAX_PATH] = {};
    if (!GetTempPathW(MAX_PATH, tmp)) return {};
    std::wstring root = std::wstring(tmp) + L"rawrxd_ghost_mind";
    CreateDirectoryW(root.c_str(), nullptr);
    return root;
}

std::string parseMindAnswer(const std::string& out) {
    const std::string key = "\nanswer ";
    size_t at = out.find(key);
    if (at == std::string::npos) {
        if (out.compare(0, 7, "answer ") == 0) at = 0;
        else return {};
        at += 7;
    } else {
        at += key.size();
    }
    size_t end = out.find('\n', at);
    if (end == std::string::npos) end = out.size();
    std::string ans = out.substr(at, end - at);
    while (!ans.empty() && (ans.back() == '\r' || ans.back() == ' ')) ans.pop_back();
    return ans;
}

bool writeTextFileW(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    const bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &wr, nullptr) != FALSE &&
                    wr == data.size();
    CloseHandle(h);
    return ok;
    }
    
    std::wstring quoteWinArg(const std::wstring& a) {
    std::wstring out = L"\"";
    size_t bs = 0;
    for (wchar_t c : a) {
        if (c == L'\\') { ++bs; continue; }
        out.append(c == L'"' ? bs * 2 + 1 : bs, L'\\');
        bs = 0;
        out += c;
    }
    out.append(bs * 2, L'\\');
    out += L'"';
    return out;
    }
    
    bool runMindComplete(const std::wstring& exe, const std::wstring& mind, const std::string& request, std::string& answer) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdOutput = wr;
    si.StartupInfo.hStdError = wr;
    si.StartupInfo.hStdInput = (in != INVALID_HANDLE_VALUE) ? in : GetStdHandle(STD_INPUT_HANDLE);
    
    HANDLE handles[2] = {wr, (in != INVALID_HANDLE_VALUE) ? in : wr};
    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<char> attrBuf(attrSize ? attrSize : 1);
    BOOL haveList = InitializeProcThreadAttributeList(reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data()), 1, 0, &attrSize) != FALSE;
    if (haveList) {
        si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
        if (in != INVALID_HANDLE_VALUE)
            UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, 2 * sizeof(HANDLE), nullptr, nullptr);
        else
            UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &wr, sizeof(HANDLE), nullptr, nullptr);
    }
    
    std::wstring cmd = quoteWinArg(exe) + L" --mind " + quoteWinArg(mind) + L" " + quoteWinArg(utf8ToWide(request));
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
        lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof lim);
    }
    
    PROCESS_INFORMATION pi{};
    const BOOL started = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr,
                                        mind.c_str(), &si.StartupInfo, &pi);
    if (haveList) DeleteProcThreadAttributeList(si.lpAttributeList);
    CloseHandle(wr);
    if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
    if (!started) {
        if (job) CloseHandle(job);
        CloseHandle(rd);
        return false;
    }
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    
    /* Drain stdout WHILE the child runs so pipe buffer pressure never deadlocks. */
    std::string out;
    char buf[4096];
    DWORD got = 0, avail = 0;
    const ULONGLONG deadline = GetTickCount64() + 8000;
    bool exited = false;
    for (;;) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1000);
            break;
        }
        if (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD toRead = avail < sizeof buf ? avail : static_cast<DWORD>(sizeof buf);
            if (ReadFile(rd, buf, toRead, &got, nullptr) && got) out.append(buf, buf + got);
            continue;
        }
        const DWORD wait = WaitForSingleObject(pi.hProcess, 15);
        if (wait == WAIT_OBJECT_0) {
            exited = true;
            /* Final drain */
            while (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
                DWORD toRead = avail < sizeof buf ? avail : static_cast<DWORD>(sizeof buf);
                if (!ReadFile(rd, buf, toRead, &got, nullptr) || !got) break;
                out.append(buf, buf + got);
            }
            break;
        }
    }
    DWORD code = 1;
    if (exited) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (job) CloseHandle(job);
    CloseHandle(rd);
    
    if (!exited || code != 0) return false;
    if (out.find("decision accept") == std::string::npos) return false;
    answer = parseMindAnswer(out);
    return !answer.empty();
    }
    
    bool tryMindComplete(const GhostTextGenesisRequest& request, GhostTextGenesisResult& result) {
    const std::string prefix = identPrefixAtCaretLocal(request.prefix);
    if (prefix.size() < 2) return false;
    const std::wstring exe = findGenesisExe();
    const std::wstring mind = genesisMindRoot();
    if (exe.empty() || mind.empty()) return false;
    
    /* Write live prefix+suffix snapshot so unsaved identifiers are visible to `complete`. */
    std::wstring snap = mind + L"\\ghost_live_buffer.c";
    const std::string full = request.prefix + request.suffix;
    if (!full.empty()) writeTextFileW(snap, full);
    
    std::string answer;
    std::string reqSnap = "complete \"" + std::string(snap.begin(), snap.end()) + "\" " + prefix;
    if (!runMindComplete(exe, mind, reqSnap, answer) || answer.empty()) {
        std::string req;
        if (!request.currentFile.empty()) req = "complete \"" + request.currentFile + "\" " + prefix;
        else req = "complete " + prefix;
        if (!runMindComplete(exe, mind, req, answer) && !request.currentFile.empty()) {
            if (!runMindComplete(exe, mind, "complete " + prefix, answer)) return false;
        }
    }
    if (answer.empty()) return false;
    std::string insert = answer;
    if (insert.size() >= prefix.size() &&
        _strnicmp(insert.c_str(), prefix.c_str(), prefix.size()) == 0) {
        insert = insert.substr(prefix.size());
    }
    if (insert.empty()) return false;
    if (!request.suffix.empty() && request.suffix.compare(0, insert.size(), insert) == 0) return false;
    result.emitted = true;
    result.text = insert;
    result.mechanism = "MIND_COMPLETE";
    result.abstainReason.clear();
    if (result.language.empty()) result.language = "cpp";
    return true;
    }
    
    }  // namespace

GhostTextGenesisResult completeGhostTextGenesis(const GhostTextGenesisRequest& request) {
    const auto start = std::chrono::steady_clock::now();
    GhostTextGenesisResult result;
    auto finish = [&]() {
        result.elapsedUs = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - start).count());
        result.multiline = result.text.find('\n') != std::string::npos;
        return result;
    };

    if (request.prefix.empty() && request.suffix.empty()) {
        result.abstainReason = "EMPTY_BUFFER";
        return finish();
    }

    Lang lang = detectLanguage(request);
    if (lang == Lang::Unwired) {
        result.language = request.languageHint.empty() ? "unwired" : request.languageHint;
        lang = Lang::Script;
    } else if (lang == Lang::Unknown) {
        result.language = "generic";
        /* Generic buffers still get identifier/mind completion below. */
        lang = Lang::Script;
    }
    if (lang == Lang::Masm) {
        reconstructMasm(request, result);
        if (!result.emitted && tryMindComplete(request, result)) return finish();
        return finish();
    }
    if (lang == Lang::Script) {
        /* Generic / script identifier completion from the visible buffer + Genesis mind. */
        const std::string ident = identPrefixAtCaretLocal(request.prefix);
        if (!ident.empty()) {
            /* Collect unique identifiers in buffer that start with ident (case-insensitive preferred). */
            std::vector<std::string> hits;
            const std::string& buf = request.prefix;
            size_t i = 0;
            while (i < buf.size()) {
                unsigned char c = static_cast<unsigned char>(buf[i]);
                if (std::isalpha(c) || c == '_' || c == '$') {
                    size_t j = i;
                    while (j < buf.size()) {
                        unsigned char cc = static_cast<unsigned char>(buf[j]);
                        if (!(std::isalnum(cc) || cc == '_' || cc == '$')) break;
                        ++j;
                    }
                    std::string w = buf.substr(i, j - i);
                    if (w.size() > ident.size() && w.size() < 64 &&
                        _strnicmp(w.c_str(), ident.c_str(), ident.size()) == 0) {
                        bool seen = false;
                        for (const auto& h : hits) if (h == w) { seen = true; break; }
                        if (!seen) hits.push_back(w);
                    }
                    i = j;
                } else ++i;
            }
            if (hits.size() == 1) {
                result.emitted = true;
                result.text = hits[0].substr(ident.size());
                result.mechanism = "BUFFER_IDENT";
                result.language = result.language.empty() ? "script" : result.language;
                return finish();
            }
        }
        if (tryMindComplete(request, result)) {
            if (result.language.empty()) result.language = "script";
            return finish();
        }
        result.language = result.language.empty() ? "script" : result.language;
        result.abstainReason = result.abstainReason.empty() ? "INTENT_NOT_UNIQUE" : result.abstainReason;
        return finish();
    }

    result.language = "cpp";
    const std::string src = request.prefix + request.suffix;
    const std::string masked = maskNonCode(src, false);
    const size_t caret = request.prefix.size();
    ScopeInfo scope;
    const bool haveScope = fillCppScope(src, masked, caret, scope);

    std::vector<Candidate> cands;
    reconstructIdentifier(src, masked, haveScope ? &scope : nullptr, request.prefix,
                          request.suffix, cands);
    reconstructMemberAccess(masked, haveScope ? &scope : nullptr, request.prefix,
                            request.suffix, cands);
    reconstructPreprocessorLine(request.prefix, request.suffix, cands);

    if (haveScope) {
        const std::string stmt = trimCopy(scope.statement);
        if (scope.afterReturn) {
            const std::string after = trimCopy(stmt.substr(6));
            if (after.empty()) {
                reconstructReturn(src, scope, cands);
            } else if (!scope.identPrefix.empty() && after == scope.identPrefix) {
                // Partial return expression: identifier ranking already added.
            } else {
                result.abstainReason = "RETURN_EXPRESSION_PARTIAL";
            }
        } else if (scope.emptyBody) {
            reconstructEmptyBody(scope, request.suffix, cands);
        } else if (stmt.empty()) {
            std::vector<Candidate> setters;
            reconstructSetter(scope, setters);
            if (setters.size() == 1 && startsWith(toLower(scope.function.name), "set")) {
                addCandidate(cands, setters[0].text, setters[0].mechanism, setters[0].score);
            }
        }
    }

    if (cands.empty()) {
        if (tryMindComplete(request, result)) return finish();
        if (result.abstainReason.empty()) result.abstainReason = "INTENT_NOT_UNIQUE";
        return finish();
    }
    std::sort(cands.begin(), cands.end(), [](const Candidate& a, const Candidate& b) {
        return a.score > b.score;
    });
    if (cands.size() > 1 && cands[0].score - cands[1].score < 8) {
        if (tryMindComplete(request, result)) return finish();
        result.abstainReason = "RANKED_TIE";
        return finish();
    }
    std::string text = leadingInsertSpace(request.prefix, cands[0].text, cands[0].mechanism);
    if (suffixStartsWithCompletion(request.suffix, text)) {
        result.abstainReason = "ALREADY_PRESENT";
        return finish();
    }
    result.emitted = true;
    result.text = std::move(text);
    result.mechanism = cands[0].mechanism;
    result.abstainReason.clear();
    return finish();
}
