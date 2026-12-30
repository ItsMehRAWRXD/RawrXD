// ============================================================================
// Win32IDE_SyntaxHighlight.cpp — Incremental Syntax Coloring Engine
// ============================================================================
// Provides real-time syntax coloring for the RichEdit editor control.
// Uses debounced EN_CHANGE → tokenize → Text Object Model coloring.
//
// Supported languages: C/C++, Python, JavaScript, PowerShell, JSON, Assembly
// Design: All coloring is UI-thread, debounced via WM_TIMER to avoid latency.
//
// Method signatures match Win32IDE.h declarations:
//   initSyntaxColorizer(), applySyntaxColoring()
//   applySyntaxColoringForRange(startChar, endChar)
//   tokenizeLine(line, lineStartOffset, lang) → vector<SyntaxToken>
//   tokenizeDocument(text, lang) → vector<SyntaxToken>
//   getTokenColor(type), detectLanguageFromExtension(filePath)
//   onEditorContentChanged(), SyntaxColorTimerProc(...)
//   isKeyword(word, lang), isBuiltinType(word, lang)
// ============================================================================

#include "Win32IDE.h"
#include "Win32IDE_CommandIDs.h"
#include "IDELogger.h"
#include <richedit.h>
#include <richole.h>
#include <tom.h>
#include <wrl/client.h>
#include <algorithm>
#include <cctype>
#include <unordered_set>

// Syntax highlighting by language — Phase 33 implementation complete

namespace {

constexpr int kFullColorLimit = 20000;     // smaller documents are colored whole
constexpr int kMaxColorLimit = 2000000;    // larger documents stay plain
constexpr int kMaxLineLength = 10000;
constexpr int kMarginLines = 40;
constexpr UINT kScrollWatchMs = 200;

// State of the single editor surface.
struct ColorState {
    HWND editor = nullptr;
    bool colored = false;
    bool partial = false;
    bool pending = false;
    int coveredFirst = 0;
    int coveredLast = 0;
};
ColorState g_color;

// One byte per UTF-16 unit, so tokenizer offsets equal RichEdit positions.
// Non-ASCII units become a marker the tokenizer treats as an identifier byte.
std::string ReadEditorForTokens(HWND editor) {
    GETTEXTLENGTHEX lengthInfo{};
    lengthInfo.flags = GTL_DEFAULT | GTL_NUMCHARS;
    lengthInfo.codepage = 1200;
    const LRESULT length = SendMessageW(editor, EM_GETTEXTLENGTHEX, reinterpret_cast<WPARAM>(&lengthInfo), 0);
    if (length <= 0) return {};
    std::wstring wide(static_cast<size_t>(length) + 1, L'\0');
    GETTEXTEX request{};
    request.cb = static_cast<DWORD>(wide.size() * sizeof(wchar_t));
    request.flags = GT_DEFAULT;
    request.codepage = 1200;
    const LRESULT got = SendMessageW(editor, EM_GETTEXTEX, reinterpret_cast<WPARAM>(&request),
                                     reinterpret_cast<LPARAM>(wide.data()));
    std::string text(static_cast<size_t>(got > 0 ? got : 0), ' ');
    for (size_t i = 0; i < text.size(); ++i) {
        const wchar_t c = wide[i];
        if (c == L'\r' || c == L'\v') text[i] = '\n';
        else if (c < 0x80) text[i] = static_cast<char>(c);
        else text[i] = IsCharAlphaNumericW(c) || IS_HIGH_SURROGATE(c) || IS_LOW_SURROGATE(c) ? '\x7F' : ' ';
    }
    return text;
}

int EditorLength(HWND editor) {
    GETTEXTLENGTHEX lengthInfo{};
    lengthInfo.flags = GTL_DEFAULT | GTL_NUMCHARS;
    lengthInfo.codepage = 1200;
    return static_cast<int>(SendMessageW(editor, EM_GETTEXTLENGTHEX, reinterpret_cast<WPARAM>(&lengthInfo), 0));
}

// Colors ranges through the Text Object Model. The selection, scroll
// position, undo history and modified flag are left untouched.
class EditorPainter {
public:
    explicit EditorPainter(HWND editor) : m_editor(editor) {
        Microsoft::WRL::ComPtr<IUnknown> ole;
        SendMessageW(editor, EM_GETOLEINTERFACE, 0, reinterpret_cast<LPARAM>(ole.GetAddressOf()));
        if (!ole || FAILED(ole.As(&m_doc))) { m_doc.Reset(); return; }
        if (FAILED(m_doc->Range(0, 0, &m_range)) || FAILED(m_range->GetFont(&m_font))) { m_doc.Reset(); return; }
        m_modified = SendMessageW(editor, EM_GETMODIFY, 0, 0);
        m_mask = SendMessageW(editor, EM_SETEVENTMASK, 0, 0);
        long count = 0;
        m_doc->Undo(tomSuspend, &count);
        m_doc->Freeze(&count);
    }
    ~EditorPainter() {
        if (!m_doc) return;
        long count = 0;
        m_doc->Unfreeze(&count);
        m_doc->Undo(tomResume, &count);
        SendMessageW(m_editor, EM_SETMODIFY, m_modified ? TRUE : FALSE, 0);
        SendMessageW(m_editor, EM_SETEVENTMASK, 0, m_mask);
    }
    EditorPainter(const EditorPainter&) = delete;
    EditorPainter& operator=(const EditorPainter&) = delete;

    bool ok() const { return m_doc != nullptr; }
    void paint(int start, int end, COLORREF color) {
        if (end <= start) return;
        m_range->SetRange(start, end);
        m_font->SetForeColor(static_cast<long>(color));
    }

private:
    HWND m_editor;
    Microsoft::WRL::ComPtr<ITextDocument> m_doc;
    Microsoft::WRL::ComPtr<ITextRange> m_range;
    Microsoft::WRL::ComPtr<ITextFont> m_font;
    LRESULT m_modified = 0;
    LRESULT m_mask = 0;
};

bool IsIdentStart(char c) {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_' || c == '\x7F';
}
bool IsIdentChar(char c) {
    return IsIdentStart(c) || std::isdigit(static_cast<unsigned char>(c));
}

} // namespace

// Recolors all editor text for a theme change. RichEdit treats this as an
// edit, so it runs without change notifications or an undo entry.
void rawrxdSetEditorTextColor(HWND editor, COLORREF color) {
    CHARFORMAT2W cf{};
    cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_COLOR;
    cf.crTextColor = color;
    EditorPainter guard(editor);
    if (guard.ok()) {
        SendMessageW(editor, EM_SETCHARFORMAT, SCF_ALL, reinterpret_cast<LPARAM>(&cf));
    } else {
        const LRESULT modified = SendMessageW(editor, EM_GETMODIFY, 0, 0);
        const LRESULT mask = SendMessageW(editor, EM_SETEVENTMASK, 0, 0);
        SendMessageW(editor, EM_SETCHARFORMAT, SCF_ALL, reinterpret_cast<LPARAM>(&cf));
        SendMessageW(editor, EM_SETMODIFY, modified ? TRUE : FALSE, 0);
        SendMessageW(editor, EM_SETEVENTMASK, 0, mask);
    }
    g_color.colored = false;
}

// ============================================================================
// KEYWORD TABLES — per language
// ============================================================================

static const std::unordered_set<std::string> g_cppKeywords = {
    "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor",
    "break", "case", "catch", "class", "compl", "concept", "const", "consteval",
    "constexpr", "constinit", "const_cast", "continue", "co_await", "co_return",
    "co_yield", "decltype", "default", "delete", "do", "dynamic_cast", "else",
    "enum", "explicit", "export", "extern", "false", "for", "friend", "goto",
    "if", "inline", "mutable", "namespace", "new", "noexcept", "not", "not_eq",
    "nullptr", "operator", "or", "or_eq", "private", "protected", "public",
    "register", "reinterpret_cast", "requires", "return", "sizeof", "static",
    "static_assert", "static_cast", "struct", "switch", "template", "this",
    "thread_local", "throw", "true", "try", "typedef", "typeid", "typename",
    "union", "using", "virtual", "volatile", "while", "xor", "xor_eq"
};

static const std::unordered_set<std::string> g_cppTypes = {
    "int", "long", "short", "char", "float", "double", "bool", "unsigned",
    "signed", "void", "size_t", "ptrdiff_t", "int8_t", "int16_t", "int32_t",
    "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "intptr_t",
    "uintptr_t", "wchar_t", "char8_t", "char16_t", "char32_t",
    "string", "vector", "map", "unordered_map", "set", "unordered_set",
    "pair", "tuple", "array", "unique_ptr", "shared_ptr", "weak_ptr",
    "optional", "variant", "any", "span",
    // Win32 types
    "HWND", "HINSTANCE", "HDC", "HFONT", "HBRUSH", "HPEN", "HBITMAP",
    "LRESULT", "WPARAM", "LPARAM", "DWORD", "WORD", "BYTE", "BOOL",
    "RECT", "POINT", "SIZE", "COLORREF", "UINT", "LONG", "HRESULT",
    "WNDPROC", "CALLBACK", "WINAPI", "APIENTRY",
    "HANDLE", "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR", "TCHAR",
    "HMODULE", "HGLOBAL", "LPVOID", "LPCVOID", "FARPROC", "ATOM"
};

static const std::unordered_set<std::string> g_cppPreprocessor = {
    "#include", "#define", "#ifdef", "#ifndef", "#endif", "#pragma",
    "#if", "#else", "#elif", "#undef", "#error", "#warning", "#line"
};

static const std::unordered_set<std::string> g_pythonKeywords = {
    "False", "None", "True", "and", "as", "assert", "async", "await",
    "break", "class", "continue", "def", "del", "elif", "else", "except",
    "finally", "for", "from", "global", "if", "import", "in", "is",
    "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
    "while", "with", "yield"
};

static const std::unordered_set<std::string> g_pythonTypes = {
    "int", "float", "str", "bool", "list", "dict", "tuple", "set",
    "frozenset", "bytes", "bytearray", "memoryview", "complex", "range",
    "type", "object", "print", "len", "input", "open", "super", "self",
    "enumerate", "zip", "map", "filter", "sorted", "reversed", "isinstance",
    "issubclass", "hasattr", "getattr", "setattr", "delattr", "property",
    "staticmethod", "classmethod", "Exception", "ValueError", "TypeError",
    "KeyError", "IndexError", "AttributeError", "RuntimeError",
    "StopIteration", "IOError", "OSError", "FileNotFoundError"
};

static const std::unordered_set<std::string> g_jsKeywords = {
    "break", "case", "catch", "class", "const", "continue", "debugger",
    "default", "delete", "do", "else", "export", "extends", "false",
    "finally", "for", "function", "if", "import", "in", "instanceof",
    "let", "new", "null", "return", "super", "switch", "this", "throw",
    "true", "try", "typeof", "undefined", "var", "void", "while", "with",
    "yield", "async", "await", "of", "from", "as", "static", "get", "set"
};

static const std::unordered_set<std::string> g_jsTypes = {
    "Array", "Boolean", "Date", "Error", "Function", "JSON", "Map",
    "Math", "Number", "Object", "Promise", "Proxy", "Reflect", "RegExp",
    "Set", "String", "Symbol", "WeakMap", "WeakSet", "console", "document",
    "window", "navigator", "fetch", "setTimeout", "setInterval",
    "clearTimeout", "clearInterval", "parseInt", "parseFloat", "isNaN",
    "isFinite", "Buffer", "process", "require", "module", "exports",
    "globalThis", "Infinity", "NaN"
};

static const std::unordered_set<std::string> g_psKeywords = {
    "begin", "break", "catch", "class", "continue", "data", "define",
    "do", "dynamicparam", "else", "elseif", "end", "enum", "exit",
    "filter", "finally", "for", "foreach", "from", "function", "hidden",
    "if", "in", "inlinescript", "parallel", "param", "process", "return",
    "sequence", "switch", "throw", "trap", "try", "until", "using",
    "var", "while", "workflow"
};

static const std::unordered_set<std::string> g_psTypes = {
    "Write-Host", "Write-Output", "Write-Error", "Write-Warning",
    "Write-Verbose", "Write-Debug", "Get-Content", "Set-Content",
    "Get-Item", "Set-Item", "Remove-Item", "New-Item", "Get-ChildItem",
    "Get-Process", "Stop-Process", "Start-Process", "Get-Service",
    "Get-Command", "Get-Help", "Get-Member", "Select-Object",
    "Where-Object", "ForEach-Object", "Sort-Object", "Group-Object",
    "Measure-Object", "Compare-Object", "Test-Path", "Invoke-Command",
    "Invoke-Expression", "Import-Module", "Export-ModuleMember",
    "New-Object", "Add-Type", "Get-Variable", "Set-Variable"
};

static const std::unordered_set<std::string> g_asmKeywords = {
    "mov", "add", "sub", "mul", "div", "imul", "idiv", "inc", "dec",
    "and", "or", "xor", "not", "shl", "shr", "sal", "sar", "rol", "ror",
    "cmp", "test", "jmp", "je", "jne", "jz", "jnz", "jg", "jge", "jl",
    "jle", "ja", "jae", "jb", "jbe", "call", "ret", "push", "pop",
    "lea", "nop", "int", "syscall", "sysenter", "rep", "repne",
    "movzx", "movsx", "cdq", "cbw", "cwd", "cwde", "cdqe",
    "cmove", "cmovne", "cmovz", "cmovnz", "cmovg", "cmovge", "cmovl", "cmovle",
    "sete", "setne", "setg", "setge", "setl", "setle",
    "xchg", "bswap", "popcnt", "lzcnt", "tzcnt",
    "movaps", "movups", "movdqa", "movdqu", "addps", "subps", "mulps", "divps",
    "addpd", "subpd", "mulpd", "divpd", "vaddps", "vsubps", "vmulps", "vdivps",
    "section", "segment", "global", "extern", "db", "dw", "dd", "dq",
    "resb", "resw", "resd", "resq", "equ", "times", "incbin",
    "proc", "endp", "macro", "endm", ".code", ".data", ".model", ".stack",
    "invoke", "proto"
};

static const std::unordered_set<std::string> g_asmRegisters = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp",
    "ax", "bx", "cx", "dx", "si", "di", "sp", "bp",
    "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh",
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
    "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
    "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
    "cs", "ds", "es", "fs", "gs", "ss"
};

// ============================================================================
// KEYWORD / TYPE LOOKUPS
// ============================================================================
bool Win32IDE::isKeyword(const std::string& word, SyntaxLanguage lang) const {
    switch (lang) {
        case SyntaxLanguage::Cpp:
            return g_cppKeywords.count(word) > 0;
        case SyntaxLanguage::Python:
            return g_pythonKeywords.count(word) > 0;
        case SyntaxLanguage::JavaScript:
            return g_jsKeywords.count(word) > 0;
        case SyntaxLanguage::PowerShell: {
            std::string lower = word;
            for (auto& c : lower) c = (char)std::tolower((unsigned char)c);
            return g_psKeywords.count(lower) > 0;
        }
        case SyntaxLanguage::Assembly: {
            std::string lower = word;
            for (auto& c : lower) c = (char)std::tolower((unsigned char)c);
            return g_asmKeywords.count(lower) > 0;
        }
        default:
            return false;
    }
}

bool Win32IDE::isBuiltinType(const std::string& word, SyntaxLanguage lang) const {
    switch (lang) {
        case SyntaxLanguage::Cpp:
            return g_cppTypes.count(word) > 0;
        case SyntaxLanguage::Python:
            return g_pythonTypes.count(word) > 0;
        case SyntaxLanguage::JavaScript:
            return g_jsTypes.count(word) > 0;
        case SyntaxLanguage::PowerShell:
            return g_psTypes.count(word) > 0;
        case SyntaxLanguage::Assembly: {
            std::string lower = word;
            for (auto& c : lower) c = (char)std::tolower((unsigned char)c);
            return g_asmRegisters.count(lower) > 0;
        }
        default:
            return false;
    }
}

// ============================================================================
// LANGUAGE DETECTION from file extension
// ============================================================================
Win32IDE::SyntaxLanguage Win32IDE::detectLanguageFromExtension(const std::string& filePath) const {
    if (filePath.empty()) return SyntaxLanguage::None;
    size_t dot = filePath.rfind('.');
    if (dot == std::string::npos) return SyntaxLanguage::None;
    std::string ext = filePath.substr(dot);
    for (auto& c : ext) c = (char)std::tolower((unsigned char)c);

    if (ext == ".cpp" || ext == ".c" || ext == ".h" || ext == ".hpp" ||
        ext == ".cxx" || ext == ".cc" || ext == ".hxx" || ext == ".hh" ||
        ext == ".inl" || ext == ".ipp")
        return SyntaxLanguage::Cpp;
    if (ext == ".py" || ext == ".pyw" || ext == ".pyi")
        return SyntaxLanguage::Python;
    if (ext == ".js" || ext == ".jsx" || ext == ".ts" || ext == ".tsx" ||
        ext == ".mjs" || ext == ".cjs")
        return SyntaxLanguage::JavaScript;
    if (ext == ".ps1" || ext == ".psm1" || ext == ".psd1")
        return SyntaxLanguage::PowerShell;
    if (ext == ".json" || ext == ".jsonc" || ext == ".jsonl")
        return SyntaxLanguage::JSON;
    if (ext == ".md" || ext == ".markdown")
        return SyntaxLanguage::Markdown;
    if (ext == ".asm" || ext == ".s" || ext == ".nasm" || ext == ".masm" || ext == ".inc")
        return SyntaxLanguage::Assembly;
    return SyntaxLanguage::None;
}

// ============================================================================
// TOKEN COLOR MAP — reads from the active theme's per-token syntax palette.
// Each IDETheme carries keywordColor, commentColor, stringColor etc.
// If the theme field is 0 (uninitialised) we fall back to VS Code Dark+ defaults.
// ============================================================================
COLORREF Win32IDE::getTokenColor(TokenType type) const {
    // Theme-global palette with hardcoded Dark+ fallback for zero/uninitialized fields
    switch (type) {
        case TokenType::Bracket:
            return getTokenColor(TokenType::Operator);
        case TokenType::Keyword:
            return m_currentTheme.keywordColor     ? m_currentTheme.keywordColor     : RGB(86, 156, 214);
        case TokenType::BuiltinType:
            return m_currentTheme.typeColor         ? m_currentTheme.typeColor         : RGB(78, 201, 176);
        case TokenType::String:
            return m_currentTheme.stringColor       ? m_currentTheme.stringColor       : RGB(206, 145, 120);
        case TokenType::Comment:
            return m_currentTheme.commentColor      ? m_currentTheme.commentColor      : RGB(106, 153, 85);
        case TokenType::Number:
            return m_currentTheme.numberColor       ? m_currentTheme.numberColor       : RGB(181, 206, 168);
        case TokenType::Preprocessor:
            return m_currentTheme.preprocessorColor ? m_currentTheme.preprocessorColor : RGB(155, 89, 182);
        case TokenType::Operator:
            return m_currentTheme.operatorColor     ? m_currentTheme.operatorColor     : RGB(212, 212, 212);
        case TokenType::Function:
            return m_currentTheme.functionColor     ? m_currentTheme.functionColor     : RGB(220, 220, 170);
        case TokenType::Default:
        default:
            // Black is a valid text color on a light background.
            return m_currentTheme.textColor != m_currentTheme.backgroundColor
                ? m_currentTheme.textColor : RGB(212, 212, 212);
    }
}

// ============================================================================
// LINE TOKENIZER
//
// Signature: tokenizeLine(line, lineStartOffset, lang) → vector<SyntaxToken>
// SyntaxToken::start is absolute offset in the editor (lineStartOffset + local).
// Uses member m_inBlockComment for cross-line /* */ tracking.
// ============================================================================
std::vector<Win32IDE::SyntaxToken> Win32IDE::tokenizeLine(
    const std::string& line, int lineStartOffset, SyntaxLanguage lang)
{
    std::vector<SyntaxToken> tokens;
    int len = (int)line.size();
    int i = 0;

    // If inside a block comment from a previous line, scan for closing */
    if (m_inBlockComment) {
        size_t closePos = line.find("*/");
        if (closePos != std::string::npos) {
            int commentEnd = (int)(closePos + 2);
            tokens.push_back({lineStartOffset, commentEnd, TokenType::Comment});
            m_inBlockComment = false;
            i = commentEnd;
        } else {
            tokens.push_back({lineStartOffset, len, TokenType::Comment});
            return tokens;
        }
    }

    while (i < len) {
        char ch = line[i];

        // ---- Whitespace: skip ----
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            i++;
            continue;
        }

        // ---- Single-line comments ----
        if ((lang == SyntaxLanguage::Cpp || lang == SyntaxLanguage::JavaScript) &&
            ch == '/' && i + 1 < len && line[i + 1] == '/') {
            tokens.push_back({lineStartOffset + i, len - i, TokenType::Comment});
            return tokens;
        }
        if (lang == SyntaxLanguage::Python && ch == '#') {
            tokens.push_back({lineStartOffset + i, len - i, TokenType::Comment});
            return tokens;
        }
        if (lang == SyntaxLanguage::PowerShell && ch == '#') {
            tokens.push_back({lineStartOffset + i, len - i, TokenType::Comment});
            return tokens;
        }
        if (lang == SyntaxLanguage::Assembly && ch == ';') {
            tokens.push_back({lineStartOffset + i, len - i, TokenType::Comment});
            return tokens;
        }
        if (lang == SyntaxLanguage::JSON && ch == '/' && i + 1 < len && line[i + 1] == '/') {
            tokens.push_back({lineStartOffset + i, len - i, TokenType::Comment});
            return tokens;
        }

        // ---- Block comments (C/C++/JS): /* ... */ ----
        if ((lang == SyntaxLanguage::Cpp || lang == SyntaxLanguage::JavaScript) &&
            ch == '/' && i + 1 < len && line[i + 1] == '*') {
            int start = i;
            i += 2;
            size_t closePos = line.find("*/", i);
            if (closePos != std::string::npos) {
                i = (int)(closePos + 2);
                tokens.push_back({lineStartOffset + start, i - start, TokenType::Comment});
            } else {
                tokens.push_back({lineStartOffset + start, len - start, TokenType::Comment});
                m_inBlockComment = true;
                return tokens;
            }
            continue;
        }

        // ---- Preprocessor (C/C++) ----
        if (lang == SyntaxLanguage::Cpp && ch == '#') {
            int start = i;
            i++;
            while (i < len && (std::isalpha((unsigned char)line[i]) || line[i] == '_')) i++;
            // Color the entire rest of the preprocessor line
            tokens.push_back({lineStartOffset + start, len - start, TokenType::Preprocessor});
            return tokens;
        }

        // ---- Strings ----
        if (ch == '"' || ch == '\'') {
            // Python triple-quote
            if (lang == SyntaxLanguage::Python && i + 2 < len &&
                line[i + 1] == ch && line[i + 2] == ch) {
                int start = i;
                char tripleChar = ch;
                i += 3;
                while (i + 2 < len) {
                    if (line[i] == tripleChar && line[i + 1] == tripleChar &&
                        line[i + 2] == tripleChar) {
                        i += 3;
                        break;
                    }
                    i++;
                }
                if (i > len) i = len;
                tokens.push_back({lineStartOffset + start, i - start, TokenType::String});
                continue;
            }

            char quote = ch;
            int start = i;
            i++;
            while (i < len && line[i] != quote) {
                if (line[i] == '\\' && i + 1 < len) i++;
                i++;
            }
            if (i < len) i++;
            tokens.push_back({lineStartOffset + start, i - start, TokenType::String});
            continue;
        }

        // ---- Backtick strings (JS template literals) ----
        if (lang == SyntaxLanguage::JavaScript && ch == '`') {
            int start = i;
            i++;
            while (i < len && line[i] != '`') {
                if (line[i] == '\\' && i + 1 < len) i++;
                i++;
            }
            if (i < len) i++;
            tokens.push_back({lineStartOffset + start, i - start, TokenType::String});
            continue;
        }

        // ---- Numbers ----
        if (std::isdigit((unsigned char)ch) ||
            (ch == '.' && i + 1 < len && std::isdigit((unsigned char)line[i + 1]))) {
            int start = i;
            if (ch == '0' && i + 1 < len && (line[i + 1] == 'x' || line[i + 1] == 'X')) {
                i += 2;
                while (i < len && std::isxdigit((unsigned char)line[i])) i++;
            } else if (ch == '0' && i + 1 < len && (line[i + 1] == 'b' || line[i + 1] == 'B')) {
                i += 2;
                while (i < len && (line[i] == '0' || line[i] == '1')) i++;
            } else {
                while (i < len && (std::isdigit((unsigned char)line[i]) || line[i] == '.')) i++;
                if (i < len && (line[i] == 'e' || line[i] == 'E')) {
                    i++;
                    if (i < len && (line[i] == '+' || line[i] == '-')) i++;
                    while (i < len && std::isdigit((unsigned char)line[i])) i++;
                }
            }
            // Consume suffixes: f, F, l, L, u, U, ll, LL
            while (i < len && (line[i] == 'f' || line[i] == 'F' ||
                               line[i] == 'l' || line[i] == 'L' ||
                               line[i] == 'u' || line[i] == 'U')) i++;
            tokens.push_back({lineStartOffset + start, i - start, TokenType::Number});
            continue;
        }

        // ---- JSON keys (strings before colon) — handled by string parser above ----

        // ---- Identifiers / Keywords ----
        if (IsIdentStart(ch) ||
            (lang == SyntaxLanguage::PowerShell && ch == '$')) {
            int start = i;
            i++;
            while (i < len && (IsIdentChar(line[i]) ||
                               (lang == SyntaxLanguage::PowerShell &&
                                (line[i] == '-' || line[i] == ':')))) {
                i++;
            }
            std::string word = line.substr(start, i - start);

            // Function call: identifier followed by (
            bool isFunc = false;
            int peek = i;
            while (peek < len && (line[peek] == ' ' || line[peek] == '\t')) peek++;
            if (peek < len && line[peek] == '(') isFunc = true;

            if (isKeyword(word, lang)) {
                tokens.push_back({lineStartOffset + start, (int)word.size(), TokenType::Keyword});
            } else if (isBuiltinType(word, lang)) {
                tokens.push_back({lineStartOffset + start, (int)word.size(), TokenType::BuiltinType});
            } else if (isFunc) {
                tokens.push_back({lineStartOffset + start, (int)word.size(), TokenType::Function});
            } else {
                tokens.push_back({lineStartOffset + start, (int)word.size(), TokenType::Default});
            }
            continue;
        }

        // ---- Brackets ----
        if (ch == '(' || ch == ')' || ch == '[' || ch == ']' || ch == '{' || ch == '}') {
            tokens.push_back({lineStartOffset + i, 1, TokenType::Bracket});
            i++;
            continue;
        }

        // ---- Operators ----
        if (ch == '+' || ch == '-' || ch == '*' || ch == '/' || ch == '%' ||
            ch == '=' || ch == '!' || ch == '<' || ch == '>' || ch == '&' ||
            ch == '|' || ch == '^' || ch == '~' || ch == '?' || ch == ':' ||
            ch == ',' || ch == '.') {
            int start = i;
            i++;
            if (i < len) {
                char next = line[i];
                if ((ch == '=' && next == '=') || (ch == '!' && next == '=') ||
                    (ch == '<' && next == '=') || (ch == '>' && next == '=') ||
                    (ch == '&' && next == '&') || (ch == '|' && next == '|') ||
                    (ch == '<' && next == '<') || (ch == '>' && next == '>') ||
                    (ch == '-' && next == '>') || (ch == ':' && next == ':') ||
                    (ch == '=' && next == '>') || (ch == '+' && next == '+') ||
                    (ch == '-' && next == '-') || (ch == '+' && next == '=') ||
                    (ch == '-' && next == '=') || (ch == '*' && next == '=') ||
                    (ch == '/' && next == '='))
                    i++;
            }
            tokens.push_back({lineStartOffset + start, i - start, TokenType::Operator});
            continue;
        }

        // ---- Semicolons (treated as operator for consistency) ----
        if (ch == ';' && lang != SyntaxLanguage::Assembly) {
            tokens.push_back({lineStartOffset + i, 1, TokenType::Operator});
            i++;
            continue;
        }

        // ---- Everything else: default ----
        tokens.push_back({lineStartOffset + i, 1, TokenType::Default});
        i++;
    }

    return tokens;
}

// ============================================================================
// DOCUMENT TOKENIZER — tokenizes full document text into flat token list
// ============================================================================
std::vector<Win32IDE::SyntaxToken> Win32IDE::tokenizeDocument(
    const std::string& text, SyntaxLanguage lang)
{
    std::vector<SyntaxToken> allTokens;
    if (lang == SyntaxLanguage::None || text.empty()) return allTokens;

    // Reset block comment state for full-document pass
    bool savedBlockComment = m_inBlockComment;
    m_inBlockComment = false;

    int len = (int)text.size();
    int offset = 0;

    while (offset < len) {
        int lineEnd = offset;
        while (lineEnd < len && text[lineEnd] != '\n') lineEnd++;

        std::string lineText = text.substr(offset, lineEnd - offset);
        auto lineTokens = tokenizeLine(lineText, offset, lang);

        for (auto& tok : lineTokens) {
            allTokens.push_back(tok);
        }

        offset = lineEnd + 1;
    }

    // Restore block comment state (shouldn't matter for full-doc but be safe)
    m_inBlockComment = savedBlockComment;

    return allTokens;
}

// ============================================================================
// INITIALIZATION
// ============================================================================
void Win32IDE::initSyntaxColorizer() {
    m_syntaxColoringEnabled = true;
    m_inBlockComment = false;
    m_syntaxLanguage = detectLanguageFromExtension(m_currentFile);
    LOG_INFO("Syntax colorizer initialized. Language: " +
             std::to_string((int)m_syntaxLanguage) +
             " for file: " + (m_currentFile.empty() ? "(none)" : m_currentFile));
    scheduleSyntaxColoring();
}

// Debounced entry point for loads, edits, tab switches and theme changes.
// The language is resolved when the timer fires, after m_currentFile is set.
void Win32IDE::scheduleSyntaxColoring() {
    if (!m_hwndMain || !m_hwndEditor) return;
    if (!m_syntaxColoringEnabled && !g_color.colored) return;
    m_syntaxDirty = true;
    g_color.pending = true;
    SetTimer(m_hwndMain, SYNTAX_COLOR_TIMER_ID, SYNTAX_COLOR_DELAY_MS, SyntaxColorTimerProc);
}

void Win32IDE::toggleSyntaxHighlighting() {
    m_syntaxColoringEnabled = !m_syntaxColoringEnabled;
    m_syntaxDirty = true;
    applySyntaxColoring();
    if (m_hMenu) {
        CheckMenuItem(m_hMenu, IDM_VIEW_SYNTAX, MF_BYCOMMAND | (m_syntaxColoringEnabled ? MF_CHECKED : MF_UNCHECKED));
    }
    LOG_INFO(m_syntaxColoringEnabled ? "Syntax highlighting enabled" : "Syntax highlighting disabled");
}

// ============================================================================
// GET VISIBLE EDITOR LINES — returns the range currently shown in the editor
// ============================================================================
Win32IDE::VisibleLineRange Win32IDE::getVisibleEditorLines() const {
    VisibleLineRange range = {0, 0, 0, 16};
    if (!m_hwndEditor) return range;

    const int first = (int)SendMessageW(m_hwndEditor, EM_GETFIRSTVISIBLELINE, 0, 0);
    const int lineCount = (int)SendMessageW(m_hwndEditor, EM_GETLINECOUNT, 0, 0);
    RECT client{};
    GetClientRect(m_hwndEditor, &client);
    POINTL bottom{client.left + 4, client.bottom};
    const LRESULT bottomChar = SendMessageW(m_hwndEditor, EM_CHARFROMPOS, 0, (LPARAM)&bottom);
    int last = (int)SendMessageW(m_hwndEditor, EM_EXLINEFROMCHAR, 0, bottomChar);
    if (last <= first) last = first + (std::max)(40, (int)(client.bottom / 12));

    range.firstLine = first;
    range.lastLine = (std::min)(last, (std::max)(0, lineCount - 1));
    range.lineCount = range.lastLine - range.firstLine + 1;
    return range;
}

Win32IDE::SyntaxLanguage Win32IDE::getCurrentSyntaxLanguage() const {
    return m_syntaxLanguage;
}

void Win32IDE::applySyntaxColoringForVisibleRange() {
    m_syntaxDirty = true;
    applySyntaxColoring();
}

// ============================================================================
// DEBOUNCED CONTENT CHANGE HANDLER
// ============================================================================
void Win32IDE::onEditorContentChanged() {
    // Mark current tab as modified
    if (m_activeTabIndex >= 0 && m_activeTabIndex < (int)m_editorTabs.size()) {
        m_editorTabs[m_activeTabIndex].modified = true;
        // Update tab display
        if (m_hwndTabBar) {
            InvalidateRect(m_hwndTabBar, nullptr, TRUE);
        }
    }

    // Trigger ghost text debounce on every content change
    if (m_ghostTextEnabled) {
        triggerGhostTextCompletion();
    }

    scheduleSyntaxColoring();
}

// ============================================================================
// TIMER CALLBACK — runs a pending pass, and for large documents watches for
// scrolling outside the colored window.
// ============================================================================
void CALLBACK Win32IDE::SyntaxColorTimerProc(HWND hwnd, UINT /*uMsg*/,
                                              UINT_PTR idEvent, DWORD /*dwTime*/)
{
    Win32IDE* ide = reinterpret_cast<Win32IDE*>(GetWindowLongPtrA(hwnd, GWLP_USERDATA));
    if (!ide || !ide->m_hwndEditor || !IsWindow(ide->m_hwndEditor)) {
        KillTimer(hwnd, idEvent);
        return;
    }
    if (!g_color.pending && g_color.partial) {
        const VisibleLineRange view = ide->getVisibleEditorLines();
        if (view.firstLine >= g_color.coveredFirst && view.lastLine <= g_color.coveredLast) return;
        ide->m_syntaxDirty = true;
    }
    KillTimer(hwnd, idEvent);
    g_color.pending = false;
    ide->applySyntaxColoring();
    if (g_color.partial && !g_color.pending) {
        SetTimer(hwnd, idEvent, kScrollWatchMs, SyntaxColorTimerProc);
    }
}

// ============================================================================
// APPLY SYNTAX COLORING
// Small documents are colored whole. Larger ones color the visible lines plus
// a margin, after scanning the preceding text for open block comments.
// ============================================================================
void Win32IDE::applySyntaxColoring() {
    if (!m_hwndEditor || !IsWindow(m_hwndEditor)) return;
    if (!m_syntaxDirty) return;
    m_syntaxDirty = false;

    if (g_color.editor != m_hwndEditor) {
        g_color.editor = m_hwndEditor;
        g_color.colored = false;
    }
    g_color.partial = false;
    m_syntaxLanguage = detectLanguageFromExtension(m_currentFile);
    const COLORREF plain = getTokenColor(TokenType::Default);
    const int length = EditorLength(m_hwndEditor);

    const bool supported = m_syntaxLanguage != SyntaxLanguage::None &&
                           m_syntaxLanguage != SyntaxLanguage::Markdown &&
                           m_syntaxLanguage != SyntaxLanguage::Unknown;
    if (!m_syntaxColoringEnabled || !supported || length <= 0 || length > kMaxColorLimit) {
        if (g_color.colored) {
            EditorPainter painter(m_hwndEditor);
            if (painter.ok()) painter.paint(0, length + 1, plain);
            g_color.colored = false;
        }
        return;
    }

    const std::string text = ReadEditorForTokens(m_hwndEditor);
    const int size = static_cast<int>(text.size());
    int from = 0;
    int to = size;
    if (size > kFullColorLimit) {
        const VisibleLineRange view = getVisibleEditorLines();
        const int lineCount = (int)SendMessageW(m_hwndEditor, EM_GETLINECOUNT, 0, 0);
        g_color.partial = true;
        g_color.coveredFirst = (std::max)(0, view.firstLine - kMarginLines);
        g_color.coveredLast = (std::min)(lineCount - 1, view.lastLine + kMarginLines);
        from = (std::max)(0, (int)SendMessageW(m_hwndEditor, EM_LINEINDEX, g_color.coveredFirst, 0));
        if (g_color.coveredLast + 1 < lineCount) {
            const int end = (int)SendMessageW(m_hwndEditor, EM_LINEINDEX, g_color.coveredLast + 1, 0);
            if (end > from) to = end;
        }
        from = (std::min)(from, size);
        to = (std::min)(to, size);
        // Bound the work when the covered lines are very long.
        if (to - from > 4 * kFullColorLimit) {
            const int firstChar = (int)SendMessageW(m_hwndEditor, EM_LINEINDEX, view.firstLine, 0);
            from = (std::min)((std::max)(0, firstChar), size);
            to = (std::min)(size, from + 4 * kFullColorLimit);
            g_color.coveredFirst = view.firstLine;
            g_color.coveredLast = (std::max)(view.lastLine,
                (int)SendMessageW(m_hwndEditor, EM_EXLINEFROMCHAR, 0, to) - 1);
        }
    }

    EditorPainter painter(m_hwndEditor);
    if (!painter.ok()) {
        g_color.partial = false;
        LOG_WARNING("Syntax coloring unavailable: editor has no text object model");
        return;
    }
    painter.paint(from, to == size ? size + 1 : to, plain);
    g_color.colored = true;

    m_inBlockComment = false;
    std::string line;
    size_t nextOpen = text.find("/*");
    for (int offset = 0; offset < to;) {
        if (nextOpen < static_cast<size_t>(offset)) nextOpen = text.find("/*", static_cast<size_t>(offset));
        size_t nl = text.find('\n', static_cast<size_t>(offset));
        const int end = nl == std::string::npos ? size : static_cast<int>(nl);
        const int len = end - offset;
        const bool visible = end > from;
        // Before the visible window only block comment state matters.
        if (len > 0 && len <= kMaxLineLength &&
            (visible || m_inBlockComment || nextOpen < static_cast<size_t>(end))) {
            line.assign(text, static_cast<size_t>(offset), static_cast<size_t>(len));
            const auto tokens = tokenizeLine(line, offset, m_syntaxLanguage);
            if (visible) {
                for (const auto& tok : tokens) {
                    if (tok.type == TokenType::Default) continue;
                    const COLORREF color = getTokenColor(tok.type);
                    if (color != plain) painter.paint(tok.start, tok.start + tok.length, color);
                }
            }
        }
        offset = end + 1;
    }
    m_inBlockComment = false;
}

void Win32IDE::applySyntaxColoringForRange(int /*startChar*/, int /*endChar*/) {
    m_syntaxDirty = true;
    applySyntaxColoring();
}
