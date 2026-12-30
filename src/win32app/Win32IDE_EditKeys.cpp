#include "Win32IDE_EditKeys.h"
#include "Win32IDE_CommandIDs.h"
#include <commctrl.h>
#include <richedit.h>
#include <algorithm>
#include <cctype>
#include <cwchar>
#include <initializer_list>
#include <utility>
#include <vector>

namespace rawrxd::editkeys {
namespace {

constexpr UINT_PTR kSubclassId = 0x4544;
constexpr int kTabWidth = 4;

const std::string* g_file = nullptr;
WPARAM g_dropChar = 0;  // WM_CHAR that follows a key already handled on key down

bool isBreak(wchar_t c) { return c == L'\r' || c == L'\n' || c == L'\v'; }
bool isBlank(wchar_t c) { return c == L' ' || c == L'\t'; }
bool down(int vk) { return (GetKeyState(vk) & 0x8000) != 0; }
bool editable(HWND editor) {
    return editor && IsWindow(editor) && !(GetWindowLongW(editor, GWL_STYLE) & ES_READONLY);
}

std::string fileName() {
    if (!g_file) return {};
    const size_t slash = g_file->find_last_of("/\\");
    std::string name = slash == std::string::npos ? *g_file : g_file->substr(slash + 1);
    for (auto& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return name;
}

std::string extension() {
    const std::string name = fileName();
    const size_t dot = name.rfind('.');
    return dot == std::string::npos ? std::string() : name.substr(dot + 1);
}

bool oneOf(const std::string& value, std::initializer_list<const char*> options) {
    for (const char* option : options) if (value == option) return true;
    return false;
}

struct Syntax {
    std::wstring open;
    std::wstring close;   // empty for line comments
    bool colonBlocks = false;
    bool braceBlocks = true;
    bool hardTabs = false;
};

Syntax syntax() {
    Syntax s{L"//", L""};
    const std::string ext = extension();
    const std::string name = fileName();
    if (oneOf(ext, {"py", "pyw", "pyi"})) { s.open = L"#"; s.colonBlocks = true; }
    else if (oneOf(ext, {"yaml", "yml"})) { s.open = L"#"; s.colonBlocks = true; }
    else if (oneOf(ext, {"ps1", "psm1", "psd1", "sh", "bash", "zsh", "rb", "pl", "r", "toml", "cmake", "conf", "mk", "nim", "jl", "ex", "exs"}) ||
             oneOf(name, {"makefile", "gnumakefile", "cmakelists.txt", "dockerfile", ".gitignore", ".env"})) s.open = L"#";
    else if (oneOf(ext, {"asm", "nasm", "masm", "inc", "ini", "lisp", "clj"})) { s.open = L";"; s.braceBlocks = false; }
    else if (oneOf(ext, {"sql", "lua", "hs", "vhd", "vhdl", "ada"})) { s.open = L"--"; s.braceBlocks = false; }
    else if (oneOf(ext, {"bat", "cmd"})) { s.open = L"REM"; s.braceBlocks = false; }
    else if (oneOf(ext, {"vb", "vbs", "bas"})) { s.open = L"'"; s.braceBlocks = false; }
    else if (oneOf(ext, {"tex", "erl"})) { s.open = L"%"; s.braceBlocks = false; }
    else if (oneOf(ext, {"html", "htm", "xml", "xaml", "svg", "md", "markdown", "vcxproj", "csproj", "props", "targets"})) {
        s.open = L"<!--"; s.close = L"-->"; s.braceBlocks = false;
    }
    else if (ext == "css") { s.open = L"/*"; s.close = L"*/"; }
    if (ext == "go" || ext == "mk" || oneOf(name, {"makefile", "gnumakefile"})) s.hardTabs = true;
    return s;
}

// Snapshot of the editor text. Offsets equal RichEdit character positions.
struct Doc {
    HWND editor;
    std::wstring text;
    int selStart = 0;
    int selEnd = 0;

    explicit Doc(HWND hwnd) : editor(hwnd) {
        GETTEXTLENGTHEX lengthInfo{};
        lengthInfo.flags = GTL_DEFAULT | GTL_NUMCHARS;
        lengthInfo.codepage = 1200;
        const LRESULT length = SendMessageW(editor, EM_GETTEXTLENGTHEX, reinterpret_cast<WPARAM>(&lengthInfo), 0);
        if (length > 0) {
            text.assign(static_cast<size_t>(length) + 1, L'\0');
            GETTEXTEX request{};
            request.cb = static_cast<DWORD>(text.size() * sizeof(wchar_t));
            request.flags = GT_DEFAULT;
            request.codepage = 1200;
            const LRESULT got = SendMessageW(editor, EM_GETTEXTEX, reinterpret_cast<WPARAM>(&request),
                                             reinterpret_cast<LPARAM>(text.data()));
            text.resize(got > 0 ? static_cast<size_t>(got) : 0);
        }
        CHARRANGE range{};
        SendMessageW(editor, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&range));
        selStart = (std::min)(static_cast<int>(range.cpMin), size());
        selEnd = (std::min)(static_cast<int>(range.cpMax), size());
    }

    int size() const { return static_cast<int>(text.size()); }
    int lineStart(int pos) const {
        while (pos > 0 && !isBreak(text[pos - 1])) --pos;
        return pos;
    }
    int lineEnd(int pos) const {
        while (pos < size() && !isBreak(text[pos])) ++pos;
        return pos;
    }
    std::wstring slice(int a, int b) const { return text.substr(a, b - a); }

    // Whole lines touched by the selection. A selection that ends at the
    // start of a line does not include that line.
    void block(int& a, int& b) const {
        a = lineStart(selStart);
        int last = selEnd;
        if (last > selStart && isBreak(text[last - 1])) --last;
        b = lineEnd(last);
    }
    bool multiline() const {
        for (int i = selStart; i < selEnd; ++i) if (isBreak(text[i])) return true;
        return false;
    }
};

void select(HWND editor, int a, int b) {
    CHARRANGE range{a, b};
    SendMessageW(editor, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&range));
}

// Replaces [a, b) as one undo step.
void replace(HWND editor, int a, int b, const std::wstring& with, int selA, int selB) {
    SendMessageW(editor, EM_STOPGROUPTYPING, 0, 0);
    select(editor, a, b);
    SendMessageW(editor, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(with.c_str()));
    SendMessageW(editor, EM_STOPGROUPTYPING, 0, 0);
    select(editor, selA, selB);
    SendMessageW(editor, EM_SCROLLCARET, 0, 0);
}

int indentLength(const std::wstring& line) {
    int n = 0;
    while (n < static_cast<int>(line.size()) && isBlank(line[n])) ++n;
    return n;
}

bool blankLine(const std::wstring& line) { return indentLength(line) == static_cast<int>(line.size()); }

int trimmedLength(const std::wstring& line) {
    int n = static_cast<int>(line.size());
    while (n > 0 && isBlank(line[n - 1])) --n;
    return n;
}

std::wstring indentUnit(const Doc& doc) {
    int tabs = 0, spaces = 0, twos = 0, fours = 0, previous = 0;
    const int limit = (std::min)(doc.size(), 200000);
    for (int pos = 0; pos < limit;) {
        int end = pos;
        while (end < limit && isBlank(doc.text[end])) ++end;
        if (end < limit && !isBreak(doc.text[end])) {
            const int width = end - pos;
            if (width > 0 && doc.text[pos] == L'\t') ++tabs;
            else {
                if (width > 0) ++spaces;
                const int step = width - previous;
                if (step == 2 || step == -2) ++twos;
                if (step == 4 || step == -4) ++fours;
                previous = width;
            }
        }
        pos = doc.lineEnd(end) + 1;
    }
    if (tabs > spaces || (tabs == 0 && spaces == 0 && syntax().hardTabs)) return L"\t";
    return twos > fours ? L"  " : L"    ";
}

int column(const std::wstring& line, int upto) {
    int col = 0;
    for (int i = 0; i < upto; ++i) col = line[i] == L'\t' ? (col / kTabWidth + 1) * kTabWidth : col + 1;
    return col;
}

// Number of leading characters that make up one indentation level.
int outdentCount(const std::wstring& line, const std::wstring& unit) {
    if (line.empty() || !isBlank(line[0])) return 0;
    if (line[0] == L'\t') return 1;
    const int width = unit == L"\t" ? kTabWidth : static_cast<int>(unit.size());
    int n = 0;
    while (n < width && n < static_cast<int>(line.size()) && line[n] == L' ') ++n;
    return n;
}

std::vector<std::wstring> splitLines(const std::wstring& text) {
    std::vector<std::wstring> lines;
    size_t start = 0;
    for (size_t i = 0; i <= text.size(); ++i) {
        if (i == text.size() || isBreak(text[i])) {
            lines.push_back(text.substr(start, i - start));
            start = i + 1;
        }
    }
    return lines;
}

std::wstring joinLines(const std::vector<std::wstring>& lines) {
    std::wstring out;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (i) out += L'\r';
        out += lines[i];
    }
    return out;
}

// One edit inside a line: `removed` characters at `at` became `inserted`.
struct LineEdit {
    int at = 0;
    int removed = 0;
    std::wstring inserted;
    int tailRemoved = 0;
};

void applyLineEdits(const Doc& doc, int a, int b, const std::vector<std::wstring>& lines,
                    const std::vector<LineEdit>& edits) {
    std::vector<std::wstring> result;
    int oldPos = a, newPos = a;
    int mapped[2] = {doc.selStart, doc.selEnd};
    const int original[2] = {doc.selStart, doc.selEnd};
    bool changed = false;
    for (size_t i = 0; i < lines.size(); ++i) {
        const LineEdit& e = edits[i];
        const int len = static_cast<int>(lines[i].size());
        const int added = static_cast<int>(e.inserted.size());
        std::wstring line = lines[i].substr(0, len - e.tailRemoved);
        line.replace(e.at, e.removed, e.inserted);
        if (line != lines[i]) changed = true;
        for (int k = 0; k < 2; ++k) {
            const int off = original[k] - oldPos;
            if (off < 0 || off > len) continue;
            int now = off;
            const bool keepStart = k == 0 && doc.selStart != doc.selEnd && off == e.at;
            if (off >= e.at + e.removed && !keepStart) now = off - e.removed + added;
            else if (off > e.at) now = e.at + added;
            mapped[k] = newPos + (std::min)(now, static_cast<int>(line.size()));
        }
        oldPos += len + 1;
        newPos += static_cast<int>(line.size()) + 1;
        result.push_back(std::move(line));
    }
    if (!changed) return;
    if (doc.selEnd > b) mapped[1] = doc.selEnd + (newPos - oldPos);
    replace(doc.editor, a, b, joinLines(result), mapped[0], mapped[1]);
}

void shiftLines(const Doc& doc, bool right) {
    int a, b;
    doc.block(a, b);
    const auto lines = splitLines(doc.slice(a, b));
    const std::wstring unit = indentUnit(doc);
    std::vector<LineEdit> edits(lines.size());
    for (size_t i = 0; i < lines.size(); ++i) {
        if (right) { if (lines.size() == 1 || !blankLine(lines[i])) edits[i].inserted = unit; }
        else edits[i].removed = outdentCount(lines[i], unit);
    }
    applyLineEdits(doc, a, b, lines, edits);
}

void tabKey(HWND editor, bool shift) {
    Doc doc(editor);
    if (shift || doc.multiline()) { shiftLines(doc, !shift); return; }
    std::wstring insert = indentUnit(doc);
    if (insert != L"\t") {
        const int start = doc.lineStart(doc.selStart);
        const int width = static_cast<int>(insert.size());
        const int col = column(doc.slice(start, doc.selStart), doc.selStart - start);
        insert.assign(width - col % width, L' ');
    }
    const int caret = doc.selStart + static_cast<int>(insert.size());
    replace(editor, doc.selStart, doc.selEnd, insert, caret, caret);
}

wchar_t closerFor(wchar_t c) {
    switch (c) {
        case L'{': return L'}';
        case L'(': return L')';
        case L'[': return L']';
        default: return 0;
    }
}

void enterKey(HWND editor) {
    Doc doc(editor);
    const Syntax syn = syntax();
    const std::wstring before = doc.slice(doc.lineStart(doc.selStart), doc.selStart);
    const std::wstring after = doc.slice(doc.selEnd, doc.lineEnd(doc.selEnd));
    const std::wstring indent = before.substr(0, indentLength(before));
    const int end = trimmedLength(before);
    const wchar_t last = end > 0 ? before[end - 1] : 0;
    const bool inComment = syn.close.empty() && before.compare(indent.size(), syn.open.size(), syn.open) == 0;
    const wchar_t closer = syn.braceBlocks && !inComment ? closerFor(last) : 0;
    const bool opens = closer || (syn.colonBlocks && !inComment && last == L':');

    std::wstring insert = L"\r" + indent;
    int caret = doc.selStart + static_cast<int>(insert.size());
    if (opens) {
        insert += indentUnit(doc);
        caret = doc.selStart + static_cast<int>(insert.size());
        const int next = indentLength(after);
        if (closer && next < static_cast<int>(after.size()) && after[next] == closer) {
            insert += L"\r" + indent;
            replace(editor, doc.selStart, doc.selEnd + next, insert, caret, caret);
            return;
        }
    }
    replace(editor, doc.selStart, doc.selEnd, insert, caret, caret);
}

// Typing a closing brace on an otherwise empty line removes one level.
bool closeBrace(HWND editor) {
    if (!syntax().braceBlocks) return false;
    Doc doc(editor);
    if (doc.selStart != doc.selEnd) return false;
    const int start = doc.lineStart(doc.selStart);
    const std::wstring before = doc.slice(start, doc.selStart);
    if (before.empty() || !blankLine(before)) return false;
    const std::wstring insert = before.substr(outdentCount(before, indentUnit(doc))) + L"}";
    const int caret = start + static_cast<int>(insert.size());
    replace(editor, start, doc.selStart, insert, caret, caret);
    return true;
}

bool startsWith(const std::wstring& s, int at, const std::wstring& prefix) {
    return at + static_cast<int>(prefix.size()) <= static_cast<int>(s.size()) &&
           _wcsnicmp(s.c_str() + at, prefix.c_str(), prefix.size()) == 0;
}

void toggleComment(const Doc& doc) {
    const Syntax syn = syntax();
    int a, b;
    doc.block(a, b);
    const auto lines = splitLines(doc.slice(a, b));
    const int openLen = static_cast<int>(syn.open.size());
    const int closeLen = static_cast<int>(syn.close.size());

    int common = -1;
    bool allCommented = true;
    for (const auto& line : lines) {
        if (blankLine(line)) continue;
        const int ind = indentLength(line);
        common = common < 0 ? ind : (std::min)(common, ind);
        const int end = trimmedLength(line);
        if (!startsWith(line, ind, syn.open) ||
            (closeLen && (end - ind < openLen + closeLen || !startsWith(line, end - closeLen, syn.close))))
            allCommented = false;
    }
    if (common < 0) return;

    std::vector<LineEdit> edits(lines.size());
    for (size_t i = 0; i < lines.size(); ++i) {
        const std::wstring& line = lines[i];
        if (blankLine(line)) continue;
        LineEdit& e = edits[i];
        const int len = static_cast<int>(line.size());
        if (allCommented) {
            e.at = indentLength(line);
            e.removed = openLen;
            int limit = len;
            if (closeLen) {
                limit = trimmedLength(line) - closeLen;
                if (limit > e.at + e.removed && line[limit - 1] == L' ') --limit;
                e.tailRemoved = len - limit;
            }
            if (e.at + e.removed < limit && line[e.at + e.removed] == L' ') ++e.removed;
        } else {
            e.at = common;
            e.inserted = syn.open + L" ";
            if (closeLen) {
                e.removed = len - common;
                e.inserted += line.substr(common) + L" " + syn.close;
            }
        }
    }
    applyLineEdits(doc, a, b, lines, edits);
}

void moveLines(const Doc& doc, bool up) {
    int a, b;
    doc.block(a, b);
    const std::wstring body = doc.slice(a, b);
    int delta;
    if (up) {
        if (a == 0) return;
        const int prev = doc.lineStart(a - 1);
        delta = prev - a;
        const int selB = (std::min)(doc.selEnd + delta, prev + (b - a) + 1);
        replace(doc.editor, prev, b, body + L"\r" + doc.slice(prev, a - 1), doc.selStart + delta, selB);
    } else {
        if (b >= doc.size()) return;
        const int next = doc.lineEnd(b + 1);
        delta = next - b;
        const int selB = (std::min)(doc.selEnd + delta, doc.size());
        replace(doc.editor, a, next, doc.slice(b + 1, next) + L"\r" + body, doc.selStart + delta, selB);
    }
}

void duplicateLines(const Doc& doc) {
    int a, b;
    doc.block(a, b);
    const int delta = b - a + 1;
    replace(doc.editor, b, b, L"\r" + doc.slice(a, b), doc.selStart + delta, (std::min)(doc.selEnd + delta, doc.size() + delta));
}

void deleteLines(const Doc& doc) {
    int a, b;
    doc.block(a, b);
    const int col = doc.selStart - a;
    if (b < doc.size()) {
        const int caret = a + (std::min)(col, doc.lineEnd(b + 1) - (b + 1));
        replace(doc.editor, a, b + 1, L"", caret, caret);
    } else if (a > 0) {
        const int prev = doc.lineStart(a - 1);
        const int caret = prev + (std::min)(col, a - 1 - prev);
        replace(doc.editor, a - 1, b, L"", caret, caret);
    } else if (b > a) {
        replace(doc.editor, a, b, L"", 0, 0);
    }
}

enum : int { kNone = 0, kPaste = -1, kIgnore = -2 };

int chordFor(WPARAM vk) {
    const bool ctrl = down(VK_CONTROL), shift = down(VK_SHIFT), alt = down(VK_MENU);
    if (alt && !ctrl) {
        if (vk == VK_UP) return shift ? IDM_EDIT_DUPLICATE : IDM_EDIT_MOVE_UP;
        if (vk == VK_DOWN) return shift ? IDM_EDIT_DUPLICATE : IDM_EDIT_MOVE_DOWN;
        return kNone;
    }
    if (!ctrl && !alt) return shift && vk == VK_INSERT ? kPaste : kNone;
    if (!ctrl || alt) return kNone;
    if (shift) {
        switch (vk) {
            case 'K': return IDM_EDIT_DELETE_LINE;
            case 'D': return IDM_EDIT_DUPLICATE;
            // RichEdit formatting shortcuts have no meaning in source text.
            case 'A': case 'L': case VK_OEM_PLUS: case VK_OEM_COMMA: case VK_OEM_PERIOD: return kIgnore;
            default: return kNone;
        }
    }
    switch (vk) {
        case VK_OEM_2: case VK_DIVIDE: return IDM_EDIT_TOGGLE_COMMENT;
        case VK_OEM_6: return IDM_EDIT_INDENT;
        case VK_OEM_4: return IDM_EDIT_OUTDENT;
        case 'D': return IDM_EDIT_DUPLICATE;
        case 'V': return kPaste;
        case 'E': case 'I': case 'J': case 'L': case 'R': case 'U':
        case '1': case '2': case '5': case VK_OEM_PLUS: return kIgnore;
        default: return kNone;
    }
}

void runChord(HWND editor, int chord) {
    if (chord == kPaste) pastePlain(editor);
    else if (chord > 0) run(editor, chord);
}

LRESULT CALLBACK editorProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR) {
    switch (msg) {
        case WM_NCDESTROY:
            RemoveWindowSubclass(hwnd, editorProc, id);
            break;
        case WM_PASTE:
            pastePlain(hwnd);
            return 0;
        case WM_KEYDOWN:
        case WM_SYSKEYDOWN: {
            if (!editable(hwnd)) break;
            if (wp != VK_SHIFT && wp != VK_CONTROL && wp != VK_MENU) g_dropChar = 0;
            if (msg == WM_KEYDOWN && wp == VK_TAB && !down(VK_CONTROL) && !down(VK_MENU)) {
                g_dropChar = L'\t';
                tabKey(hwnd, down(VK_SHIFT));
                return 0;
            }
            // RichEdit inserts the line break on key down.
            if (msg == WM_KEYDOWN && wp == VK_RETURN && !down(VK_CONTROL) && !down(VK_SHIFT) && !down(VK_MENU)) {
                g_dropChar = L'\r';
                enterKey(hwnd);
                return 0;
            }
            const int chord = chordFor(wp);
            if (chord != kNone) { runChord(hwnd, chord); return 0; }
            break;
        }
        case WM_CHAR:
            if (!editable(hwnd)) break;
            if (g_dropChar && wp == g_dropChar) { g_dropChar = 0; return 0; }
            g_dropChar = 0;
            if (wp == L'\t') { tabKey(hwnd, down(VK_SHIFT)); return 0; }
            if (wp == L'\r' && !down(VK_CONTROL) && !down(VK_SHIFT)) { enterKey(hwnd); return 0; }
            if (wp == L'}' && closeBrace(hwnd)) return 0;
            break;
        default:
            break;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

} // namespace

void install(HWND editor, const std::string* currentFile) {
    g_file = currentFile;
    if (editor) SetWindowSubclass(editor, editorProc, kSubclassId, 0);
}

bool preTranslate(HWND editor, const MSG& msg) {
    if (!editor || msg.hwnd != editor) return false;
    if (msg.message != WM_KEYDOWN && msg.message != WM_SYSKEYDOWN) return false;
    if (!editable(editor)) return false;
    // IsDialogMessage would take Tab for focus navigation. Dispatching it
    // directly lets completion handlers see it before indentation does.
    if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB && !down(VK_MENU)) {
        if (!down(VK_CONTROL)) DispatchMessageW(&msg);
        g_dropChar = 0;
        return true;
    }
    if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN && !down(VK_CONTROL) && !down(VK_SHIFT) && !down(VK_MENU)) {
        DispatchMessageW(&msg);
        g_dropChar = 0;
        return true;
    }
    const int chord = chordFor(msg.wParam);
    if (chord == kNone) return false;
    runChord(editor, chord);
    return true;
}

bool isCommand(int commandId) {
    return commandId >= IDM_EDIT_TOGGLE_COMMENT && commandId <= IDM_EDIT_DELETE_LINE;
}

void run(HWND editor, int commandId) {
    if (!editable(editor)) return;
    Doc doc(editor);
    switch (commandId) {
        case IDM_EDIT_TOGGLE_COMMENT: toggleComment(doc); break;
        case IDM_EDIT_INDENT: shiftLines(doc, true); break;
        case IDM_EDIT_OUTDENT: shiftLines(doc, false); break;
        case IDM_EDIT_MOVE_UP: moveLines(doc, true); break;
        case IDM_EDIT_MOVE_DOWN: moveLines(doc, false); break;
        case IDM_EDIT_DUPLICATE: duplicateLines(doc); break;
        case IDM_EDIT_DELETE_LINE: deleteLines(doc); break;
        default: break;
    }
}

void pastePlain(HWND editor) {
    if (!editable(editor) || !IsClipboardFormatAvailable(CF_UNICODETEXT)) return;
    std::wstring text;
    if (!OpenClipboard(editor)) return;
    if (HANDLE data = GetClipboardData(CF_UNICODETEXT)) {
        if (const auto* chars = static_cast<const wchar_t*>(GlobalLock(data))) {
            const size_t capacity = GlobalSize(data) / sizeof(wchar_t);
            size_t n = 0;
            while (n < capacity && chars[n]) ++n;
            text.assign(chars, n);
            GlobalUnlock(data);
        }
    }
    CloseClipboard();
    if (text.empty()) return;
    SendMessageW(editor, EM_STOPGROUPTYPING, 0, 0);
    SendMessageW(editor, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(text.c_str()));
    SendMessageW(editor, EM_STOPGROUPTYPING, 0, 0);
    SendMessageW(editor, EM_SCROLLCARET, 0, 0);
}

} // namespace rawrxd::editkeys
