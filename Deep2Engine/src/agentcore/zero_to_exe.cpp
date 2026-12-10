// The zero-to-EXE pipeline. See zero_to_exe.hpp.
//
// Every stage records what actually happened. Nothing in this file reports
// success for work that did not happen: a stage that fails leaves the result
// in a failed state with the reason attached.
//
// The repair loop is bounded and instrumented. Each round writes a telemetry
// line, the diagnostics are fingerprinted, and a round that neither changes a
// file nor changes the diagnostics is treated as a stall. Two stalled rounds in
// a row end the loop with a report, so the loop cannot spin.

#include "zero_to_exe.hpp"

#include "authorization_gate.hpp"
#include "http_client.hpp"
#include "mutation_ledger.hpp"
#include "process_runner.hpp"
#include "rawrxd_msvc_diagnostics.hpp"

#include <windows.h>
#include <wincrypt.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>

namespace rawrxd::agentcore {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

constexpr const char* kPlanSystemPrompt = R"(You are the planner inside RawrXD, a Windows IDE that builds real .exe applications.
Given a user request, produce a JSON object that describes one small, complete C++ project.

Output ONLY a JSON object. No prose, no markdown fence, no explanation.

Shape:
{
  "project_name": "PascalCaseProjectName",
  "kind": "gui",
  "window_class": "ClassNamePassedToRegisterClassEx",
  "window_title": "TextShownInTheTitleBar",
  "expected_stdout": [],
  "files": [
    { "path": "src/main.cpp", "purpose": "one line describing what this file contains" }
  ]
}

Rules:
- "kind" is "gui" for a native Win32 window application, or "console" for a terminal application.
- A "gui" project uses the entry point wWinMain and creates a real top-level window.
- A "console" project uses the entry point main.
- "window_class" and "window_title" are required for "gui" and must be empty strings for "console".
- "expected_stdout" holds exact literal lines a "console" program prints, and is empty for "gui".
- "files" must list exactly 3 entries: a header (src/<something>.h), the entry point (src/main.cpp), and one implementation file (src/<something>.cpp). A smaller model complies with a concrete count far more reliably than with a range, and a plan with fewer than two files is rejected.
- Every path starts with "src/".
- Do not list CMakeLists.txt or any build file; the build file is generated for you.
- Do not list a .rc resource file. Use code only, or create the window and its controls entirely in code.
- The project must be small enough to compile in one pass.
)";

constexpr const char* kWindowsApiRules = R"(Windows API rules. These are not optional; code that breaks them does not compile:
- Use the plain Win32 API. Do not use MFC, ATL, COM, or any framework. Do not write a class with a base class and do not derive from anything. Only free functions and plain structs.
- Use the wide-character API: RegisterClassExW, CreateWindowExW, DefWindowProcW, SendMessageW, SetWindowTextW, MessageBoxW. The project defines UNICODE and _UNICODE, so the W variants are the ones that exist.
- A window procedure has exactly this shape:
  LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
- The entry point of a GUI program is:
  int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow)
- The entry point of a console program is:
  int main()
- The entry point needs WINAPI and a window procedure needs CALLBACK.
- A window procedure returns 0 for the messages it handles and calls DefWindowProcW(hwnd, message, wParam, lParam) for the rest.
- Handle WM_DESTROY by calling PostQuitMessage(0).
- A call that takes a string literal needs the W form, and the literal needs the L prefix.
)";

constexpr const char* kGenerateSystemPrompt = R"(You are a C++ code generator inside RawrXD, a Windows IDE that compiles real .exe applications.
You write exactly one file at a time and you output ONLY that file, in this exact format:

=== FILE: <path> ===
```cpp
<the complete file content>
```
=== END FILE ===

Rules:
- Output exactly one file block and nothing else. No prose, no explanation, no extra file blocks.
- The content must be the complete file, valid C++17, and it must compile with MSVC on Windows.
- Include every header the file needs. Do not invent files that were not listed.
- Only include headers that really exist: the C++ standard library headers and the Windows SDK headers, for example <windows.h>, <windowsx.h>, <commctrl.h>, <tchar.h>, <string>, <vector>, <iostream>. Never write an include for a header name you have not been given or that is not one of those.
- Keep the file self-consistent with the declarations you are shown.

)";

constexpr const char* kRepairSystemPrompt = R"(You are a C++ code generator inside RawrXD, a Windows IDE.
A file failed to compile. Return the corrected, complete file in this exact format:

=== FILE: <path> ===
```cpp
<the complete corrected file content>
```
=== END FILE ===

Rules:
- Output exactly one file block and nothing else.
- Fix the reported errors without removing the requested behaviour.
- If the error is "cannot open include file", delete that include directive or replace it with a header that really exists: a C++ standard library header or a Windows SDK header such as <windows.h>, <windowsx.h>, <commctrl.h>, <tchar.h>. Never invent a header name.
- If the error mentions a class with an undefined base class, the file is trying to use MFC or another framework. Rewrite it using only the plain Win32 API and plain structs.
- The result must be valid C++17 and must compile with MSVC on Windows.
)";

std::string trim(const std::string& s)
{
    size_t begin = 0;
    while (begin < s.size() && std::isspace(static_cast<unsigned char>(s[begin]))) {
        ++begin;
    }
    size_t end = s.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(begin, end - begin);
}

std::string lower(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string sanitizeIdentifier(const std::string& raw, const std::string& fallback)
{
    std::string out;
    for (char c : raw) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_') {
            out.push_back(c);
        } else if (!out.empty() && out.back() != '_') {
            out.push_back('_');
        }
    }
    if (out.empty()) {
        return fallback;
    }
    if (std::isdigit(static_cast<unsigned char>(out[0]))) {
        out.insert(out.begin(), '_');
    }
    return out;
}

// Extracts the outermost JSON object from a model response. Models often wrap
// JSON in a markdown fence or add a sentence around it.
std::string extractJsonObject(const std::string& text)
{
    const size_t first = text.find('{');
    const size_t last = text.rfind('}');
    if (first == std::string::npos || last == std::string::npos || last <= first) {
        return std::string();
    }
    return text.substr(first, last - first + 1);
}

std::string sha256OfBytes(const std::string& data)
{
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        return std::string();
    }
    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash)) {
        CryptReleaseContext(provider, 0);
        return std::string();
    }
    CryptHashData(hash, reinterpret_cast<const BYTE*>(data.data()), static_cast<DWORD>(data.size()), 0);

    BYTE digest[32] = {0};
    DWORD digestSize = 32;
    std::string out;
    if (CryptGetHashParam(hash, HP_HASHVAL, digest, &digestSize, 0)) {
        static const char* hex = "0123456789abcdef";
        for (DWORD i = 0; i < digestSize; ++i) {
            out.push_back(hex[digest[i] >> 4]);
            out.push_back(hex[digest[i] & 0x0F]);
        }
    }
    CryptDestroyHash(hash);
    CryptReleaseContext(provider, 0);
    return out;
}

std::string sha256OfFile(const std::string& path, unsigned long long& sizeOut)
{
    sizeOut = 0;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::string();
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    const std::string data = buffer.str();
    sizeOut = data.size();
    return sha256OfBytes(data);
}

bool writeTextFile(const fs::path& path, const std::string& content, std::string& errorOut)
{
    std::error_code ec;
    const fs::path parent = path.parent_path();
    if (!parent.empty()) {
        fs::create_directories(parent, ec);
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        errorOut = "cannot open " + path.string() + " for writing";
        return false;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) {
        errorOut = "write failed for " + path.string();
        return false;
    }
    return true;
}

// --- GUI window probe -----------------------------------------------------

struct WindowProbe {
    DWORD pid = 0;
    bool found = false;
    HWND hwnd = nullptr;
    std::wstring className;
    std::wstring title;
};

BOOL CALLBACK enumWindowsCallback(HWND hwnd, LPARAM lParam)
{
    auto* probe = reinterpret_cast<WindowProbe*>(lParam);
    DWORD windowPid = 0;
    GetWindowThreadProcessId(hwnd, &windowPid);
    if (windowPid != probe->pid) {
        return TRUE;
    }
    if (!IsWindowVisible(hwnd)) {
        return TRUE;
    }
    wchar_t className[256] = {0};
    GetClassNameW(hwnd, className, 256);
    wchar_t title[512] = {0};
    GetWindowTextW(hwnd, title, 512);
    if (className[0] == L'\0' && title[0] == L'\0') {
        return TRUE;
    }
    probe->className = className;
    probe->title = title;
    probe->hwnd = hwnd;
    probe->found = true;
    return FALSE;
}

std::wstring widen(const std::string& s)
{
    if (s.empty()) {
        return std::wstring();
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string narrow(const std::wstring& s)
{
    if (s.empty()) {
        return std::string();
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

// A 64-bit FNV-1a hash, used for the diagnostic fingerprint. It only has to
// be stable within a run, not cryptographically strong: the fingerprint exists
// to recognise "the build failed the same way again".
std::string fingerprintOf(const std::string& text)
{
    uint64_t hash = 1469598103934665603ULL;
    for (unsigned char c : text) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    char buffer[32] = {0};
    std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(hash));
    return std::string(buffer);
}

} // namespace

// ---------------------------------------------------------------------------
// Failure classification
// ---------------------------------------------------------------------------

const char* failureClassName(FailureClass cls)
{
    switch (cls) {
    case FailureClass::None:
        return "none";
    case FailureClass::Syntax:
        return "syntax";
    case FailureClass::Template:
        return "template";
    case FailureClass::MissingSymbol:
        return "missing_symbol";
    case FailureClass::UnresolvedExternal:
        return "unresolved_external";
    case FailureClass::Configuration:
        return "configuration";
    case FailureClass::Runtime:
        return "runtime";
    }
    return "unknown";
}

FailureClass classifyDiagnostic(const CompilerError& err)
{
    const std::string code = err.code;
    const std::string message = lower(err.message);

    if (err.kind == DiagnosticKind::Link) {
        if (code == "LNK2001" || code == "LNK2019" || code == "LNK1120" || code == "LNK2005" || code == "LNK2013" ||
            code == "LNK2017" || code == "LNK2026") {
            return FailureClass::UnresolvedExternal;
        }
        if (code == "LNK1104" || code == "LNK4098" || code == "LNK1102" || code == "LNK1181") {
            return FailureClass::Configuration;
        }
        return FailureClass::UnresolvedExternal;
    }

    if (code == "C2143" || code == "C1001" || code == "C1519" || code == "C2059" || code == "C2065" || code == "C1070" ||
        code == "C2146" || code == "C2220") {
        // A missing ';' before '<' is the classic template error; a missing
        // ')' is plain syntax.
        if (message.find("'<'") != std::string::npos || message.find("template") != std::string::npos) {
            return FailureClass::Template;
        }
        return FailureClass::Syntax;
    }
    if (code == "C2039" || code == "C2672" || code == "C2101" || code == "C3200" || code == "C2999") {
        return FailureClass::Template;
    }
    if (code == "C3861" || code == "C4430" || code == "C2501" || code == "C1083" || code == "C4018") {
        return FailureClass::MissingSymbol;
    }
    if (code == "C1010" || code == "C1011" || code == "C1021" || code == "C1189" || code == "C1083") {
        return FailureClass::Configuration;
    }
    if (code.rfind("RC", 0) == 0 || code.rfind("MSB", 0) == 0) {
        // Resource compiler and MSBuild failures are configuration problems,
        // not source problems.
        return FailureClass::Configuration;
    }
    if (message.find("unresolved external") != std::string::npos) {
        return FailureClass::UnresolvedExternal;
    }
    return FailureClass::Syntax;
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

ProjectPlan parseProjectPlan(const std::string& text)
{
    ProjectPlan plan;
    const std::string candidate = extractJsonObject(text);
    if (candidate.empty()) {
        plan.error = "model output contained no JSON object";
        return plan;
    }

    json doc = json::parse(candidate, nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) {
        plan.error = "model output was not a JSON object";
        return plan;
    }

    plan.projectName = sanitizeIdentifier(doc.value("project_name", std::string()), "GeneratedApp");

    const std::string kind = lower(doc.value("kind", std::string("console")));
    plan.kind = (kind == "gui") ? TargetKind::Gui : TargetKind::Console;

    plan.windowClass = doc.value("window_class", std::string());
    plan.windowTitle = doc.value("window_title", std::string());

    if (doc.contains("expected_stdout") && doc["expected_stdout"].is_array()) {
        for (const auto& entry : doc["expected_stdout"]) {
            if (entry.is_string()) {
                plan.expectedStdout.push_back(entry.get<std::string>());
            }
        }
    }

    if (!doc.contains("files") || !doc["files"].is_array() || doc["files"].empty()) {
        plan.error = "plan listed no files";
        return plan;
    }

    for (const auto& entry : doc["files"]) {
        if (!entry.is_object()) {
            continue;
        }
        PlannedFile file;
        file.path = entry.value("path", std::string());
        file.purpose = entry.value("purpose", std::string());
        if (file.path.empty() || !isSafeRelativePath(file.path)) {
            plan.error = "plan listed an unsafe or empty file path: " + file.path;
            return plan;
        }
        plan.files.push_back(file);
    }

    if (plan.files.size() < 2) {
        plan.error = "plan listed fewer than two files";
        return plan;
    }

    bool hasSource = false;
    for (const PlannedFile& file : plan.files) {
        const std::string ext = lower(fs::path(file.path).extension().string());
        if (ext == ".cpp" || ext == ".c" || ext == ".cc") {
            hasSource = true;
        }
    }
    if (!hasSource) {
        plan.error = "plan listed no C++ source file";
        return plan;
    }

    plan.valid = true;
    return plan;
}

std::vector<std::pair<std::string, std::string>> parseFileBlocks(const std::string& text)
{
    std::vector<std::pair<std::string, std::string>> blocks;

    std::istringstream stream(text);
    std::string line;
    std::string currentPath;
    std::vector<std::string> body;
    bool inBlock = false;

    auto flush = [&]() {
        if (!inBlock) {
            return;
        }
        std::vector<std::string> content = body;
        // Drop a leading code fence and a trailing code fence if the model
        // included them.
        if (!content.empty() && trim(content.front()).rfind("```", 0) == 0) {
            content.erase(content.begin());
        }
        if (!content.empty() && trim(content.back()).rfind("```", 0) == 0) {
            content.pop_back();
        }
        std::string joined;
        for (const std::string& l : content) {
            joined += l;
            joined += "\n";
        }
        blocks.emplace_back(currentPath, joined);
        body.clear();
        inBlock = false;
    };

    while (std::getline(stream, line)) {
        const std::string trimmed = trim(line);
        if (!inBlock) {
            if (trimmed.rfind("=== FILE:", 0) == 0) {
                const size_t pathStart = trimmed.find(':', 8);
                if (pathStart != std::string::npos) {
                    std::string path = trim(trimmed.substr(pathStart + 1));
                    const size_t end = path.find("===");
                    if (end != std::string::npos) {
                        path = trim(path.substr(0, end));
                    }
                    currentPath = path;
                    inBlock = true;
                    body.clear();
                }
            }
            continue;
        }

        if (trimmed.rfind("=== END FILE", 0) == 0) {
            flush();
            continue;
        }
        body.push_back(line);
    }
    flush();

    return blocks;
}

bool extractFirstFileBlock(const std::string& text, std::string& pathOut, std::string& contentOut)
{
    const auto blocks = parseFileBlocks(text);
    if (blocks.empty()) {
        return false;
    }
    pathOut = blocks.front().first;
    contentOut = blocks.front().second;
    return true;
}

bool isSafeRelativePath(const std::string& path)
{
    if (path.empty()) {
        return false;
    }
    if (path.front() == '/' || path.front() == '\\') {
        return false;
    }
    if (path.size() > 1 && path[1] == ':') {
        return false; // drive letter
    }
    // Reject any ".." component, whatever separator the model used.
    std::string normalized = path;
    for (char& c : normalized) {
        if (c == '\\') {
            c = '/';
        }
    }
    size_t start = 0;
    while (start <= normalized.size()) {
        const size_t slash = normalized.find('/', start);
        const std::string part =
            normalized.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        if (part == "..") {
            return false;
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    return true;
}

EntryPointKind detectEntryPointKind(const std::vector<std::pair<std::string, std::string>>& files)
{
    bool hasGui = false;
    bool hasConsole = false;
    for (const auto& entry : files) {
        const std::string ext = lower(fs::path(entry.first).extension().string());
        if (ext != ".cpp" && ext != ".c" && ext != ".cc") {
            continue;
        }
        const std::string& content = entry.second;
        if (content.find("wWinMain") != std::string::npos || content.find("WinMain") != std::string::npos) {
            hasGui = true;
        }
        if (content.find("int main(") != std::string::npos || content.find("int main (") != std::string::npos) {
            hasConsole = true;
        }
    }
    if (hasGui && !hasConsole) {
        return EntryPointKind::Gui;
    }
    if (hasConsole && !hasGui) {
        return EntryPointKind::Console;
    }
    if (hasGui && hasConsole) {
        return EntryPointKind::Unknown;
    }
    return EntryPointKind::Unknown;
}

std::string renderCMakeLists(const ProjectPlan& plan, const std::string& projectName, EntryPointKind entryPoint)
{
    const bool gui = (entryPoint == EntryPointKind::Gui);

    bool hasResource = false;
    for (const PlannedFile& file : plan.files) {
        if (lower(fs::path(file.path).extension().string()) == ".rc") {
            hasResource = true;
            break;
        }
    }

    std::ostringstream out;
    out << "cmake_minimum_required(VERSION 3.16)\n";
    out << "project(" << projectName << " LANGUAGES CXX)\n\n";
    out << "set(CMAKE_CXX_STANDARD 17)\n";
    out << "set(CMAKE_CXX_STANDARD_REQUIRED ON)\n";
    out << "set(CMAKE_CXX_EXTENSIONS OFF)\n\n";
    out << "if(MSVC)\n";
    out << "    add_compile_options(/utf-8)\n";
    // The Windows headers switch to the wide-character entry points when
    // UNICODE is defined, which is what any Win32 project uses. Without this,
    // code that uses L\"...\" literals fails to compile against the ANSI
    // declarations, and the failure looks like an unrelated type error.
    out << "    add_compile_definitions(UNICODE _UNICODE)\n";
    out << "endif()\n\n";
    if (hasResource) {
        out << "enable_language(RC)\n\n";
    }
    out << "add_executable(" << projectName << (gui ? " WIN32" : "") << "\n";
    for (const PlannedFile& file : plan.files) {
        const std::string ext = lower(fs::path(file.path).extension().string());
        if (ext == ".cpp" || ext == ".c" || ext == ".cc" || ext == ".rc") {
            out << "    " << file.path << "\n";
        }
    }
    out << ")\n\n";
    out << "target_include_directories(" << projectName << " PRIVATE\n";
    out << "    ${CMAKE_CURRENT_SOURCE_DIR}\n";
    out << "    ${CMAKE_CURRENT_SOURCE_DIR}/src\n";
    out << ")\n";
    return out.str();
}

std::string platformTemplate(TargetKind kind)
{
        // The platform scaffold.
        //
        // An IDE ships the shape of a program for the platform it targets, and
        // that is what this is: the Win32 shape of a windowed program and of a
        // console program, with the parts that vary left as placeholders. The
        // model fills the placeholders and adapts the rest.
        //
        // It is deliberately NOT injected into the generation prompt. A
        // template with placeholders is a template the model copies, and a
        // copied placeholder comes back as a wide string literal in a narrow
        // stream or as a window class that does not match the plan. That
        // failure mode was measured, and it was worse than no template.
        // The scaffold is kept here as the reference the repair prompt can
        // point at, and the model's own output is what lands on disk.
        (void)kind;
    if (kind == TargetKind::Console) {
        return R"(#include <iostream>

int main()
{
    // The program prints the expected line here.
    std::cout << "OUTPUT_LINE" << std::endl;
    return 0;
}
)";
    }

    return R"(#include <windows.h>

// The window class name, the window title and the text drawn in the client
// area come from the request.
static const wchar_t kWindowClass[] = L"CLASS_NAME";
static const wchar_t kWindowTitle[] = L"WINDOW_TITLE";
static const wchar_t kClientText[] = L"CLIENT_TEXT";

static LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT client;
        GetClientRect(hwnd, &client);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(0, 0, 0));
        DrawTextW(dc, kClientText, -1, &client, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow)
{
    (void)hPrevInstance;
    (void)lpCmdLine;

    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = kWindowClass;

    if (!RegisterClassExW(&wc)) {
        return 1;
    }

    HWND hwnd = CreateWindowExW(0, kWindowClass, kWindowTitle, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                                640, 480, nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) {
        return 1;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg = {0};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
)";
}

std::string diagnosticsFingerprint(const std::vector<CompilerError>& errors)
{
    // The entries are sorted as whole records rather than as characters, so
    // the signature changes when a diagnostic changes and does not change when
    // the order of the diagnostics changes.
    std::vector<std::string> parts;
    parts.reserve(errors.size());
    for (const CompilerError& err : errors) {
        parts.push_back(err.file + ":" + std::to_string(err.line) + ":" + std::to_string(err.column) + ":" + err.code +
                        ":" + err.message);
    }
    std::sort(parts.begin(), parts.end());
    std::string joined;
    for (const std::string& part : parts) {
        joined += part;
        joined += "\n";
    }
    return fingerprintOf(joined);
}

namespace {

// The headers the Windows SDK and the C++ standard library provide. A model
// that names anything else is naming a header that does not exist.
const std::set<std::string>& knownSystemHeaders()
{
    static const std::set<std::string> headers = {
        // C++ standard library
        "algorithm", "any", "array", "atomic", "barrier", "bit", "bitset", "cassert", "cctype", "cerrno", "cfenv",
        "cfloat", "charconv", "chrono", "cmath", "codecvt", "compare", "complex", "concepts", "condition_variable",
        "coroutine", "csetjmp", "csignal", "cstdarg", "cstddef", "cstdint", "cstdio", "cstdlib", "cstring", "ctime",
        "cuchar", "cwchar", "cwctype", "deque", "exception", "execution", "expected", "filesystem", "format", "forward_list",
        "fstream", "functional", "future", "initializer_list", "iomanip", "ios", "iosfwd", "iostream", "istream",
        "iterator", "latch", "limits", "list", "locale", "map", "memory", "memory_resource", "mutex", "new", "numbers",
        "numeric", "optional", "ostream", "queue", "random", "ranges", "ratio", "regex", "scoped_allocator", "semaphore",
        "set", "shared_mutex", "source_location", "span", "sstream", "stack", "stdexcept", "stop_token", "streambuf",
        "string", "string_view", "syncstream", "system_error", "thread", "tuple", "type_traits", "typeindex", "typeinfo",
        "unordered_map", "unordered_set", "utility", "valarray", "variant", "vector", "version",
        // C runtime
        "assert.h", "complex.h", "ctype.h", "errno.h", "fenv.h", "float.h", "inttypes.h", "iso646.h", "limits.h",
        "locale.h", "math.h", "setjmp.h", "signal.h", "stdalign.h", "stdarg.h", "stdatomic.h", "stdbool.h", "stddef.h",
        "stdint.h", "stdio.h", "stdlib.h", "string.h", "tgmath.h", "time.h", "uchar.h", "wchar.h", "wctype.h",
        // Windows SDK
        "windows.h", "winbase.h", "wincon.h", "windef.h", "wingdi.h", "winnt.h", "winuser.h", "windowsx.h", "winerror.h",
        "winver.h", "winsock2.h", "ws2tcpip.h", "ws2def.h", "mswsock.h", "iphlpapi.h", "mpr.h", "netapi32.h",
        "wtsapi32.h", "tlhelp32.h", "psapi.h", "dbghelp.h", "shlobj.h", "shlwapi.h", "shellapi.h", "knownfolders.h",
        "sddl.h", "aclapi.h", "versionhelpers.h", "objbase.h", "ole2.h", "oleauto.h", "combaseapi.h", "rpc.h",
        "commctrl.h", "commdlg.h", "richedit.h", "tchar.h", "commctrl32.h", "richedit.h", "msvcrt.h", "io.h",
        "process.h", "direct.h", "fcntl.h", "sys/stat.h", "sys/types.h", "fileapi.h", "handleapi.h", "synchapi.h",
        "processthreadsapi.h", "threadpoolapiset.h", "namedpipeapi.h", "winhttp.h", "wininet.h", "crypt32.h", "bcrypt.h",
        "ncrypt.h", "winreg.h", "sspi.h", "secur32.h", "lmaccess.h", "wtsapi32.h", "userenv.h", "credui.h",
        "shfolder.h", "urlmon.h", "wininet.h", "rasapi32.h", "iphlpapi.h", "netioapi.h", "mswsock.h", "qosapi.h",
        "user32.h", "gdi32.h", "comdlg32.h", "shell32.h", "ole32.h", "oleaut32.h", "advapi32.h", "winspool.drv",
        // Common generated-constant headers
        "resource.h",
    };
    return headers;
}

} // namespace

std::vector<UnresolvedInclude> findUnresolvedIncludes(const std::vector<std::pair<std::string, std::string>>& files)
{
    std::vector<UnresolvedInclude> unresolved;

    // The headers that exist in the project.
    std::set<std::string> projectHeaders;
    for (const auto& entry : files) {
        const std::string name = fs::path(entry.first).filename().string();
        projectHeaders.insert(lower(name));
    }

    const std::set<std::string>& known = knownSystemHeaders();

    for (const auto& entry : files) {
        const std::string& path = entry.first;
        const std::string& content = entry.second;

        std::istringstream stream(content);
        std::string line;
        while (std::getline(stream, line)) {
            const std::string trimmed = trim(line);
            if (trimmed.rfind("#include", 0) != 0) {
                continue;
            }
            const size_t open = trimmed.find_first_of("<\"");
            if (open == std::string::npos) {
                continue;
            }
            const char closer = (trimmed[open] == '<') ? '>' : '"';
            const size_t close = trimmed.find(closer, open + 1);
            if (close == std::string::npos) {
                continue;
            }
            const std::string header = trim(trimmed.substr(open + 1, close - open - 1));
            if (header.empty()) {
                continue;
            }

            const std::string lowered = lower(header);
            if (projectHeaders.count(lowered) > 0) {
                continue; // a header in this project
            }
            if (known.count(lowered) > 0) {
                continue; // a header the toolchain provides
            }

            UnresolvedInclude problem;
            problem.file = path;
            problem.header = header;
            problem.systemStyle = (trimmed[open] == '<');
            unresolved.push_back(problem);
        }
    }

    return unresolved;
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

ZeroToExePipeline::ZeroToExePipeline(PipelineOptions options) : m_options(std::move(options))
{
    // The session is owned by the engine. The model never names the turn that
    // authorises a request, and it never names the policy that is in force.
    m_session.sessionId = "rawrxd-" + fingerprintOf(m_options.outputDir + "|" + m_options.model);
    m_session.turnId = "turn-001";
    m_session.permittedTools = {"write_file", "apply_patch", "build_project", "run_executable"};
    m_session.policyDigest = policyDigestOf(m_session.permittedTools);
    m_result.toolReceiptLogPath = m_options.receiptLogPath;
}

void ZeroToExePipeline::appendToolReceipt(const ToolReceipt& receipt)
{
    if (m_options.receiptLogPath.empty()) {
        return;
    }
    std::error_code ec;
    const fs::path parent = fs::path(m_options.receiptLogPath).parent_path();
    if (!parent.empty()) {
        fs::create_directories(parent, ec);
    }
    std::ofstream out(m_options.receiptLogPath, std::ios::app | std::ios::binary);
    if (!out) {
        return;
    }
    json line;
    line["schema_version"] = receipt.schemaVersion;
    line["session_id"] = receipt.sessionId;
    line["turn_id"] = receipt.turnId;
    line["tool"] = receipt.tool;
    line["policy_digest"] = receipt.policyDigest;
    line["request_hash"] = receipt.requestHash;
    line["result"] = receipt.result;
    line["detail"] = receipt.detail;
    line["executed_utc"] = receipt.executedUtc;
    out << line.dump() << "\n";
}

bool ZeroToExePipeline::authorizeWrite(const std::string& path, const std::string& content, std::string& reasonOut)
{
    // A proposed write becomes a tool request in the internal envelope, and
    // the request is checked against the session before anything is written.
    ToolRequest request;
    request.tool = "write_file";
    request.arguments.emplace_back("path", path);
    request.arguments.emplace_back("content", content);

    const ToolDecision decision = authorizeToolRequest(request, m_session);
    ++m_result.toolRequests;

    ToolReceipt receipt;
    receipt.sessionId = m_session.sessionId;
    receipt.turnId = m_session.turnId;
    receipt.tool = request.tool;
    receipt.policyDigest = m_session.policyDigest;
    receipt.requestHash = hashToolRequest(request);
    receipt.executedUtc = "";

    if (!decision.accepted()) {
        ++m_result.toolRequestsRejected;
        receipt.result = "rejected";
        receipt.detail = decision.reason;
        appendToolReceipt(receipt);
        reasonOut = decision.reason;
        return false;
    }

    receipt.result = "applied";
    receipt.detail = "the write was authorised for turn '" + m_session.turnId + "'";
    appendToolReceipt(receipt);
    return true;
}

void ZeroToExePipeline::appendTelemetry(const RepairRound& round)
{
    if (m_telemetryPath.empty()) {
        return;
    }
    std::error_code ec;
    const fs::path parent = fs::path(m_telemetryPath).parent_path();
    if (!parent.empty()) {
        fs::create_directories(parent, ec);
    }
    std::ofstream out(m_telemetryPath, std::ios::app | std::ios::binary);
    if (!out) {
        return;
    }
    json line;
    line["round"] = round.round;
    line["error_codes"] = round.errorCodes;
    line["fingerprint"] = round.fingerprint;
    line["files_changed"] = round.filesChanged;
    line["made_progress"] = round.madeProgress;
    line["diagnostics_changed"] = round.diagnosticsChanged;
    line["stalled"] = round.stalled;
    line["aborted"] = round.aborted;
    line["error"] = round.error;
    line["duration_ms"] = round.durationMs;
    line["model_calls"] = round.modelCalls;
    out << line.dump() << "\n";
}

std::string ZeroToExePipeline::callModel(const std::string& systemPrompt, const std::string& userPrompt,
                                          std::string& errorOut)
{
    json payload;
    payload["model"] = m_options.model;
    payload["prompt"] = userPrompt;
    payload["system"] = systemPrompt;
    payload["stream"] = false;
    // A reasoning model spends its generation budget on the reasoning trace,
    // and can return an empty completion with the budget exhausted. The
    // trace is not what this pipeline needs, so it is turned off. A model
    // without a reasoning trace ignores the field.
    payload["think"] = false;
    payload["options"] = json{{"temperature", 0.2}, {"num_predict", 8192}, {"num_ctx", 16384}};

    const HttpResponse response =
        HttpClient::postJson(m_options.ollamaEndpoint + "/api/generate", payload.dump(), m_options.modelTimeoutMs);

    ++m_result.modelCalls;
    if (!response.ok) {
        // The server's own explanation is kept: a 500 from a model server
        // usually says exactly what was wrong with the request.
        errorOut = response.error.empty() ? ("model request failed with HTTP " + std::to_string(response.statusCode))
                                          : response.error;
        if (!response.body.empty()) {
            errorOut += " (" + response.body.substr(0, 500) + ")";
        }
        return std::string();
    }

    json doc = json::parse(response.body, nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) {
        errorOut = "model response was not JSON";
        return std::string();
    }

    m_result.modelPromptTokens += doc.value("prompt_eval_count", static_cast<unsigned long long>(0));
    m_result.modelEvalTokens += doc.value("eval_count", static_cast<unsigned long long>(0));

    if (!doc.contains("response") || !doc["response"].is_string()) {
        errorOut = "the model response had no 'response' field";
        return std::string();
    }
    const std::string completion = doc["response"].get<std::string>();
    if (trim(completion).empty()) {
        // A reasoning model whose trace consumed the whole budget returns an
        // empty completion. That is a retryable condition, not a silent
        // success.
        errorOut = "the model returned an empty completion";
        return std::string();
    }
    return completion;
}

bool ZeroToExePipeline::planProject(PipelineResult& result)
{
    // The plan is retried when it is not usable, and the reason is handed back
    // to the model. A plan that lists one file is not a failure of the
    // workflow, it is a plan that has to be corrected.
    std::string feedback;
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::ostringstream user;
        user << "User request:\n" << m_options.prompt << "\n\n";
        if (!feedback.empty()) {
            user << "The previous plan was rejected: " << feedback << "\n";
            user << "Produce a corrected plan that satisfies every rule.\n\n";
        }
        user << "Produce the project plan JSON now.";

        std::string error;
        const std::string raw = callModel(kPlanSystemPrompt, user.str(), error);
        if (raw.empty()) {
            result.failedStage = "plan";
            result.error = "plan request failed: " + error;
            return false;
        }

        const ProjectPlan plan = parseProjectPlan(raw);
        if (!plan.valid) {
            feedback = plan.error;
            continue;
        }
        if (plan.kind == TargetKind::Gui && (plan.windowClass.empty() || plan.windowTitle.empty())) {
            feedback = "the plan declared a GUI target without a window class or a window title";
            continue;
        }
        if (plan.kind == TargetKind::Console && plan.expectedStdout.empty()) {
            feedback = "the plan declared a console target without any expected stdout";
            continue;
        }

        result.plan = plan;
        result.modelUsed = m_options.model;
        return true;
    }

    result.failedStage = "plan";
    result.error = "the model did not produce a usable plan: " + feedback;
    return false;
}

bool ZeroToExePipeline::generateSources(PipelineResult& result)
{
    // Headers are generated first so the sources can be written against a
    // fixed set of declarations.
    std::vector<PlannedFile> headers;
    std::vector<PlannedFile> sources;
    for (const PlannedFile& file : result.plan.files) {
        const std::string ext = lower(fs::path(file.path).extension().string());
        if (ext == ".cpp" || ext == ".c" || ext == ".cc") {
            sources.push_back(file);
        } else {
            headers.push_back(file);
        }
    }

    std::ostringstream projectBrief;
    projectBrief << "Project: " << result.plan.projectName << "\n";
    projectBrief << "Kind: " << (result.plan.kind == TargetKind::Gui ? "gui (Win32 window, entry point wWinMain)"
                                                                    : "console (entry point main)")
                 << "\n";
    projectBrief << "Files in this project:\n";
    for (const PlannedFile& file : result.plan.files) {
        projectBrief << "  - " << file.path << " : " << file.purpose << "\n";
    }
    if (result.plan.kind == TargetKind::Gui) {
        projectBrief << "The window class name must be exactly: " << result.plan.windowClass << "\n";
        projectBrief << "The window title must be exactly: " << result.plan.windowTitle << "\n";
        projectBrief << "The entry point must be wWinMain.\n";
    } else {
        projectBrief << "The program must print this exact line: ";
        for (const std::string& marker : result.plan.expectedStdout) {
            projectBrief << "\"" << marker << "\"";
        }
        projectBrief << "\n";
    }

    auto contextOf = [&](size_t budget) {
        std::ostringstream ctx;
        for (const auto& entry : m_fileContents) {
            if (budget == 0) {
                break;
            }
            ctx << "--- " << entry.first << " ---\n" << entry.second << "\n\n";
            budget = budget > entry.second.size() ? budget - entry.second.size() : 0;
        }
        return ctx.str();
    };

    auto generateOne = [&](const PlannedFile& file, const std::string& context) -> std::string {
        std::ostringstream user;
        user << projectBrief.str();
        user << "\nWrite the file: " << file.path << "\n";
        user << "Its purpose: " << file.purpose << "\n";
        if (!context.empty()) {
            user << "\nExisting files in the project (use these exact declarations):\n" << context << "\n";
        }

        // The platform scaffold is deliberately not injected here. A template
        // with placeholders is a template the model copies, and a copied
        // placeholder comes back wrong. The model's own output lands on disk.
        (void)platformTemplate;

        user << "\nReturn only the file block for " << file.path << ".\n";

        std::string error;
        const std::string raw = callModel((std::string(kGenerateSystemPrompt) + kWindowsApiRules).c_str(), user.str(), error);
        if (raw.empty()) {
            return std::string();
        }

        std::string path;
        std::string content;
        if (!extractFirstFileBlock(raw, path, content) || trim(content).empty()) {
            return std::string();
        }
        return content;
    };

    for (const PlannedFile& file : headers) {
        const std::string content = generateOne(file, contextOf(12000));
        if (content.empty()) {
            result.failedStage = "generate";
            result.error = "model produced no usable content for " + file.path;
            return false;
        }
        m_fileContents.emplace_back(file.path, content);
    }

    for (const PlannedFile& file : sources) {
        const std::string content = generateOne(file, contextOf(12000));
        if (content.empty()) {
            result.failedStage = "generate";
            result.error = "model produced no usable content for " + file.path;
            return false;
        }
        m_fileContents.emplace_back(file.path, content);
    }

    if (m_fileContents.size() < 2) {
        result.failedStage = "generate";
        result.error = "fewer than two files were generated";
        return false;
    }

    for (const auto& entry : m_fileContents) {
        result.generatedFiles.push_back(entry.first);
    }
    return true;
}

bool ZeroToExePipeline::preflightIncludes(PipelineResult& result)
{
    // The pre-build check. A header that does not exist is a defect that the
    // compiler would only report after a full build, and the error message it
    // gives is vague. Catching it here turns a vague failure into a precise
    // instruction for the repair loop.
    //
    // The window identity is checked the same way. The plan declares the class
    // name and the title, and the verification compares the running window
    // against them, so a source that does not contain them is a defect that
    // would otherwise only show up after the program has been compiled and
    // run.
    for (int attempt = 0; attempt < 3; ++attempt) {
        const std::vector<UnresolvedInclude> unresolved = findUnresolvedIncludes(m_fileContents);
        const bool identityOk = windowIdentityPresent();

        if (unresolved.empty() && identityOk) {
            return true;
        }

        // Group the problems per file.
        std::vector<std::string> files;
        std::vector<std::vector<std::string>> headersPerFile;
        for (const UnresolvedInclude& problem : unresolved) {
            auto it = std::find(files.begin(), files.end(), problem.file);
            if (it == files.end()) {
                files.push_back(problem.file);
                headersPerFile.emplace_back();
                it = files.end() - 1;
            }
            headersPerFile[static_cast<size_t>(it - files.begin())].push_back(problem.header);
        }

        // The files that carry the window identity, so a mismatch can be put
        // back where it belongs.
        std::vector<std::string> identityFiles;
        if (!identityOk) {
            for (const auto& entry : m_fileContents) {
                if (entry.second.find("RegisterClassEx") != std::string::npos ||
                    entry.second.find("CreateWindowEx") != std::string::npos ||
                    entry.second.find("WNDCLASSEX") != std::string::npos) {
                    identityFiles.push_back(entry.first);
                }
            }
            if (identityFiles.empty()) {
                for (const auto& entry : m_fileContents) {
                    identityFiles.push_back(entry.first);
                }
            }
            for (const std::string& path : identityFiles) {
                if (std::find(files.begin(), files.end(), path) == files.end()) {
                    files.push_back(path);
                    headersPerFile.emplace_back();
                }
            }
        }

        for (size_t i = 0; i < files.size(); ++i) {
            const std::string& path = files[i];
            const auto it = std::find_if(m_fileContents.begin(), m_fileContents.end(),
                                         [&](const auto& entry) { return entry.first == path; });
            if (it == m_fileContents.end()) {
                continue;
            }

            std::ostringstream user;
            user << "The file " << path << " has to be corrected before it is compiled.\n\n";
            user << "Current content:\n```cpp\n" << it->second << "\n```\n\n";

            if (!headersPerFile[i].empty()) {
                user << "It includes headers that do not exist:\n";
                for (const std::string& header : headersPerFile[i]) {
                    user << "  - " << header << "\n";
                }
                user << "\nThe only headers that exist are:\n";
                for (const auto& entry : m_fileContents) {
                    user << "  - " << fs::path(entry.first).filename().string() << "\n";
                }
                user << "\nplus the C++ standard library headers and the Windows SDK headers, "
                        "for example <windows.h>, <windowsx.h>, <commctrl.h>, <tchar.h>, <string>, <vector>, <iostream>.\n";
                user << "Remove the include directives that name a header that does not exist, or replace them with a "
                        "header from that list. Do not invent a header name.\n\n";
            }

            if (!identityOk) {
                user << "The window identity is wrong. It has to be exactly:\n";
                user << "  the window class name: " << result.plan.windowClass << "\n";
                user << "  the window title: " << result.plan.windowTitle << "\n";
                user << "\nUse those two strings exactly, as wide string literals, for the class name passed to "
                        "RegisterClassExW and for the title passed to CreateWindowExW. Do not use one for the other, "
                        "and do not derive one from the other.\n\n";
            }

            user << "Return the corrected complete file.\n";

            std::string error;
            const std::string raw = callModel((std::string(kRepairSystemPrompt) + kWindowsApiRules).c_str(), user.str(), error);
            if (raw.empty()) {
                result.failedStage = "preflight";
                result.error = "the preflight repair request failed: " + error;
                return false;
            }

            std::string repairedPath;
            std::string repairedContent;
            if (!extractFirstFileBlock(raw, repairedPath, repairedContent) || trim(repairedContent).empty()) {
                result.failedStage = "preflight";
                result.error = "the preflight repair response did not contain a usable file block";
                return false;
            }
            it->second = repairedContent;
        }
    }

    const std::vector<UnresolvedInclude> unresolved = findUnresolvedIncludes(m_fileContents);
    if (!unresolved.empty()) {
        result.failedStage = "preflight";
        result.error = "the project still refers to " + std::to_string(unresolved.size()) +
                       " header(s) that do not exist, starting with " + unresolved.front().header;
        return false;
    }
    if (!windowIdentityPresent()) {
        result.failedStage = "preflight";
        result.error = "the project still does not use the declared window class '" + result.plan.windowClass +
                       "' and the declared window title '" + result.plan.windowTitle + "'";
        return false;
    }
    return true;
}

bool ZeroToExePipeline::windowIdentityPresent() const
{
    // The declared window class and the declared window title have to appear in
    // the generated source, or the running window cannot carry them.
    if (m_result.plan.kind != TargetKind::Gui) {
        return true;
    }
    if (m_result.plan.windowClass.empty() && m_result.plan.windowTitle.empty()) {
        return true;
    }

    std::string joined;
    for (const auto& entry : m_fileContents) {
        joined += entry.second;
        joined += "\n";
    }

    const std::string classLiteral = "L\"" + m_result.plan.windowClass + "\"";
    const std::string titleLiteral = "L\"" + m_result.plan.windowTitle + "\"";
    const bool classFound = m_result.plan.windowClass.empty() || joined.find(classLiteral) != std::string::npos;
    const bool titleFound = m_result.plan.windowTitle.empty() || joined.find(titleLiteral) != std::string::npos;
    return classFound && titleFound;
}

bool ZeroToExePipeline::writeProject(PipelineResult& result)
{
    const fs::path root = fs::path(m_options.outputDir);
    std::error_code ec;
    fs::create_directories(root, ec);
    if (!fs::exists(root)) {
        result.failedStage = "write";
        result.error = "could not create the output directory " + root.string();
        return false;
    }

    const fs::path resolvedRoot = fs::weakly_canonical(root);
    MutationLedger ledger(m_options.ledgerPath);
    result.mutationLedgerPath = m_options.ledgerPath;

    for (const auto& entry : m_fileContents) {
        // The authorisation gate is the only thing allowed to say yes to a
        // mutation. Diagnostics never reach it directly; a proposed change
        // does.
        const AuthorizationDecision decision = AuthorizationGate::checkFileWrite(entry.first);
        if (!decision.allowed) {
            result.blockedOperations.push_back("write " + entry.first + ": " + decision.reason);
            result.failedStage = "write";
            result.error = "the authorisation gate refused a write: " + decision.reason;
            return false;
        }

        if (!isSafeRelativePath(entry.first)) {
            result.failedStage = "write";
            result.error = "refused to write unsafe path " + entry.first;
            return false;
        }
        const fs::path target = root / fs::path(entry.first);
        const fs::path parent = target.parent_path();
        const fs::path resolvedParent = fs::weakly_canonical(parent.empty() ? root : parent);
        if (resolvedParent != resolvedRoot && resolvedParent.string().rfind(resolvedRoot.string(), 0) != 0) {
            result.failedStage = "write";
            result.error = "refused to write outside the output directory: " + entry.first;
            return false;
        }

        const bool existed = fs::exists(target, ec);
        std::string error;
        std::string authorizationReason;
        if (!authorizeWrite(entry.first, entry.second, authorizationReason)) {
            result.failedStage = "write";
            result.error = "the authorisation gate refused a write: " + authorizationReason;
            return false;
        }
        if (!writeTextFile(target, entry.second, error)) {
            result.failedStage = "write";
            result.error = error;
            return false;
        }

        MutationRecord record;
        record.path = entry.first;
        record.action = existed ? "replace" : "create";
        record.reason = "generated";
        record.sha256Before = existed ? sha256OfFile(target.string(), record.bytesAfter) : std::string();
        record.sha256After = sha256OfFile(target.string(), record.bytesAfter);
        record.round = 0;
        if (!ledger.record(record, error)) {
            result.failedStage = "write";
            result.error = error;
            return false;
        }
    }

    const std::string projectName = sanitizeIdentifier(result.plan.projectName, "GeneratedApp");
    m_result.entryPoint = detectEntryPointKind(m_fileContents);
    const EntryPointKind effective =
        (m_result.entryPoint == EntryPointKind::Unknown)
            ? (result.plan.kind == TargetKind::Gui ? EntryPointKind::Gui : EntryPointKind::Console)
            : m_result.entryPoint;
    result.planKindMismatch = (effective == EntryPointKind::Gui) != (result.plan.kind == TargetKind::Gui);

    // Fault injection. A deliberate compile error makes the repair path
    // reproducible: without it, whether the loop is exercised depends on
    // whether the model happened to produce code that compiles.
    if (m_options.injectFault) {
        for (auto& entry : m_fileContents) {
            const std::string ext = lower(fs::path(entry.first).extension().string());
            if (ext != ".cpp" && ext != ".c" && ext != ".cc") {
                continue;
            }
            const std::string fault = "\n// Injected fault for the certification harness.\n"
                                     "int __rawrxd_fault_probe = \"this is deliberately not an integer\";\n";
            entry.second += fault;

            const fs::path target = root / fs::path(entry.first);
            std::string writeError;
            if (!writeTextFile(target, entry.second, writeError)) {
                result.failedStage = "write";
                result.error = writeError;
                return false;
            }

            MutationRecord record;
            record.path = entry.first;
            record.action = "inject";
            record.reason = "injected fault for the certification harness";
            record.sha256Before = sha256OfBytes(entry.second.substr(0, entry.second.size() - fault.size()));
            record.sha256After = sha256OfBytes(entry.second);
            record.bytesAfter = entry.second.size();
            std::string ledgerError;
            ledger.record(record, ledgerError);
            result.generatedFiles.push_back(entry.first); // the faulted file, so it is visible in the receipt
            break;
        }
    }

    std::string error;
    std::string authorizationReason;
    if (!authorizeWrite("CMakeLists.txt", renderCMakeLists(result.plan, projectName, effective), authorizationReason)) {
        result.failedStage = "write";
        result.error = "the authorisation gate refused a write: " + authorizationReason;
        return false;
    }
    if (!writeTextFile(root / "CMakeLists.txt", renderCMakeLists(result.plan, projectName, effective), error)) {
        result.failedStage = "write";
        result.error = error;
        return false;
    }

    return true;
}

bool ZeroToExePipeline::buildProject(PipelineResult& result)
{
    m_toolchain = detectToolchain();
    result.toolchainDetail = m_toolchain.detail;
    if (!m_toolchain.found) {
        result.failedStage = "build";
        result.error = "no usable toolchain: " + m_toolchain.detail;
        return false;
    }

    // The build is driven by CMake, which is on the command allowlist. The
    // check is recorded so the receipt shows that the tool execution was
    // authorised rather than merely allowed.
    const AuthorizationDecision commandDecision = AuthorizationGate::checkCommand(m_toolchain.cmakePath);
    if (!commandDecision.allowed) {
        result.blockedOperations.push_back("run " + m_toolchain.cmakePath + ": " + commandDecision.reason);
        result.failedStage = "build";
        result.error = "the authorisation gate refused the build command: " + commandDecision.reason;
        return false;
    }

    const fs::path root = fs::path(m_options.outputDir);
    const fs::path buildDir = root / "build";
    const std::string projectName = sanitizeIdentifier(result.plan.projectName, "GeneratedApp");

    std::vector<std::string> configureArgs = {"-S", root.string(), "-B", buildDir.string(), "-G", m_toolchain.generator};
    if (m_toolchain.generator.rfind("Visual Studio", 0) == 0) {
        configureArgs.emplace_back("-A");
        configureArgs.emplace_back("x64");
    }

    ProcessResult configure =
        ProcessRunner::run(m_toolchain.cmakePath, configureArgs, root.string(), m_options.buildTimeoutMs);
    result.build.output += configure.stdoutText;
    result.build.output += configure.stderrText;
    if (!configure.started) {
        result.failedStage = "build";
        result.error = "cmake configure could not start: " + configure.error;
        return false;
    }
    if (configure.exitCode != 0) {
        result.failedStage = "build";
        result.error = "cmake configure failed with exit code " + std::to_string(configure.exitCode);
        result.build.errors = parseMsvcErrors(result.build.output);
        return false;
    }

    const auto buildStart = std::chrono::steady_clock::now();
    ProcessResult build = ProcessRunner::run(m_toolchain.cmakePath,
                                             {"--build", buildDir.string(), "--config", "Release"},
                                             root.string(), m_options.buildTimeoutMs);
    const auto buildEnd = std::chrono::steady_clock::now();
    result.build.durationMs = static_cast<unsigned long long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(buildEnd - buildStart).count());
    result.build.output += build.stdoutText;
    result.build.output += build.stderrText;
    result.build.exitCode = build.exitCode;
    result.build.success = build.started && build.exitCode == 0;
    result.build.errors = parseMsvcErrors(result.build.output);

    if (result.build.success) {
        const std::vector<fs::path> candidates = {buildDir / "Release" / (projectName + ".exe"),
                                                  buildDir / (projectName + ".exe")};
        for (const fs::path& candidate : candidates) {
            std::error_code ec;
            if (fs::exists(candidate, ec)) {
                result.build.executablePath = candidate.string();
                break;
            }
        }
        if (result.build.executablePath.empty()) {
            result.build.success = false;
            result.failedStage = "build";
            result.error = "the build reported success but no executable was produced";
        }
    }

    if (!result.build.success) {
        result.failedStage = "build";
        if (result.error.empty()) {
            result.error = "the build failed with exit code " + std::to_string(build.exitCode);
        }
    }
    return result.build.success;
}

bool ZeroToExePipeline::repairProject(PipelineResult& result, int round)
{
    const auto roundStart = std::chrono::steady_clock::now();
    const unsigned long long callsBefore = m_result.modelCalls;

    RepairRound telemetry;
    telemetry.round = round;
    telemetry.fingerprint = diagnosticsFingerprint(result.build.errors);
    for (const CompilerError& err : result.build.errors) {
        telemetry.errorCodes.push_back(err.code);
    }
    std::sort(telemetry.errorCodes.begin(), telemetry.errorCodes.end());
    telemetry.errorCodes.erase(std::unique(telemetry.errorCodes.begin(), telemetry.errorCodes.end()),
                               telemetry.errorCodes.end());

    auto finish = [&](bool ok) {
        const auto roundEnd = std::chrono::steady_clock::now();
        telemetry.durationMs = static_cast<unsigned long long>(
            std::chrono::duration_cast<std::chrono::milliseconds>(roundEnd - roundStart).count());
        telemetry.modelCalls = m_result.modelCalls - callsBefore;
        m_result.repairRounds.push_back(telemetry);
        appendTelemetry(telemetry);
        return ok;
    };

    if (result.build.errors.empty()) {
        telemetry.error = "the build failed but no compiler diagnostics could be extracted";
        telemetry.aborted = true;
        result.failedStage = "repair";
        result.error = telemetry.error;
        finish(false);
        return false;
    }

    // The primary candidates are the diagnostics most likely to be the cause.
    // The full log stays in the receipt, but only the primary candidates are
    // handed to the model, so a cascade cannot bury the root cause.
    const std::vector<CompilerError> primary = primaryCompilerErrors(result.build.output);

    // Group the diagnostics per file, keeping the order the compiler reported
    // them in.
    std::vector<std::string> files;
    std::vector<std::vector<CompilerError>> perFile;
    std::vector<CompilerError> linkErrors;

    const fs::path root = fs::path(m_options.outputDir);
    const fs::path resolvedRoot = fs::weakly_canonical(root);

    for (const CompilerError& err : primary) {
        if (err.kind == DiagnosticKind::Link) {
            linkErrors.push_back(err);
            continue;
        }
        std::string relative = err.file;
        std::error_code ec;
        const fs::path absolute = fs::weakly_canonical(fs::absolute(fs::path(err.file), ec), ec);
        if (!absolute.empty() && !resolvedRoot.empty() && absolute.string().rfind(resolvedRoot.string(), 0) == 0) {
            relative = fs::relative(absolute, resolvedRoot).generic_string();
        }

        auto it = std::find(files.begin(), files.end(), relative);
        if (it == files.end()) {
            files.push_back(relative);
            perFile.emplace_back();
            it = files.end() - 1;
        }
        perFile[static_cast<size_t>(it - files.begin())].push_back(err);
    }

    // A GUI project whose code has no GUI entry point will not link. That is a
    // real linker diagnostic, so it is synthesised here rather than letting the
    // project fail with a confusing error.
    if (result.plan.kind == TargetKind::Gui && m_result.entryPoint != EntryPointKind::Gui && linkErrors.empty()) {
        CompilerError synthetic;
        synthetic.kind = DiagnosticKind::Link;
        synthetic.code = "LNK2001";
        synthetic.message = "unresolved external symbol WinMain referenced in function \"wWinMainCRTStartup\"";
        linkErrors.push_back(synthetic);
    }

    std::vector<std::pair<std::string, std::string>> before = m_fileContents;

    auto applyRegenerated = [&](const std::string& path, const std::string& content) -> bool {
        for (auto& entry : m_fileContents) {
            if (entry.first == path) {
                entry.second = content;
                return true;
            }
        }
        return false;
    };

    for (size_t i = 0; i < files.size(); ++i) {
        const std::string& path = files[i];
        const auto it = std::find_if(m_fileContents.begin(), m_fileContents.end(),
                                     [&](const auto& entry) { return entry.first == path; });
        if (it == m_fileContents.end()) {
            continue; // the diagnostic points at a file the model did not produce
        }

        std::ostringstream user;
        user << "The file " << path << " failed to compile.\n\n";
        user << "Current content:\n```cpp\n" << it->second << "\n```\n\n";
        user << "Compiler output:\n";
        for (const CompilerError& err : perFile[i]) {
            user << path << "(" << err.line << "," << err.column << "): error " << err.code << ": " << err.message << "\n";
        }

        // The source line the compiler pointed at. A diagnostic that names a
        // line and quotes the line is a far smaller thing to reason about than
        // a diagnostic that names a line and leaves the reader to find it.
        bool quotedAny = false;
        for (const CompilerError& err : perFile[i]) {
            if (err.line <= 0) {
                continue;
            }
            std::istringstream lines(it->second);
            std::string line;
            uint32_t number = 0;
            uint32_t first = (err.line > 2) ? (err.line - 2) : 1;
            uint32_t last = err.line + 2;
            std::ostringstream quoted;
            while (std::getline(lines, line)) {
                ++number;
                if (number < first || number > last) {
                    continue;
                }
                quoted << "  " << number << " | " << line << "\n";
            }
            if (!quoted.str().empty()) {
                user << "\nThe offending lines around " << err.line << ":\n" << quoted.str();
                quotedAny = true;
            }
        }
        if (!quotedAny) {
            user << "\n";
        }

        // When the same failure keeps coming back, say so. A model that
        // rewrites the same file the same way is not making progress.
        std::string seenBefore;
        for (const RepairRound& previous : result.repairRounds) {
            if (previous.round < round &&
                std::find(previous.errorCodes.begin(), previous.errorCodes.end(), perFile[i].front().code) !=
                    previous.errorCodes.end()) {
                seenBefore = perFile[i].front().code;
                break;
            }
        }
        if (!seenBefore.empty()) {
            user << "\nThis error (" << seenBefore << ") has already been reported and the previous attempt did not "
                    "fix it. Take a different approach: use the simplest correct Win32 API call rather than trying to "
                    "extend the previous code.\n";
        }
        user << "\nReturn the corrected complete file.\n";

        std::string error;
        const std::string raw = callModel((std::string(kRepairSystemPrompt) + kWindowsApiRules).c_str(), user.str(), error);
        if (raw.empty()) {
            telemetry.error = "the repair request failed: " + error;
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            finish(false);
            return false;
        }

        std::string repairedPath;
        std::string repairedContent;
        if (!extractFirstFileBlock(raw, repairedPath, repairedContent) || trim(repairedContent).empty()) {
            telemetry.error = "the repair response did not contain a usable file block";
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            finish(false);
            return false;
        }
        applyRegenerated(path, repairedContent);
    }

    // Linker errors are not attributable to a single file, so the whole project
    // is shown to the model and it names the file that has to change.
    if (!linkErrors.empty()) {
        std::ostringstream user;
        user << "The project failed to LINK.\n\n";
        user << "Linker output:\n";
        for (const CompilerError& err : linkErrors) {
            user << "error " << err.code << ": " << err.message << "\n";
        }

        // The linker names the symbol, and the symbol is what has to be
        // resolved. Naming it explicitly turns a vague instruction into a
        // specific one.
        std::vector<std::string> symbols;
        for (const CompilerError& err : linkErrors) {
            const size_t open = err.message.find('\'');
            const size_t close = err.message.find('\'', open == std::string::npos ? 0 : open + 1);
            if (open != std::string::npos && close != std::string::npos && close > open + 1) {
                const std::string symbol = err.message.substr(open + 1, close - open - 1);
                if (std::find(symbols.begin(), symbols.end(), symbol) == symbols.end()) {
                    symbols.push_back(symbol);
                }
            }
        }
        if (!symbols.empty()) {
            user << "\nThe symbols the linker complained about:\n";
            for (const std::string& symbol : symbols) {
                user << "  - " << symbol << "\n";
            }
            user << "\nIf the linker says a symbol is defined more than once, find every definition of it in the "
                    "project and keep exactly one. If the linker says a symbol cannot be resolved, define it in "
                    "exactly one file and declare it in the header, or make sure the entry point is defined once.\n";
        }

        user << "\nThe full project:\n";
        for (const auto& entry : m_fileContents) {
            user << "--- " << entry.first << " ---\n" << entry.second << "\n\n";
        }
        user << "\nReturn the single file that must change, as a file block, with the correction applied.\n";

        std::string error;
        const std::string raw = callModel((std::string(kRepairSystemPrompt) + kWindowsApiRules).c_str(), user.str(), error);
        if (raw.empty()) {
            telemetry.error = "the linker repair request failed: " + error;
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            finish(false);
            return false;
        }

        std::string repairedPath;
        std::string repairedContent;
        if (!extractFirstFileBlock(raw, repairedPath, repairedContent) || trim(repairedContent).empty()) {
            telemetry.error = "the linker repair response did not contain a usable file block";
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            finish(false);
            return false;
        }
        if (!applyRegenerated(repairedPath, repairedContent)) {
            // The model named a file that is not part of the project.
            telemetry.error = "the linker repair named an unknown file: " + repairedPath;
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            finish(false);
            return false;
        }
    }

    // Measure the patch before anything is written, so an oversized repair is
    // refused rather than applied and then rolled back.
    std::size_t patchBytes = 0;
    for (size_t i = 0; i < m_fileContents.size(); ++i) {
        if (m_fileContents[i].second != before[i].second) {
            patchBytes += m_fileContents[i].second.size() + before[i].second.size();
        }
    }
    telemetry.patchBytes = patchBytes;
    if (patchBytes > m_options.maxPatchBytes) {
        telemetry.error = "the proposed repair changed " + std::to_string(patchBytes) +
                          " bytes, which is over the limit of " + std::to_string(m_options.maxPatchBytes);
        telemetry.aborted = true;
        result.failedStage = "repair";
        result.error = telemetry.error;
        m_fileContents = before; // the change is discarded before it reaches the disk
        finish(false);
        return false;
    }

    // Write the repaired files back out, recording every mutation.
    MutationLedger ledger(m_options.ledgerPath);
    for (const auto& entry : m_fileContents) {
        const AuthorizationDecision decision = AuthorizationGate::checkFileWrite(entry.first);
        if (!decision.allowed) {
            result.blockedOperations.push_back("write " + entry.first + ": " + decision.reason);
            telemetry.error = "the authorisation gate refused a repair write: " + decision.reason;
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            m_fileContents = before;
            finish(false);
            return false;
        }

        const fs::path target = root / fs::path(entry.first);
        if (!isSafeRelativePath(entry.first)) {
            telemetry.error = "refused to write unsafe path " + entry.first;
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            m_fileContents = before;
            finish(false);
            return false;
        }
        std::string error;
        std::string authorizationReason;
        if (!authorizeWrite(entry.first, entry.second, authorizationReason)) {
            telemetry.error = "the authorisation gate refused a repair write: " + authorizationReason;
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = telemetry.error;
            m_fileContents = before;
            finish(false);
            return false;
        }
        if (!writeTextFile(target, entry.second, error)) {
            telemetry.error = error;
            telemetry.aborted = true;
            result.failedStage = "repair";
            result.error = error;
            m_fileContents = before;
            finish(false);
            return false;
        }
    }

    for (size_t i = 0; i < m_fileContents.size(); ++i) {
        if (m_fileContents[i].second != before[i].second) {
            telemetry.filesChanged.push_back(m_fileContents[i].first);
            telemetry.madeProgress = true;

            MutationRecord record;
            record.path = m_fileContents[i].first;
            record.action = "replace";
            record.reason = "repair round " + std::to_string(round);
            record.sha256Before = sha256OfBytes(before[i].second);
            record.sha256After = sha256OfBytes(m_fileContents[i].second);
            record.bytesAfter = m_fileContents[i].second.size();
            record.round = round;
            std::string ledgerError;
            ledger.record(record, ledgerError);
        }
    }

    return finish(true);
}

bool ZeroToExePipeline::rollbackToGenerated(PipelineResult& result)
{
    if (m_generatedContents.empty()) {
        return false;
    }

    const fs::path root = fs::path(m_options.outputDir);
    MutationLedger ledger(m_options.ledgerPath);
    bool allRestored = true;

    for (const auto& entry : m_generatedContents) {
        const auto current = std::find_if(m_fileContents.begin(), m_fileContents.end(),
                                          [&](const auto& candidate) { return candidate.first == entry.first; });
        if (current == m_fileContents.end() || current->second == entry.second) {
            continue; // already in its original state
        }

        const AuthorizationDecision decision = AuthorizationGate::checkFileWrite(entry.first);
        if (!decision.allowed) {
            result.blockedOperations.push_back("rollback " + entry.first + ": " + decision.reason);
            allRestored = false;
            continue;
        }

        std::string error;
        if (!writeTextFile(root / fs::path(entry.first), entry.second, error)) {
            result.error = "rollback failed for " + entry.first + ": " + error;
            allRestored = false;
            continue;
        }

        MutationRecord record;
        record.path = entry.first;
        record.action = "rollback";
        record.reason = "restore the generated content after an aborted repair";
        record.sha256Before = sha256OfBytes(current->second);
        record.sha256After = sha256OfBytes(entry.second);
        record.bytesAfter = entry.second.size();
        std::string ledgerError;
        ledger.record(record, ledgerError);

        current->second = entry.second;
        result.rolledBackFiles.push_back(entry.first);
    }

    result.rollbackPerformed = !result.rolledBackFiles.empty();
    return allRestored;
}

bool ZeroToExePipeline::runExecutable(PipelineResult& result)
{
    const fs::path exe = fs::path(result.build.executablePath);
    std::error_code ec;
    if (!fs::exists(exe, ec)) {
        result.failedStage = "run";
        result.error = "the executable disappeared before it could be launched";
        return false;
    }

    const auto start = std::chrono::steady_clock::now();

    if (result.plan.kind == TargetKind::Console) {
        const ProcessResult run =
            ProcessRunner::run(exe.string(), {}, m_options.outputDir, static_cast<unsigned>(m_options.runTimeoutMs));
        const auto end = std::chrono::steady_clock::now();
        result.run.durationMs = static_cast<unsigned long long>(
            std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count());
        result.run.launched = run.started;
        result.run.exitCode = run.exitCode;
        result.run.timedOut = run.timedOut;
        result.run.stdoutText = run.stdoutText;
        result.run.stderrText = run.stderrText;
        if (!run.started) {
            result.failedStage = "run";
            result.error = "the executable could not be launched: " + run.error;
            return false;
        }
        return true;
    }

    // GUI target: launch, wait for a real top-level window owned by the child
    // process, then close it.
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION pi{};

    std::string commandLine = "\"" + exe.string() + "\"";
    std::vector<char> mutableLine(commandLine.begin(), commandLine.end());
    mutableLine.push_back('\0');

    const BOOL created = CreateProcessA(nullptr, mutableLine.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                                        m_options.outputDir.c_str(), &startup, &pi);
    if (!created) {
        result.failedStage = "run";
        result.error = "the GUI executable could not be launched (Win32 error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    result.run.launched = true;

    WindowProbe probe;
    const DWORD deadline = GetTickCount() + static_cast<DWORD>(m_options.windowProbeMs);
    bool exited = false;
    while (GetTickCount() < deadline) {
        probe = WindowProbe();
        probe.pid = pi.dwProcessId;
        EnumWindows(&enumWindowsCallback, reinterpret_cast<LPARAM>(&probe));
        if (probe.found) {
            break;
        }
        if (WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0) {
            exited = true;
            break; // the process exited before it produced a window
        }
    }

    result.run.windowFound = probe.found;
    result.run.windowClass = narrow(probe.className);
    result.run.windowTitle = narrow(probe.title);

    if (probe.found) {
        // Close the window politely and wait for the process to exit. A well
        // behaved Win32 application handles WM_DESTROY by posting WM_QUIT.
        PostMessageW(probe.hwnd, WM_CLOSE, 0, 0);
        if (WaitForSingleObject(pi.hProcess, 8000) == WAIT_TIMEOUT) {
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 5000);
            result.run.error = "the application did not exit after its window was closed; it was terminated";
        } else {
            result.run.closedCleanly = true;
        }
    } else if (!exited) {
        if (WaitForSingleObject(pi.hProcess, 2000) == WAIT_TIMEOUT) {
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 5000);
        }
    }

    DWORD exitCode = 0;
    if (GetExitCodeProcess(pi.hProcess, &exitCode)) {
        result.run.exitCode = static_cast<int>(exitCode);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    const auto end = std::chrono::steady_clock::now();
    result.run.durationMs = static_cast<unsigned long long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count());

    return true;
}

bool ZeroToExePipeline::verifyConsole(PipelineResult& result)
{
    for (const std::string& marker : result.plan.expectedStdout) {
        if (result.run.stdoutText.find(marker) == std::string::npos) {
            result.failedStage = "verify";
            result.failureClass = FailureClass::Runtime;
            result.error = "the program did not print the expected line: " + marker;
            return false;
        }
    }
    if (result.run.exitCode != 0) {
        result.failedStage = "verify";
        result.failureClass = FailureClass::Runtime;
        result.error = "the program exited with code " + std::to_string(result.run.exitCode);
        return false;
    }
    return true;
}

bool ZeroToExePipeline::verifyGui(PipelineResult& result)
{
    if (!result.run.windowFound) {
        result.failedStage = "verify";
        result.failureClass = FailureClass::Runtime;
        result.error = "the application did not create a visible top-level window";
        return false;
    }
    if (!result.plan.windowClass.empty() && result.run.windowClass != result.plan.windowClass) {
        result.failedStage = "verify";
        result.failureClass = FailureClass::Runtime;
        result.error = "the window class was '" + result.run.windowClass + "' but the plan declared '" +
                       result.plan.windowClass + "'";
        return false;
    }
    if (!result.plan.windowTitle.empty() && result.run.windowTitle != result.plan.windowTitle) {
        result.failedStage = "verify";
        result.failureClass = FailureClass::Runtime;
        result.error = "the window title was '" + result.run.windowTitle + "' but the plan declared '" +
                       result.plan.windowTitle + "'";
        return false;
    }
    return true;
}

PipelineResult ZeroToExePipeline::run()
{
    m_result.modelUsed = m_options.model;

    auto stage = [&](const char* name, bool ok, unsigned long long ms, const std::string& detail) {
        StepRecord record;
        record.name = name;
        record.ok = ok;
        record.durationMs = ms;
        record.detail = detail;
        m_result.steps.push_back(record);
    };

    if (!planProject(m_result)) {
        stage("plan", false, 0, m_result.error);
        return m_result;
    }
    stage("plan", true, 0, std::to_string(m_result.plan.files.size()) + " files planned");

    if (!generateSources(m_result)) {
        stage("generate", false, 0, m_result.error);
        return m_result;
    }
    stage("generate", true, 0, std::to_string(m_result.generatedFiles.size()) + " files generated");
    m_generatedContents = m_fileContents; // the state a rollback restores

    if (!preflightIncludes(m_result)) {
        stage("preflight", false, 0, m_result.error);
        return m_result;
    }
    stage("preflight", true, 0, "every include resolves");

    if (!writeProject(m_result)) {
        stage("write", false, 0, m_result.error);
        return m_result;
    }
    stage("write", true, 0, "project written to " + m_options.outputDir);

    int round = 0;
    int stalledRounds = 0;
    std::string previousFingerprint;
    rawrxd::build::RepeatedFailureDetector repeatedFailures;

    // Aborts the loop and restores the project to the state it was in before
    // the first repair attempt.
    auto abortRepair = [&](const std::string& reason) {
        m_result.failedStage = "repair";
        m_result.error = reason;
        m_result.repeatedFailureAbort = repeatedFailures.repeated(
            static_cast<std::size_t>(m_options.maxRepeatedFailures));
        rollbackToGenerated(m_result);
        stage("repair", false, 0, reason);
        return m_result;
    };

    while (true) {
        m_result.error.clear();
        m_result.failedStage.clear();

        const bool built = buildProject(m_result);
        if (built) {
            break;
        }

        // The same failure coming back is the signal that the loop is not
        // making progress, whatever the model claims.
        const std::vector<rawrxd::build::Diagnostic> parsed =
            rawrxd::build::parse_msvc_diagnostics(m_result.build.output);
        repeatedFailures.observe(parsed);
        if (repeatedFailures.repeated(static_cast<std::size_t>(m_options.maxRepeatedFailures))) {
            return abortRepair("the same build failure has come back " +
                               std::to_string(repeatedFailures.currentOccurrences()) +
                               " times; the repair loop was stopped");
        }

        if (round >= m_options.maxRepairRounds) {
            m_result.failedStage = "build";
            m_result.error = "the build still failed after " + std::to_string(round) + " repair round(s)";
            m_result.failureClass = FailureClass::Syntax;
            stage("build", false, m_result.build.durationMs, m_result.error);
            rollbackToGenerated(m_result);
            return m_result;
        }

        const std::string fingerprint = diagnosticsFingerprint(m_result.build.errors);
        const bool diagnosticsChanged = (fingerprint != previousFingerprint);
        previousFingerprint = fingerprint;

        ++round;
        m_result.build.repairRounds = round;

        if (!repairProject(m_result, round)) {
            stage("repair", false, 0, m_result.error);
            rollbackToGenerated(m_result);
            return m_result;
        }

        RepairRound& telemetry = m_result.repairRounds.back();
        telemetry.diagnosticsChanged = diagnosticsChanged;
        telemetry.stalled = !telemetry.madeProgress && !diagnosticsChanged;
        if (telemetry.stalled) {
            ++stalledRounds;
        } else {
            stalledRounds = 0;
        }

        stage("repair", true, telemetry.durationMs,
              "repair round " + std::to_string(round) + ": " + std::to_string(telemetry.filesChanged.size()) +
                  " file(s) changed" + (telemetry.stalled ? " (stalled)" : ""));

        if (stalledRounds >= m_options.maxStalledRounds) {
            return abortRepair("the repair loop stalled: " + std::to_string(stalledRounds) +
                               " consecutive round(s) changed no file and produced no new diagnostics");
        }

        // The build output is replaced, not appended, so the next round only
        // reports the newest diagnostics.
        m_result.build.output.clear();
        m_result.build.errors.clear();
    }

    stage("build", true, m_result.build.durationMs, "built " + m_result.build.executablePath);

    if (!runExecutable(m_result)) {
        stage("run", false, m_result.run.durationMs, m_result.error);
        m_result.failureClass = FailureClass::Runtime;
        return m_result;
    }
    stage("run", true, m_result.run.durationMs, "executable launched");

    const bool verified = (m_result.plan.kind == TargetKind::Gui) ? verifyGui(m_result) : verifyConsole(m_result);
    if (!verified) {
        stage("verify", false, m_result.run.durationMs, m_result.error);
        return m_result;
    }
    stage("verify", true, m_result.run.durationMs, "the running application was verified");

    m_result.executablePath = m_result.build.executablePath;
    m_result.executableSha256 = sha256OfFile(m_result.executablePath, m_result.executableSize);
    m_result.success = true;
    return m_result;
}

std::string renderReceipt(const PipelineResult& result)
{
    json receipt;
    receipt["success"] = result.success;
    receipt["failed_stage"] = result.failedStage;
    receipt["error"] = result.error;
    receipt["failure_class"] = failureClassName(result.failureClass);
    receipt["model"] = result.modelUsed;
    receipt["model_calls"] = result.modelCalls;
    receipt["model_prompt_tokens"] = result.modelPromptTokens;
    receipt["model_eval_tokens"] = result.modelEvalTokens;
    receipt["toolchain"] = result.toolchainDetail;
    receipt["entry_point"] = (result.entryPoint == EntryPointKind::Gui)     ? "gui"
                             : (result.entryPoint == EntryPointKind::Console) ? "console"
                                                                               : "unknown";
    receipt["plan_kind_mismatch"] = result.planKindMismatch;

    json plan;
    plan["valid"] = result.plan.valid;
    plan["project_name"] = result.plan.projectName;
    plan["kind"] = (result.plan.kind == TargetKind::Gui) ? "gui" : "console";
    plan["window_class"] = result.plan.windowClass;
    plan["window_title"] = result.plan.windowTitle;
    plan["expected_stdout"] = result.plan.expectedStdout;
    json files = json::array();
    for (const PlannedFile& file : result.plan.files) {
        files.push_back(json{{"path", file.path}, {"purpose", file.purpose}});
    }
    plan["files"] = files;
    receipt["plan"] = plan;

    receipt["generated_files"] = result.generatedFiles;

    json build;
    build["success"] = result.build.success;
    build["exit_code"] = result.build.exitCode;
    build["duration_ms"] = result.build.durationMs;
    build["executable"] = result.build.executablePath;
    build["repair_rounds"] = result.build.repairRounds;
    json errors = json::array();
    for (const CompilerError& err : result.build.errors) {
        errors.push_back(json{{"file", err.file},
                              {"line", err.line},
                              {"column", err.column},
                              {"code", err.code},
                              {"message", err.message},
                              {"kind", err.kind == DiagnosticKind::Link ? "link" : "compile"},
                              {"class", failureClassName(classifyDiagnostic(err))}});
    }
    build["diagnostics"] = errors;
    receipt["build"] = build;

    json rounds = json::array();
    for (const RepairRound& round : result.repairRounds) {
        rounds.push_back(json{{"round", round.round},
                              {"error_codes", round.errorCodes},
                              {"fingerprint", round.fingerprint},
                              {"files_changed", round.filesChanged},
                              {"made_progress", round.madeProgress},
                              {"diagnostics_changed", round.diagnosticsChanged},
                              {"stalled", round.stalled},
                              {"repeated", round.repeated},
                              {"aborted", round.aborted},
                              {"patch_bytes", round.patchBytes},
                              {"error", round.error},
                              {"duration_ms", round.durationMs},
                              {"model_calls", round.modelCalls}});
    }
    receipt["repair_rounds"] = rounds;

    json run;
    run["launched"] = result.run.launched;
    run["exit_code"] = result.run.exitCode;
    run["timed_out"] = result.run.timedOut;
    run["window_found"] = result.run.windowFound;
    run["window_class"] = result.run.windowClass;
    run["window_title"] = result.run.windowTitle;
    run["closed_cleanly"] = result.run.closedCleanly;
    run["stdout"] = result.run.stdoutText;
    run["stderr"] = result.run.stderrText;
    run["error"] = result.run.error;
    run["duration_ms"] = result.run.durationMs;
    receipt["run"] = run;

    json steps = json::array();
    for (const StepRecord& step : result.steps) {
        steps.push_back(json{{"name", step.name}, {"ok", step.ok}, {"duration_ms", step.durationMs}, {"detail", step.detail}});
    }
    receipt["steps"] = steps;

    json artifact;
    artifact["path"] = result.executablePath;
    artifact["sha256"] = result.executableSha256;
    artifact["size_bytes"] = result.executableSize;
    receipt["artifact"] = artifact;

    if (!result.mutationLedgerPath.empty()) {
        receipt["mutation_ledger"] = result.mutationLedgerPath;
    }

    json safety;
    safety["rollback_performed"] = result.rollbackPerformed;
    safety["rolled_back_files"] = result.rolledBackFiles;
    safety["blocked_operations"] = result.blockedOperations;
    safety["repeated_failure_abort"] = result.repeatedFailureAbort;
    receipt["safety"] = safety;

    return receipt.dump(2);
}

} // namespace rawrxd::agentcore
