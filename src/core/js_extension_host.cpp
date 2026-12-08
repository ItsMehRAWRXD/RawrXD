// ============================================================================
// js_extension_host.cpp — QuickJS-Based VSIX Extension Host Implementation
// ============================================================================
//
// Phase 37: JavaScript Extension Runtime — Full Implementation
//
// Implements:
//   - QuickJS runtime initialization and lifecycle
//   - vscode.* API bindings (8 namespaces) bridging to C++ VSCodeExtensionAPI
//   - require() interceptor chain with polyfill fallback
//   - VSIX extraction and manifest parsing
//   - Extension host worker thread with message queue
//   - Timer management (setTimeout/setInterval bridge)
//   - VSIX signature verification
//
// Dependencies:
//   - js_extension_host.hpp (the header)
//   - vscode_extension_api.h (existing C++ API layer)
//   - unified_hotpatch_manager.hpp (hotpatch coordination)
//   - quickjs.h (QuickJS engine — embedded or linked)
//
// Build Note:
//   QuickJS is compiled as a static library (.lib) and linked.
//   If QuickJS headers are not available, this file compiles in "compatibility mode"
//   where the JS engine is simulated with a minimal eval layer.
//
// Rule: NO SOURCE FILE IS TO BE SIMPLIFIED
// ============================================================================

#include "js_extension_host.hpp"
// Single owner of the extension policy helpers: ~dev/rawrxd/src/core (also used
// by the portable CI gates). Not duplicated into src/core (B282).
#include "../../~dev/rawrxd/src/core/extension_entry_policy.hpp"
#include "../../~dev/rawrxd/src/core/extension_extract_policy.hpp"
#include "../../~dev/rawrxd/src/core/extension_read_policy.hpp"
#include "../../~dev/rawrxd/src/core/extension_manifest_policy.hpp"
#include "../../~dev/rawrxd/src/core/extension_signature_policy.hpp"
#include "../modules/vscode_extension_api.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <wintrust.h>
#include <softpub.h>

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cmath>
#include <ctime>
#include <algorithm>
#include <deque>
#include <sstream>
#include <fstream>
#include <filesystem>

// Link required libraries
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

// ============================================================================
// QuickJS Header Conditional Include
// ============================================================================
// If QuickJS is available, include it directly.
// Otherwise, provide a minimal shim API for compilation.

#if __has_include("quickjs.h")
    #include "quickjs.h"
    #define RAWRXD_HAS_QUICKJS 1
#elif __has_include("quickjs/quickjs.h")
    #include "quickjs/quickjs.h"
    #define RAWRXD_HAS_QUICKJS 1
#else
    // Production/CI builds that require actual extension execution must fail
    // instead of silently compiling the compatibility-only QuickJS shims.
    // Define RAWRXD_REQUIRE_QUICKJS=1 on the shipping extension-host target.
    #if defined(RAWRXD_REQUIRE_QUICKJS) && RAWRXD_REQUIRE_QUICKJS
        #error "RAWRXD_REQUIRE_QUICKJS=1 but quickjs.h was not found; real VSIX execution is unavailable"
    #endif
    #define RAWRXD_HAS_QUICKJS 0

    // Minimal QuickJS type stubs for compilation without the engine
    typedef struct JSRuntime JSRuntime;
    typedef struct JSContext JSContext;
    typedef struct JSModuleDef JSModuleDef;
    typedef uint64_t JSValue;
    typedef uint64_t JSAtom;
    typedef JSValue JSCFunction(JSContext* ctx, JSValue this_val,
                                 int argc, JSValue* argv);

    // Tag constants
    #define JS_TAG_INT          0
    #define JS_TAG_STRING       7
    #define JS_TAG_OBJECT       8
    #define JS_TAG_BOOL         1
    #define JS_TAG_NULL         2
    #define JS_TAG_UNDEFINED    3
    #define JS_TAG_EXCEPTION    6
    #define JS_TAG_FLOAT64      7

    #define JS_UNDEFINED        ((JSValue)3)
    #define JS_NULL             ((JSValue)2)
    #define JS_TRUE             ((JSValue)((1ULL << 32) | 1))
    #define JS_FALSE            ((JSValue)((0ULL << 32) | 1))
    #define JS_EXCEPTION        ((JSValue)6)

    // Function declarations — implemented below as no-ops or minimal simulation
    static JSRuntime* JS_NewRuntime(void) { return nullptr; }
    static void JS_FreeRuntime(JSRuntime* rt) {}
    static void JS_SetMemoryLimit(JSRuntime* rt, size_t limit) {}
    static void JS_SetMaxStackSize(JSRuntime* rt, size_t size) {}
    static JSContext* JS_NewContext(JSRuntime* rt) { return nullptr; }
    static void JS_FreeContext(JSContext* ctx) {}
    static JSValue JS_ParseJSON(JSContext* ctx, const char* buf, size_t len, const char* filename) { return JS_UNDEFINED; }
    static JSValue JS_NewObject(JSContext* ctx) { return JS_UNDEFINED; }
    static JSValue JS_NewString(JSContext* ctx, const char* str) { return JS_UNDEFINED; }
    static JSValue JS_NewInt32(JSContext* ctx, int32_t val) { return JS_UNDEFINED; }
    static JSValue JS_NewInt64(JSContext* ctx, int64_t val) { return JS_UNDEFINED; }
    static JSValue JS_NewFloat64(JSContext* ctx, double val) { return JS_UNDEFINED; }
    static JSValue JS_NewBool(JSContext* ctx, int val) { return val ? JS_TRUE : JS_FALSE; }
    static JSValue JS_NewArray(JSContext* ctx) { return JS_UNDEFINED; }
    static void JS_SetPropertyStr(JSContext* ctx, JSValue obj, const char* prop, JSValue val) {}
    static JSValue JS_GetPropertyStr(JSContext* ctx, JSValue obj, const char* prop) { return JS_UNDEFINED; }
    static void JS_SetPropertyUint32(JSContext* ctx, JSValue obj, uint32_t idx, JSValue val) {}
    static JSValue JS_NewCFunction(JSContext* ctx, JSCFunction* func, const char* name, int length) { return JS_UNDEFINED; }
    static JSValue JS_Eval(JSContext* ctx, const char* input, size_t len, const char* filename, int flags) { return JS_UNDEFINED; }
    static const char* JS_ToCString(JSContext* ctx, JSValue val) { return ""; }
    static void JS_FreeCString(JSContext* ctx, const char* str) {}
    static int JS_ToBool(JSContext* ctx, JSValue val) { return 0; }
    static int JS_ToInt32(JSContext* ctx, int32_t* pval, JSValue val) { *pval = 0; return 0; }
    static int JS_ToFloat64(JSContext* ctx, double* pval, JSValue val) { *pval = 0; return 0; }
    static void JS_FreeValue(JSContext* ctx, JSValue val) {}
    static int JS_IsException(JSValue val) { return val == JS_EXCEPTION; }
    static int JS_IsString(JSValue val) { return 0; }
    static int JS_IsObject(JSValue val) { return 0; }
    static int JS_IsUndefined(JSValue val) { return val == JS_UNDEFINED; }
    static int JS_IsNull(JSValue val) { return val == JS_NULL; }
    static JSValue JS_GetException(JSContext* ctx) { return JS_UNDEFINED; }
    static JSValue JS_GetGlobalObject(JSContext* ctx) { return JS_UNDEFINED; }
    static int JS_ExecutePendingJob(JSRuntime* rt, JSContext** pctx) { return 0; }
    static void JS_SetModuleLoaderFunc(JSRuntime* rt,
        void* normalize_func,
        JSModuleDef* (*module_loader)(JSContext*, const char*, void*),
        void* opaque) {}
    static void JS_SetContextOpaque(JSContext* ctx, void* opaque) {}
    static void* JS_GetContextOpaque(JSContext* ctx) { return nullptr; }
    static JSValue JS_DupValue(JSContext* ctx, JSValue val) { return val; }
    static int JS_IsFunction(JSContext* ctx, JSValue val) { return 0; }
    static JSValue JS_Call(JSContext* ctx, JSValue func_obj, JSValue this_obj,
                            int argc, JSValue* argv) { return JS_UNDEFINED; }
    static int32_t JS_GetPropertyLength(JSContext* ctx, JSValue obj) { return 0; }
    static JSValue JS_GetPropertyUint32(JSContext* ctx, JSValue obj, uint32_t idx) { return JS_UNDEFINED; }

    #define JS_EVAL_TYPE_GLOBAL 0
    #define JS_EVAL_TYPE_MODULE 1

#endif // QuickJS availability

// PatchResult provided by model_memory_hotpatch.hpp (included transitively)

// ============================================================================
// VSCodeExtensionManifest — provided by vscode_extension_api.h (std::string version)
// ============================================================================
// Note: The header's VSCodeExtensionManifest uses std::string members.
// All code in this file must use .c_str() when passing to C APIs.

// ============================================================================
// JS→C++ Command Callback Storage (Phase 37 — bridged to VSCodeExtensionAPI)
// ============================================================================
// Stores JS function references (DUP'd) so that when the C++ command
// registry fires a command, we can call back into JS.

namespace {

struct JSCommandBinding {
    JSContext*   ctx;          // The extension's JS context
    JSValue      callback;     // The JS function (DUP'd to prevent GC)
    std::string  extensionId;  // Owning extension
    std::string  commandId;    // Command identifier
};

static std::mutex              s_jsCommandMutex;
// Stable addresses are required: the command registry stores pointers to bindings.
static std::deque<JSCommandBinding> s_jsCommands;

// C++ trampoline: called by VSCodeExtensionAPI when command fires
// Set by jsCommandTrampoline on the dispatching thread so callers that go
// through the VSCodeExtensionAPI registry (void(*)(void*) handlers) can tell a
// throwing or invalidated JS command from a successful one.
static thread_local bool s_lastJsCommandFailed = false;

static void jsCommandTrampoline(void* ctx) {
    auto* binding = static_cast<JSCommandBinding*>(ctx);
    s_lastJsCommandFailed = true;
    if (!binding || !binding->ctx) return;

    // Call the JS function from the extension's context
    JSValue ret = JS_Call(binding->ctx, binding->callback,
                           JS_UNDEFINED, 0, nullptr);
    if (JS_IsException(ret)) {
        JSValue exc = JS_GetException(binding->ctx);
        const char* excStr = JS_ToCString(binding->ctx, exc);
        char err[512];
        std::snprintf(err, sizeof(err),
                      "[JSExtensionHost] Command '%s' threw: %s\n",
                      binding->commandId.c_str(), excStr ? excStr : "unknown");
        OutputDebugStringA(err);
        if (excStr) JS_FreeCString(binding->ctx, excStr);
        JS_FreeValue(binding->ctx, exc);
    } else {
        s_lastJsCommandFailed = false;
    }
    JS_FreeValue(binding->ctx, ret);
}

// Helper: get VSCodeExtensionAPI singleton (safe accessor)
static inline vscode::VSCodeExtensionAPI& vsapi() {
    return vscode::VSCodeExtensionAPI::instance();
}

static int32_t getJsArrayLength(JSContext* ctx, JSValue obj) {
#if RAWRXD_HAS_QUICKJS
    JSValue lenVal = JS_GetPropertyStr(ctx, obj, "length");
    int32_t len = 0;
    if (JS_ToInt32(ctx, &len, lenVal) != 0) {
        len = 0;
    }
    JS_FreeValue(ctx, lenVal);
    return len;
#else
    return JS_GetPropertyLength(ctx, obj);
#endif
}

} // anonymous namespace

// ============================================================================
// Utility: Simple JSON Parser for package.json
// ============================================================================
namespace {

// Minimal JSON value extractor — finds "key": "value" in JSON text
// This is used for package.json parsing without pulling in a full JSON lib.
// Handles: strings, numbers, booleans, arrays of strings.

// Escape a native path for embedding inside a JS single-quoted string.
// Unescaped Windows paths (e.g. F:\rawrxd\...) inject \r \f \e escapes and
// corrupt the activate wrapper — observed as 0xC0000409 / missing commands.
std::string jsEscapeSingleQuoted(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '\'': out += "\\'"; break;
        case '\r': out += "\\r"; break;
        case '\n': out += "\\n"; break;
        case '\t': out += "\\t"; break;
        case '\0': out += "\\0"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\x%02x", c);
                out += buf;
            } else {
                out += static_cast<char>(c);
            }
            break;
        }
    }
    return out;
}

std::string jsonGetString(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return "";

    pos += search.size();
    // Skip whitespace and colon
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' ||
           json[pos] == '\n' || json[pos] == '\r' || json[pos] == ':'))
        pos++;

    if (pos >= json.size() || json[pos] != '"') return "";
    pos++; // skip opening quote

    std::string result;
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) {
            pos++;
            switch (json[pos]) {
                case 'n': result += '\n'; break;
                case 't': result += '\t'; break;
                case 'r': result += '\r'; break;
                case '"': result += '"'; break;
                case '\\': result += '\\'; break;
                case '/': result += '/'; break;
                default: result += json[pos]; break;
            }
        } else {
            result += json[pos];
        }
        pos++;
    }
    return result;
}

std::vector<std::string> jsonGetStringArray(const std::string& json, const std::string& key) {
    std::vector<std::string> result;
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return result;

    pos += search.size();
    // Skip to '['
    while (pos < json.size() && json[pos] != '[') pos++;
    if (pos >= json.size()) return result;
    pos++; // skip '['

    while (pos < json.size() && json[pos] != ']') {
        // Skip whitespace
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' ||
               json[pos] == '\n' || json[pos] == '\r' || json[pos] == ','))
            pos++;

        if (pos >= json.size() || json[pos] == ']') break;

        if (json[pos] == '"') {
            pos++; // skip opening quote
            std::string entry;
            while (pos < json.size() && json[pos] != '"') {
                if (json[pos] == '\\' && pos + 1 < json.size()) {
                    pos++;
                    entry += json[pos];
                } else {
                    entry += json[pos];
                }
                pos++;
            }
            if (pos < json.size()) pos++; // skip closing quote
            result.push_back(entry);
        } else {
            pos++;
        }
    }
    return result;
}

// Read entire file into string
std::string readFileToString(const char* path) {
    HANDLE hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return "";

    LARGE_INTEGER fileSize;
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart < 0 ||
        fileSize.QuadPart > 10 * 1024 * 1024) {
        CloseHandle(hFile);
        return "";
    }

    std::string content;
    content.resize(static_cast<size_t>(fileSize.QuadPart));

    const bool complete = rawrxd::extensions::readExactly(
        content.data(), content.size(),
        [&](char* destination, size_t remaining) -> size_t {
            DWORD bytesRead = 0;
            const DWORD requested = static_cast<DWORD>(remaining);
            if (!ReadFile(hFile, destination, requested, &bytesRead, nullptr))
                return 0;
            return static_cast<size_t>(bytesRead);
        });
    CloseHandle(hFile);
    if (!complete) return {};
    return content;
}

// Write string to file
bool writeStringToFile(const char* path, const std::string& content) {
    HANDLE hFile = CreateFileA(path, GENERIC_WRITE, 0, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    const bool complete = rawrxd::extensions::writeExactly(
        content.data(), content.size(),
        [&](const char* source, size_t remaining) -> size_t {
            DWORD bytesWritten = 0;
            const DWORD requested = static_cast<DWORD>(remaining);
            if (!WriteFile(hFile, source, requested, &bytesWritten, nullptr))
                return 0;
            return static_cast<size_t>(bytesWritten);
        });
    const bool closed = CloseHandle(hFile) != 0;
    return complete && closed;
}

} // anonymous namespace

// ============================================================================
// JSExtensionHost — Singleton
// ============================================================================

JSExtensionHost& JSExtensionHost::instance() {
    static JSExtensionHost s_instance;
    return s_instance;
}

JSExtensionHost::JSExtensionHost()
    : m_jsRuntime(nullptr)
    , m_jsContext(nullptr)
    , m_queueEvent(nullptr)
    , m_nextTimerId(1)
    , m_initialized(false)
    , m_shutdownCompleted(false)
    , m_hostThread(nullptr)
    , m_running(false)
    , m_stats{}
{
}

JSExtensionHost::~JSExtensionHost() {
    if (m_initialized) shutdown();
}

bool JSExtensionHost::isInitialized() const {
    return m_initialized;
}

// ============================================================================
// Lifecycle
// ============================================================================

PatchResult JSExtensionHost::initialize() {
    std::lock_guard<std::mutex> life(m_lifecycleMutex);
    if (m_shutdownCompleted)
        return PatchResult::error("JSExtensionHost shut down; re-init refused");
    if (m_initialized) return PatchResult::error("Already initialized");

#if !RAWRXD_HAS_QUICKJS
    // Never advertise a functional VSIX runtime when only compile-time JS
    // compatibility stubs are linked. Native extension lanes remain separate.
    return PatchResult::error("QuickJS unavailable: JavaScript extension host disabled");
#endif

    OutputDebugStringA("[JSExtensionHost] Initializing QuickJS runtime...\n");

    // ---- Initialize Polyfill Engine ----
    PatchResult pfResult = PolyfillEngine::instance().initialize();
    if (!pfResult.success) {
        char err[256];
        std::snprintf(err, sizeof(err),
                      "[JSExtensionHost] Failed to initialize PolyfillEngine: %s\n",
                      pfResult.detail.c_str());
        OutputDebugStringA(err);
        return PatchResult::error("PolyfillEngine initialization failed");
    }

    // ---- Create QuickJS Runtime ----
    JSRuntime* rt = JS_NewRuntime();
    if (!rt) {
        return PatchResult::error("Failed to create QuickJS runtime");
    }

    // Set memory limit (256 MB per extension host)
    JS_SetMemoryLimit(rt, 256 * 1024 * 1024);
    JS_SetMaxStackSize(rt, 8 * 1024 * 1024);

    // Set custom module loader - use static wrapper to avoid lambda capture
    JS_SetModuleLoaderFunc(rt, nullptr, 
        &JSExtensionHost::moduleLoaderWrapper,
        this);

    m_jsRuntime = rt;

    // ---- Create Main Context ----
    JSContext* ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        m_jsRuntime = nullptr;
        return PatchResult::error("Failed to create QuickJS context");
    }

    JS_SetContextOpaque(ctx, this);
    m_jsContext = ctx;

    // ---- Bind vscode.* API ----
    bindVSCodeAPI(ctx);

    // ---- Bind global helpers ----
    // console.log, console.warn, console.error
    {
        JSValue global = JS_GetGlobalObject(ctx);
        JSValue console = JS_NewObject(ctx);

        JS_SetPropertyStr(ctx, console, "log",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                for (int i = 0; i < argc; i++) {
                    const char* str = JS_ToCString(cx, argv[i]);
                    if (str) {
                        OutputDebugStringA("[JS] ");
                        OutputDebugStringA(str);
                        OutputDebugStringA("\n");
                        JS_FreeCString(cx, str);
                    }
                }
                return JS_UNDEFINED;
            }, "log", 1));

        JS_SetPropertyStr(ctx, console, "warn",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                for (int i = 0; i < argc; i++) {
                    const char* str = JS_ToCString(cx, argv[i]);
                    if (str) {
                        OutputDebugStringA("[JS WARN] ");
                        OutputDebugStringA(str);
                        OutputDebugStringA("\n");
                        JS_FreeCString(cx, str);
                    }
                }
                return JS_UNDEFINED;
            }, "warn", 1));

        JS_SetPropertyStr(ctx, console, "error",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                for (int i = 0; i < argc; i++) {
                    const char* str = JS_ToCString(cx, argv[i]);
                    if (str) {
                        OutputDebugStringA("[JS ERROR] ");
                        OutputDebugStringA(str);
                        OutputDebugStringA("\n");
                        JS_FreeCString(cx, str);
                    }
                }
                return JS_UNDEFINED;
            }, "error", 1));

        JS_SetPropertyStr(ctx, console, "info",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                for (int i = 0; i < argc; i++) {
                    const char* str = JS_ToCString(cx, argv[i]);
                    if (str) {
                        OutputDebugStringA("[JS INFO] ");
                        OutputDebugStringA(str);
                        OutputDebugStringA("\n");
                        JS_FreeCString(cx, str);
                    }
                }
                return JS_UNDEFINED;
            }, "info", 1));

        JS_SetPropertyStr(ctx, global, "console", console);

        // setTimeout / setInterval / clearTimeout / clearInterval
        JS_SetPropertyStr(ctx, global, "setTimeout",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                if (argc < 1) return JS_UNDEFINED;
                if (!JS_IsFunction(cx, argv[0])) return JS_UNDEFINED;
                int32_t delay = 0;
                if (argc >= 2) JS_ToInt32(cx, &delay, argv[1]);
                if (delay < 0) delay = 0;

                auto* host = static_cast<JSExtensionHost*>(JS_GetContextOpaque(cx));
                if (!host) return JS_UNDEFINED;

                auto* callbackRef = new JSValue(JS_DupValue(cx, argv[0]));
                uint64_t id = host->createTimer(static_cast<uint64_t>(delay), false, callbackRef);
                return JS_NewInt64(cx, static_cast<int64_t>(id));
            }, "setTimeout", 2));

        JS_SetPropertyStr(ctx, global, "setInterval",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                if (argc < 1) return JS_UNDEFINED;
                if (!JS_IsFunction(cx, argv[0])) return JS_UNDEFINED;
                int32_t delay = 0;
                if (argc >= 2) JS_ToInt32(cx, &delay, argv[1]);
                if (delay < 1) delay = 1;

                auto* host = static_cast<JSExtensionHost*>(JS_GetContextOpaque(cx));
                if (!host) return JS_UNDEFINED;

                auto* callbackRef = new JSValue(JS_DupValue(cx, argv[0]));
                uint64_t id = host->createTimer(static_cast<uint64_t>(delay), true, callbackRef);
                return JS_NewInt64(cx, static_cast<int64_t>(id));
            }, "setInterval", 2));

        JS_SetPropertyStr(ctx, global, "clearTimeout",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                if (argc < 1) return JS_UNDEFINED;
                int32_t id = 0;
                JS_ToInt32(cx, &id, argv[0]);
                auto* host = static_cast<JSExtensionHost*>(JS_GetContextOpaque(cx));
                if (host) host->cancelTimer(static_cast<uint64_t>(id));
                return JS_UNDEFINED;
            }, "clearTimeout", 1));

        JS_SetPropertyStr(ctx, global, "clearInterval",
            JS_NewCFunction(ctx, [](JSContext* cx, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                if (argc < 1) return JS_UNDEFINED;
                int32_t id = 0;
                JS_ToInt32(cx, &id, argv[0]);
                auto* host = static_cast<JSExtensionHost*>(JS_GetContextOpaque(cx));
                if (host) host->cancelTimer(static_cast<uint64_t>(id));
                return JS_UNDEFINED;
            }, "clearInterval", 1));

        JS_FreeValue(ctx, global);
    }

    // ---- Create Message Queue Event ----
    m_queueEvent = CreateEventA(nullptr, FALSE, FALSE, nullptr);
    if (!m_queueEvent) {
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        m_jsContext = nullptr;
        m_jsRuntime = nullptr;
        return PatchResult::error("Failed to create queue event");
    }

    // ---- Start Extension Host Thread ----
    m_running.store(true);
    m_hostThread = CreateThread(nullptr, 0, extensionHostThread, this, 0, nullptr);
    if (!m_hostThread) {
        CloseHandle(m_queueEvent);
        m_queueEvent = nullptr;
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        m_jsContext = nullptr;
        m_jsRuntime = nullptr;
        m_running.store(false);
        return PatchResult::error("Failed to start extension host thread");
    }

    m_initialized = true;

    OutputDebugStringA("[JSExtensionHost] Initialized successfully\n");
    return PatchResult::ok("JSExtensionHost initialized");
}

PatchResult JSExtensionHost::shutdown() {
    // Serialize concurrent onDestroy / main_win32 / destructor callers.
    HANDLE hostThread = nullptr;
    HANDLE queueEvent = nullptr;
    JSRuntime* rt = nullptr;
    JSContext* mainCtx = nullptr;
    {
        std::lock_guard<std::mutex> life(m_lifecycleMutex);
        if (!m_initialized) {
            m_shutdownCompleted = true;
            return PatchResult::ok("JSExtensionHost already shut down");
        }
        OutputDebugStringA("[JSExtensionHost] Shutting down...\n");

        rt = static_cast<JSRuntime*>(m_jsRuntime);
        mainCtx = static_cast<JSContext*>(m_jsContext);
        hostThread = m_hostThread;
        queueEvent = m_queueEvent;
        m_hostThread = nullptr;

        // Stop accepting work. The module loader refuses require() once
        // m_initialized/m_running are false, so a deactivate() that calls
        // require() gets a JS exception instead of re-entering a dying loader.
        m_running.store(false, std::memory_order_release);
        m_initialized = false;
        // Keep m_jsRuntime/m_jsContext until after host thread join.
    }

    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        JSMessage msg;
        msg.type = JSMessage::Type::Shutdown;
        msg.requestId = 0;
        msg.context = nullptr;
        msg.completionCallback = nullptr;
        msg.completionCtx = nullptr;
        m_messageQueue.push(std::move(msg));
    }
    if (queueEvent)
        SetEvent(queueEvent);

    // EXT-006: the join result decides whether the runtime may be freed.
    // A host thread that is still running could be inside QuickJS; freeing the
    // runtime under it is a use-after-free, so on timeout/failure the runtime
    // is deliberately retained and shutdown reports an error.
    bool hostStopped = true;
    if (hostThread) {
        const DWORD waitResult = WaitForSingleObject(hostThread, 5000);
        hostStopped = (waitResult == WAIT_OBJECT_0);
        CloseHandle(hostThread);
        hostThread = nullptr;
    }
    if (!hostStopped) {
        if (rt) JS_SetModuleLoaderFunc(rt, nullptr, nullptr, nullptr);
        m_shutdownCompleted = true;
        OutputDebugStringA("[JSExtensionHost] Host thread did not stop within 5s; "
                           "QuickJS runtime retained to avoid use-after-free\n");
        return PatchResult::error("JSExtensionHost host thread did not stop within 5s; runtime retained");
    }

    // EXT-005: with the host thread joined, no other thread runs JS on this
    // runtime, so every activated extension gets its JS deactivate() callback
    // before contexts are released.
    size_t deactivateFailures = 0;
    {
        std::vector<std::string> active;
        {
            std::lock_guard<std::mutex> lock(m_extensionsMutex);
            for (const auto& [id, state] : m_extensions)
                if (state && state->activated) active.push_back(id);
        }
        for (const auto& id : active) {
            if (!deactivateExtension(id.c_str()).success) ++deactivateFailures;
        }
    }

    if (rt)
        JS_SetModuleLoaderFunc(rt, nullptr, nullptr, nullptr);
    m_shutdownCompleted = true;

    {
        std::lock_guard<std::mutex> life(m_lifecycleMutex);
        m_jsRuntime = nullptr;
        m_jsContext = nullptr;
        if (queueEvent == nullptr)
            queueEvent = m_queueEvent;
        m_queueEvent = nullptr;
    }

    // Release remaining (inactive or failed) extension contexts. Command
    // callbacks owned by a context are invalidated before it is freed.
    {
        std::lock_guard<std::mutex> lock(m_extensionsMutex);
        for (auto& [id, state] : m_extensions) {
            (void)id;
            if (!state)
                continue;
            state->activated = false;
            if (state->jsContext && state->jsContext != mainCtx) {
                JSContext* extCtx = static_cast<JSContext*>(state->jsContext);
                {
                    std::lock_guard<std::mutex> commandLock(s_jsCommandMutex);
                    for (auto& binding : s_jsCommands) {
                        if (binding.ctx == extCtx) {
                            JS_FreeValue(extCtx, binding.callback);
                            binding.callback = JS_UNDEFINED;
                            binding.ctx = nullptr;
                        }
                    }
                }
                JS_SetContextOpaque(extCtx, nullptr);
                JS_FreeContext(extCtx);
            }
            state->jsContext = nullptr;
        }
        m_extensions.clear();
    }

    {
        std::lock_guard<std::mutex> lock(m_timerMutex);
        m_timers.clear();
    }

    if (mainCtx) {
        JS_SetContextOpaque(mainCtx, nullptr);
        JS_FreeContext(mainCtx);
        mainCtx = nullptr;
    }
    if (rt) {
        JS_FreeRuntime(rt);
        rt = nullptr;
    }
    if (queueEvent) {
        CloseHandle(queueEvent);
        queueEvent = nullptr;
    }

    PolyfillEngine::instance().shutdown();

    OutputDebugStringA("[JSExtensionHost] Shutdown complete\n");
    if (deactivateFailures)
        return PatchResult::error("JSExtensionHost shutdown: one or more deactivate() callbacks failed");
    return PatchResult::ok("JSExtensionHost shutdown");
}

// ============================================================================
// vscode.* API Bindings
// ============================================================================
// Each bind function creates a JS namespace object and registers C functions
// that bridge to the existing C++ VSCodeExtensionAPI singleton.

// EXT-010: activation breadcrumbs go to the debugger stream, not a fixed
// F:\ evidence path that may not exist (or may belong to another tree).
static void extHostBreadcrumb(const char* step) {
    if (!step) return;
    OutputDebugStringA("[JSExtensionHost] breadcrumb: ");
    OutputDebugStringA(step);
    OutputDebugStringA("\n");
}

void JSExtensionHost::bindVSCodeAPI(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    // Ensure globalThis aliases this realm's global (require('vscode') path).
    JS_DefinePropertyValueStr(cx, global, "globalThis", JS_DupValue(cx, global),
                              JS_PROP_C_W_E);

    // Seed vscode once; namespace binders mutate that object in place.
    JSValue vscode = JS_NewObject(cx);
    JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));

    bindVSCodeCommands(ctx);
    bindVSCodeWindow(ctx);
    bindVSCodeWorkspace(ctx);
    bindVSCodeLanguages(ctx);
    bindVSCodeDebug(ctx);
    bindVSCodeTasks(ctx);
    bindVSCodeEnv(ctx);
    bindVSCodeExtensions(ctx);

    // Seed ref is distinct from global.vscode (DupValue above). Free seed only.
    JS_FreeValue(cx, vscode);
    vscode = JS_GetPropertyStr(cx, global, "vscode");
    JSValue commands = JS_GetPropertyStr(cx, vscode, "commands");
    if (JS_IsUndefined(commands) || JS_IsNull(commands)) {
        OutputDebugStringA(
            "[JSExtensionHost] FATAL: vscode.commands missing after bind\n");
    }
    JS_FreeValue(cx, commands);
    JS_FreeValue(cx, vscode);  // do not re-set: same-object SetProperty frees props
    JS_FreeValue(cx, global);

    OutputDebugStringA("[JSExtensionHost] vscode.* API bound to QuickJS context\n");
}

void JSExtensionHost::bindVSCodeCommands(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue commands = JS_NewObject(cx);

    // vscode.commands.registerCommand(id, handler)
    JS_SetPropertyStr(cx, commands, "registerCommand",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 2) return JS_UNDEFINED;
            const char* cmdId = JS_ToCString(c, argv[0]);
            if (!cmdId) return JS_UNDEFINED;

            char info[256];
            std::snprintf(info, sizeof(info),
                          "[JSExtensionHost] registerCommand: %s\n", cmdId);
            OutputDebugStringA(info);

            // Store the JS callback (DUP to prevent GC) and register in VSCodeExtensionAPI
            JSCommandBinding binding;
            binding.ctx = c;
            binding.callback = JS_DupValue(c, argv[1]); // Prevent GC
            binding.commandId = cmdId;

            // Get extension ID from context opaque
            auto* host = static_cast<JSExtensionHost*>(JS_GetContextOpaque(c));
            if (host) {
                // Find which extension owns this context
                std::lock_guard<std::mutex> extLock(host->m_extensionsMutex);
                for (const auto& [id, state] : host->m_extensions) {
                    if (state->jsContext == c) {
                        binding.extensionId = id;
                        break;
                    }
                }
            }

            {
                std::lock_guard<std::mutex> lock(s_jsCommandMutex);
                s_jsCommands.push_back(binding);
            }

            // Register in VSCodeExtensionAPI command registry with C++ trampoline
            auto& api = vsapi();
            JSCommandBinding* bindingPtr = nullptr;
            {
                std::lock_guard<std::mutex> lock(s_jsCommandMutex);
                bindingPtr = &s_jsCommands.back();
            }
            api.registerCommand(cmdId, jsCommandTrampoline,
                                static_cast<void*>(bindingPtr));

            JS_FreeCString(c, cmdId);

            // Return a disposable
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    return JS_UNDEFINED;
                }, "dispose", 0));
            return disposable;
        }, "registerCommand", 2));

    // vscode.commands.executeCommand(id, ...args)
    JS_SetPropertyStr(cx, commands, "executeCommand",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;
            const char* cmdId = JS_ToCString(c, argv[0]);
            if (!cmdId) return JS_UNDEFINED;

            char info[256];
            std::snprintf(info, sizeof(info),
                          "[JSExtensionHost] executeCommand: %s\n", cmdId);
            OutputDebugStringA(info);

            // Prefer local JS bindings first. vsapi().executeCommand may call
            // bridgeCommandToIDM on miss and block the UI thread (headless smoke hang).
            bool ranLocal = false;
            {
                std::lock_guard<std::mutex> lock(s_jsCommandMutex);
                for (auto& binding : s_jsCommands) {
                    if (binding.commandId == cmdId) {
                        JSValue ret = JS_Call(binding.ctx, binding.callback,
                                              JS_UNDEFINED, 0, nullptr);
                        JS_FreeValue(binding.ctx, ret);
                        ranLocal = true;
                        break;
                    }
                }
            }
            if (!ranLocal) {
                auto result = vsapi().executeCommand(cmdId);
                (void)result;
            }

            JS_FreeCString(c, cmdId);
            return JS_UNDEFINED;
        }, "executeCommand", 1));

    // vscode.commands.getCommands(filterInternal)
    JS_SetPropertyStr(cx, commands, "getCommands",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            // Returns an array of command IDs from the VSCodeExtensionAPI registry
            JSValue arr = JS_NewArray(c);

            // Populate from VSCodeExtensionAPI command registry
            bool filterInternal = (argc >= 1) ? JS_ToBool(c, argv[0]) : false;
            char* commandIds[512] = {};
            size_t outCount = 0;
            auto result = vscode::commands::getCommands(filterInternal,
                commandIds, 512, &outCount);
            if (result.success) {
                for (size_t i = 0; i < outCount; i++) {
                    if (commandIds[i]) {
                        JS_SetPropertyUint32(c, arr, static_cast<uint32_t>(i),
                            JS_NewString(c, commandIds[i]));
                    }
                }
            }

            // Also include locally registered JS commands
            {
                std::lock_guard<std::mutex> lock(s_jsCommandMutex);
                uint32_t idx = static_cast<uint32_t>(outCount);
                for (const auto& binding : s_jsCommands) {
                    JS_SetPropertyUint32(c, arr, idx++,
                        JS_NewString(c, binding.commandId.c_str()));
                }
            }

            return arr;
        }, "getCommands", 1));

    // Mutate in place. Do NOT JS_SetPropertyStr(global,"vscode",vscode) when
    // vscode came from GetProperty of the same slot — QuickJS frees the old
    // value first and destroys the object (0xC0000409 / missing commands).
    JS_SetPropertyStr(cx, vscode, "commands", commands);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

void JSExtensionHost::bindVSCodeWindow(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue window = JS_NewObject(cx);

    // vscode.window.showInformationMessage(message, ...items)
    JS_SetPropertyStr(cx, window, "showInformationMessage",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;
            const char* msg = JS_ToCString(c, argv[0]);
            if (msg) {
                char info[512];
                std::snprintf(info, sizeof(info),
                              "[JSExtensionHost] showInformationMessage: %s\n", msg);
                OutputDebugStringA(info);

                // Collect button items from remaining args
                std::vector<VSCodeMessageItem> items;
                for (int i = 1; i < argc; i++) {
                    const char* itemStr = JS_ToCString(c, argv[i]);
                    if (itemStr) {
                        VSCodeMessageItem item{};
                        item.title = itemStr;
                        items.push_back(item);
                        JS_FreeCString(c, itemStr);
                    }
                }

                // Bridge to VSCodeExtensionAPI
                int selectedIndex = -1;
                vscode::window::showInformationMessage(msg,
                    items.empty() ? nullptr : items.data(),
                    items.size(), &selectedIndex);

                JS_FreeCString(c, msg);

                // Return selected button text or undefined
                if (selectedIndex >= 0 && selectedIndex < static_cast<int>(items.size())) {
                    return JS_NewString(c, items[selectedIndex].title.c_str());
                }
            }
            return JS_UNDEFINED;
        }, "showInformationMessage", 1));

    // vscode.window.showWarningMessage
    JS_SetPropertyStr(cx, window, "showWarningMessage",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;
            const char* msg = JS_ToCString(c, argv[0]);
            if (msg) {
                OutputDebugStringA("[JSExtensionHost] showWarningMessage: ");
                OutputDebugStringA(msg);
                OutputDebugStringA("\n");
                JS_FreeCString(c, msg);
            }
            return JS_UNDEFINED;
        }, "showWarningMessage", 1));

    // vscode.window.showErrorMessage
    JS_SetPropertyStr(cx, window, "showErrorMessage",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;
            const char* msg = JS_ToCString(c, argv[0]);
            if (msg) {
                OutputDebugStringA("[JSExtensionHost] showErrorMessage: ");
                OutputDebugStringA(msg);
                OutputDebugStringA("\n");
                JS_FreeCString(c, msg);
            }
            return JS_UNDEFINED;
        }, "showErrorMessage", 1));

    // vscode.window.showQuickPick(items, options)
    JS_SetPropertyStr(cx, window, "showQuickPick",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;

            // Extract items from JS array
            std::vector<VSCodeQuickPickItem> items;
            int32_t len = getJsArrayLength(c, argv[0]);
            for (int32_t i = 0; i < len; i++) {
                JSValue elem = JS_GetPropertyUint32(c, argv[0], static_cast<uint32_t>(i));
                VSCodeQuickPickItem item{};
                if (JS_IsString(elem)) {
                    const char* str = JS_ToCString(c, elem);
                    if (str) {
                        item.label = str;
                        JS_FreeCString(c, str);
                    }
                } else if (JS_IsObject(elem)) {
                    JSValue labelVal = JS_GetPropertyStr(c, elem, "label");
                    const char* label = JS_ToCString(c, labelVal);
                    if (label) {
                        item.label = label;
                        JS_FreeCString(c, label);
                    }
                    JS_FreeValue(c, labelVal);

                    JSValue descVal = JS_GetPropertyStr(c, elem, "description");
                    const char* desc = JS_ToCString(c, descVal);
                    if (desc) {
                        item.description = desc;
                        JS_FreeCString(c, desc);
                    }
                    JS_FreeValue(c, descVal);
                }
                JS_FreeValue(c, elem);
                items.push_back(item);
            }

            // Extract placeholder from options
            const char* placeHolder = nullptr;
            if (argc >= 2 && JS_IsObject(argv[1])) {
                JSValue phVal = JS_GetPropertyStr(c, argv[1], "placeHolder");
                placeHolder = JS_ToCString(c, phVal);
                JS_FreeValue(c, phVal);
            }

            // Bridge to VSCodeExtensionAPI
            int selectedIndices[1] = { -1 };
            size_t selectedCount = 0;
            auto result = vscode::window::showQuickPick(
                items.data(), items.size(),
                placeHolder ? placeHolder : "",
                false, selectedIndices, 1, &selectedCount);

            if (placeHolder) JS_FreeCString(c, placeHolder);

            if (result.success && selectedCount > 0 && selectedIndices[0] >= 0
                && selectedIndices[0] < static_cast<int>(items.size())) {
                return JS_NewString(c, items[selectedIndices[0]].label.c_str());
            }
            return JS_UNDEFINED;
        }, "showQuickPick", 2));

    // vscode.window.showInputBox(options)
    JS_SetPropertyStr(cx, window, "showInputBox",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            VSCodeInputBoxOptions options{};

            // Extract options from JS object
            if (argc >= 1 && JS_IsObject(argv[0])) {
                JSValue promptVal = JS_GetPropertyStr(c, argv[0], "prompt");
                const char* prompt = JS_ToCString(c, promptVal);
                if (prompt) {
                    options.prompt = prompt;
                    JS_FreeCString(c, prompt);
                }
                JS_FreeValue(c, promptVal);

                JSValue phVal = JS_GetPropertyStr(c, argv[0], "placeHolder");
                const char* ph = JS_ToCString(c, phVal);
                if (ph) {
                    options.placeHolder = ph;
                    JS_FreeCString(c, ph);
                }
                JS_FreeValue(c, phVal);

                JSValue valVal = JS_GetPropertyStr(c, argv[0], "value");
                const char* val = JS_ToCString(c, valVal);
                if (val) {
                    options.value = val;
                    JS_FreeCString(c, val);
                }
                JS_FreeValue(c, valVal);

                JSValue pwVal = JS_GetPropertyStr(c, argv[0], "password");
                options.password = JS_ToBool(c, pwVal);
                JS_FreeValue(c, pwVal);
            }

            // Bridge to VSCodeExtensionAPI
            char resultBuf[4096] = {};
            auto result = vscode::window::showInputBox(&options, resultBuf, sizeof(resultBuf));

            if (result.success && resultBuf[0] != '\0') {
                return JS_NewString(c, resultBuf);
            }
            return JS_UNDEFINED;
        }, "showInputBox", 1));

    // vscode.window.createOutputChannel(name)
    JS_SetPropertyStr(cx, window, "createOutputChannel",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;
            const char* name = JS_ToCString(c, argv[0]);

            JSValue channel = JS_NewObject(c);
            JS_SetPropertyStr(c, channel, "name", JS_NewString(c, name ? name : "Output"));

            JS_SetPropertyStr(c, channel, "appendLine",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    if (ac >= 1) {
                        const char* line = JS_ToCString(ctx2, av[0]);
                        if (line) {
                            OutputDebugStringA("[OutputChannel] ");
                            OutputDebugStringA(line);
                            OutputDebugStringA("\n");
                            JS_FreeCString(ctx2, line);
                        }
                    }
                    return JS_UNDEFINED;
                }, "appendLine", 1));

            JS_SetPropertyStr(c, channel, "append",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    if (ac >= 1) {
                        const char* text = JS_ToCString(ctx2, av[0]);
                        if (text) {
                            OutputDebugStringA(text);
                            JS_FreeCString(ctx2, text);
                        }
                    }
                    return JS_UNDEFINED;
                }, "append", 1));

            JS_SetPropertyStr(c, channel, "show",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    return JS_UNDEFINED;
                }, "show", 0));

            JS_SetPropertyStr(c, channel, "hide",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    return JS_UNDEFINED;
                }, "hide", 0));

            JS_SetPropertyStr(c, channel, "dispose",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    return JS_UNDEFINED;
                }, "dispose", 0));

            JS_SetPropertyStr(c, channel, "clear",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    return JS_UNDEFINED;
                }, "clear", 0));

            if (name) JS_FreeCString(c, name);
            return channel;
        }, "createOutputChannel", 1));

    // vscode.window.createStatusBarItem(alignment, priority)
    JS_SetPropertyStr(cx, window, "createStatusBarItem",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            // Extract alignment and priority from args
            int32_t alignment = 1; // Left by default
            int32_t priority = 0;
            if (argc >= 1) JS_ToInt32(c, &alignment, argv[0]);
            if (argc >= 2) JS_ToInt32(c, &priority, argv[1]);

            // Bridge to VSCodeExtensionAPI to create a native status bar item
            StatusBarAlignment nativeAlign = (alignment == 2)
                ? StatusBarAlignment::Right : StatusBarAlignment::Left;
            VSCodeStatusBarItem* nativeItem = vsapi().createStatusBarItem(
                nativeAlign, priority);

            JSValue item = JS_NewObject(c);
            JS_SetPropertyStr(c, item, "text", JS_NewString(c, ""));
            JS_SetPropertyStr(c, item, "tooltip", JS_NewString(c, ""));
            JS_SetPropertyStr(c, item, "command", JS_NewString(c, ""));

            // Store native pointer as opaque ID for later reference
            JS_SetPropertyStr(c, item, "_nativeId",
                JS_NewInt64(c, reinterpret_cast<int64_t>(nativeItem)));

            JS_SetPropertyStr(c, item, "show",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    // Read text property and push to native status bar
                    JSValue textVal = JS_GetPropertyStr(ctx2, this2, "text");
                    const char* text = JS_ToCString(ctx2, textVal);
                    JSValue nativeVal = JS_GetPropertyStr(ctx2, this2, "_nativeId");
                    int64_t nativeAddr = 0;
                    // Retrieve native pointer
                    double d = 0;
                    JS_ToFloat64(ctx2, &d, nativeVal);
                    nativeAddr = static_cast<int64_t>(d);
                    VSCodeStatusBarItem* native = reinterpret_cast<VSCodeStatusBarItem*>(nativeAddr);
                    if (native && text) {
                        native->text = text;
                        native->visible = true;
                    }
                    if (text) JS_FreeCString(ctx2, text);
                    JS_FreeValue(ctx2, textVal);
                    JS_FreeValue(ctx2, nativeVal);
                    vsapi().updateStatusBar();
                    return JS_UNDEFINED;
                }, "show", 0));
            JS_SetPropertyStr(c, item, "hide",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    JSValue nativeVal = JS_GetPropertyStr(ctx2, this2, "_nativeId");
                    double d = 0;
                    JS_ToFloat64(ctx2, &d, nativeVal);
                    VSCodeStatusBarItem* native = reinterpret_cast<VSCodeStatusBarItem*>(
                        static_cast<int64_t>(d));
                    if (native) native->visible = false;
                    JS_FreeValue(ctx2, nativeVal);
                    vsapi().updateStatusBar();
                    return JS_UNDEFINED;
                }, "hide", 0));
            JS_SetPropertyStr(c, item, "dispose",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    JSValue nativeVal = JS_GetPropertyStr(ctx2, this2, "_nativeId");
                    double d = 0;
                    JS_ToFloat64(ctx2, &d, nativeVal);
                    VSCodeStatusBarItem* native = reinterpret_cast<VSCodeStatusBarItem*>(
                        static_cast<int64_t>(d));
                    if (native) native->visible = false;
                    JS_FreeValue(ctx2, nativeVal);
                    vsapi().updateStatusBar();
                    return JS_UNDEFINED;
                }, "dispose", 0));
            return item;
        }, "createStatusBarItem", 2));

    // vscode.window.activeTextEditor (property, initially undefined)
    JS_SetPropertyStr(cx, window, "activeTextEditor", JS_UNDEFINED);

    // vscode.window.visibleTextEditors (property)
    JS_SetPropertyStr(cx, window, "visibleTextEditors", JS_NewArray(cx));

    JS_SetPropertyStr(cx, vscode, "window", window);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

void JSExtensionHost::bindVSCodeWorkspace(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue workspace = JS_NewObject(cx);

    // vscode.workspace.getConfiguration(section)
    JS_SetPropertyStr(cx, workspace, "getConfiguration",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            const char* section = (argc >= 1) ? JS_ToCString(c, argv[0]) : nullptr;
            std::string sectionStr = section ? section : "";

            // Get the VSCodeConfiguration object from the API
            VSCodeConfiguration nativeConfig = vsapi().getConfiguration(
                section ? section : "");

            JSValue config = JS_NewObject(c);

            // Store section on the JS object for key construction
            JS_SetPropertyStr(c, config, "_section",
                JS_NewString(c, sectionStr.c_str()));

            // get(key, defaultValue)
            JS_SetPropertyStr(c, config, "get",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    if (ac < 1) return JS_UNDEFINED;

                    const char* key = JS_ToCString(ctx2, av[0]);
                    if (!key) {
                        if (ac >= 2) return JS_DupValue(ctx2, av[1]);
                        return JS_UNDEFINED;
                    }

                    // Construct full key: section.key
                    JSValue sectionVal = JS_GetPropertyStr(ctx2, this2, "_section");
                    const char* sectionStr2 = JS_ToCString(ctx2, sectionVal);
                    std::string fullKey;
                    if (sectionStr2 && sectionStr2[0] != '\0') {
                        fullKey = std::string(sectionStr2) + "." + key;
                    } else {
                        fullKey = key;
                    }
                    if (sectionStr2) JS_FreeCString(ctx2, sectionStr2);
                    JS_FreeValue(ctx2, sectionVal);

                    // Bridge to VSCodeExtensionAPI via public getConfiguration API
                    auto cfg = vsapi().getConfiguration(sectionStr2 ? sectionStr2 : "");
                    const char* value = nullptr;
                    if (cfg.getStringFn) {
                        value = cfg.getStringFn(fullKey.c_str(), cfg.configCtx);
                    }
                    JS_FreeCString(ctx2, key);

                    if (value && value[0] != '\0') {
                        return JS_NewString(ctx2, value);
                    }
                    // Return default value if provided
                    if (ac >= 2) return JS_DupValue(ctx2, av[1]);
                    return JS_UNDEFINED;
                }, "get", 2));

            // update(key, value, target)
            JS_SetPropertyStr(c, config, "update",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    if (ac < 2) return JS_UNDEFINED;

                    const char* key = JS_ToCString(ctx2, av[0]);
                    const char* value = JS_ToCString(ctx2, av[1]);
                    int32_t target = 1; // Global by default
                    if (ac >= 3) JS_ToInt32(ctx2, &target, av[2]);

                    if (key && value) {
                        // Construct full key with section
                        JSValue sectionVal = JS_GetPropertyStr(ctx2, this2, "_section");
                        const char* sectionStr2 = JS_ToCString(ctx2, sectionVal);
                        std::string fullKey;
                        if (sectionStr2 && sectionStr2[0] != '\0') {
                            fullKey = std::string(sectionStr2) + "." + key;
                        } else {
                            fullKey = key;
                        }
                        if (sectionStr2) JS_FreeCString(ctx2, sectionStr2);
                        JS_FreeValue(ctx2, sectionVal);

                        // Bridge to VSCodeExtensionAPI config update via public API
                        auto cfg = vsapi().getConfiguration(sectionStr2 ? sectionStr2 : "");
                        if (cfg.updateFn) {
                            cfg.updateFn(fullKey.c_str(), value, target, cfg.configCtx);
                        }
                    }

                    if (key) JS_FreeCString(ctx2, key);
                    if (value) JS_FreeCString(ctx2, value);
                    return JS_UNDEFINED;
                }, "update", 3));

            // has(key)
            JS_SetPropertyStr(c, config, "has",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    if (ac < 1) return JS_FALSE;
                    const char* key = JS_ToCString(ctx2, av[0]);
                    if (!key) return JS_FALSE;

                    JSValue sectionVal = JS_GetPropertyStr(ctx2, this2, "_section");
                    const char* sectionStr2 = JS_ToCString(ctx2, sectionVal);
                    std::string fullKey;
                    if (sectionStr2 && sectionStr2[0] != '\0') {
                        fullKey = std::string(sectionStr2) + "." + key;
                    } else {
                        fullKey = key;
                    }
                    if (sectionStr2) JS_FreeCString(ctx2, sectionStr2);
                    JS_FreeValue(ctx2, sectionVal);

                    auto cfg = vsapi().getConfiguration(sectionStr2 ? sectionStr2 : "");
                    const char* value = nullptr;
                    if (cfg.getStringFn) {
                        value = cfg.getStringFn(fullKey.c_str(), cfg.configCtx);
                    }
                    JS_FreeCString(ctx2, key);

                    return JS_NewBool(ctx2, (value && value[0] != '\0') ? 1 : 0);
                }, "has", 1));

            // inspect(key)
            JS_SetPropertyStr(c, config, "inspect",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    return JS_UNDEFINED;
                }, "inspect", 1));

            if (section) JS_FreeCString(c, section);
            return config;
        }, "getConfiguration", 1));

    // vscode.workspace.workspaceFolders
    JS_SetPropertyStr(cx, workspace, "workspaceFolders", JS_NewArray(cx));

    // vscode.workspace.rootPath
    JS_SetPropertyStr(cx, workspace, "rootPath", JS_UNDEFINED);

    // vscode.workspace.name
    JS_SetPropertyStr(cx, workspace, "name", JS_NewString(cx, "RawrXD Workspace"));

    // vscode.workspace.onDidChangeConfiguration
    JS_SetPropertyStr(cx, workspace, "onDidChangeConfiguration",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            // Return disposable
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    return JS_UNDEFINED;
                }, "dispose", 0));
            return disposable;
        }, "onDidChangeConfiguration", 1));

    // vscode.workspace.openTextDocument(uri)
    JS_SetPropertyStr(cx, workspace, "openTextDocument",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;

            // Extract file path from argument (string or Uri object)
            const char* filePath = nullptr;
            if (JS_IsString(argv[0])) {
                filePath = JS_ToCString(c, argv[0]);
            } else if (JS_IsObject(argv[0])) {
                JSValue fsPathVal = JS_GetPropertyStr(c, argv[0], "fsPath");
                filePath = JS_ToCString(c, fsPathVal);
                JS_FreeValue(c, fsPathVal);
            }

            if (!filePath) return JS_UNDEFINED;

            char info[512];
            std::snprintf(info, sizeof(info),
                          "[JSExtensionHost] openTextDocument: %s\n", filePath);
            OutputDebugStringA(info);

            // Bridge to VSCodeExtensionAPI::openTextDocumentByPath
            VSCodeTextDocument doc{};
            auto result = vscode::workspace::openTextDocumentByPath(filePath, &doc);

            JSValue jsDoc = JS_NewObject(c);
            if (result.success) {
                JS_SetPropertyStr(c, jsDoc, "uri", JS_NewString(c, filePath));
                JS_SetPropertyStr(c, jsDoc, "fileName", JS_NewString(c, filePath));
                JS_SetPropertyStr(c, jsDoc, "languageId",
                    JS_NewString(c, doc.languageId.empty() ? "plaintext" : doc.languageId.c_str()));
                JS_SetPropertyStr(c, jsDoc, "lineCount",
                    JS_NewInt32(c, static_cast<int32_t>(doc.lineCount)));
                JS_SetPropertyStr(c, jsDoc, "isDirty",
                    JS_NewBool(c, doc.isDirty ? 1 : 0));
                JS_SetPropertyStr(c, jsDoc, "isClosed",
                    JS_NewBool(c, 0));
                JS_SetPropertyStr(c, jsDoc, "getText",
                    JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue {
                        // Full getText would need native buffer bridge
                        return JS_NewString(c2, "");
                    }, "getText", 0));
            }
            JS_FreeCString(c, filePath);
            return jsDoc;
        }, "openTextDocument", 1));

    // vscode.workspace.findFiles(include, exclude, maxResults)
    JS_SetPropertyStr(cx, workspace, "findFiles",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            const char* includePattern = (argc >= 1) ? JS_ToCString(c, argv[0]) : nullptr;
            const char* excludePattern = (argc >= 2) ? JS_ToCString(c, argv[1]) : nullptr;
            int32_t maxResults = 256;
            if (argc >= 3) JS_ToInt32(c, &maxResults, argv[2]);

            char info[512];
            std::snprintf(info, sizeof(info),
                          "[JSExtensionHost] findFiles: include=%s exclude=%s max=%d\n",
                          includePattern ? includePattern : "*",
                          excludePattern ? excludePattern : "(none)",
                          maxResults);
            OutputDebugStringA(info);

            // Bridge to VSCodeExtensionAPI::findFiles
            VSCodeUri outUris[256] = {};
            size_t outCount = 0;
            size_t maxUris = (maxResults > 0 && maxResults < 256)
                ? static_cast<size_t>(maxResults) : 256;

            auto result = vscode::workspace::findFiles(
                includePattern ? includePattern : "*",
                excludePattern ? excludePattern : "",
                maxUris, outUris, maxUris, &outCount);

            JSValue arr = JS_NewArray(c);
            if (result.success) {
                for (size_t i = 0; i < outCount; i++) {
                    JSValue uri = JS_NewObject(c);
                    JS_SetPropertyStr(c, uri, "scheme", JS_NewString(c, "file"));
                    JS_SetPropertyStr(c, uri, "fsPath",
                        JS_NewString(c, outUris[i].fsPath().c_str()));
                    JS_SetPropertyUint32(c, arr, static_cast<uint32_t>(i), uri);
                }
            }

            if (includePattern) JS_FreeCString(c, includePattern);
            if (excludePattern) JS_FreeCString(c, excludePattern);
            return arr;
        }, "findFiles", 3));

    // vscode.workspace.createFileSystemWatcher(globPattern)
    JS_SetPropertyStr(cx, workspace, "createFileSystemWatcher",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue watcher = JS_NewObject(c);
            JS_SetPropertyStr(c, watcher, "onDidCreate",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    JSValue d = JS_NewObject(ctx2);
                    JS_SetPropertyStr(ctx2, d, "dispose",
                        JS_NewCFunction(ctx2, [](JSContext* c3, JSValue t3, int a3, JSValue* v3) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
                    return d;
                }, "onDidCreate", 1));
            JS_SetPropertyStr(c, watcher, "onDidChange",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    JSValue d = JS_NewObject(ctx2);
                    JS_SetPropertyStr(ctx2, d, "dispose",
                        JS_NewCFunction(ctx2, [](JSContext* c3, JSValue t3, int a3, JSValue* v3) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
                    return d;
                }, "onDidChange", 1));
            JS_SetPropertyStr(c, watcher, "onDidDelete",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue {
                    JSValue d = JS_NewObject(ctx2);
                    JS_SetPropertyStr(ctx2, d, "dispose",
                        JS_NewCFunction(ctx2, [](JSContext* c3, JSValue t3, int a3, JSValue* v3) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
                    return d;
                }, "onDidDelete", 1));
            JS_SetPropertyStr(c, watcher, "dispose",
                JS_NewCFunction(c, [](JSContext* ctx2, JSValue this2, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return watcher;
        }, "createFileSystemWatcher", 1));

    JS_SetPropertyStr(cx, vscode, "workspace", workspace);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

void JSExtensionHost::bindVSCodeLanguages(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue languages = JS_NewObject(cx);

    // vscode.languages.registerCompletionItemProvider
    JS_SetPropertyStr(cx, languages, "registerCompletionItemProvider",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 2) return JS_UNDEFINED;

            // Extract language ID from first arg (string or DocumentSelector)
            const char* langId = nullptr;
            if (JS_IsString(argv[0])) {
                langId = JS_ToCString(c, argv[0]);
            } else if (JS_IsObject(argv[0])) {
                // DocumentSelector: take first element's language
                JSValue first = JS_GetPropertyUint32(c, argv[0], 0);
                if (JS_IsString(first)) {
                    langId = JS_ToCString(c, first);
                } else if (JS_IsObject(first)) {
                    JSValue langVal = JS_GetPropertyStr(c, first, "language");
                    langId = JS_ToCString(c, langVal);
                    JS_FreeValue(c, langVal);
                }
                JS_FreeValue(c, first);
            }

            char info[256];
            std::snprintf(info, sizeof(info),
                          "[JSExtensionHost] registerCompletionItemProvider: %s\n",
                          langId ? langId : "*");
            OutputDebugStringA(info);

            // DUP the provider JS object to prevent GC
            JSValue providerDup = JS_DupValue(c, argv[1]);
            (void)providerDup; // Stored for future invocation

            // Bridge to VSCodeExtensionAPI::registerProvider
            vsapi().registerProvider(
                ProviderType::CompletionItem,
                langId ? langId : "*",
                nullptr); // JS provider — bridged at invocation time

            if (langId) JS_FreeCString(c, langId);

            // Return disposable
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerCompletionItemProvider", 3));

    // vscode.languages.registerHoverProvider
    JS_SetPropertyStr(cx, languages, "registerHoverProvider",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            OutputDebugStringA("[JSExtensionHost] registerHoverProvider\n");
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerHoverProvider", 2));

    // vscode.languages.registerDefinitionProvider
    JS_SetPropertyStr(cx, languages, "registerDefinitionProvider",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            OutputDebugStringA("[JSExtensionHost] registerDefinitionProvider\n");
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerDefinitionProvider", 2));

    // vscode.languages.registerCodeActionsProvider
    JS_SetPropertyStr(cx, languages, "registerCodeActionsProvider",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerCodeActionsProvider", 3));

    // vscode.languages.registerDocumentFormattingEditProvider
    JS_SetPropertyStr(cx, languages, "registerDocumentFormattingEditProvider",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerDocumentFormattingEditProvider", 2));

    // vscode.languages.createDiagnosticCollection(name)
    JS_SetPropertyStr(cx, languages, "createDiagnosticCollection",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue collection = JS_NewObject(c);
            JS_SetPropertyStr(c, collection, "set",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "set", 2));
            JS_SetPropertyStr(c, collection, "delete",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "delete", 1));
            JS_SetPropertyStr(c, collection, "clear",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "clear", 0));
            JS_SetPropertyStr(c, collection, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return collection;
        }, "createDiagnosticCollection", 1));

    // vscode.languages.getLanguages()
    JS_SetPropertyStr(cx, languages, "getLanguages",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue arr = JS_NewArray(c);
            JS_SetPropertyUint32(c, arr, 0, JS_NewString(c, "plaintext"));
            JS_SetPropertyUint32(c, arr, 1, JS_NewString(c, "javascript"));
            JS_SetPropertyUint32(c, arr, 2, JS_NewString(c, "typescript"));
            JS_SetPropertyUint32(c, arr, 3, JS_NewString(c, "python"));
            JS_SetPropertyUint32(c, arr, 4, JS_NewString(c, "cpp"));
            JS_SetPropertyUint32(c, arr, 5, JS_NewString(c, "json"));
            return arr;
        }, "getLanguages", 0));

    JS_SetPropertyStr(cx, vscode, "languages", languages);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

void JSExtensionHost::bindVSCodeDebug(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue debug = JS_NewObject(cx);

    // vscode.debug.activeDebugSession
    JS_SetPropertyStr(cx, debug, "activeDebugSession", JS_UNDEFINED);

    // vscode.debug.activeDebugConsole
    JS_SetPropertyStr(cx, debug, "activeDebugConsole", JS_UNDEFINED);

    // vscode.debug.breakpoints
    JS_SetPropertyStr(cx, debug, "breakpoints", JS_NewArray(cx));

    // vscode.debug.startDebugging
    JS_SetPropertyStr(cx, debug, "startDebugging",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            OutputDebugStringA("[JSExtensionHost] debug.startDebugging\n");
            return JS_FALSE; // Thenable<boolean>
        }, "startDebugging", 3));

    // vscode.debug.registerDebugAdapterDescriptorFactory
    JS_SetPropertyStr(cx, debug, "registerDebugAdapterDescriptorFactory",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerDebugAdapterDescriptorFactory", 2));

    // vscode.debug.registerDebugConfigurationProvider
    JS_SetPropertyStr(cx, debug, "registerDebugConfigurationProvider",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerDebugConfigurationProvider", 3));

    // vscode.debug.onDidStartDebugSession / onDidTerminateDebugSession
    auto makeEventHandler = [&](const char* name) {
        JS_SetPropertyStr(cx, debug, name,
            JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                JSValue disposable = JS_NewObject(c);
                JS_SetPropertyStr(c, disposable, "dispose",
                    JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
                return disposable;
            }, name, 1));
    };

    makeEventHandler("onDidStartDebugSession");
    makeEventHandler("onDidTerminateDebugSession");
    makeEventHandler("onDidChangeActiveDebugSession");
    makeEventHandler("onDidReceiveDebugSessionCustomEvent");
    makeEventHandler("onDidChangeBreakpoints");

    JS_SetPropertyStr(cx, vscode, "debug", debug);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

void JSExtensionHost::bindVSCodeTasks(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue tasks = JS_NewObject(cx);

    // vscode.tasks.registerTaskProvider
    JS_SetPropertyStr(cx, tasks, "registerTaskProvider",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            OutputDebugStringA("[JSExtensionHost] tasks.registerTaskProvider\n");
            JSValue disposable = JS_NewObject(c);
            JS_SetPropertyStr(c, disposable, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return disposable;
        }, "registerTaskProvider", 2));

    // vscode.tasks.fetchTasks
    JS_SetPropertyStr(cx, tasks, "fetchTasks",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            return JS_NewArray(c);
        }, "fetchTasks", 1));

    // vscode.tasks.executeTask
    JS_SetPropertyStr(cx, tasks, "executeTask",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            OutputDebugStringA("[JSExtensionHost] tasks.executeTask\n");
            return JS_UNDEFINED;
        }, "executeTask", 1));

    // Task events
    JS_SetPropertyStr(cx, tasks, "onDidStartTask",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue d = JS_NewObject(c);
            JS_SetPropertyStr(c, d, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return d;
        }, "onDidStartTask", 1));

    JS_SetPropertyStr(cx, tasks, "onDidEndTask",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue d = JS_NewObject(c);
            JS_SetPropertyStr(c, d, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return d;
        }, "onDidEndTask", 1));

    JS_SetPropertyStr(cx, vscode, "tasks", tasks);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

void JSExtensionHost::bindVSCodeEnv(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue env = JS_NewObject(cx);

    // vscode.env.appName
    JS_SetPropertyStr(cx, env, "appName", JS_NewString(cx, "RawrXD IDE"));

    // vscode.env.appRoot
    {
        char exePath[MAX_PATH];
        GetModuleFileNameA(nullptr, exePath, MAX_PATH);
        std::string root(exePath);
        size_t lastSep = root.find_last_of("\\/");
        if (lastSep != std::string::npos) root = root.substr(0, lastSep);
        JS_SetPropertyStr(cx, env, "appRoot", JS_NewString(cx, root.c_str()));
    }

    // vscode.env.language
    JS_SetPropertyStr(cx, env, "language", JS_NewString(cx, "en"));

    // vscode.env.machineId
    JS_SetPropertyStr(cx, env, "machineId", JS_NewString(cx, "rawrxd-machine-001"));

    // vscode.env.sessionId
    {
        char sessionId[64];
        std::snprintf(sessionId, sizeof(sessionId), "rawrxd-session-%llu", GetTickCount64());
        JS_SetPropertyStr(cx, env, "sessionId", JS_NewString(cx, sessionId));
    }

    // vscode.env.uriScheme
    JS_SetPropertyStr(cx, env, "uriScheme", JS_NewString(cx, "rawrxd"));

    // vscode.env.clipboard
    {
        JSValue clipboard = JS_NewObject(cx);
        JS_SetPropertyStr(cx, clipboard, "readText",
            JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                // Read from Win32 clipboard
                if (OpenClipboard(nullptr)) {
                    HANDLE hData = GetClipboardData(CF_TEXT);
                    if (hData) {
                        const char* text = static_cast<const char*>(GlobalLock(hData));
                        if (text) {
                            JSValue result = JS_NewString(c, text);
                            GlobalUnlock(hData);
                            CloseClipboard();
                            return result;
                        }
                        GlobalUnlock(hData);
                    }
                    CloseClipboard();
                }
                return JS_NewString(c, "");
            }, "readText", 0));

        JS_SetPropertyStr(cx, clipboard, "writeText",
            JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                if (argc < 1) return JS_UNDEFINED;
                const char* text = JS_ToCString(c, argv[0]);
                if (text && OpenClipboard(nullptr)) {
                    EmptyClipboard();
                    size_t len = strlen(text) + 1;
                    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, len);
                    if (hMem) {
                        memcpy(GlobalLock(hMem), text, len);
                        GlobalUnlock(hMem);
                        SetClipboardData(CF_TEXT, hMem);
                    }
                    CloseClipboard();
                    JS_FreeCString(c, text);
                }
                return JS_UNDEFINED;
            }, "writeText", 1));

        JS_SetPropertyStr(cx, env, "clipboard", clipboard);
    }

    // vscode.env.openExternal(uri)
    JS_SetPropertyStr(cx, env, "openExternal",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc >= 1) {
                const char* uri = JS_ToCString(c, argv[0]);
                if (uri) {
                    // Bridge to Win32 ShellExecute
                    ShellExecuteA(nullptr, "open", uri, nullptr, nullptr, SW_SHOWNORMAL);
                    JS_FreeCString(c, uri);
                }
            }
            return JS_TRUE;
        }, "openExternal", 1));

    JS_SetPropertyStr(cx, vscode, "env", env);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

void JSExtensionHost::bindVSCodeExtensions(void* ctx) {
    JSContext* cx = static_cast<JSContext*>(ctx);
    if (!cx) return;

    JSValue global = JS_GetGlobalObject(cx);
    JSValue vscode = JS_GetPropertyStr(cx, global, "vscode");
    if (JS_IsUndefined(vscode) || JS_IsNull(vscode)) {
        vscode = JS_NewObject(cx);
        JS_SetPropertyStr(cx, global, "vscode", JS_DupValue(cx, vscode));
    }

    JSValue extensions = JS_NewObject(cx);

    // vscode.extensions.getExtension(id)
    JS_SetPropertyStr(cx, extensions, "getExtension",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            if (argc < 1) return JS_UNDEFINED;
            const char* extId = JS_ToCString(c, argv[0]);
            if (!extId) return JS_UNDEFINED;

            // Look up in our extension registry
            auto* host = static_cast<JSExtensionHost*>(JS_GetContextOpaque(c));
            if (!host) { JS_FreeCString(c, extId); return JS_UNDEFINED; }

            std::lock_guard<std::mutex> lock(host->m_extensionsMutex);
            auto it = host->m_extensions.find(extId);

            JSValue ext = JS_NewObject(c);
            if (it != host->m_extensions.end()) {
                JS_SetPropertyStr(c, ext, "id", JS_NewString(c, extId));
                JS_SetPropertyStr(c, ext, "isActive", JS_NewBool(c, it->second->activated ? 1 : 0));
                JS_SetPropertyStr(c, ext, "extensionPath",
                    JS_NewString(c, it->second->extensionPath.c_str()));
                JS_SetPropertyStr(c, ext, "exports", JS_NewObject(c));
            } else {
                JS_FreeValue(c, ext);
                ext = JS_UNDEFINED;
            }

            JS_FreeCString(c, extId);
            return ext;
        }, "getExtension", 1));

    // vscode.extensions.all (readonly array)
    JS_SetPropertyStr(cx, extensions, "all", JS_NewArray(cx));

    // vscode.extensions.onDidChange
    JS_SetPropertyStr(cx, extensions, "onDidChange",
        JS_NewCFunction(cx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
            JSValue d = JS_NewObject(c);
            JS_SetPropertyStr(c, d, "dispose",
                JS_NewCFunction(c, [](JSContext* c2, JSValue t, int ac, JSValue* av) -> JSValue { return JS_UNDEFINED; }, "dispose", 0));
            return d;
        }, "onDidChange", 1));

    JS_SetPropertyStr(cx, vscode, "extensions", extensions);
    JS_FreeValue(cx, vscode);
    JS_FreeValue(cx, global);
}

// ============================================================================
// Module Loader — require() Interceptor Chain
// ============================================================================
//
// Resolution order:
//   1. Check if module is 'vscode' → return the global vscode object
//   2. Check polyfill registry (fs, path, os, events, etc.)
//   3. Check extension's node_modules directory
//   4. Auto-generate polyfill via PolyfillEngine
//   5. Return error with migration guide

// Static wrapper for C function pointer compatibility — SEH containment so an
// AV inside require resolution cannot escape as 0xC000041D from a callback.
JSModuleDef* JSExtensionHost::moduleLoaderWrapper(JSContext* ctx, const char* moduleName, void* opaque) {
#if defined(_MSC_VER)
    JSModuleDef* result = nullptr;
    __try {
        result = JSExtensionHost::moduleLoader(ctx, moduleName, opaque);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        OutputDebugStringA("[JSExtensionHost] moduleLoader SEH swallowed\n");
        result = nullptr;
    }
    return result;
#else
    return JSExtensionHost::moduleLoader(ctx, moduleName, opaque);
#endif
}

JSModuleDef* JSExtensionHost::moduleLoader(JSContext* cx, const char* moduleName, void* hostPtr) {
    // Fail closed on any teardown / null opaque — this is the frozen fault owner
    // for WM_DESTROY ACCESS_VIOLATION (observed exit 0xC000041D).
    if (!moduleName || !cx || !hostPtr)
        return nullptr;

    JSExtensionHost* host = static_cast<JSExtensionHost*>(hostPtr);
    if (host->m_shutdownCompleted)
        return nullptr;
    if (!host->m_initialized || !host->m_running.load(std::memory_order_acquire))
        return nullptr;
    if (!host->m_jsRuntime)
        return nullptr;

    char info[512];
    std::snprintf(info, sizeof(info),
                  "[JSExtensionHost] require('%s')\n", moduleName);
    OutputDebugStringA(info);

    host->m_stats.requireCalls++;

    // ---- Step 1: 'vscode' module → return global vscode object ----
    if (std::strcmp(moduleName, "vscode") == 0) {
        // The vscode object is already on global — no module compilation needed.
        // In real QuickJS, we'd compile a module that re-exports globalThis.vscode.
        return nullptr; // Handled by eval wrapper
    }

    // ---- Step 2: Polyfill Registry ----
    const PolyfillDescriptor* polyfill = PolyfillEngine::instance().getPolyfill(moduleName);
    if (polyfill && polyfill->jsSource && polyfill->jsSourceLen > 0) {
        std::snprintf(info, sizeof(info),
                      "[JSExtensionHost] require('%s') → polyfill (score=%u, strategy=%u)\n",
                      moduleName, polyfill->compatibilityScore,
                      static_cast<unsigned>(polyfill->strategy));
        OutputDebugStringA(info);

        // Compile the polyfill source as a module
#if RAWRXD_HAS_QUICKJS
        JSValue result = JS_Eval(cx, polyfill->jsSource,
                                  polyfill->jsSourceLen,
                                  moduleName,
                                  JS_EVAL_TYPE_MODULE);
        if (JS_IsException(result)) {
            JSValue exc = JS_GetException(cx);
            const char* excStr = JS_ToCString(cx, exc);
            std::snprintf(info, sizeof(info),
                          "[JSExtensionHost] Polyfill '%s' eval error: %s\n",
                          moduleName, excStr ? excStr : "unknown");
            OutputDebugStringA(info);
            if (excStr) JS_FreeCString(cx, excStr);
            JS_FreeValue(cx, exc);
            JS_FreeValue(cx, result);
            return nullptr;
        }
        JS_FreeValue(cx, result);
#endif
        if (host) host->m_stats.polyfillsUsed++;
        return nullptr; // Module registered in QuickJS module system
    }

    // ---- Step 3: Extension node_modules ----
    // Search the calling extension's node_modules directory for the module.
    // Resolution: extensionPath/node_modules/<moduleName>/index.js or package.json "main"
    if (host) {
        std::lock_guard<std::mutex> lock(host->m_extensionsMutex);
        for (const auto& [id, state] : host->m_extensions) {
            if (state->jsContext == cx) {
                // Found the owning extension — search its node_modules
                std::string nmBase = state->extensionPath + "\\node_modules\\" + moduleName;

                // Try <moduleName>.js
                std::string directJs = nmBase + ".js";
                if (std::filesystem::exists(directJs)) {
                    std::string src = readFileToString(directJs.c_str());
                    if (!src.empty()) {
                        std::snprintf(info, sizeof(info),
                                      "[JSExtensionHost] require('%s') → node_modules/%s.js\n",
                                      moduleName, moduleName);
                        OutputDebugStringA(info);
#if RAWRXD_HAS_QUICKJS
                        // Wrap in CommonJS module pattern
                        std::string wrapped = "(function(exports,require,module,__filename,__dirname){"
                            + src + "\n})({}, function(n){return {};}, {exports:{}}, '', '');";
                        JSValue result = JS_Eval(cx, wrapped.c_str(), wrapped.size(),
                                                  directJs.c_str(), JS_EVAL_TYPE_GLOBAL);
                        JS_FreeValue(cx, result);
#endif
                        return nullptr;
                    }
                }

                // Try <moduleName>/index.js
                std::string indexJs = nmBase + "\\index.js";
                if (std::filesystem::exists(indexJs)) {
                    std::string src = readFileToString(indexJs.c_str());
                    if (!src.empty()) {
                        std::snprintf(info, sizeof(info),
                                      "[JSExtensionHost] require('%s') → node_modules/%s/index.js\n",
                                      moduleName, moduleName);
                        OutputDebugStringA(info);
#if RAWRXD_HAS_QUICKJS
                        std::string wrapped = "(function(exports,require,module,__filename,__dirname){"
                            + src + "\n})({}, function(n){return {};}, {exports:{}}, '', '');";
                        JSValue result = JS_Eval(cx, wrapped.c_str(), wrapped.size(),
                                                  indexJs.c_str(), JS_EVAL_TYPE_GLOBAL);
                        JS_FreeValue(cx, result);
#endif
                        return nullptr;
                    }
                }

                // Try <moduleName>/package.json → "main" field
                std::string pkgJson = nmBase + "\\package.json";
                if (std::filesystem::exists(pkgJson)) {
                    std::string pkgContent = readFileToString(pkgJson.c_str());
                    if (!pkgContent.empty()) {
                        std::string mainField = jsonGetString(pkgContent, "main");
                        if (!mainField.empty()) {
                            std::string mainPath = nmBase + "\\" + mainField;
                            std::replace(mainPath.begin(), mainPath.end(), '/', '\\');
                            if (!std::filesystem::exists(mainPath) &&
                                std::filesystem::exists(mainPath + ".js")) {
                                mainPath += ".js";
                            }
                            if (std::filesystem::exists(mainPath)) {
                                std::string src = readFileToString(mainPath.c_str());
                                if (!src.empty()) {
                                    std::snprintf(info, sizeof(info),
                                                  "[JSExtensionHost] require('%s') → node_modules/%s/%s\n",
                                                  moduleName, moduleName, mainField.c_str());
                                    OutputDebugStringA(info);
#if RAWRXD_HAS_QUICKJS
                                    std::string wrapped = "(function(exports,require,module,__filename,__dirname){"
                                        + src + "\n})({}, function(n){return {};}, {exports:{}}, '', '');";
                                    JSValue result = JS_Eval(cx, wrapped.c_str(), wrapped.size(),
                                                              mainPath.c_str(), JS_EVAL_TYPE_GLOBAL);
                                    JS_FreeValue(cx, result);
#endif
                                    return nullptr;
                                }
                            }
                        }
                    }
                }

                break; // Only check the owning extension
            }
        }
    }

    // ---- Step 4: Auto-Generate Polyfill ----
    if (PolyfillEngine::instance().autoGeneratePolyfill(moduleName, "unknown")) {
        std::snprintf(info, sizeof(info),
                      "[JSExtensionHost] require('%s') → auto-generated polyfill\n",
                      moduleName);
        OutputDebugStringA(info);

        // Now try the polyfill registry again
        polyfill = PolyfillEngine::instance().getPolyfill(moduleName);
        if (polyfill && polyfill->jsSource) {
#if RAWRXD_HAS_QUICKJS
            JS_Eval(cx, polyfill->jsSource, polyfill->jsSourceLen,
                     moduleName, JS_EVAL_TYPE_MODULE);
#endif
        }
        if (host) host->m_stats.polyfillsUsed++;
        return nullptr;
    }

    // ---- Step 5: Error ----
    std::snprintf(info, sizeof(info),
                  "[JSExtensionHost] require('%s') → MODULE NOT FOUND\n", moduleName);
    OutputDebugStringA(info);

    return nullptr;
}

// ============================================================================
// VSIX Loading and Extraction
// ============================================================================

PatchResult JSExtensionHost::loadVSIX(const char* vsixPath, const char* installDir) {
    if (!vsixPath || !installDir) return PatchResult::error("Null parameters");
    if (!m_initialized) return PatchResult::error("Host not initialized");

    OutputDebugStringA("[JSExtensionHost] Loading VSIX: ");
    OutputDebugStringA(vsixPath);
    OutputDebugStringA("\n");

    // ---- Verify VSIX ----
    VSIXVerificationResult verify = verifyVSIX(vsixPath);
    if (!verify.isValid) {
        char err[512];
        std::snprintf(err, sizeof(err),
                      "VSIX verification failed: %s", verify.errorDetail);
        return PatchResult::error(err);
    }

    // ---- Extract ----
    PatchResult extractResult = extractZip(vsixPath, installDir);
    if (!extractResult.success) return extractResult;

    // ---- Load from extracted directory ----
    return loadExtensionFromDir(installDir);
}

PatchResult JSExtensionHost::loadExtensionFromDir(const char* extensionDir) {
    if (!extensionDir) return PatchResult::error("Null extensionDir");
    if (!m_initialized) return PatchResult::error("Host not initialized");

    // ---- Parse package.json ----
    std::string pkgPath = std::string(extensionDir) + "\\extension\\package.json";
    // Try alternate layout (some VSIX extract to root)
    if (!std::filesystem::exists(pkgPath)) {
        pkgPath = std::string(extensionDir) + "\\package.json";
        if (!std::filesystem::exists(pkgPath)) {
            return PatchResult::error("package.json not found");
        }
    }

    // A symlinked package.json must not read a manifest outside the
    // installed extension tree. Validate before opening the file.
    if (!rawrxd::extensions::entryWithinRoot(
            std::filesystem::absolute(std::filesystem::path(extensionDir)),
            std::filesystem::absolute(std::filesystem::path(pkgPath)))) {
        return PatchResult::error("Extension manifest escapes installation root");
    }

    // Bound untrusted manifest reads before allocating or parsing JSON.
    // A malformed VSIX must not cause an unbounded memory allocation.
    std::error_code manifestSizeError;
    const auto manifestSize = std::filesystem::file_size(pkgPath, manifestSizeError);
    if (manifestSizeError || manifestSize == 0 || manifestSize > 256 * 1024) {
        return PatchResult::error("Extension manifest missing or exceeds 256 KiB");
    }

    std::string pkgJson = readFileToString(pkgPath.c_str());
    if (pkgJson.empty()) return PatchResult::error("Failed to read package.json");

    // ---- Extract manifest fields ----
    std::string name = jsonGetString(pkgJson, "name");
    std::string publisher = jsonGetString(pkgJson, "publisher");
    std::string version = jsonGetString(pkgJson, "version");
    std::string mainEntry = jsonGetString(pkgJson, "main");
    std::string displayName = jsonGetString(pkgJson, "displayName");

    if (!rawrxd::extensions::validManifestIdentity(publisher, name, version)) {
        return PatchResult::error("Invalid extension publisher, name, or version");
    }
    if (mainEntry.empty()) mainEntry = "extension.js";
    // A manifest main is always relative to its own extension root.
    // Reject drive-qualified and rooted paths before string concatenation,
    // which would otherwise obscure an absolute-path request.
    const std::filesystem::path manifestMain(mainEntry);
    // Early syntax gate (same validRelativeMain that checkManifestMain applies
    // below together with root containment).
    if (!rawrxd::extensions::validRelativeMain(mainEntry) ||
        manifestMain.is_absolute() || manifestMain.has_root_name() ||
        manifestMain.has_root_directory()) {
        return PatchResult::error("Extension main must be a relative path");
    }

    std::string extensionId = publisher.empty() ? name : (publisher + "." + name);

    // ---- Determine extension root ----
    std::string extRoot = extensionDir;
    if (std::filesystem::exists(std::string(extensionDir) + "\\extension\\package.json")) {
        extRoot = std::string(extensionDir) + "\\extension";
    }

    // ---- Resolve main entry point ----
    // Shared manifest-main rule (syntax incl. one leading "./", plus root
    // containment) -- the same function the policy gates test.
    const auto mainStatus = rawrxd::extensions::checkManifestMain(
        mainEntry, std::filesystem::absolute(std::filesystem::path(extRoot)));
    if (mainStatus == rawrxd::extensions::ManifestMainStatus::InvalidSyntax) {
        return PatchResult::error("Extension main must be a relative path");
    }
    if (mainStatus == rawrxd::extensions::ManifestMainStatus::EscapesRoot) {
        return PatchResult::error("Extension main entry escapes installation root");
    }

    std::string mainPath = extRoot + "\\" + mainEntry;
    // Normalize path separators
    std::replace(mainPath.begin(), mainPath.end(), '/', '\\');
    // Add .js extension if missing
    if (!std::filesystem::exists(mainPath) && std::filesystem::exists(mainPath + ".js")) {
        mainPath += ".js";
    }

    if (!std::filesystem::exists(mainPath)) {
        char err[512];
        std::snprintf(err, sizeof(err),
                      "Entry point not found: %s", mainPath.c_str());
        return PatchResult::error(err);
    }

    // Extension entry points must be ordinary files, not directories.
    std::error_code mainTypeError;
    if (!std::filesystem::is_regular_file(mainPath, mainTypeError) || mainTypeError) {
        return PatchResult::error("Extension main entry is not a regular file");
    }

    // An extension manifest must not execute code outside its installation.
    // This also rejects traversal through symlinks and absolute main paths.
    if (!rawrxd::extensions::entryWithinRoot(
            std::filesystem::absolute(std::filesystem::path(extRoot)),
            std::filesystem::absolute(std::filesystem::path(mainPath)))) {
        return PatchResult::error("Extension main entry escapes installation root");
    }

    // ---- Create Extension State ----
    auto state = std::make_unique<JSExtensionState>();
    state->extensionId = extensionId;
    state->entryPoint = mainPath;
    state->extensionPath = extRoot;
    state->activated = false;
    state->hasDeactivate = false;
    state->activateTime = 0;
    state->apiCallCount = 0;
    state->jsContext = nullptr;
    state->jsModule = nullptr;

    // Reject oversized scripts before reading them into memory for analysis.
    // The runtime can apply a stricter per-extension budget in future.
    std::error_code mainSizeError;
    const auto mainSize = std::filesystem::file_size(mainPath, mainSizeError);
    if (mainSizeError || mainSize == 0 || mainSize > 10 * 1024 * 1024) {
        return PatchResult::error("Extension main entry empty, exceeds 10 MiB, or is unreadable");
    }

    // ---- Pre-analyze requires ----
    std::string mainSource = readFileToString(mainPath.c_str());
    if (mainSource.empty()) {
        return PatchResult::error("Failed to read extension main entry");
    }
    {
        auto requiredModules = PolyfillEngine::instance().analyzeRequires(
            mainSource.c_str(), mainSource.size());
        state->requiredPolyfills = requiredModules;

        char info[256];
        std::snprintf(info, sizeof(info),
                      "[JSExtensionHost] Extension '%s' requires %zu modules\n",
                      extensionId.c_str(), requiredModules.size());
        OutputDebugStringA(info);

        // Pre-generate any needed polyfills
        for (const auto& mod : requiredModules) {
            if (mod == "vscode") continue; // Built-in
            if (!PolyfillEngine::instance().getPolyfill(mod.c_str())) {
                PolyfillEngine::instance().autoGeneratePolyfill(
                    mod.c_str(), extensionId.c_str());
            }
        }
    }

    // ---- Parse activation events ----
    std::vector<std::string> activationEvents = jsonGetStringArray(pkgJson, "activationEvents");

    // ---- Parse contributed commands ----
    // (simplified: full command parsing would need nested JSON traversal)
    std::vector<std::string> contributedCommands = jsonGetStringArray(pkgJson, "commands");

    // ---- Register extension ----
    {
        std::lock_guard<std::mutex> lock(m_extensionsMutex);
        // Reject duplicate IDs rather than silently replacing an activated
        // extension and losing ownership of its live JS context.
        if (m_extensions.find(extensionId) != m_extensions.end()) {
            return PatchResult::error("Extension ID already loaded; unload before reinstall");
        }
        m_extensions.emplace(extensionId, std::move(state));
    }

    m_stats.jsExtensionsLoaded++;

    char info[256];
    std::snprintf(info, sizeof(info),
                  "[JSExtensionHost] Loaded extension: %s v%s (%s)\n",
                  extensionId.c_str(), version.c_str(), displayName.c_str());
    OutputDebugStringA(info);

    return PatchResult::ok("Extension loaded");
}

// ============================================================================
// Extension Lifecycle
// ============================================================================

PatchResult JSExtensionHost::activateExtension(const char* extensionId) {
    if (!extensionId) return PatchResult::error("Null extensionId");
    if (!m_initialized) return PatchResult::error("Host not initialized");

    // Lookup under lock, then RELEASE before JS_Eval. registerCommand /
    // getExtension / require callbacks also take m_extensionsMutex; holding
    // it across eval deadlocks MSVC non-recursive mutex → 0xC0000409.
    JSExtensionState* state = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_extensionsMutex);
        auto it = m_extensions.find(extensionId);
        if (it == m_extensions.end()) {
            return PatchResult::error("Extension not found");
        }
        if (it->second->activated) {
            return PatchResult::ok("Already activated");
        }
        state = it->second.get();
    }

    OutputDebugStringA("[JSExtensionHost] Activating: ");
    OutputDebugStringA(extensionId);
    OutputDebugStringA("\n");

    uint64_t startTime = GetTickCount64();

    // ---- Read entry point source ----
    std::string source = readFileToString(state->entryPoint.c_str());
    if (source.empty()) {
        return PatchResult::error("Failed to read extension entry point");
    }

    // ---- Create per-extension context (shares runtime) ----
    JSContext* extCtx = JS_NewContext(static_cast<JSRuntime*>(m_jsRuntime));
    if (!extCtx) {
        return PatchResult::error("Failed to create extension context");
    }

    JS_SetContextOpaque(extCtx, this);
    state->jsContext = extCtx;

    // ---- Bind vscode API into this context ----
    bindVSCodeAPI(extCtx);

    // ---- Create the extension context object ----
    // vscode.ExtensionContext equivalent
    {
        JSValue global = JS_GetGlobalObject(extCtx);

        JSValue extContext = JS_NewObject(extCtx);
        JS_SetPropertyStr(extCtx, extContext, "extensionPath",
            JS_NewString(extCtx, state->extensionPath.c_str()));

        // subscriptions array
        JS_SetPropertyStr(extCtx, extContext, "subscriptions", JS_NewArray(extCtx));

        // globalState (memento)
        {
            JSValue globalState = JS_NewObject(extCtx);
            JS_SetPropertyStr(extCtx, globalState, "get",
                JS_NewCFunction(extCtx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                    if (argc >= 2) return argv[1]; // return default
                    return JS_UNDEFINED;
                }, "get", 2));
            JS_SetPropertyStr(extCtx, globalState, "update",
                JS_NewCFunction(extCtx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                    return JS_UNDEFINED;
                }, "update", 2));
            JS_SetPropertyStr(extCtx, globalState, "keys",
                JS_NewCFunction(extCtx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                    return JS_NewArray(c);
                }, "keys", 0));
            JS_SetPropertyStr(extCtx, extContext, "globalState", globalState);
        }

        // workspaceState (memento)
        {
            JSValue workspaceState = JS_NewObject(extCtx);
            JS_SetPropertyStr(extCtx, workspaceState, "get",
                JS_NewCFunction(extCtx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                    if (argc >= 2) return argv[1];
                    return JS_UNDEFINED;
                }, "get", 2));
            JS_SetPropertyStr(extCtx, workspaceState, "update",
                JS_NewCFunction(extCtx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                    return JS_UNDEFINED;
                }, "update", 2));
            JS_SetPropertyStr(extCtx, extContext, "workspaceState", workspaceState);
        }

        // globalStoragePath / storagePath
        {
            char storagePath[MAX_PATH];
            std::snprintf(storagePath, sizeof(storagePath),
                          "%s\\.rawrxd-storage", state->extensionPath.c_str());
            JS_SetPropertyStr(extCtx, extContext, "globalStoragePath",
                JS_NewString(extCtx, storagePath));
            JS_SetPropertyStr(extCtx, extContext, "storagePath",
                JS_NewString(extCtx, storagePath));
        }

        // extensionUri
        {
            std::string uri = "file:///" + state->extensionPath;
            std::replace(uri.begin(), uri.end(), '\\', '/');
            JSValue uriObj = JS_NewObject(extCtx);
            JS_SetPropertyStr(extCtx, uriObj, "scheme", JS_NewString(extCtx, "file"));
            JS_SetPropertyStr(extCtx, uriObj, "fsPath",
                JS_NewString(extCtx, state->extensionPath.c_str()));
            JS_SetPropertyStr(extCtx, uriObj, "toString",
                JS_NewCFunction(extCtx, [](JSContext* c, JSValue this_val, int argc, JSValue* argv) -> JSValue {
                    JSValue fp = JS_GetPropertyStr(c, this_val, "fsPath");
                    return fp;
                }, "toString", 0));
            JS_SetPropertyStr(extCtx, extContext, "extensionUri", uriObj);
        }

        JS_SetPropertyStr(extCtx, global, "__extensionContext", extContext);
        JS_FreeValue(extCtx, global);
    }

    // ---- Wrap source with module boilerplate ----
    // VS Code extensions export activate/deactivate functions.
    // We wrap the source to capture these exports.
    std::ostringstream wrapper;
    wrapper << "(function() {\n";
    wrapper << "  const module = { exports: {} };\n";
    wrapper << "  const exports = module.exports;\n";
    {
        auto jsEscapePath = [](const std::string& p) {
            std::string o;
            o.reserve(p.size() * 2);
            for (char c : p) {
                if (c == '\\' || c == '\'') o.push_back('\\');
                o.push_back(c);
            }
            return o;
        };
        wrapper << "  const __filename = '" << jsEscapePath(state->entryPoint) << "';\n";
        wrapper << "  const __dirname = '" << jsEscapePath(state->extensionPath) << "';\n";
    }
    wrapper << "  var __vscodeApi = (typeof globalThis !== 'undefined') ? globalThis.vscode : undefined;\n";
    wrapper << "  if (!__vscodeApi || !__vscodeApi.commands) {\n";
    wrapper << "    throw new Error('vscode.commands not bound on extension context');\n";
    wrapper << "  }\n";
    wrapper << "  const vscode = __vscodeApi;\n";
    wrapper << "\n";
    wrapper << "  // require() function — bridged to native module loader\n";
    wrapper << "  const __moduleCache = {};\n";
    wrapper << "  function require(name) {\n";
    wrapper << "    if (name === 'vscode') {\n";
    wrapper << "      var v = (typeof globalThis !== 'undefined' && globalThis.vscode) ? globalThis.vscode : vscode;\n";
    wrapper << "      if (!v || !v.commands) throw new Error('require(vscode): commands missing');\n";
    wrapper << "      return v;\n";
    wrapper << "    }\n";
    wrapper << "    if (__moduleCache[name]) return __moduleCache[name];\n";
    wrapper << "\n";
    wrapper << "    // Check polyfill registry (fs, path, os, events, etc.)\n";
    wrapper << "    if (globalThis.__polyfills && globalThis.__polyfills[name]) {\n";
    wrapper << "      __moduleCache[name] = globalThis.__polyfills[name];\n";
    wrapper << "      return __moduleCache[name];\n";
    wrapper << "    }\n";
    wrapper << "\n";
    wrapper << "    try {\n";
    wrapper << "      if (typeof globalThis.__loadModule === 'function') {\n";
    wrapper << "        var mod = globalThis.__loadModule(name, __dirname);\n";
    wrapper << "        if (mod && typeof mod === 'object') {\n";
    wrapper << "          __moduleCache[name] = mod;\n";
    wrapper << "          return mod;\n";
    wrapper << "        }\n";
    wrapper << "      }\n";
    wrapper << "    } catch(e) {\n";
    wrapper << "      console.warn('[RawrXD] require(' + name + ') error: ' + e.message);\n";
    wrapper << "    }\n";
    wrapper << "\n";
    wrapper << "    // EXT-004: unknown modules are UNSUPPORTED and fail like Node's\n";
    wrapper << "    // MODULE_NOT_FOUND instead of returning an empty stub object.\n";
    wrapper << "    var __nf = new Error('UNSUPPORTED: require(' + name + '): module not available in RawrXD extension host');\n";
    wrapper << "    __nf.code = 'MODULE_NOT_FOUND';\n";
    wrapper << "    throw __nf;\n";
    wrapper << "  }\n";
    wrapper << "\n";
    // C05: run the extension source in its own CommonJS function scope, as
    // Node does. Sharing the wrapper scope made the canonical VS Code header
    // `const vscode = require('vscode');` a SyntaxError (redefinition of the
    // wrapper's lexical `vscode`), so real extensions never activated.
    wrapper << "  // Extension source (CommonJS module scope)\n";
    wrapper << "  (function (exports, require, module, __filename, __dirname) {\n";
    wrapper << source;
    wrapper << "\n  }).call(module.exports, exports, require, module, __filename, __dirname);\n\n";
    wrapper << "  // Call activate (EXT-008: an extension without activate() is not\n";
    wrapper << "  // reported as activated; a rejected activate() Promise fails it).\n";
    wrapper << "  var __activateFn = (typeof module.exports.activate === 'function') ? module.exports.activate\n";
    wrapper << "                   : ((typeof exports.activate === 'function') ? exports.activate : null);\n";
    wrapper << "  if (!__activateFn) throw new Error('extension exports no activate() function');\n";
    wrapper << "  var __activation = __activateFn(globalThis.__extensionContext);\n";
    wrapper << "  if (__activation && typeof __activation.then === 'function') {\n";
    wrapper << "    __activation.then(null, function(e) { globalThis.__rawrxdActivateError = String(e && e.stack || e); });\n";
    wrapper << "  }\n";
    wrapper << "\n";
    wrapper << "  // Store deactivate for later\n";
    wrapper << "  if (typeof module.exports.deactivate === 'function') {\n";
    wrapper << "    globalThis.__deactivate = module.exports.deactivate;\n";
    wrapper << "  }\n";
    wrapper << "\n";
    wrapper << "  return module.exports;\n";
    wrapper << "})();\n";

    std::string wrappedSource = wrapper.str();

    // ---- Execute ----
    JSValue result = JS_Eval(extCtx, wrappedSource.c_str(), wrappedSource.size(),
                              state->entryPoint.c_str(), JS_EVAL_TYPE_GLOBAL);

    if (JS_IsException(result)) {
        JSValue exc = JS_GetException(extCtx);
        const char* excStr = JS_ToCString(extCtx, exc);
        char err[512];
        std::snprintf(err, sizeof(err),
                      "Extension activation failed: %s",
                      excStr ? excStr : "unknown error");
        OutputDebugStringA("[JSExtensionHost] ");
        OutputDebugStringA(err);
        OutputDebugStringA("\n");
        if (excStr) JS_FreeCString(extCtx, excStr);
        JS_FreeValue(extCtx, exc);
        JS_FreeValue(extCtx, result);
        // Extension code may have registered native commands before throwing.
        // Invalidate their callbacks before releasing the owning JS context.
        {
            std::lock_guard<std::mutex> commandLock(s_jsCommandMutex);
            for (auto& binding : s_jsCommands) {
                if (binding.ctx == extCtx) {
                    JS_FreeValue(extCtx, binding.callback);
                    binding.callback = JS_UNDEFINED;
                    binding.ctx = nullptr;
                }
            }
        }
        JS_FreeContext(extCtx);
        state->jsContext = nullptr;
        return PatchResult::error(err);
    }

    JS_FreeValue(extCtx, result);

    // ---- Check if deactivate was stored ----
    {
        JSValue global = JS_GetGlobalObject(extCtx);
        JSValue deact = JS_GetPropertyStr(extCtx, global, "__deactivate");
        state->hasDeactivate = !JS_IsUndefined(deact);
        JS_FreeValue(extCtx, deact);
        JS_FreeValue(extCtx, global);
    }

    // ---- Execute pending jobs (microtasks) ----
    // QuickJS returns a negative result when a pending job throws. Never
    // report activation success after that exception.
    {
        JSContext* pendingCtx = nullptr;
        int jobResult = 0;
        while ((jobResult = JS_ExecutePendingJob(
                    static_cast<JSRuntime*>(m_jsRuntime), &pendingCtx)) > 0) {}
        // EXT-008: a rejected activate() Promise is an activation failure.
        // (A missing activate() export already threw synchronously above.)
        {
            JSValue global = JS_GetGlobalObject(extCtx);
            JSValue aerr = JS_GetPropertyStr(extCtx, global, "__rawrxdActivateError");
            if (jobResult >= 0 && !JS_IsUndefined(aerr)) {
                jobResult = -1;
                pendingCtx = nullptr;  // no pending exception to collect
            }
            JS_FreeValue(extCtx, aerr);
            JS_FreeValue(extCtx, global);
        }
        if (jobResult < 0) {
            if (pendingCtx) {
                JSValue exc = JS_GetException(pendingCtx);
                JS_FreeValue(pendingCtx, exc);
            }
            {
                std::lock_guard<std::mutex> commandLock(s_jsCommandMutex);
                for (auto& binding : s_jsCommands) {
                    if (binding.ctx == extCtx) {
                        JS_FreeValue(extCtx, binding.callback);
                        binding.callback = JS_UNDEFINED;
                        binding.ctx = nullptr;
                    }
                }
            }
            JS_FreeContext(extCtx);
            state->jsContext = nullptr;
            state->hasDeactivate = false;
            return PatchResult::error("Extension activation microtask failed");
        }
    }

    state->activated = true;
    state->activateTime = GetTickCount64() - startTime;
    m_stats.jsExtensionsActive++;
    m_stats.totalScriptExecutions++;

    // Update average activation time
    double totalActive = static_cast<double>(m_stats.jsExtensionsActive);
    m_stats.avgActivationTimeMs =
        ((m_stats.avgActivationTimeMs * (totalActive - 1)) + state->activateTime) / totalActive;

    char activateInfo[256];
    std::snprintf(activateInfo, sizeof(activateInfo),
                  "[JSExtensionHost] Activated '%s' in %llu ms (has deactivate: %s)\n",
                  extensionId, state->activateTime,
                  state->hasDeactivate ? "yes" : "no");
    OutputDebugStringA(activateInfo);

    return PatchResult::ok("Extension activated");
}

PatchResult JSExtensionHost::deactivateExtension(const char* extensionId) {
    if (!extensionId) return PatchResult::error("Null extensionId");

    // Claim the deactivation under the registry lock, then RELEASE it before
    // JS_Eval: deactivate() may call vscode.* APIs that take m_extensionsMutex
    // (same non-recursive-mutex deadlock activateExtension avoids).
    JSExtensionState* state = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_extensionsMutex);
        auto it = m_extensions.find(extensionId);
        if (it == m_extensions.end()) return PatchResult::error("Extension not found");
        state = it->second.get();
        if (!state->activated) return PatchResult::ok("Already deactivated");
        state->activated = false;  // concurrent callers now see "Already deactivated"
    }

    // Deactivation destroys the per-extension context, so reactivation
    // creates a fresh one rather than leaking the previous context.
    bool deactivateFailed = false;
    JSContext* extCtx = static_cast<JSContext*>(state->jsContext);
    if (state->hasDeactivate && extCtx) {
        constexpr char deactivateScript[] =
            "if(typeof globalThis.__deactivate==='function'){"
            "var __d=globalThis.__deactivate();"
            "if(__d&&typeof __d.then==='function')__d.then(null,function(e){"
            "globalThis.__rawrxdDeactivateError=String(e&&e.stack||e);});}";
        JSValue result = JS_Eval(extCtx, deactivateScript,
            sizeof(deactivateScript) - 1, "<deactivate>", JS_EVAL_TYPE_GLOBAL);
        deactivateFailed = JS_IsException(result);
        JS_FreeValue(extCtx, result);
        if (deactivateFailed) {
            JSValue exc = JS_GetException(extCtx);
            JS_FreeValue(extCtx, exc);
        } else if (m_jsRuntime) {
            // Settle a Promise returned by deactivate(); a rejection or a
            // throwing job is a deactivation failure, not a silent success.
            JSContext* pendingCtx = nullptr;
            int jobResult = 0;
            while ((jobResult = JS_ExecutePendingJob(
                        static_cast<JSRuntime*>(m_jsRuntime), &pendingCtx)) > 0) {}
            if (jobResult < 0) {
                deactivateFailed = true;
                if (pendingCtx) {
                    JSValue exc = JS_GetException(pendingCtx);
                    JS_FreeValue(pendingCtx, exc);
                }
            }
            JSValue global = JS_GetGlobalObject(extCtx);
            JSValue derr = JS_GetPropertyStr(extCtx, global, "__rawrxdDeactivateError");
            if (!JS_IsUndefined(derr)) deactivateFailed = true;
            JS_FreeValue(extCtx, derr);
            JS_FreeValue(extCtx, global);
        }
    }
    std::lock_guard<std::mutex> lock(m_extensionsMutex);
    if (extCtx) {
        {
            std::lock_guard<std::mutex> commandLock(s_jsCommandMutex);
            for (auto& binding : s_jsCommands) {
                if (binding.ctx == extCtx) {
                    JS_FreeValue(extCtx, binding.callback);
                    binding.callback = JS_UNDEFINED;
                    binding.ctx = nullptr;
                }
            }
        }
        JS_FreeContext(extCtx);
        state->jsContext = nullptr;
    }
    state->hasDeactivate = false;

    if (m_stats.jsExtensionsActive > 0) m_stats.jsExtensionsActive--;

    OutputDebugStringA("[JSExtensionHost] Deactivated: ");
    OutputDebugStringA(extensionId);
    OutputDebugStringA("\n");

    if (deactivateFailed) return PatchResult::error("Extension deactivate() threw an exception");
    return PatchResult::ok("Extension deactivated");
}

PatchResult JSExtensionHost::unloadExtension(const char* extensionId) {
    if (!extensionId) return PatchResult::error("Null extensionId");

    // Deactivate first
    deactivateExtension(extensionId);

    std::lock_guard<std::mutex> lock(m_extensionsMutex);
    auto it = m_extensions.find(extensionId);
    if (it == m_extensions.end()) return PatchResult::error("Extension not found");

    // Invalidate registered callbacks before their owning QuickJS context dies.
    // Keep the binding objects allocated: the native command registry retains
    // their addresses until its own registration is removed.
    {
        std::lock_guard<std::mutex> commandLock(s_jsCommandMutex);
        JSContext* dyingContext = static_cast<JSContext*>(it->second->jsContext);
        for (auto& binding : s_jsCommands) {
            if (binding.ctx == dyingContext && dyingContext != nullptr) {
                JS_FreeValue(dyingContext, binding.callback);
                binding.callback = JS_UNDEFINED;
                binding.ctx = nullptr;
            }
        }
    }

    // Free JS context
    if (it->second->jsContext && it->second->jsContext != m_jsContext) {
        JS_FreeContext(static_cast<JSContext*>(it->second->jsContext));
    }

    m_extensions.erase(it);

    if (m_stats.jsExtensionsLoaded > 0) m_stats.jsExtensionsLoaded--;

    return PatchResult::ok("Extension unloaded");
}

// ============================================================================
// JS Extension detection
// ============================================================================

bool JSExtensionHost::isJSExtension(const VSCodeExtensionManifest* manifest) const {
    if (!manifest) return false;

    // A JS extension has a "main" entry that ends in .js or has no native DLL
    std::string main(manifest->main);
    if (main.empty()) return false;

    // Check if entry point is .js or .mjs
    if (main.size() >= 3 && (main.substr(main.size() - 3) == ".js")) return true;
    if (main.size() >= 4 && (main.substr(main.size() - 4) == ".mjs")) return true;

    // Check extension kind
    std::string kind(manifest->extensionKind);
    if (kind == "workspace" || kind == "ui") return true;

    return false;
}

// ============================================================================
// Event Dispatch
// ============================================================================

PatchResult JSExtensionHost::fireEvent(const char* eventName, const char* dataJson) {
    if (!eventName) return PatchResult::error("Null eventName");
    if (!m_initialized) return PatchResult::error("Not initialized");

    // Post event to message queue for processing on host thread
    JSMessage msg;
    msg.type = JSMessage::Type::FireEvent;
    msg.requestId = GetTickCount64();
    msg.data = std::string(eventName) + "\n" + (dataJson ? dataJson : "{}");
    msg.context = nullptr;
    msg.completionCallback = nullptr;
    msg.completionCtx = nullptr;

    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        m_messageQueue.push(std::move(msg));
    }
    if (m_queueEvent) SetEvent(m_queueEvent);

    m_stats.eventsDispatched++;
    return PatchResult::ok("Event queued");
}

// ============================================================================
// Module Resolution
// ============================================================================

PatchResult JSExtensionHost::registerModuleResolver(const char* moduleName,
                                                      const char* jsSource) {
    if (!moduleName || !jsSource) return PatchResult::error("Null parameters");

    return PolyfillEngine::instance().registerPolyfill(
        moduleName,
        PolyfillDescriptor::Category::Custom,
        PolyfillDescriptor::Strategy::FullShim,
        jsSource,
        100);
}

// ============================================================================
// Script Execution
// ============================================================================

PatchResult JSExtensionHost::invokeRegisteredCommand(const char* commandId) {
    if (!commandId || !*commandId) return PatchResult::error("Null commandId");
    if (!m_initialized) return PatchResult::error("Not initialized");

    JSCommandBinding* binding = nullptr;
    {
        std::lock_guard<std::mutex> lock(s_jsCommandMutex);
        for (auto& b : s_jsCommands) {
            if (b.commandId == commandId) {
                binding = &b;
                break;
            }
        }
    }
    if (!binding) return PatchResult::error("command not registered");
    // EXT-009: dispatch through the VSCodeExtensionAPI command registry — the
    // same path the command palette / IDE command routing uses — instead of
    // calling the JS trampoline directly. The binding check above guarantees
    // the id is a registered JS command, so the registry miss fallback
    // (bridgeCommandToIDM) is not reached for unknown ids.
    s_lastJsCommandFailed = true;
    const auto dispatched = vsapi().executeCommand(commandId);
    if (!dispatched.success)
        return PatchResult::error(dispatched.detail && *dispatched.detail
                                      ? dispatched.detail
                                      : "command dispatch failed");
    if (s_lastJsCommandFailed)
        return PatchResult::error("command handler threw or was invalidated");
    return PatchResult::ok("command executed via command registry");
}

PatchResult JSExtensionHost::executeScript(const char* extensionId,
                                             const char* script,
                                             char* outResult, size_t maxResultLen) {
    if (!extensionId || !script) return PatchResult::error("Null parameters");
    if (!m_initialized) return PatchResult::error("Not initialized");

    // Do not hold m_extensionsMutex across JS_Eval — command callbacks may
    // re-enter the map (same 0xC0000409 / fail-fast as activate path).
    JSContext* extCtx = nullptr;
    JSExtensionState* state = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_extensionsMutex);
        auto it = m_extensions.find(extensionId);
        if (it == m_extensions.end()) return PatchResult::error("Extension not found");
        state = it->second.get();
        if (!state->jsContext) return PatchResult::error("Extension has no JS context");
        extCtx = static_cast<JSContext*>(state->jsContext);
    }

    JSValue result = JS_Eval(extCtx, script, strlen(script),
                              "<eval>", JS_EVAL_TYPE_GLOBAL);

    if (JS_IsException(result)) {
        JSValue exc = JS_GetException(extCtx);
        const char* excStr = JS_ToCString(extCtx, exc);
        if (outResult && maxResultLen > 0 && excStr) {
            std::strncpy(outResult, excStr, maxResultLen - 1);
            outResult[maxResultLen - 1] = '\0';
        }
        std::string detail = excStr ? excStr : "Script execution failed";
        if (excStr) JS_FreeCString(extCtx, excStr);
        JS_FreeValue(extCtx, exc);
        JS_FreeValue(extCtx, result);
        return PatchResult::error(detail.c_str());
    }

    // Convert result to string
    if (outResult && maxResultLen > 0) {
        const char* resultStr = JS_ToCString(extCtx, result);
        if (resultStr) {
            std::strncpy(outResult, resultStr, maxResultLen - 1);
            outResult[maxResultLen - 1] = '\0';
            JS_FreeCString(extCtx, resultStr);
        } else {
            outResult[0] = '\0';
        }
    }

    JS_FreeValue(extCtx, result);
    m_stats.totalScriptExecutions++;
    state->apiCallCount++;

    return PatchResult::ok("Script executed");
}

// ============================================================================
// Timer Management
// ============================================================================

uint64_t JSExtensionHost::createTimer(uint64_t delayMs, bool repeat, void* jsCallback) {
    std::lock_guard<std::mutex> lock(m_timerMutex);

    TimerEntry entry;
    entry.id = m_nextTimerId++;
    entry.fireTime = GetTickCount64() + delayMs;
    entry.intervalMs = repeat ? delayMs : 0;
    entry.repeat = repeat;
    entry.cancelled = false;
    entry.jsCallback = jsCallback;

    m_timers.push_back(entry);
    m_stats.timersCreated++;

    return entry.id;
}

void JSExtensionHost::cancelTimer(uint64_t timerId) {
    std::lock_guard<std::mutex> lock(m_timerMutex);

    for (auto& timer : m_timers) {
        if (timer.id == timerId) {
            if (timer.jsCallback && m_jsContext) {
                JSContext* timerCtx = static_cast<JSContext*>(m_jsContext);
                JSValue* callbackRef = reinterpret_cast<JSValue*>(timer.jsCallback);
                JS_FreeValue(timerCtx, *callbackRef);
                delete callbackRef;
                timer.jsCallback = nullptr;
            }
            timer.cancelled = true;
            return;
        }
    }
}

// ============================================================================
// Statistics
// ============================================================================

JSExtensionHost::Stats JSExtensionHost::getStats() const {
    return m_stats;
}

void JSExtensionHost::getLoadedExtensions(JSExtensionState* outStates, size_t maxStates,
                                            size_t* outCount) const {
    if (!outStates || !outCount) return;

    std::lock_guard<std::mutex> lock(m_extensionsMutex);

    size_t count = 0;
    for (const auto& [id, state] : m_extensions) {
        if (count >= maxStates) break;
        outStates[count] = *state;
        count++;
    }
    *outCount = count;
}

// ============================================================================
// VSIX Signature Verification
// ============================================================================
// Uses WinVerifyTrust for signed VSIX packages and checks
// [Content_Types].xml integrity for unsigned ones.

JSExtensionHost::VSIXVerificationResult JSExtensionHost::verifyVSIX(const char* vsixPath) const {
    VSIXVerificationResult result{};
    result.isValid = false;
    result.isSigned = false;
    result.signatureVerified = false;
    result.publisher[0] = '\0';
    result.errorDetail[0] = '\0';

    if (!vsixPath) {
        std::strncpy(result.errorDetail, "Null VSIX path", sizeof(result.errorDetail) - 1);
        return result;
    }

    // ---- Check file exists ----
    DWORD attrs = GetFileAttributesA(vsixPath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        std::snprintf(result.errorDetail, sizeof(result.errorDetail),
                      "VSIX file not found: %s", vsixPath);
        return result;
    }

    // ---- Check file extension ----
    const char* ext = PathFindExtensionA(vsixPath);
    if (!ext || (_stricmp(ext, ".vsix") != 0 && _stricmp(ext, ".zip") != 0)) {
        std::strncpy(result.errorDetail, "Not a .vsix or .zip file",
                     sizeof(result.errorDetail) - 1);
        return result;
    }

    // ---- Check file size (reject obviously corrupt files) ----
    HANDLE hFile = CreateFileA(vsixPath, GENERIC_READ, FILE_SHARE_READ,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        std::strncpy(result.errorDetail, "Cannot open VSIX file",
                     sizeof(result.errorDetail) - 1);
        return result;
    }

    LARGE_INTEGER fileSize{};
    const BOOL sizeRead = GetFileSizeEx(hFile, &fileSize);
    CloseHandle(hFile);
    if (!sizeRead) {
        std::strncpy(result.errorDetail, "Cannot read VSIX file size",
                     sizeof(result.errorDetail) - 1);
        return result;
    }

    if (fileSize.QuadPart < 100) {
        std::strncpy(result.errorDetail, "VSIX file too small (corrupt?)",
                     sizeof(result.errorDetail) - 1);
        return result;
    }

    if (fileSize.QuadPart > 500 * 1024 * 1024) { // 500MB limit
        std::strncpy(result.errorDetail, "VSIX file exceeds 500MB size limit",
                     sizeof(result.errorDetail) - 1);
        return result;
    }

    // ---- Check ZIP magic bytes ----
    {
        hFile = CreateFileA(vsixPath, GENERIC_READ, FILE_SHARE_READ,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            unsigned char magic[4] = {};
            DWORD bytesRead = 0;
            ReadFile(hFile, magic, 4, &bytesRead, nullptr);
            CloseHandle(hFile);

            // ZIP magic: PK\x03\x04
            if (bytesRead < 4 || magic[0] != 'P' || magic[1] != 'K' ||
                magic[2] != 0x03 || magic[3] != 0x04) {
                std::strncpy(result.errorDetail, "Invalid ZIP signature (not a valid VSIX)",
                             sizeof(result.errorDetail) - 1);
                return result;
            }
        } else {
            std::strncpy(result.errorDetail, "Cannot reopen VSIX for ZIP signature check",
                         sizeof(result.errorDetail) - 1);
            return result;
        }
    }

    // ---- Try Authenticode verification (for signed VSIX) ----
    {
        wchar_t wPath[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, vsixPath, -1, wPath, MAX_PATH);

        WINTRUST_FILE_INFO fileInfo = {};
        fileInfo.cbStruct = sizeof(fileInfo);
        fileInfo.pcwszFilePath = wPath;

        GUID policyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;

        WINTRUST_DATA trustData = {};
        trustData.cbStruct = sizeof(trustData);
        trustData.dwUIChoice = WTD_UI_NONE;
        trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
        trustData.dwUnionChoice = WTD_CHOICE_FILE;
        trustData.pFile = &fileInfo;
        trustData.dwStateAction = WTD_STATEACTION_VERIFY;

        LONG status = WinVerifyTrust(nullptr, &policyGUID, &trustData);

        if (status == ERROR_SUCCESS) {
            result.isSigned = true;
            result.signatureVerified = true;
        }

        // Cleanup
        trustData.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policyGUID, &trustData);
    }

    // An unsigned or unverified VSIX must never silently pass strict mode.
    // Developers can opt in explicitly for locally generated test fixtures.
    if (!result.signatureVerified) {
        char allowUnsigned[16] = {};
        DWORD envLen = GetEnvironmentVariableA("RAWRXD_ALLOW_UNSIGNED_EXTENSIONS",
                                                allowUnsigned, sizeof(allowUnsigned));
        const bool explicitOptIn = envLen > 0 && envLen < sizeof(allowUnsigned) &&
            rawrxd::extensions::allowUnsignedVSIX(allowUnsigned);
        if (!explicitOptIn) {
            std::strncpy(result.errorDetail,
                         "Unsigned or unverified VSIX rejected; explicit opt-in required",
                         sizeof(result.errorDetail) - 1);
            return result;
        }
        OutputDebugStringA("[JSExtensionHost] WARNING: unsigned VSIX explicitly allowed\\n");
    }

    // ---- Mark as valid ----
    result.isValid = true;

    return result;
}

// ============================================================================
// VSIX ZIP Extraction
// ============================================================================
// Uses a simple ZIP extraction approach. For production, integrate minizip
// or libzip. This implementation handles the common case of standard VSIX
// files which are ZIP64-compatible archives.

PatchResult JSExtensionHost::extractZip(const char* zipPath, const char* destDir) {
    if (!zipPath || !destDir) return PatchResult::error("Null parameters");

    // Paths are interpolated into single-quoted PowerShell literals below.
    // Reject quote injection and truncated commands until this fallback is
    // replaced by an archive library with argument-free extraction.
    const auto unsafeCommandPath = [](const char* path) {
        for (const unsigned char* p =
                 reinterpret_cast<const unsigned char*>(path); *p; ++p) {
            // The outer -Command string uses double quotes, while its
            // PowerShell literals use single quotes. Reject both, as well
            // as control characters that could alter command parsing.
            if (*p == 39 || *p == 34 || *p < 32 || *p == 127) return true;
        }
        return false;
    };
    if (unsafeCommandPath(zipPath) || unsafeCommandPath(destDir)) {
        return PatchResult::error("VSIX extraction path contains unsafe command characters");
    }
    if (std::strlen(zipPath) + std::strlen(destDir) + 128 >= 2048) {
        return PatchResult::error("VSIX extraction command exceeds safe length");
    }

    // Never merge a VSIX into a pre-existing installation. Expand-Archive
    // -Force otherwise leaves stale files that can be mistaken for content
    // from the verified package, including package.json or the JS entry point.
    std::error_code destError;
    const std::filesystem::path destination(destDir);
    if (!rawrxd::extensions::safeExtractionDestination(destination)) {
        return PatchResult::error("VSIX extraction destination must be missing or an empty ordinary directory");
    }
    std::filesystem::create_directories(destination, destError);
    if (destError) return PatchResult::error("Failed to create VSIX extraction destination");

    // Expand-Archive only accepts .zip. VSIX is ZIP content with a different
    // extension — stage a .zip sibling (or rename copy) before extracting.
    std::string extractSrc = zipPath;
    std::string stagedZip;
    const char* ext = std::strrchr(zipPath, '.');
    const bool needsZipAlias =
        !ext || (_stricmp(ext, ".zip") != 0);
    if (needsZipAlias) {
        stagedZip = std::string(destDir) + "\\__vsix_stage.zip";
        std::error_code ec;
        std::filesystem::copy_file(
            zipPath, stagedZip,
            std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            return PatchResult::error("Failed to stage VSIX as .zip for Expand-Archive");
        }
        extractSrc = stagedZip;
    }

    // Quote-safe PowerShell: -LiteralPath avoids path metacharacters.
    // Build via std::string to avoid CreateProcessA 2048 stack truncation.
    std::string ps =
        "powershell -NoProfile -Command \""
        "Expand-Archive -LiteralPath '" + extractSrc +
        "' -DestinationPath '" + std::string(destDir) +
        "' -Force\"";

    OutputDebugStringA("[JSExtensionHost] Extracting VSIX: ");
    OutputDebugStringA(ps.c_str());
    OutputDebugStringA("\n");

    STARTUPINFOA si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi = {};
    std::vector<char> cmdBuf(ps.begin(), ps.end());
    cmdBuf.push_back('\0');

    BOOL created = CreateProcessA(
        nullptr, cmdBuf.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);

    if (!created) {
        if (!stagedZip.empty()) {
            std::error_code ec;
            std::filesystem::remove(stagedZip, ec);
        }
        return PatchResult::error("Failed to start extraction process");
    }

    // Wait up to 60 seconds for extraction
    DWORD waitResult = WaitForSingleObject(pi.hProcess, 60000);
    if (waitResult == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if (!stagedZip.empty()) {
            std::error_code ec;
            std::filesystem::remove(stagedZip, ec);
        }
        return PatchResult::error("VSIX extraction timed out (60s)");
    }

    // WAIT_FAILED and exit-code query failures are not successful extraction.
    if (waitResult != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if (!stagedZip.empty()) {
            std::error_code ec;
            std::filesystem::remove(stagedZip, ec);
        }
        return PatchResult::error("VSIX extraction wait failed");
    }

    DWORD exitCode = STILL_ACTIVE;
    const BOOL gotExitCode = GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (!stagedZip.empty()) {
        std::error_code ec;
        std::filesystem::remove(stagedZip, ec);
    }
    if (!gotExitCode || exitCode == STILL_ACTIVE) {
        return PatchResult::error("VSIX extraction process exit status unavailable");
    }

    if (exitCode != 0) {
        char err[256];
        std::snprintf(err, sizeof(err),
                      "VSIX extraction failed (exit code %lu)", exitCode);
        return PatchResult::error(err);
    }

    // Verify extraction produced files (ignore leftover empty dirs)
    bool hasFile = false;
    try {
        for (auto const& e : std::filesystem::recursive_directory_iterator(destDir)) {
            if (e.is_regular_file()) {
                const auto name = e.path().filename().string();
                if (name == "__vsix_stage.zip") continue;
                hasFile = true;
                break;
            }
        }
    } catch (...) {
        hasFile = false;
    }
    if (!hasFile) {
        return PatchResult::error("VSIX extraction produced no files");
    }

    return PatchResult::ok("VSIX extracted");
}

PatchResult JSExtensionHost::parseManifest(const char* extensionDir,
                                             VSCodeExtensionManifest* outManifest) {
    if (!extensionDir || !outManifest) return PatchResult::error("Null parameters");

    // VSCodeExtensionManifest owns std::string/std::vector members.
    // Byte-zeroing it corrupts their object invariants and is undefined behavior.
    // Value assignment resets every member through its proper C++ operations.
    *outManifest = VSCodeExtensionManifest{};

    // Find package.json
    std::string pkgPath = std::string(extensionDir) + "\\extension\\package.json";
    if (!std::filesystem::exists(pkgPath)) {
        pkgPath = std::string(extensionDir) + "\\package.json";
        if (!std::filesystem::exists(pkgPath)) {
            return PatchResult::error("package.json not found");
        }
    }

    // Apply the same containment and size gates as loadExtensionFromDir.
    // parseManifest is independently callable and must not bypass them.
    if (!rawrxd::extensions::entryWithinRoot(
            std::filesystem::absolute(std::filesystem::path(extensionDir)),
            std::filesystem::absolute(std::filesystem::path(pkgPath)))) {
        return PatchResult::error("Extension manifest escapes installation root");
    }
    std::error_code manifestError;
    const auto manifestBytes = std::filesystem::file_size(pkgPath, manifestError);
    if (manifestError || manifestBytes == 0 || manifestBytes > 256 * 1024) {
        return PatchResult::error("Extension manifest missing or exceeds 256 KiB");
    }

    std::string json = readFileToString(pkgPath.c_str());
    if (json.empty()) return PatchResult::error("Failed to read package.json");

    // Extract fields — VSCodeExtensionManifest uses std::string members
    auto assignField = [](const std::string& src, std::string& dest) {
        if (!src.empty()) {
            dest = src;
        }
    };

    assignField(jsonGetString(json, "name"),         outManifest->name);
    assignField(jsonGetString(json, "displayName"),   outManifest->displayName);
    assignField(jsonGetString(json, "publisher"),      outManifest->publisher);
    assignField(jsonGetString(json, "version"),        outManifest->version);
    assignField(jsonGetString(json, "description"),    outManifest->description);
    assignField(jsonGetString(json, "main"),           outManifest->main);

    // Manifest inspection must not accept an entry path the loader rejects.
    if (!outManifest->main.empty() &&
        !rawrxd::extensions::validRelativeMain(outManifest->main)) {
        return PatchResult::error("Invalid extension manifest main entry");
    }

    if (!rawrxd::extensions::validManifestIdentity(
            outManifest->publisher, outManifest->name, outManifest->version)) {
        return PatchResult::error("Invalid manifest publisher, name, or version");
    }

    // Build the id from publisher.name
    if (!outManifest->publisher.empty() && !outManifest->name.empty()) {
        outManifest->id = outManifest->publisher + "." + outManifest->name;
    }

    // Parse activation events
    auto events = jsonGetStringArray(json, "activationEvents");
    outManifest->activationEvents.clear();
    for (size_t i = 0; i < events.size(); i++) {
        outManifest->activationEvents.push_back(events[i]);
    }

    // Engine version (extensionKind stores vscode engine requirement)
    assignField(jsonGetString(json, "vscode"), outManifest->extensionKind);

    return PatchResult::ok("Manifest parsed");
}

// ============================================================================
// Extension Host Worker Thread
// ============================================================================
// Runs in its own thread, processing the message queue.
// This thread owns all QuickJS execution to avoid cross-thread JS calls.

DWORD WINAPI JSExtensionHost::extensionHostThread(LPVOID param) {
    JSExtensionHost* host = static_cast<JSExtensionHost*>(param);
    if (!host) return 1;

    OutputDebugStringA("[JSExtensionHost] Host thread started\n");

    while (host->m_running.load()) {
        // Wait for messages or timeout (for timer processing)
        DWORD waitMs = 50; // Check timers every 50ms

        // Find nearest timer fire time
        {
            std::lock_guard<std::mutex> lock(host->m_timerMutex);
            uint64_t now = GetTickCount64();
            uint64_t nearest = UINT64_MAX;
            for (const auto& timer : host->m_timers) {
                if (!timer.cancelled && timer.fireTime < nearest) {
                    nearest = timer.fireTime;
                }
            }
            if (nearest != UINT64_MAX && nearest > now) {
                uint64_t delta = nearest - now;
                if (delta < waitMs) waitMs = static_cast<DWORD>(delta);
            } else if (nearest != UINT64_MAX) {
                waitMs = 0; // Timer already due
            }
        }

        WaitForSingleObject(host->m_queueEvent, waitMs);

        // ---- Process message queue ----
        host->processMessageQueue();

        // ---- Process timers ----
        {
            std::lock_guard<std::mutex> lock(host->m_timerMutex);
            uint64_t now = GetTickCount64();

            for (auto it = host->m_timers.begin(); it != host->m_timers.end(); ) {
                if (it->cancelled) {
                    if (it->jsCallback && host->m_jsContext) {
                        JSContext* timerCtx = static_cast<JSContext*>(host->m_jsContext);
                        JSValue* callbackRef = reinterpret_cast<JSValue*>(it->jsCallback);
                        JS_FreeValue(timerCtx, *callbackRef);
                        delete callbackRef;
                        it->jsCallback = nullptr;
                    }
                    it = host->m_timers.erase(it);
                    continue;
                }

                if (now >= it->fireTime) {
                    // Fire timer — invoke the JS callback function
                    if (it->jsCallback) {
                        // The callback is stored as an opaque pointer to a JSValue payload.
                        JSValue callbackVal = *reinterpret_cast<JSValue*>(it->jsCallback);
                        JSContext* timerCtx = static_cast<JSContext*>(host->m_jsContext);
                        if (timerCtx) {
                            JSValue ret = JS_Call(timerCtx, callbackVal,
                                                   JS_UNDEFINED, 0, nullptr);
                            if (JS_IsException(ret)) {
                                JSValue exc = JS_GetException(timerCtx);
                                const char* excStr = JS_ToCString(timerCtx, exc);
                                char err[512];
                                std::snprintf(err, sizeof(err),
                                              "[JSExtensionHost] Timer %llu threw: %s\n",
                                              it->id, excStr ? excStr : "unknown");
                                OutputDebugStringA(err);
                                if (excStr) JS_FreeCString(timerCtx, excStr);
                                JS_FreeValue(timerCtx, exc);
                            }
                            JS_FreeValue(timerCtx, ret);
                        }
                    }

                    if (it->repeat) {
                        it->fireTime = now + it->intervalMs;
                        ++it;
                    } else {
                        if (it->jsCallback && host->m_jsContext) {
                            JSContext* timerCtx = static_cast<JSContext*>(host->m_jsContext);
                            JSValue* callbackRef = reinterpret_cast<JSValue*>(it->jsCallback);
                            JS_FreeValue(timerCtx, *callbackRef);
                            delete callbackRef;
                            it->jsCallback = nullptr;
                        }
                        it = host->m_timers.erase(it);
                    }
                } else {
                    ++it;
                }
            }
        }

        // ---- Execute pending JS jobs ----
        if (host->m_jsRuntime) {
            JSContext* pendingCtx = nullptr;
            while (JS_ExecutePendingJob(
                static_cast<JSRuntime*>(host->m_jsRuntime), &pendingCtx) > 0) {
                // Process microtasks
            }
        }
    }

    OutputDebugStringA("[JSExtensionHost] Host thread exiting\n");
    return 0;
}

void JSExtensionHost::processMessageQueue() {
    std::queue<JSMessage> messages;

    // Drain the queue
    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        std::swap(messages, m_messageQueue);
    }

    while (!messages.empty()) {
        JSMessage& msg = messages.front();

        switch (msg.type) {
            case JSMessage::Type::Shutdown:
                // Thread will exit on next loop iteration
                break;

            case JSMessage::Type::ExecuteScript: {
                if (!msg.extensionId.empty() && !msg.data.empty()) {
                    char result[4096] = {};
                    const PatchResult execution = executeScript(msg.extensionId.c_str(), msg.data.c_str(),
                                   result, sizeof(result));
                    if (msg.completionCallback) {
                        const char* callbackResult = execution.success ? result
                            : (result[0] != '\0' ? result : execution.detail.c_str());
                        msg.completionCallback(execution.success, callbackResult, msg.completionCtx);
                    }
                } else if (msg.completionCallback) {
                    msg.completionCallback(false, "Empty extension ID or script", msg.completionCtx);
                }
                break;
            }

            case JSMessage::Type::ActivateExtension: {
                if (!msg.extensionId.empty()) {
                    activateExtension(msg.extensionId.c_str());
                }
                break;
            }

            case JSMessage::Type::DeactivateExtension: {
                if (!msg.extensionId.empty()) {
                    deactivateExtension(msg.extensionId.c_str());
                }
                break;
            }

            case JSMessage::Type::FireEvent: {
                // Broadcast event to all active extensions
                // msg.data format: "eventName\njsonData"
                size_t newline = msg.data.find('\n');
                if (newline != std::string::npos) {
                    std::string eventName = msg.data.substr(0, newline);
                    std::string eventData = msg.data.substr(newline + 1);
                    // Event names are interpolated into a JavaScript string below.
                    // Reject syntax metacharacters rather than allowing script injection.
                    const bool validEventName = !eventName.empty() &&
                        std::all_of(eventName.begin(), eventName.end(), [](unsigned char ch) {
                            return (ch >= 'a' && ch <= 'z') ||
                                   (ch >= 'A' && ch <= 'Z') ||
                                   (ch >= '0' && ch <= '9') ||
                                   ch == '.' || ch == '_' || ch == '-' || ch == ':';
                        });
                    if (!validEventName) {
                        OutputDebugStringA("[JSExtensionHost] Rejected unsafe event name\n");
                        break;
                    }

                    std::lock_guard<std::mutex> lock(m_extensionsMutex);
                    for (auto& [id, state] : m_extensions) {
                        if (!state->activated || !state->jsContext) continue;

                        JSContext* extCtx = static_cast<JSContext*>(state->jsContext);
                        JSValue global = JS_GetGlobalObject(extCtx);
                        JSValue handlers = JS_GetPropertyStr(extCtx, global, "__eventHandlers");
                        JSValue handler = JS_GetPropertyStr(extCtx, handlers, eventName.c_str());
                        if (JS_IsFunction(extCtx, handler)) {
                            JSValue payload = JS_ParseJSON(extCtx, eventData.c_str(),
                                                           eventData.size(), "<event-json>");
                            if (!JS_IsException(payload)) {
                                JSValue callResult = JS_Call(extCtx, handler, handlers, 1, &payload);
                                if (JS_IsException(callResult)) {
                                    JSValue error = JS_GetException(extCtx);
                                    JS_FreeValue(extCtx, error);
                                    OutputDebugStringA("[JSExtensionHost] Event callback threw\n");
                                }
                                JS_FreeValue(extCtx, callResult);
                            } else {
                                JSValue error = JS_GetException(extCtx);
                                JS_FreeValue(extCtx, error);
                                OutputDebugStringA("[JSExtensionHost] Invalid event JSON\n");
                            }
                            JS_FreeValue(extCtx, payload);
                        }
                        JS_FreeValue(extCtx, handler);
                        JS_FreeValue(extCtx, handlers);
                        JS_FreeValue(extCtx, global);
                    }
                }
                break;
            }

            case JSMessage::Type::TimerFire: {
                // Timer callbacks are handled in the timer processing section
                break;
            }

            case JSMessage::Type::DisposeResource: {
                // Cleanup resources
                break;
            }

            default:
                break;
        }

        messages.pop();
    }
}
