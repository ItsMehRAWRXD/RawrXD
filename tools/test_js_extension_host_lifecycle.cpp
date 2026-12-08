// C05: extension lifecycle test against the PRODUCTION JSExtensionHost
// (src/core/js_extension_host.cpp) running the vendored QuickJS-ng engine.
//
// What is real: JSExtensionHost (load, activate, deactivate, unload, shutdown,
// host thread, QuickJS runtime/contexts, command bindings), PolyfillEngine,
// QuickJS-ng (3rdparty/quickjs_ng).
//
// What is a test double, and only that: the vscode::VSCodeExtensionAPI and
// vscode::{window,commands,workspace} link symbols. The production
// implementation (src/modules/vscode_extension_api.cpp) pulls in Win32IDE.
// The double's command registry mirrors the production semantics
// (registerCommand overwrites by id; executeCommand on a miss reports
// "command not found", on a hit calls handler(ctx)), and records misses so
// the test can observe which JS lifecycle callbacks actually ran.
//
// No GPU, no model, no IDE window. Build (MSVC, Debug so QuickJS asserts on
// leaked JS objects at JS_FreeRuntime):
//   cl /std:c++20 /EHsc /MDd /W3 /DNOMINMAX /D_WIN32_WINNT=0x0A00 /I 3rdparty/quickjs_ng
//      tools/test_js_extension_host_lifecycle.cpp src/core/js_extension_host.cpp
//      src/core/extension_polyfill_engine.cpp qjs.lib user32.lib shell32.lib

#include "../src/core/js_extension_host.hpp"
#include "../src/modules/vscode_extension_api.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// Test double for the VSCodeExtensionAPI link surface
// ---------------------------------------------------------------------------
namespace {
struct DoubleRegistry {
    std::mutex mu;
    std::map<std::string, std::pair<void (*)(void*), void*>> commands;
    std::vector<std::string> misses;  // executeCommand ids with no registration
};
DoubleRegistry& reg() {
    static DoubleRegistry r;
    return r;
}
size_t missCount(const std::string& id) {
    std::lock_guard<std::mutex> lock(reg().mu);
    size_t n = 0;
    for (const auto& m : reg().misses)
        if (m == id) ++n;
    return n;
}
}  // namespace

namespace vscode {
VSCodeExtensionAPI::VSCodeExtensionAPI() {}
VSCodeExtensionAPI::~VSCodeExtensionAPI() {}
VSCodeExtensionAPI& VSCodeExtensionAPI::instance() {
    static VSCodeExtensionAPI s_instance;
    return s_instance;
}
VSCodeAPIResult VSCodeExtensionAPI::registerCommand(const char* commandId, void (*handler)(void*), void* ctx) {
    if (!commandId || !handler) return VSCodeAPIResult::error("registerCommand: null commandId or handler");
    std::lock_guard<std::mutex> lock(reg().mu);
    reg().commands[commandId] = {handler, ctx};
    return VSCodeAPIResult::ok("Command registered");
}
VSCodeAPIResult VSCodeExtensionAPI::executeCommand(const char* commandId, const char*) {
    if (!commandId) return VSCodeAPIResult::error("executeCommand: null commandId");
    void (*handler)(void*) = nullptr;
    void* ctx = nullptr;
    {
        std::lock_guard<std::mutex> lock(reg().mu);
        auto it = reg().commands.find(commandId);
        if (it == reg().commands.end()) {
            reg().misses.emplace_back(commandId);
            return VSCodeAPIResult::error("executeCommand: command not found");
        }
        handler = it->second.first;
        ctx = it->second.second;
    }
    handler(ctx);
    return VSCodeAPIResult::ok("Command executed");
}
void VSCodeExtensionAPI::updateStatusBar() {}
VSCodeConfiguration VSCodeExtensionAPI::getConfiguration(const char* section) {
    VSCodeConfiguration c{};
    c.section = section ? section : "";
    return c;
}
VSCodeAPIResult VSCodeExtensionAPI::registerProvider(ProviderType, const char*, void*) {
    return VSCodeAPIResult::error("UNSUPPORTED in lifecycle test");
}
VSCodeStatusBarItem* VSCodeExtensionAPI::createStatusBarItem(StatusBarAlignment, int) { return nullptr; }
namespace window {
VSCodeAPIResult showInputBox(const VSCodeInputBoxOptions*, char*, size_t) {
    return VSCodeAPIResult::error("UNSUPPORTED in lifecycle test");
}
VSCodeAPIResult showQuickPick(const VSCodeQuickPickItem*, size_t, const char*, bool, int*, size_t, size_t*) {
    return VSCodeAPIResult::error("UNSUPPORTED in lifecycle test");
}
VSCodeAPIResult showInformationMessage(const char*, const VSCodeMessageItem*, size_t, int*) {
    return VSCodeAPIResult::error("UNSUPPORTED in lifecycle test");
}
}  // namespace window
namespace commands {
VSCodeAPIResult getCommands(bool, char**, size_t, size_t* outCount) {
    if (outCount) *outCount = 0;
    return VSCodeAPIResult::ok("no commands");
}
}  // namespace commands
namespace workspace {
VSCodeAPIResult openTextDocumentByPath(const char*, VSCodeTextDocument*) {
    return VSCodeAPIResult::error("UNSUPPORTED in lifecycle test");
}
VSCodeAPIResult findFiles(const char*, const char*, size_t, VSCodeUri*, size_t, size_t* outCount) {
    if (outCount) *outCount = 0;
    return VSCodeAPIResult::error("UNSUPPORTED in lifecycle test");
}
}  // namespace workspace
}  // namespace vscode

// ---------------------------------------------------------------------------
// Fixtures and checks
// ---------------------------------------------------------------------------
static int g_pass = 0;
static int g_fail = 0;

static void check(const char* label, bool ok, const std::string& detail = std::string()) {
    std::printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", label, detail.empty() ? "" : " :: ", detail.c_str());
    std::fflush(stdout);
    ok ? ++g_pass : ++g_fail;
}

static void writeFile(const fs::path& p, const std::string& text) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << text;
}

static fs::path makeExtension(const fs::path& base, const std::string& name, const std::string& js) {
    const fs::path dir = base / name;
    fs::create_directories(dir);
    writeFile(dir / "package.json",
              "{\"name\":\"" + name + "\",\"publisher\":\"rawrxdtest\",\"version\":\"1.0.0\","
              "\"main\":\"./extension.js\",\"activationEvents\":[\"*\"]}");
    writeFile(dir / "extension.js", js);
    return dir;
}

static std::string detailOf(const PatchResult& r) { return r.detail; }

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    char tmp[MAX_PATH] = {};
    GetTempPathA(MAX_PATH, tmp);
    const fs::path base = fs::path(tmp) / ("rawrxd_c05_" + std::to_string(GetCurrentProcessId()));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base);

    // alpha: sync activate/deactivate, registers a command.
    const fs::path alpha = makeExtension(base, "alpha",
        "const vscode = require('vscode');\n"
        "exports.activate = function (context) {\n"
        "  vscode.commands.executeCommand('c05.alpha.activated');\n"
        "  context.subscriptions.push(vscode.commands.registerCommand('c05.alpha.cmd', function () {\n"
        "    vscode.commands.executeCommand('c05.alpha.cmd.ran');\n"
        "  }));\n"
        "};\n"
        "exports.deactivate = function () { vscode.commands.executeCommand('c05.alpha.deactivated'); };\n");
    // beta: tsc-compiled CommonJS shape ("use strict" directive, __esModule,
    // top-level `const vscode = require("vscode")`), async deactivate that
    // resolves after a microtask.
    const fs::path beta = makeExtension(base, "beta",
        "\"use strict\";\n"
        "Object.defineProperty(exports, \"__esModule\", { value: true });\n"
        "exports.deactivate = exports.activate = void 0;\n"
        "const vscode = require(\"vscode\");\n"
        "function activate(context) { vscode.commands.executeCommand('c05.beta.activated'); }\n"
        "exports.activate = activate;\n"
        "function deactivate() {\n"
        "  return Promise.resolve().then(function () { vscode.commands.executeCommand('c05.beta.deactivated'); });\n"
        "}\n"
        "exports.deactivate = deactivate;\n");
    // gamma: deactivate throws synchronously.
    const fs::path gamma = makeExtension(base, "gamma",
        "exports.activate = function () {};\n"
        "exports.deactivate = function () { throw new Error('gamma deactivate boom'); };\n");
    // delta: deactivate returns a rejected Promise.
    const fs::path delta = makeExtension(base, "delta",
        "exports.activate = function () {};\n"
        "exports.deactivate = function () { return Promise.reject(new Error('delta reject')); };\n");
    // epsilon: no activate export.
    const fs::path epsilon = makeExtension(base, "epsilon", "exports.deactivate = function () {};\n");
    // zeta: activate returns a rejected Promise.
    const fs::path zeta = makeExtension(base, "zeta",
        "exports.activate = function () { return Promise.reject(new Error('zeta reject')); };\n");
    // eta: activated and left active for host shutdown; no deactivate export.
    const fs::path eta = makeExtension(base, "eta",
        "const vscode = require('vscode');\n"
        "exports.activate = function () { vscode.commands.executeCommand('c05.eta.activated'); };\n");

    auto& host = JSExtensionHost::instance();

    // ---- activation ----
    PatchResult r = host.initialize();
    check("L01 initialize real QuickJS host", r.success && host.isInitialized(), detailOf(r));
    if (!r.success) {
        std::printf("C05_LIFECYCLE=%d/%d\n", g_pass, g_pass + g_fail);
        return 1;
    }

    for (const fs::path* p : {&alpha, &beta, &gamma, &delta, &epsilon, &zeta, &eta}) {
        r = host.loadExtensionFromDir(p->string().c_str());
        check(("L02 load " + p->filename().string()).c_str(), r.success, detailOf(r));
    }

    r = host.activateExtension("rawrxdtest.alpha");
    check("L03 activate alpha", r.success, detailOf(r));
    check("L04 alpha activate() ran exactly once", missCount("c05.alpha.activated") == 1);
    r = host.invokeRegisteredCommand("c05.alpha.cmd");
    check("L05 alpha command dispatches through registry", r.success && missCount("c05.alpha.cmd.ran") == 1,
          detailOf(r));
    r = host.activateExtension("rawrxdtest.alpha");
    check("L06 re-activate active alpha is idempotent",
          r.success && missCount("c05.alpha.activated") == 1, detailOf(r));

    r = host.activateExtension("rawrxdtest.epsilon");
    check("L07 extension without activate() is refused", !r.success, detailOf(r));
    r = host.activateExtension("rawrxdtest.zeta");
    check("L08 rejected activate() Promise fails activation", !r.success, detailOf(r));

    // ---- deactivation ----
    r = host.deactivateExtension("rawrxdtest.alpha");
    check("L09 deactivate alpha", r.success, detailOf(r));
    check("L10 alpha deactivate() ran exactly once", missCount("c05.alpha.deactivated") == 1);
    r = host.invokeRegisteredCommand("c05.alpha.cmd");
    check("L11 alpha command refused after deactivate", !r.success && missCount("c05.alpha.cmd.ran") == 1,
          detailOf(r));
    r = host.deactivateExtension("rawrxdtest.alpha");
    check("L12 second deactivate does not re-run deactivate()",
          r.success && missCount("c05.alpha.deactivated") == 1, detailOf(r));

    r = host.activateExtension("rawrxdtest.alpha");
    check("L13 reactivate alpha in fresh context", r.success && missCount("c05.alpha.activated") == 2,
          detailOf(r));
    r = host.invokeRegisteredCommand("c05.alpha.cmd");
    check("L14 reactivated alpha command runs", r.success && missCount("c05.alpha.cmd.ran") == 2, detailOf(r));

    r = host.activateExtension("rawrxdtest.gamma");
    check("L15 activate gamma", r.success, detailOf(r));
    r = host.deactivateExtension("rawrxdtest.gamma");
    check("L16 throwing deactivate() is reported as failure", !r.success, detailOf(r));

    r = host.activateExtension("rawrxdtest.delta");
    check("L17 activate delta", r.success, detailOf(r));
    r = host.deactivateExtension("rawrxdtest.delta");
    check("L18 rejected deactivate() Promise is reported as failure", !r.success, detailOf(r));

    r = host.activateExtension("rawrxdtest.beta");
    check("L19 activate beta", r.success && missCount("c05.beta.activated") == 1, detailOf(r));
    r = host.activateExtension("rawrxdtest.eta");
    check("L20 activate eta", r.success && missCount("c05.eta.activated") == 1, detailOf(r));

    r = host.unloadExtension("rawrxdtest.gamma");
    check("L21 unload inactive gamma", r.success, detailOf(r));
    r = host.activateExtension("rawrxdtest.gamma");
    check("L22 unloaded extension cannot activate", !r.success, detailOf(r));

    // ---- host shutdown with alpha, beta, eta active ----
    r = host.shutdown();
    check("L23 host shutdown succeeds", r.success, detailOf(r));
    check("L24 shutdown ran alpha deactivate() once", missCount("c05.alpha.deactivated") == 2);
    check("L25 shutdown settled beta async deactivate()", missCount("c05.beta.deactivated") == 1);
    check("L26 host reports not initialized", !host.isInitialized());
    r = host.activateExtension("rawrxdtest.alpha");
    check("L27 activate after shutdown refused", !r.success, detailOf(r));
    r = host.invokeRegisteredCommand("c05.alpha.cmd");
    check("L28 command after shutdown refused", !r.success && missCount("c05.alpha.cmd.ran") == 2, detailOf(r));
    r = host.initialize();
    check("L29 re-initialize after shutdown refused", !r.success, detailOf(r));
    r = host.shutdown();
    check("L30 second shutdown is idempotent", r.success, detailOf(r));

    fs::remove_all(base, ec);
    std::printf("C05_LIFECYCLE=%d/%d\n", g_pass, g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
