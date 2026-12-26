#include "agent/native_action_executor.hpp"
#include <cstdio>
#include <iostream>

static int g_fails = 0;
static void check(bool ok, const char* expr, int line) {
    if (!ok) {
        std::fprintf(stderr, "FAIL native_action_executor_test:%d: %s\n", line, expr);
        ++g_fails;
    }
}
#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

int main() {
    NativeExecutionContext context;
    context.commandTimeoutMs = 2000;
    context.planTimeoutMs = 10000;
    NativeActionExecutor executor(context);

    NativeAction ok;
    ok.command = "cmd.exe";
    ok.args = {"/c exit 0"};
    const bool okResult = executor.execute(ok);
    if (!okResult) { std::cerr << "success=" << ok.success << " err=" << ok.error << " output=" << ok.output << "\n"; return 10; }

    NativeAction fail;
    fail.command = "cmd.exe";
    fail.args = {"/c exit 7"};
    CHECK(!executor.execute(fail));
    CHECK(!fail.error.empty());

    NativeActionExecutor cancelled(context);
    cancelled.cancel();
    NativeAction blocked;
    blocked.command = "cmd.exe";
    blocked.args = {"/c exit 0"};
    CHECK(!cancelled.execute(blocked));
    return g_fails ? 1 : 0;
}