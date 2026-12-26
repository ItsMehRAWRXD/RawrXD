#include <cstdio>
static int g_check_fails = 0;
static void check_release(bool ok, const char* expr, int line) {
    if (!ok) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_check_fails;
    }
}
#define CHECK(expr) check_release(static_cast<bool>(expr), #expr, __LINE__)
#include "reap/ReapAutoFitPolicy.hpp"

#include <cstdio>
#include <iostream>

int main() {
    auto policy = RawrXD::Reap::AutoFitPolicy::All();
    std::string error;
    CHECK(policy.valid(error));
    CHECK(error.empty());
    const auto json = policy.json();
    CHECK(json.find("\"policy\":\"ALL\"") != std::string::npos);
    CHECK(json.find("\"quality_constraint\":\"REQUIRED\"") != std::string::npos);

    policy.maximumThroughput = false;
    CHECK(!policy.valid(error));
    CHECK(error == "POLICY_ALL_REQUIRES_ALL_OBJECTIVES");
    std::cout << "reap_autofit_policy: PASS\n";
    return g_check_fails ? 1 : 0;
}
