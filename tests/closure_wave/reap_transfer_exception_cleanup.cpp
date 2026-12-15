// Compiles the production GPU transfer preflight header; callback cases
// assert command lifetime, not hardware execution.
#include "src/deep2/ReapTransferPreflight.hpp"
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using Deep2::Transfer::Execute;
using Deep2::Transfer::RangeFits;
using Deep2::Transfer::Stage;
using Deep2::Transfer::StageName;

static void check(bool ok, const char* message) {
    if (!ok) { std::cerr << "TRANSFER_PREFLIGHT_FAIL: " << message << '\n'; std::exit(1); }
}
static void same(const std::vector<std::string>& actual,
                 const std::vector<std::string>& expected, const char* message) {
    check(actual == expected, message);
}

int main() {
    check(RangeFits(10, 0, 10) && RangeFits(10, 9, 1), "valid ranges");
    check(!RangeFits(10, 10, 1) && !RangeFits(10, 1, 10) &&
          !RangeFits(10, 2, 0) && !RangeFits(10, 11, 1),
          "bad range bounds");
    check(std::string(StageName(Stage::Complete)) == "ok" &&
          std::string(StageName(Stage::Submit)) == "transfer_wait",
          "stage naming remains stable");

    {
        std::vector<std::string> calls;
        const auto result = Execute(
            [&] { calls.push_back("idle"); return true; },
            [&] { calls.push_back("begin"); return true; },
            [&] { calls.push_back("record"); return true; },
            [&] { calls.push_back("submit"); return true; },
            [&] { calls.push_back("discard"); });
        check(result == Stage::Complete, "success stage");
        same(calls, {"idle", "begin", "record", "submit"}, "successful ownership");
    }
    {
        std::vector<std::string> calls;
        const auto result = Execute(
            [&] { calls.push_back("idle"); return false; },
            [&] { calls.push_back("begin"); return true; },
            [&] { calls.push_back("record"); return true; },
            [&] { calls.push_back("submit"); return true; },
            [&] { calls.push_back("discard"); });
        check(result == Stage::Idle, "idle failure stage");
        same(calls, {"idle"}, "idle rejection owns no command");
    }
    {
        std::vector<std::string> calls;
        const auto result = Execute(
            [&] { calls.push_back("idle"); return true; },
            [&] { calls.push_back("begin"); return false; },
            [&] { calls.push_back("record"); return true; },
            [&] { calls.push_back("submit"); return true; },
            [&] { calls.push_back("discard"); });
        check(result == Stage::Begin, "begin rejection");
        same(calls, {"idle", "begin"}, "begin owns own failed acquisition");
    }
    {
        std::vector<std::string> calls;
        const auto result = Execute(
            [&] { calls.push_back("idle"); return true; },
            [&] { calls.push_back("begin"); return true; },
            [&] { calls.push_back("record"); return false; },
            [&] { calls.push_back("submit"); return true; },
            [&] { calls.push_back("discard"); });
        check(result == Stage::Record, "record failure stage");
        same(calls, {"idle", "begin", "record", "discard"}, "record false discard once");
    }
    {
        std::vector<std::string> calls;
        bool caught = false;
        try {
            (void)Execute(
                [&] { calls.push_back("idle"); return true; },
                [&] { calls.push_back("begin"); return true; },
                [&]() -> bool {
                    calls.push_back("record");
                    throw std::runtime_error("record failure");
                },
                [&] { calls.push_back("submit"); return true; },
                [&] { calls.push_back("discard"); });
        } catch (const std::runtime_error& e) {
            caught = std::string(e.what()) == "record failure";
        }
        check(caught, "original record error surfaced");
        same(calls, {"idle", "begin", "record", "discard"}, "throwing record discards once");
    }
    {
        std::vector<std::string> calls;
        const auto result = Execute(
            [&] { calls.push_back("idle"); return true; },
            [&] { calls.push_back("begin"); return true; },
            [&] { calls.push_back("record"); return true; },
            [&] { calls.push_back("submit"); return false; },
            [&] { calls.push_back("discard"); });
        check(result == Stage::Submit, "submission outcome");
        same(calls, {"idle", "begin", "record", "submit"}, "failed submission owns the command");
    }
    {
        std::vector<std::string> calls;
        bool caught = false;
        try {
            (void)Execute(
                [&] { calls.push_back("idle"); return true; },
                [&] { calls.push_back("begin"); return true; },
                [&] { calls.push_back("record"); return true; },
                [&]() -> bool {
                    calls.push_back("submit");
                    throw std::runtime_error("submission in flight");
                },
                [&] { calls.push_back("discard"); });
        } catch (const std::runtime_error& e) {
            caught = std::string(e.what()) == "submission in flight";
        }
        check(caught, "submit error propagated");
        same(calls, {"idle", "begin", "record", "submit"},
             "submitted or unresolved command must not be discarded");
    }
    {
        std::vector<std::string> calls;
        bool caught = false;
        try {
            (void)Execute(
                [&] { return true; }, [&] { return true; },
                [&] { calls.push_back("record"); return false; },
                [&] { calls.push_back("submit"); return true; },
                [&]() { calls.push_back("discard"); throw std::runtime_error("discard failure"); });
        } catch (const std::runtime_error& e) {
            caught = std::string(e.what()) == "discard failure";
        }
        check(caught, "discard failure propagated");
        same(calls, {"record", "discard"}, "do not discard twice if cleanup throws");
    }
    std::cout << "TRANSFER_RECORD_CLEANUP_CONTRACT_PASS\n";
    return 0;
}
