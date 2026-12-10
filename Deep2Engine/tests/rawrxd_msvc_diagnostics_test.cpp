// Regression test for the native MSVC diagnostic parser.
//
// This is the standalone test that was written with the parser, installed here
// in the style the rest of the suite uses so that it actually asserts in a
// Release build (the original used assert, which the Release configuration
// compiles out).

#include "agentcore/rawrxd_msvc_diagnostics.hpp"

#include <iostream>
#include <string>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& what)
{
    if (condition) {
        ++g_passed;
        std::cout << "PASS  " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL  " << what << "\n";
    }
}

} // namespace

int main()
{
    const char* log = "src\\main.cpp(12,3): error C2065: 'x': undeclared identifier\n"
                      "src\\main.cpp(12,3): error C2065: 'x': undeclared identifier\n"
                      "util.obj : error LNK2019: unresolved external symbol foo\n"
                      "LINK : fatal error LNK1120: 1 unresolved externals\n";

    const auto all = rawrxd::build::parse_msvc_diagnostics(log);
    check(all.size() == 3, "3 unique diagnostics are extracted");

    if (all.size() == 3) {
        check(all[0].file == "src\\main.cpp" && all[0].line == 12 && all[0].column == 3,
              "the source location is parsed");
        check(all[1].code == "LNK2019", "the linker diagnostic is parsed");
        check(all[2].likely_cascade, "the summary diagnostic is marked as a cascade");
    }

    const auto primary = rawrxd::build::primary_candidates(all);
    check(primary.size() == 2, "2 primary candidates are retained");

    // The duplicate was suppressed rather than the unique failure being lost.
    bool sawC2065 = false;
    for (const auto& d : all) {
        if (d.code == "C2065") {
            sawC2065 = true;
        }
    }
    check(sawC2065, "the unique compile diagnostic survives de-duplication");

    // A warning is not a failure.
    const char* warningLog = "src\\a.cpp(1,1): warning C4101: 'x': unreferenced local variable\n";
    check(rawrxd::build::parse_msvc_diagnostics(warningLog).size() == 1, "a warning is captured");
    check(rawrxd::build::primary_candidates(rawrxd::build::parse_msvc_diagnostics(warningLog)).empty(),
          "a warning is not a primary candidate");

    // A diagnostic with no source position, the form MSBuild uses.
    const char* msbuildLog = "error MSB1009: Project file does not exist.\n";
    const auto msbuild = rawrxd::build::parse_msvc_diagnostics(msbuildLog);
    check(msbuild.size() == 1, "an MSBuild diagnostic with no location is captured");
    if (!msbuild.empty()) {
        check(msbuild[0].code == "MSB1009", "the MSBuild code is read");
        check(msbuild[0].file.empty(), "an MSBuild diagnostic has no file");
    }

    // The repeated failure detector recognises the same failure coming back.
    rawrxd::build::RepeatedFailureDetector detector;
    detector.observe(all);
    check(detector.currentOccurrences() == 1, "the first observation is counted once");
    check(!detector.repeated(2), "one observation is not a repeat");

    detector.observe(all);
    check(detector.currentOccurrences() == 2, "the same failure is counted twice");
    check(detector.repeated(2), "the same failure twice is a repeat");

    const char* otherLog = "src\\b.cpp(4,1): error C2065: 'y': undeclared identifier\n";
    detector.observe(rawrxd::build::parse_msvc_diagnostics(otherLog));
    check(detector.currentOccurrences() == 1, "a different failure resets the count");
    check(!detector.repeated(2), "a different failure is not a repeat");

    std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
