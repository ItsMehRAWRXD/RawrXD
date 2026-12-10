// PC107-PC112 Increment 01 fixtures: disabled / success / exhaustion /
// overflow / request isolation.
#include "deep2/Deep2DiagnosticCapture.hpp"
#include <iostream>
#include <vector>
#include <span>
#include <limits>

using namespace deep2::diagnostic;

static unsigned passed = 0, failed = 0;
static void check(bool c, const char* n) {
    if (c) { ++passed; std::cout << "PASS " << n << '\n'; }
    else   { ++failed; std::cout << "FAIL " << n << '\n'; }
}

int main() {
    std::vector<std::byte> vals{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};

    // Disabled by default: no-op success, no records.
    { Capture c; check(!c.enabled() && c.capture(0,0,0,0,4,1,vals) && c.records().empty(), "PC107_DISABLED_DEFAULT"); }

    // Successful capture: two records, payload intact, offsets correct.
    {
        Capture c(1024);
        check(c.capture(0,0,1,1,4,1,vals) && c.capture(1,0,2,1,4,1,vals), "PC108_CAPTURE_TWO");
        bool ok = c.records().size()==2 && c.records()[0].payloadOffset==0 &&
                  c.records()[1].payloadOffset==4 && c.payload().size()==8 &&
                  c.used()==2*(sizeof(CaptureRecord)+4) && !c.truncated();
        check(ok, "PC108_PAYLOAD_OFFSETS");
    }

    // Budget exhaustion: first fits, second exceeds -> truncated, no corruption.
    {
        const std::uint64_t one = sizeof(CaptureRecord)+4;
        Capture c(one + 1);  // room for exactly one record
        bool a = c.capture(0,0,1,1,4,1,vals);
        bool b = c.capture(1,0,2,1,4,1,vals);
        check(a && !b && c.truncated() && c.records().size()==1 && c.payload().size()==4, "PC108_BUDGET_EXHAUSTION");
    }

    // Overflow rejection: elementCount*elementSize overflows -> rejected.
    {
        Capture c(1024);
        bool ok = !c.capture(0,0,1,1, std::numeric_limits<std::uint64_t>::max(), 2,
                             std::span<const std::byte>{}) && c.truncated();
        check(ok, "PC108_OVERFLOW_REJECTION");
    }

    // Request isolation: two instances independent.
    {
        Capture a(1024), b(1024);
        a.capture(0,0,1,1,4,1,vals);
        check(a.records().size()==1 && b.records().empty() && a.used()>0 && b.used()==0, "PC107_REQUEST_ISOLATION");
    }

    std::cout << "TESTS_PASSED=" << passed << '\n'
              << "TESTS_FAILED=" << failed << '\n'
              << "CAPTURE_INFRA=" << (failed ? "FAIL" : "PASS") << '\n';
    return failed ? 1 : 0;
}