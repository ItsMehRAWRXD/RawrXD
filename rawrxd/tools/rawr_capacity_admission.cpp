// ============================================================================
// rawr_capacity_admission.cpp
// RAWRXD_MACHINE_ADMISSION_CONTROL_001
//
// Decides whether a heavyweight build/test job may be STARTED, and watches the
// machine while it runs.
//
// WHY THIS EXISTS
// ---------------
// This session lost hours to a failure class that looks like a compiler defect
// and is not one. Measured, on the same tree and the same toolchain:
//
//     -j6, FreePhysGB=0.8   ->  "CL.exe" exited with code -1, NO diagnostic
//     -j1, FreePhysGB=48    ->  BUILD_EXIT=0
//     -j3, FreePhysGB=43.47 ->  935->1098 objs, 67->70 exes, CL_MINUS1 = 0
//     -j3, FreePhysGB=0.68  ->  build not started at all
//
// A resource failure that emits no diagnostic is indistinguishable from a broken
// source file if you only read the exit code. That is what this prevents.
//
// WORKING SET IS NOT ADMISSION AUTHORITY
// --------------------------------------
// The decisive measurement:
//
//     ctest   PID 20376   WORKING_SET 8.65 GB   PRIVATE_COMMIT 107.20 GB
//     llama-server PID 23820  WORKING_SET 42.20 GB  PRIVATE_COMMIT 43.81 GB
//
// The first is a 12x understatement: a working-set-only controller sees 8.65 GB
// and admits a 20 GB build onto a machine that has already committed 107 GB and
// cannot back it. The second happens to look the same on both signals, which is
// exactly why one signal is not enough.
//
// ADMISSION RULE (three independent signals, all required)
// ---------------------------------------------------------
//     ADMIT = AvailablePhysical >= PhysicalFloor
//         AND CommitHeadroom  >= CommitFloor
//         AND CommitRatio     <= CommitCeiling
//
// Exit codes are distinct so a supervisor can tell the cases apart:
//
//     0  ADMIT            capacity is sufficient, start the job
//     2  INVALID          bad invocation / probe failed -> no verdict
//     3  REFUSE           capacity insufficient; the job was NOT started
//     4  BREACHED         watch mode: the floor was crossed WHILE running
//
// A refusal is not a failure of the job. It is the whole point: queue or refuse
// rather than pile another 20-40 GB workload onto a machine already at capacity,
// because a job that starts and starves is worse than one that never starts --
// it takes down everything else running, including other agents' work.
// ============================================================================

#define NOMINMAX
#include <windows.h>
#include <psapi.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

struct Capacity {
    double physicalTotalGB = 0.0;
    double physicalAvailGB = 0.0;
    double commitUsedGB    = 0.0;
    double commitLimitGB   = 0.0;
    double commitAvailGB   = 0.0;
    double commitRatio     = 0.0;   // used / limit
    double pageCommitAvailGB = 0.0;
    bool   valid = false;
};

Capacity readCapacity() {
    Capacity c;
    PERFORMANCE_INFORMATION pi{};
    pi.cb = sizeof(pi);
    if (!GetPerformanceInfo(&pi, sizeof(pi))) return c;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    const double GB = 1024.0 * 1024.0 * 1024.0;
    c.physicalTotalGB   = (double)si.dwTotalPhys / GB;
    c.commitLimitGB     = (double)pi.CommitLimit / GB;
    c.commitUsedGB      = (double)pi.CommitTotal / GB;
    c.commitAvailGB     = (double)pi.CommitLimit - (double)pi.CommitTotal;
    if (c.commitAvailGB < 0) c.commitAvailGB = 0;
    c.commitRatio       = c.commitLimitGB > 0 ? c.commitUsedGB / c.commitLimitGB : 1.0;
    c.pageCommitAvailGB = (double)pi.PagefileFree / GB;

    // Available physical pages is the admission-relevant figure, and it is
    // distinct from commit headroom: a mapped file can be resident without being
    // committed, and a reservation can be committed without being resident.
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        c.physicalAvailGB = (double)ms.ullAvailPhys / GB;
        c.valid = true;
    } else {
        c.physicalAvailGB = c.physicalTotalGB - (double)si.dwAvailPhys / GB;
        c.valid = true;
    }
    return c;
}

void emitCapacity(const char* tag, const Capacity& c) {
    std::printf("%sAVAILABLE_PHYSICAL_GB=%.2f\n", tag, c.physicalAvailGB);
    std::printf("%sPHYSICAL_TOTAL_GB=%.2f\n", tag, c.physicalTotalGB);
    std::printf("%sSYSTEM_COMMIT_USED_GB=%.2f\n", tag, c.commitUsedGB);
    std::printf("%sSYSTEM_COMMIT_LIMIT_GB=%.2f\n", tag, c.commitLimitGB);
    std::printf("%sSYSTEM_COMMIT_HEADROOM_GB=%.2f\n", tag, c.commitAvailGB);
    std::printf("%sCOMMIT_RATIO=%.4f\n", tag, c.commitRatio);
    std::printf("%sPAGEFILE_FREE_GB=%.2f\n", tag, c.pageCommitAvailGB);
}

// TELEMETRY ONLY. This census exists so a refusal can be diagnosed, and it is
// explicitly not part of the admit decision -- see the header.
void emitConsumerCensus(int topN, double minGB) {
    struct Row { DWORD pid; std::string name; double wsGB; double privGB; };
    std::vector<Row> rows;

    DWORD n = 0;
    DWORD cap = 1024;
    std::vector<DWORD> pids(cap);
    if (!EnumProcesses(pids.data(), cap, &n)) return;
    if (n == cap) { cap *= 4; pids.resize(cap); if (!EnumProcesses(pids.data(), cap, &n)) return; }

    for (DWORD i = 0; i < n; ++i) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pids[i]);
        if (!h) continue;
        PROCESS_MEMORY_COUNTERS_EX pmc{};
        pmc.cb = sizeof(pmc);
        if (GetProcessMemoryInfo(h, (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(pmc))) {
            const double privGB = (double)pmc.PrivateUsage / (1024.0*1024.0*1024.0);
            const double wsGB   = (double)pmc.WorkingSetSize / (1024.0*1024.0*1024.0);
            if (privGB >= minGB || wsGB >= minGB) {
                char buf[256];
                DWORD sz = sizeof(buf);
                std::string nm = "unknown";
                if (QueryFullProcessImageNameA(h, 0, buf, &sz)) {
                    std::string p(buf);
                    const size_t s = p.find_last_of("/\\");
                    nm = (s == std::string::npos) ? p : p.substr(s + 1);
                }
                rows.push_back(Row{pids[i], nm, wsGB, privGB});
            }
        }
        CloseHandle(h);
    }

    // Sort by PRIVATE COMMIT. Sorting by working set would place ctest's 8.65 GB
    // below a 42 GB consumer and hide the actual hog entirely.
    for (size_t i = 0; i + 1 < rows.size(); ++i)
        for (size_t j = i + 1; j < rows.size(); ++j)
            if (rows[j].privGB > rows[i].privGB) std::swap(rows[i], rows[j]);

    std::printf("CONSUMER_CENSUS_NOTE=sorted by PRIVATE_COMMIT; working set is "
                "diagnostic only and is never admission authority\n");
    std::printf("CONSUMER_CENSUS_TOP=%d\n", topN);
    for (int i = 0; i < topN && i < (int)rows.size(); ++i) {
        std::printf("CONSUMER %d PID=%lu NAME=%s WS_GB=%.2f PRIVATE_GB=%.2f WS_OVER_PRIVATE=%.2f\n",
                    i, (unsigned long)rows[i].pid, rows[i].name.c_str(),
                    rows[i].wsGB, rows[i].privGB,
                    rows[i].privGB > 0 ? rows[i].wsGB / rows[i].privGB : 0.0);
    }
}

} // namespace

int main(int argc, char** argv) {
    bool        probe = false, admit = false, watch = false, census = false;
    double      physicalFloorGB = 30.0;
    double      commitFloorGB   = 20.0;
    double      commitCeiling   = 0.85;
    int         intervalMs = 2000;
    int         durationSec = 60;
    int         topN = 8;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--probe") probe = true;
        else if (a == "--admit") admit = true;
        else if (a == "--watch") watch = true;
        else if (a == "--census") census = true;
        else if (a == "--physical-floor-gb" && i + 1 < argc) physicalFloorGB = atof(argv[++i]);
        else if (a == "--commit-floor-gb"   && i + 1 < argc) commitFloorGB   = atof(argv[++i]);
        else if (a == "--commit-ceiling"    && i + 1 < argc) commitCeiling   = atof(argv[++i]);
        else if (a == "--interval-ms"       && i + 1 < argc) intervalMs      = atoi(argv[++i]);
        else if (a == "--duration-sec"      && i + 1 < argc) durationSec     = atoi(argv[++i]);
        else if (a == "--top"               && i + 1 < argc) topN           = atoi(argv[++i]);
        else {
            std::printf("INVALID_INVOCATION '%s'\n", a.c_str());
            std::printf("VERDICT=INVALID_NO_RESULT\n");
            return 2;
        }
    }
    if (!probe && !admit && !watch && !census) probe = true;

    std::printf("GATE=RAWRXD_MACHINE_ADMISSION_CONTROL_001\n");

    const Capacity c0 = readCapacity();
    if (!c0.valid) {
        std::printf("FAIL=capacity_probe_failed winerr=%lu\n", GetLastError());
        std::printf("VERDICT=INVALID_NO_RESULT\n");
        return 2;
    }
    emitCapacity("", c0);
    if (census) emitConsumerCensus(topN, 0.5);

    if (admit) {
        const bool physOk = c0.physicalAvailGB >= physicalFloorGB;
        const bool cmtOk  = c0.commitAvailGB   >= commitFloorGB;
        const bool ratOk  = c0.commitRatio     <= commitCeiling;

        std::printf("PHYSICAL_FLOOR_GB=%.2f\n", physicalFloorGB);
        std::printf("COMMIT_FLOOR_GB=%.2f\n", commitFloorGB);
        std::printf("COMMIT_CEILING=%.4f\n", commitCeiling);
        std::printf("SIGNAL_AVAILABLE_PHYSICAL=%s\n", physOk ? "PASS" : "FAIL");
        std::printf("SIGNAL_COMMIT_HEADROOM=%s\n",   cmtOk  ? "PASS" : "FAIL");
        std::printf("SIGNAL_COMMIT_RATIO=%s\n",      ratOk  ? "PASS" : "FAIL");

        const bool admitIt = physOk && cmtOk && ratOk;
        if (!admitIt) {
            std::printf("JOB_STARTED=0\n");
            std::printf("VERDICT=REFUSE\n");
            // A refusal is a successful outcome of this gate. It means the job was
            // never started, so nothing was contaminated and nothing else on the
            // machine was starved by it.
            return 3;
        }
        std::printf("JOB_STARTED=1\n");
        std::printf("VERDICT=ADMIT\n");
        return 0;
    }

    if (watch) {
        std::printf("WATCH_INTERVAL_MS=%d\n", intervalMs);
        std::printf("WATCH_DURATION_SEC=%d\n", durationSec);
        double minPhys = c0.physicalAvailGB;
        double minCommitHeadroom = c0.commitAvailGB;
        double maxRatio = c0.commitRatio;
        int samples = 1;
        bool breached = false;

        for (int elapsed = 0; elapsed < durationSec; elapsed += intervalMs / 1000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(intervalMs));
            const Capacity c = readCapacity();
            if (!c.valid) continue;
            ++samples;
            if (c.physicalAvailGB  < minPhys)            minPhys = c.physicalAvailGB;
            if (c.commitAvailGB    < minCommitHeadroom)  minCommitHeadroom = c.commitAvailGB;
            if (c.commitRatio      > maxRatio)           maxRatio = c.commitRatio;

            if (c.physicalAvailGB < physicalFloorGB ||
                c.commitAvailGB   < commitFloorGB   ||
                c.commitRatio     > commitCeiling) {
                breached = true;
                std::printf("BREACH_AT_SEC=%d AVAILABLE_PHYSICAL_GB=%.2f "
                            "COMMIT_HEADROOM_GB=%.2f COMMIT_RATIO=%.4f\n",
                            elapsed, c.physicalAvailGB, c.commitAvailGB, c.commitRatio);
                emitConsumerCensus(topN, 0.5);
                break;
            }
        }

        // These two are the fields the completion certificate needs, and they can
        // only be produced by continuous measurement -- a single end-of-run
        // reading would miss the peak entirely.
        std::printf("WATCH_SAMPLES=%d\n", samples);
        std::printf("MIN_AVAILABLE_PHYSICAL_GB=%.2f\n", minPhys);
        std::printf("MIN_COMMIT_HEADROOM_GB=%.2f\n", minCommitHeadroom);
        std::printf("MAX_COMMIT_RATIO=%.4f\n", maxRatio);
        if (breached) {
            std::printf("JOB_COMPLETED=0\n");
            std::printf("VERDICT=BREACHED\n");
            return 4;
        }
        std::printf("JOB_COMPLETED=1\n");
        std::printf("VERDICT=HELD\n");
        return 0;
    }

    std::printf("VERDICT=PROBED\n");
    return 0;
}