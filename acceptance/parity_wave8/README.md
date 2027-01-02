# Wave 8 — console isolation, trace audit, and reported native recovery

This wave repairs the existing repository diagnostic runner's Windows console
inheritance issue. The supplied 2027-01-02 Windows transcript reports that
the failing DLG01 child exited with unsigned 3221225786 (0xC000013A,
STATUS_CONTROL_C_EXIT), and that the console-isolated canonical full-suite
rerun on B0F62947 met all 12 targets, including DLG11 86/86. That result
supersedes the earlier report of 10/12. Exit status alone does not prove
whether the child performed some state writes before interruption.

The available repository diagnostic now launches Windows console children
with CREATE_NO_WINDOW and stdin DEVNULL, retaining stdout/stderr, timeout,
identity checks, and all original scoring conditions. This prevents
inherited interactive console Ctrl+C events from being the test child's
input on Windows. An intentional parent interruption still cancels the
invocation; the diagnostic does not auto-retry or mark incomplete runs as
passing. Non-Windows behavior remains unchanged.

The v3 trace includes launch platform, process creation flags, exit
classification, and aggregate console interruption count. The independent
rescorer checks all fields from raw input, including signed vs unsigned
Windows status normalization, and accepts older v2 receipts unchanged.
Interrupted child runs remain failures, even if cached fields look valid.

Run the exact repository tests:

    python tests/test_genesis_dialogue_trace.py -v
    python tests/test_genesis_dialogue_rescore.py -v

Hosted local results: 7 capture tests pass, one Windows-only actual console
API test skipped; all 15 independent audit tests pass. Test-authored cases
exercise harness behavior, not native engine output. The actual Windows
console test launches the Python console child and verifies GetConsoleCP()
returns zero. Run it on Windows as part of native validation.

The canonical local run_dlg_gates.py source is not in these repositories.
The Windows transcript reports that the fix was applied to every native
child in that canonical suite; the repository code does not fabricate or
overwrite that absent harness. For future changes to the canonical runner,
use the same platform-conditional creationflags policy for every child,
retain the unmodified original scoring and receipt fields, and continue
to fail nonzero/timeout/incomplete records. The full-suite native results
are user-reported in WINDOWS_REPORTED_RECOVERY.json, not reproduced here.

## Same-candidate limits

Reported native B0F62947: DLG 12/12, KT 21/21, six partial-page restart
checks passed. The 100,123-turn stress ending on a 43-slot partial page
was in flight at approximately 16,000 turns, not complete. Full raw
records and exact receipt JSONs are referenced in the transcript but
not furnished here. Diagnostic count is reported as 72/72, although
the same sentence says five rounds of 12 turns (60); the discrepancy
requires checking the original receipt and is not silently corrected.

Wave 5 native MSVC/MASM build results are reported separately and are
not attributed to the B0F62947 executable. The final Wave 8 integrated
Windows build and same-binary end-to-end suite have not been run here.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
