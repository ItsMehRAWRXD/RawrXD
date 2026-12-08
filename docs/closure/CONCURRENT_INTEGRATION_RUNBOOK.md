# Conflict-safe Deep2 / Beaconism integration runbook

This is an integration **diagnostic**, not permission to force-merge or overwrite concurrent changes.

## 1. Fetch exact current refs

From a clean local checkout:

```bash
git fetch origin codex/reap-production-closure \
  pull/151/head:refs/remotes/review/pr151 \
  pull/155/head:refs/remotes/review/pr155 \
  pull/160/head:refs/remotes/review/pr160 \
  pull/164/head:refs/remotes/review/pr164 \
  pull/165/head:refs/remotes/review/pr165 \
  pull/166/head:refs/remotes/review/pr166
```

Make sure each ref points to the intended PR at the time of inspection. A fetch may fail if refs were deleted or the account lacks permission; in that case stop rather than using stale local copies.

## 2. Acquire a SHA lease

```bash
git rev-parse origin/codex/reap-production-closure
git rev-parse refs/remotes/review/pr151
git rev-parse refs/remotes/review/pr155
```

Use the full returned 40-character lowercase SHAs as immutable inspection leases. Do not substitute the example names for actual SHA values.

## 3. Run read-only diagnostics

```bash
python3 scripts/closure/inspect_concurrent_branches.py \
  --base origin/codex/reap-production-closure \
  --head refs/remotes/review/pr151 \
  --peer refs/remotes/review/pr155 \
  --peer refs/remotes/review/pr160 \
  --fail-on-stale --fail-on-overlap
```

Add `--expect-sha "base=<actual-base-sha>"`, `--expect-sha "head=<actual-head-sha>"`, and `--expect-sha "refs/remotes/review/pr155=<actual-peer-sha>"` to fail closed if a checked ref moves. The `base` and `head` keys are aliases for the two selected primary refs; peer keys use their full ref names.

Exit codes: `0` means no *requested* conservative gate failed; `3` means stale ancestry or overlap; `2` means invalid refs or commands. **Exit 0 does not imply mergeability or CI pass.** File overlap cannot detect every semantic conflict, and overlap does not necessarily mean a textual merge conflict.

## 4. Reconcile rather than force

Inspect each overlapping file and line-level patch against the latest integration head. Preserve all independent improvements (including live Deep2 residency, REAPSELF, and launcher work), run clean native builds and unit tests, and compare source hashes immediately before creating an integration commit. Use a fresh feature branch and a normal PR, with no `git push --force`, `reset --hard`, stale file-SHA updates, or bypass of mandatory checks.

## 5. Separate launcher and GPU acceptance

A launcher `-ResolveOnly` fixture, a valid PE header, and a real `cmd.exe` process test are **not** an IDE GUI acceptance receipt. Run the built `RawrXD-Win32IDE-Native.exe` via the original launcher, observe window creation, workspace/model open, terminal/chat/DAP workflows and clean process exit on Windows. Deep2 requires reference/native parity, SSM/MoE/entropy and AMD R9700 + RX7800XT receipts. Beaconism requires bounded RAM/VRAM, concurrent lifetime and shutdown stress. Do not mark release `CERTIFIED` or set `PROMOTE=1` until the source-bound evidence gates pass.

Tracking: [300-target priority issue](https://github.com/ItsMehRAWRXD/RawrXD/issues/157) and `docs/closure/31_batch_465_target_ledger_20261207.md`.
