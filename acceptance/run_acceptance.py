#!/usr/bin/env python3
"""Canonical RawrXD backend acceptance runner.

One authoritative entry point for the three acceptance tracks that the
valuation reported as Backend 7/10, Q4_K 4/8, Colibri 6/14. The historical
denominators are PROVISIONAL: this runner executes the real production test
assets that exist in the tree and records the ACTUAL authoritative counts.

Design rules (enforced, not aspirational):
  * Every result records: production source commit, executable identity
    (path + sha256), exact build/run commands, model identity + quantization,
    selected hardware/backend, expected vs actual, duration, and a verdict of
    PASS / FAIL / BLOCKED with an explicit reason.
  * A check whose prerequisite (model, GPU, IDE) is absent is BLOCKED, never
    PASS. Missing prerequisites are detected, not silently substituted.
  * No synthetic passes: a check only passes if its real command exits 0 and
    (optionally) emits an expected marker.
  * Independent reference comparison is recorded where the check provides one.

Outputs:
  acceptance/manifest.json                 (machine-readable, all tracks)
  acceptance/receipts/<track>.json         (per-track receipt)
  acceptance/receipts/<track>.console.txt  (raw console per track)

Exit code: 0 only if every non-blocked check passed and at least one check ran.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACC = ROOT / "acceptance"
RECEIPTS = ACC / "receipts"
BIN = ACC / "bin"

# Genuine Q4_K_M fixture (downloaded, verified). SHA256 recorded in receipts.
Q4K_MODEL = ROOT / "models" / "tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf"
Q4K_MODEL_SHA256 = "9fecc3b3cd76bba89d504f29b616eedf7da85b96540e490ca5824d3f7d2776a0"
Q4K_TENSOR = "blk.0.attn_k.weight"
Q4K_COLS = 2048
Q4K_ROWS = 256

# Real Python that exists on this host (the WindowsApps `python` is a stub).
PY = r"C:\Users\Garrett\.local\bin\python3.11.exe"
if not Path(PY).exists():
    PY = sys.executable


def _git(*args: str) -> str:
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
        return out.stdout.strip() if out.returncode == 0 else ""
    except Exception:
        return ""


def source_identity() -> dict:
    return {
        "commit": _git("rev-parse", "HEAD"),
        "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(_git("status", "--porcelain")),
    }


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def hardware_identity() -> dict:
    gpus = []
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name"],
            capture_output=True, text=True, timeout=30)
        gpus = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
    except Exception:
        pass
    return {"os": platform.platform(), "gpus": gpus}


class Ctx:
    """A single acceptance check definition."""

    def __init__(self, cid, category, desc, argv, *, cwd=ROOT,
                 expect_rc=0, expect_markers=None, forbid_markers=None,
                 prereq=None, reference=None, model=None, backend=None):
        self.id = cid
        self.category = category
        self.desc = desc
        self.argv = argv
        self.cwd = Path(cwd)
        self.expect_rc = expect_rc
        self.expect_markers = expect_markers or []
        self.forbid_markers = forbid_markers or []
        self.prereq = prereq          # callable -> (ok: bool, reason: str)
        self.reference = reference    # str describing independent reference
        self.model = model            # model identity + quantization
        self.backend = backend        # selected hardware/backend


def _no_q4k_model():
    """Q4_K GGUF model presence is a hard prerequisite for tensor/e2e checks."""
    if Q4K_MODEL.exists() and Q4K_MODEL.stat().st_size > 1_000_000:
        return True, "Q4_K model: %s (sha256=%s)" % (Q4K_MODEL.name, Q4K_MODEL_SHA256)
    models = [p.name for p in ROOT.glob("*.gguf") if p.stat().st_size > 1_000_000]
    q4k = [m for m in models if "q4_k" in m.lower() or "q4k" in m.lower()]
    if not q4k:
        return False, ("no local Q4_K GGUF model (found: %s); refusing to "
                       "substitute a different quantization" % (models or "none"))
    return True, "Q4_K model: %s" % q4k[0]


def _built(exe_name: str):
    """Prerequisite: the production test binary was actually built."""
    p = BIN.parent / "build-n02" / exe_name
    # Search the known output dirs.
    for cand in [p, p.with_name("bin-msvc") / exe_name,
                 p.with_name("bin") / exe_name]:
        if cand.exists():
            return True, str(cand)
    hit = list((ROOT / "build-n02").rglob(exe_name))
    if hit:
        return True, str(hit[0])
    return False, "not built: %s (run the build preset first)" % exe_name


def _exe(name: str) -> str:
    ok, path = _built(name)
    return path if ok else name


def build_checks(track: str) -> list[Ctx]:
    checks: list[Ctx] = []
    if track in ("backend", "all"):
        b = "build-n02 (MSVC 14.44 + Ninja, Release)"
        checks += [
            Ctx("backend.provider_contract", "implementation_presence",
                "Provider acceptance contract (7 providers, offline/billing/stub guards)",
                [_exe("rawr-provider-acceptance-contract-test.exe")], cwd=ROOT,
                expect_markers=["provider_acceptance_contract: PASS"],
                prereq=lambda: _built("rawr-provider-acceptance-contract-test.exe"),
                reference="src/providers/ProviderAcceptanceContract.hpp",
                backend=b),
            Ctx("backend.subagent", "production_execution",
                "A6/HexMag shared-backend acceptance (history, policy, bulkfix, subagent, swarm)",
                [_exe("subagent_acceptance.exe")], cwd=ROOT,
                expect_markers=["SUBAGENT_ACCEPTANCE PASS"],
                prereq=lambda: _built("subagent_acceptance.exe"),
                reference="tests/subagent_acceptance_test.cpp", backend=b),
            Ctx("backend.hexmag", "production_execution",
                "HexMag swarm orchestrator acceptance (real linkage)",
                [_exe("hexmag_acceptance.exe")], cwd=ROOT,
                expect_markers=["HEXMAG_ACCEPTANCE PASS"],
                prereq=lambda: _built("hexmag_acceptance.exe"),
                reference="tests/hexmag_acceptance_test.cpp", backend=b),
            Ctx("backend.g51_inline", "production_execution",
                "G51 inline completion acceptance",
                [_exe("g51_inline_completion_acceptance.exe")], cwd=ROOT,
                expect_markers=["FAIL_COUNT=0"],
                prereq=lambda: _built("g51_inline_completion_acceptance.exe"),
                reference="tests/win32/g51_inline_completion_acceptance.cpp", backend=b),
            Ctx("backend.g52_problems", "production_execution",
                "G52 problems-panel acceptance",
                [_exe("g52_problems_acceptance.exe")], cwd=ROOT,
                expect_markers=["FAIL_COUNT=0"],
                prereq=lambda: _built("g52_problems_acceptance.exe"),
                reference="tests/win32/g52_problems_acceptance.cpp", backend=b),
            Ctx("backend.agent_smoke", "production_execution",
                "Agent acceptance gate negative-path smoke (fail-closed)",
                [_exe("agent_acceptance_smoke.exe")], cwd=ROOT,
                expect_markers=["PASS: gate rejected"],
                prereq=lambda: _built("agent_acceptance_smoke.exe"),
                reference="tools/agent_acceptance_smoke.cpp", backend=b),
            Ctx("backend.agent_propagation", "production_execution",
                "Agent acceptance propagation (concurrent + high-volume, no deadlock)",
                [_exe("agent_acceptance_propagation_smoke.exe")], cwd=ROOT,
                expect_markers=["FAIL_COUNT=0"],
                prereq=lambda: _built("agent_acceptance_propagation_smoke.exe"),
                reference="tests/agentic/agent_acceptance_propagation_smoke.cpp", backend=b),
        ]
    if track in ("q4k", "all"):
        b = "build-n02 (MSVC 14.44 + Ninja, Release)"
        checks += [
            Ctx("q4k.scalar.unit", "scalar_correctness",
                "Independent Q4_K scalar reference (byte layout, scale/min unpack, gemv)",
                [PY, "-m", "unittest", "test_k2_q4k_scalar_oracle", "-v"],
                cwd=ROOT / "tools",
                reference="tools/k2_q4k_scalar_oracle.py (independent of Deep2/GPU)",
                model="synthetic blocks (no model inference)",
                backend="CPU / Python 3.11"),
            Ctx("q4k.cpu.kernel.selftest", "cpu_kernel_correctness",
                "Q4_K CPU oracle known-answer selftest (zero block, q8 rounding)",
                [_exe("deep2_q4k_cpu_oracle.exe"), "--selftest"],
                prereq=lambda: _built("deep2_q4k_cpu_oracle.exe"),
                reference="tools/deep2_q4k_cpu_oracle.cpp (ggml get_scale_min_k4 spec)",
                model="synthetic zero block", backend="CPU"),
            Ctx("q4k.cpu.kernel.tensor", "cpu_kernel_correctness",
                "Q4_K CPU oracle over a real Q4_K GGUF tensor",
                [_exe("deep2_q4k_cpu_oracle.exe"), str(Q4K_MODEL), Q4K_TENSOR, "0",
                 str(Q4K_COLS), str(Q4K_ROWS), "-",
                 str(ACC / "tmp" / "k_out_fp32.bin"), str(ACC / "tmp" / "k_out_q8.bin")],
                cwd=ROOT, expect_markers=["nonfinite=0"],
                prereq=_no_q4k_model,
                reference="FP32 GEMV + Q4_KxQ8_K production contract",
                model="%s sha256=%s" % (Q4K_MODEL.name, Q4K_MODEL_SHA256), backend="CPU"),
            Ctx("q4k.reference.xcheck", "independent_reference",
                "Independent Python scalar oracle vs C++ CPU oracle on real Q4_K tensor row 0",
                [PY, str(ACC / "_xcheck.py")], cwd=ROOT,
                expect_markers=["PASS"],
                prereq=lambda: ((True, "ok") if (ACC / "tmp" / "k_out_fp32.bin").exists()
                                else (False, "run tensor check first")),
                reference="tools/k2_q4k_scalar_oracle.py (independent of C++ oracle)",
                model="%s row0" % Q4K_MODEL.name, backend="CPU / Python 3.11"),
            Ctx("q4k.quant_parity_cert", "gpu_kernel_correctness",
                "Quant parity certificate (MLA decompression, Q8_K packing, primitives)",
                [_exe("quant_parity_cert.exe")], cwd=ROOT,
                expect_markers=["RESULT: PASS"],
                prereq=lambda: _built("quant_parity_cert.exe"),
                reference="quant_parity_cert (independent packing reference)",
                model="synthetic quant blocks", backend=b),
            Ctx("q4k.kquant_dot_parity", "gpu_kernel_correctness",
                "K-quant dot parity incl. Q4K_dot_Q8K vs independent reference",
                [_exe("kquant_dot_parity.exe")], cwd=ROOT,
                expect_markers=["PARITY_STATUS=PASS", "Q4K_dot_Q8K"],
                prereq=lambda: _built("kquant_dot_parity.exe"),
                reference="kquant_dot_parity (independent scalar dot)",
                model="synthetic Q4_K/Q8_K blocks", backend=b),
            Ctx("q4k.reap_q4k_to_q2k", "cpu_kernel_correctness",
                "REAP Q4_K decode + Q4_K->Q2_K conversion parity (AVX2/scalar)",
                [_exe("reap_q4k_to_q2k_test.exe")], cwd=ROOT,
                expect_markers=["FAIL_COUNT=0"],
                prereq=lambda: _built("reap_q4k_to_q2k_test.exe"),
                reference="tests/reap_q4k_to_q2k_test.cpp",
                model="synthetic + exact Kimi row", backend="CPU (AVX2/scalar)"),
            Ctx("q4k.e2e.inference", "e2e_inference_correctness",
                "End-to-end Q4_K inference through the production runtime (GPU)",
                [_exe("strata_bridge_acceptance.exe"), str(Q4K_MODEL),
                 "Count from 1 to 5.", "32"], cwd=ROOT,
                expect_markers=["STRATA_IDE_BRIDGE_ACCEPTANCE=PASS"],
                prereq=_no_q4k_model,
                reference="production Deep2/Vulkan runtime vs CPU oracle",
                model="%s sha256=%s" % (Q4K_MODEL.name, Q4K_MODEL_SHA256),
                backend="GPU (AMD R9700) + CPU oracle"),
        ]
    if track in ("colibri", "all"):
        ct = ROOT / "3rdparty" / "colibri" / "c" / "tests"
        checks += [
            Ctx("colibri.header_parity", "transport_connectivity",
                "Colibri backend loader header parity (4 tests)",
                [PY, "test_backend_loader_header_parity.py"], cwd=ct,
                expect_markers=["OK"], reference="test_backend_loader_header_parity.py",
                model="none (transport)", backend="CPU / Python 3.11"),
            Ctx("colibri.loader_transport", "transport_connectivity",
                "Colibri backend loader transport (10 run; 14 tooling-skipped: MSYS2 objdump absent)",
                [PY, "-m", "unittest", "test_backend_loader"], cwd=ct,
                expect_markers=["OK"], reference="test_backend_loader.py",
                model="none (transport)", backend="CPU / Python 3.11"),
        ]
    return checks


def run_check(c: Ctx) -> dict:
    rec = {
        "id": c.id, "category": c.category, "description": c.desc,
        "command": [str(x) for x in c.argv], "cwd": str(c.cwd),
        "model": c.model, "backend": c.backend, "reference": c.reference,
        "expected_rc": c.expect_rc, "started": _dt.datetime.now(
            _dt.timezone.utc).isoformat(),
    }
    if c.prereq is not None:
        ok, reason = c.prereq()
        if not ok:
            rec.update(verdict="BLOCKED", reason=reason, rc=None, duration_s=0.0)
            return rec
    exe = Path(c.argv[0])
    rec["exe"] = {"path": str(exe), "sha256": sha256(exe) if exe.exists() else ""}
    t0 = time.time()
    try:
        p = subprocess.run([str(x) for x in c.argv], cwd=str(c.cwd),
                           capture_output=True, text=True, timeout=1800)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        rec.update(verdict="FAIL", reason="timeout", rc=None,
                   duration_s=round(time.time() - t0, 3))
        return rec
    except Exception as e:  # noqa: BLE001
        rec.update(verdict="FAIL", reason="exec error: %r" % e, rc=None,
                   duration_s=round(time.time() - t0, 3))
        return rec
    dur = round(time.time() - t0, 3)
    combined = (out or "") + "\n" + (err or "")
    missing = [m for m in c.expect_markers if m not in combined]
    forbidden = [m for m in c.forbid_markers if m in combined]
    ok = (rc == c.expect_rc) and not missing and not forbidden
    reason = ""
    if rc != c.expect_rc:
        reason = "rc=%s expected=%s" % (rc, c.expect_rc)
    elif missing:
        reason = "missing markers: %s" % missing
    elif forbidden:
        reason = "forbidden markers present: %s" % forbidden
    rec.update(
        verdict="PASS" if ok else "FAIL", reason=reason, rc=rc,
        duration_s=dur, stdout_tail=out[-4000:], stderr_tail=err[-4000:])
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("track", nargs="?", default="all",
                    choices=["all", "backend", "q4k", "colibri"])
    args = ap.parse_args()
    RECEIPTS.mkdir(parents=True, exist_ok=True)
    (ACC / "tmp").mkdir(parents=True, exist_ok=True)
    tracks = ["backend", "q4k", "colibri"] if args.track == "all" else [args.track]
    manifest = {
        "schema": "rawrxd.acceptance/1",
        "generated": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "source": source_identity(),
        "hardware": hardware_identity(),
        "certified": 0, "promote": 0, "release": "HELD",
        "tracks": {},
    }
    overall_ok = True
    any_ran = False
    for tr in tracks:
        checks = build_checks(tr)
        results = [run_check(c) for c in checks]
        ran = [r for r in results if r["verdict"] != "BLOCKED"]
        any_ran = any_ran or bool(ran)
        passed = [r for r in results if r["verdict"] == "PASS"]
        failed = [r for r in results if r["verdict"] == "FAIL"]
        blocked = [r for r in results if r["verdict"] == "BLOCKED"]
        if failed:
            overall_ok = False
        if ran and not failed:
            overall_ok = overall_ok and True
        receipt = {
            "track": tr,
            "authoritative_counts": {
                "total": len(results), "pass": len(passed),
                "fail": len(failed), "blocked": len(blocked),
            },
            "historical_denominator_provisional": True,
            "results": results,
        }
        manifest["tracks"][tr] = receipt
        (RECEIPTS / ("%s.json" % tr)).write_text(json.dumps(receipt, indent=2))
        (RECEIPTS / ("%s.console.txt" % tr)).write_text(
            "\n\n".join("[%s] %s\n%s" % (r["id"], r["verdict"],
                        r.get("stdout_tail", "") + r.get("stderr_tail", ""))
                        for r in results))
        print("[%s] pass=%d fail=%d blocked=%d total=%d" % (
            tr, len(passed), len(failed), len(blocked), len(results)))
        for r in results:
            print("   %-28s %-8s %s" % (r["id"], r["verdict"],
                  (r.get("reason") or "")[:80]))
    (ACC / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print("MANIFEST:", ACC / "manifest.json")
    return 0 if (overall_ok and any_ran) else 1


if __name__ == "__main__":
    raise SystemExit(main())