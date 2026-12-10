#!/usr/bin/env python3
"""Parse test logs, JSON gate reports, and deep2_gpu_certify outputs into
the REAP_CLOSURE_6AREA_FINAL_CERT receipt JSON, including p50/p99 latencies,
GPU occupancy metrics, and per-layer timings.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


AREA_KEYS = (
    "reapself_direct_execution_closure",
    "gpu_entropy_and_device_ownership",
    "memoryless_and_performance_closure",
    "universal_architecture_coverage",
    "reap_rd_and_quality_improvements",
    "final_certification_and_distribution",
)

AREA_KEYWORDS: dict[str, tuple[str, ...]] = {
    "reapself_direct_execution_closure": (
        "reapself",
        "source_equivalence",
        "reapsc",
        "packagephysicalbackend",
        "direct",
        "bind",
    ),
    "gpu_entropy_and_device_ownership": (
        "entropy",
        "fenwick",
        "bitupdate",
        "bitfind",
        "bitrebuild",
        "rescale",
        "ownership",
        "contention",
        "fault_reset",
        "reservation",
    ),
    "memoryless_and_performance_closure": (
        "memoryless",
        "leak",
        "erasure",
        "mmap",
        "residency",
        "latency",
        "throughput",
        "occupancy",
        "perf",
        "layer",
    ),
    "universal_architecture_coverage": (
        "arch",
        "architecture",
        "gguf",
        "sharded",
        "provider",
        "modelfit",
        "dual",
        "parity",
    ),
    "reap_rd_and_quality_improvements": (
        "reap-rd",
        "reap_rd",
        "policy",
        "calib",
        "asm_stubs",
        "steering",
        "moe",
        "cuda",
        "quality",
        "prune",
    ),
    "final_certification_and_distribution": (
        "certify",
        "certification",
        "receipt",
        "distribution",
        "manifest",
        "release",
    ),
}

BASELINE_LAYER_MS = 70400.0  # ~70.4 s/layer prior standalone REAPSELF baseline


def _to_ms(value: float, unit: str) -> float:
    u = unit.strip().lower()
    if u in ("ns",):
        return value / 1e6
    if u in ("us", "µs", "μs"):
        return value / 1e3
    if u in ("ms",):
        return value
    if u in ("s", "sec", "secs", "seconds"):
        return value * 1000.0
    return value


def _normalize_pct(val: float) -> float:
    return val * 100.0 if 0.0 < val <= 1.0 else val


def detect_git_state(repo_root: Path) -> tuple[str, str, bool]:
    branch = "unknown"
    head = "unknown"
    dirty = True
    try:
        branch = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        head = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        status = subprocess.check_output(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        dirty = bool(status.strip())
    except (OSError, subprocess.CalledProcessError):
        pass
    return branch, head, dirty


def _record_latency_sample(
    latencies: dict[str, dict[str, Any]],
    metric_key: str,
    pct_label: str,
    val_ms: float,
    source: str,
) -> None:
    bucket = latencies.setdefault(
        metric_key,
        {
            "source": source,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "p99_p50_ratio": None,
        },
    )
    bucket[f"{pct_label}_ms"] = round(val_ms, 6)
    if bucket["p50_ms"] is not None and bucket["p99_ms"] is not None and bucket["p50_ms"] > 0.0:
        bucket["p99_p50_ratio"] = round(bucket["p99_ms"] / bucket["p50_ms"], 6)


def _record_layer_timing(
    layers: list[dict[str, Any]],
    layer_idx: int,
    stage: str,
    duration_ms: float,
    source: str,
) -> None:
    layers.append(
        {
            "layer": layer_idx,
            "stage": stage or "forward",
            "duration_ms": round(duration_ms, 6),
            "duration_s": round(duration_ms / 1000.0, 6),
            "vs_70_4s_baseline_x": round(duration_ms / BASELINE_LAYER_MS, 6),
            "source": source,
        }
    )


def extract_telemetry_from_json(
    data: Any,
    source: str,
    latencies: dict[str, dict[str, Any]],
    occupancy: dict[str, Any],
    layers: list[dict[str, Any]],
) -> None:
    if isinstance(data, dict):
        if isinstance(data.get("latencies"), dict):
            for metric, stats in data["latencies"].items():
                if isinstance(stats, dict):
                    for pct in ("p50", "p95", "p99"):
                        for suffix, unit in (("_ms", "ms"), ("_us", "us"), ("_ns", "ns"), ("_s", "s")):
                            k = f"{pct}{suffix}"
                            if k in stats and isinstance(stats[k], (int, float)):
                                _record_latency_sample(latencies, str(metric), pct, _to_ms(float(stats[k]), unit), source)

        if isinstance(data.get("occupancy"), dict):
            for k, v in data["occupancy"].items():
                if isinstance(v, (int, float)):
                    occupancy[str(k)] = _normalize_pct(float(v)) if "pct" in str(k).lower() or "occ" in str(k).lower() else v

        if isinstance(data.get("layer_timings"), list):
            for item in data["layer_timings"]:
                if isinstance(item, dict) and "layer" in item:
                    idx = int(item["layer"])
                    stage = str(item.get("stage", "forward"))
                    if "duration_ms" in item and isinstance(item["duration_ms"], (int, float)):
                        _record_layer_timing(layers, idx, stage, float(item["duration_ms"]), source)
                    elif "duration_s" in item and isinstance(item["duration_s"], (int, float)):
                        _record_layer_timing(layers, idx, stage, float(item["duration_s"]) * 1000.0, source)
                    elif "duration_us" in item and isinstance(item["duration_us"], (int, float)):
                        _record_layer_timing(layers, idx, stage, float(item["duration_us"]) / 1000.0, source)


def extract_telemetry_from_text(
    text: str,
    source: str,
    latencies: dict[str, dict[str, Any]],
    occupancy: dict[str, Any],
    layers: list[dict[str, Any]],
) -> None:
    pct_token_re = re.compile(
        r"\b(p50|p95|p99)(?:_(?:ms|us|µs|μs|ns|s))?\s*(?:=|:)\s*([0-9]+(?:\.[0-9]+)?)\s*(ms|us|µs|μs|ns|s)?\b",
        re.IGNORECASE,
    )
    layer_re = re.compile(
        r"(?:\blayer[_\s#:=]+(\d+))"
        r"(?:.*?\bstage[=:\s]+([A-Za-z0-9_.-]+))?"
        r".*?\b(?:elapsed|duration|time|latency)[=:\s]+([0-9]+(?:\.[0-9]+)?)\s*(ms|us|µs|μs|ns|s)\b",
        re.IGNORECASE,
    )
    occ_pct_re = re.compile(
        r"\b(?:achieved[_\s]+occupancy|occupancy(?:[_\s]+pct)?|occ)[=:\s]+([0-9]+(?:\.[0-9]+)?)\s*%?",
        re.IGNORECASE,
    )
    wg_re = re.compile(r"\b(?:active[_\s]+workgroups|workgroups)[=:\s]+(\d+)", re.IGNORECASE)
    vgpr_re = re.compile(r"\b(?:vgprs(?:[_\s]+per[_\s]+lane)?|sgprs)[=:\s]+(\d+)", re.IGNORECASE)
    lds_re = re.compile(r"\b(?:shared[_\s]+mem(?:[_\s]+bytes)?|lds[_\s]+bytes)[=:\s]+(\d+)", re.IGNORECASE)

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        pct_matches = list(pct_token_re.finditer(line))
        if pct_matches:
            metric_prefix = re.split(r"\b(?:p50|p95|p99)\b", line, maxsplit=1, flags=re.IGNORECASE)[0]
            metric_key = re.sub(r"[^A-Za-z0-9_.-]+", "_", metric_prefix).strip("_|:[].-").lower() or "default"
            for m in pct_matches:
                pct_label = m.group(1).lower()
                val = float(m.group(2))
                unit = m.group(3)
                if not unit:
                    token_lower = m.group(0).lower()
                    if "_us" in token_lower:
                        unit = "us"
                    elif "_ns" in token_lower:
                        unit = "ns"
                    elif "_s" in token_lower and "_ms" not in token_lower:
                        unit = "s"
                    else:
                        unit = "ms"
                _record_latency_sample(latencies, metric_key, pct_label, _to_ms(val, unit), source)

        lm = layer_re.search(line)
        if lm:
            idx = int(lm.group(1))
            stage = lm.group(2) or "forward"
            dur_ms = _to_ms(float(lm.group(3)), lm.group(4))
            _record_layer_timing(layers, idx, stage, dur_ms, source)

        om = occ_pct_re.search(line)
        if om:
            raw_occ = float(om.group(1))
            pct = _normalize_pct(raw_occ) if "%" not in om.group(0) else raw_occ
            prev = occupancy.get("peak_occupancy_pct")
            if prev is None or pct > prev:
                occupancy["peak_occupancy_pct"] = round(pct, 4)
            occupancy["latest_occupancy_pct"] = round(pct, 4)
            occupancy["source"] = source

        wgm = wg_re.search(line)
        if wgm:
            occupancy["active_workgroups"] = int(wgm.group(1))

        vgm = vgpr_re.search(line)
        if vgm:
            occupancy["vgprs_per_lane"] = int(vgm.group(1))

        ldsm = lds_re.search(line)
        if ldsm:
            occupancy["shared_mem_bytes_per_wg"] = int(ldsm.group(1))


def parse_gate_json_file(
    path: Path,
    latencies: dict[str, dict[str, Any]],
    occupancy: dict[str, Any],
    layers: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    extract_telemetry_from_json(data, path.name, latencies, occupancy, layers)

    entries: list[dict[str, Any]] = []
    if isinstance(data, dict):
        if isinstance(data.get("gates"), list):
            for item in data["gates"]:
                verdict = str(item.get("verdict", item.get("status", "UNKNOWN"))).upper()
                entries.append(
                    {
                        "name": str(item.get("id", item.get("name", "unnamed"))),
                        "verdict": verdict,
                        "passed": verdict == "PASS",
                        "detail": str(item.get("reason", item.get("detail", ""))),
                        "source": path.name,
                    }
                )
        elif isinstance(data.get("results"), list):
            for item in data["results"]:
                verdict = str(item.get("status", item.get("verdict", "UNKNOWN"))).upper()
                entries.append(
                    {
                        "name": str(item.get("name", item.get("id", "unnamed"))),
                        "verdict": verdict,
                        "passed": verdict == "PASS",
                        "detail": str(item.get("detail", item.get("reason", ""))),
                        "source": path.name,
                    }
                )
        elif "passed" in data or "certify_pass" in data or "certified" in data:
            ok = bool(data.get("passed", data.get("certify_pass", data.get("certified", False))))
            entries.append(
                {
                    "name": "deep2_gpu_certify.receipt",
                    "verdict": "PASS" if ok else "FAIL",
                    "passed": ok,
                    "detail": f"parsed from {path.name}",
                    "source": path.name,
                }
            )
    return entries


def parse_log_file(
    path: Path,
    latencies: dict[str, dict[str, Any]],
    occupancy: dict[str, Any],
    layers: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    extract_telemetry_from_text(text, path.name, latencies, occupancy, layers)

    entries: list[dict[str, Any]] = []
    bracket_re = re.compile(r"^\[(PASS|WARN|FAIL)\]\s+([^\s|]+)(?:\s*\|\s*(.*))?$", re.IGNORECASE)
    ctest_re = re.compile(r"^\d+/\d+\s+Test\s+#\d+:\s+(\S+)\s+\.+\s+(Passed|Failed)", re.IGNORECASE)

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = bracket_re.match(line)
        if m:
            verdict = m.group(1).upper()
            entries.append(
                {
                    "name": m.group(2).strip(),
                    "verdict": verdict,
                    "passed": verdict == "PASS",
                    "detail": (m.group(3) or "").strip(),
                    "source": path.name,
                }
            )
            continue

        cm = ctest_re.match(line)
        if cm:
            passed = cm.group(2).lower() == "passed"
            entries.append(
                {
                    "name": cm.group(1).strip(),
                    "verdict": "PASS" if passed else "FAIL",
                    "passed": passed,
                    "detail": line,
                    "source": path.name,
                }
            )
            continue

        if re.search(r"\b(FAIL|FAILED|ERROR|ASSERTION FAILED)\b", line) and not line.startswith("SUMMARY:"):
            entries.append(
                {
                    "name": f"log_error:{path.stem}",
                    "verdict": "FAIL",
                    "passed": False,
                    "detail": line[:240],
                    "source": path.name,
                }
            )

    return entries


def classify_area(entry_name: str, entry_detail: str) -> str:
    haystack = f"{entry_name} {entry_detail}".lower()
    best_area = "final_certification_and_distribution"
    best_score = 0
    for area, keywords in AREA_KEYWORDS.items():
        score = sum(1 for kw in keywords if kw in haystack)
        if score > best_score:
            best_score = score
            best_area = area
    return best_area


def summarize_layers(layers: list[dict[str, Any]]) -> dict[str, Any]:
    if not layers:
        return {
            "sample_count": 0,
            "baseline_per_layer_s": BASELINE_LAYER_MS / 1000.0,
            "mean_ms": None,
            "min_ms": None,
            "max_ms": None,
            "total_ms": None,
            "mean_speedup_vs_70_4s": None,
            "entries": [],
        }

    durations = [item["duration_ms"] for item in layers]
    mean_ms = sum(durations) / len(durations)
    total_ms = sum(durations)
    return {
        "sample_count": len(layers),
        "baseline_per_layer_s": BASELINE_LAYER_MS / 1000.0,
        "mean_ms": round(mean_ms, 6),
        "min_ms": round(min(durations), 6),
        "max_ms": round(max(durations), 6),
        "total_ms": round(total_ms, 6),
        "mean_speedup_vs_70_4s": round(BASELINE_LAYER_MS / mean_ms, 6) if mean_ms > 0 else None,
        "entries": layers,
    }


def build_receipt(
    repo_root: Path,
    inputs: list[Path],
    build_dir: str,
    compiled: bool,
    linked: bool,
    runtime_reached: bool,
    functionally_verified: bool,
    numerically_verified: bool,
    performance_verified: bool,
) -> dict[str, Any]:
    branch, head, dirty = detect_git_state(repo_root)
    parsed_entries: list[dict[str, Any]] = []
    missing_inputs: list[str] = []
    latencies: dict[str, dict[str, Any]] = {}
    occupancy: dict[str, Any] = {}
    layers: list[dict[str, Any]] = []

    for p in inputs:
        if not p.exists():
            missing_inputs.append(str(p))
            continue
        if p.suffix.lower() == ".json":
            parsed_entries.extend(parse_gate_json_file(p, latencies, occupancy, layers))
        else:
            parsed_entries.extend(parse_log_file(p, latencies, occupancy, layers))

    area_entries: dict[str, list[dict[str, Any]]] = {k: [] for k in AREA_KEYS}
    for ent in parsed_entries:
        area_entries[classify_area(ent["name"], ent["detail"])].append(ent)

    areas_out: dict[str, Any] = {}
    all_areas_verified = True
    for area in AREA_KEYS:
        items = area_entries[area]
        has_fail = any(not i["passed"] for i in items)
        verified = (len(items) > 0) and (not has_fail)
        if not verified:
            all_areas_verified = False
        areas_out[area] = {
            "verified": verified,
            "pass_count": sum(1 for i in items if i["passed"]),
            "fail_count": sum(1 for i in items if not i["passed"]),
            "evidence": [i["name"] for i in items[:12]],
            "notes": (
                "no matching evidence parsed"
                if not items
                else ("failures present; inspect evidence" if has_fail else "all parsed checks passed")
            ),
        }

    total_fail = sum(1 for e in parsed_entries if not e["passed"])
    total_pass = sum(1 for e in parsed_entries if e["passed"])

    def flag(val: bool) -> str:
        return "PASS" if val else "NOT_VERIFIED"

    return {
        "task_id": "REAP_CLOSURE_6AREA_FINAL_CERT",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "branch": branch,
        "base_commit": head,
        "dirty_working_tree": dirty,
        "build_dir": build_dir,
        "status": {
            "implemented": "6/6",
            "compiled": flag(compiled),
            "linked": flag(linked),
            "runtime_reached": flag(runtime_reached),
            "functionally_verified": flag(functionally_verified),
            "numerically_verified": flag(numerically_verified),
            "performance_verified": flag(performance_verified),
            "all_6_areas_verified": all_areas_verified and (total_fail == 0),
            "committed": 0,
            "pushed": 0,
        },
        "counts": {
            "total_parsed": len(parsed_entries),
            "passed": total_pass,
            "failed": total_fail,
            "missing_input_files": missing_inputs,
        },
        "telemetry": {
            "latencies_ms": latencies,
            "occupancy": occupancy,
            "per_layer_timings": summarize_layers(layers),
        },
        "areas": areas_out,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build REAP_CLOSURE_6AREA_FINAL_CERT receipt JSON.")
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--build-dir", type=str, default="build-n02")
    parser.add_argument("--input", dest="inputs", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, default=Path("evidence/reap_closure_6area_final_cert.json"))
    parser.add_argument("--compiled", action="store_true")
    parser.add_argument("--linked", action="store_true")
    parser.add_argument("--runtime-reached", action="store_true")
    parser.add_argument("--functionally-verified", action="store_true")
    parser.add_argument("--numerically-verified", action="store_true")
    parser.add_argument("--performance-verified", action="store_true")
    args = parser.parse_args()

    receipt = build_receipt(
        repo_root=args.repo_root.resolve(),
        inputs=args.inputs,
        build_dir=args.build_dir,
        compiled=args.compiled,
        linked=args.linked,
        runtime_reached=args.runtime_reached,
        functionally_verified=args.functionally_verified,
        numerically_verified=args.numerically_verified,
        performance_verified=args.performance_verified,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output} (passed={receipt['counts']['passed']}, failed={receipt['counts']['failed']})")
    return 0 if (receipt["counts"]["failed"] == 0 and len(receipt["counts"]["missing_input_files"]) == 0) else 1


if __name__ == "__main__":
    sys.exit(main())