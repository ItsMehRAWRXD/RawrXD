#!/usr/bin/env python3
"""Fail-closed NU-3200 shard/tensor coverage reconciler.

Consumes a JSONL shard manifest and a JSONL tensor index. The 3,200 GiB
figure is the Fabric logical capacity: shards occupy part of it and the
remainder is reported as unoccupied.
"""
from __future__ import annotations
import argparse, json
from collections import defaultdict
from pathlib import Path

TARGET_GIB = 3200
TARGET_BYTES = TARGET_GIB * 1024**3


def read_jsonl(path: Path):
    with path.open(encoding="utf-8-sig") as stream:
        for line_no, line in enumerate(stream, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--index", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--target-bytes", "--capacity-bytes", dest="target_bytes", type=int, default=TARGET_BYTES)
    args = ap.parse_args()
    rows = list(read_jsonl(args.manifest))
    faults, seen_paths, total, sizes = [], set(), 0, {}
    for row in rows:
        path = row.get("path")
        size = row.get("bytes")
        if not isinstance(path, str) or not path:
            faults.append({"kind": "MISSING_PATH", "row": row}); continue
        if path in seen_paths:
            faults.append({"kind": "DUPLICATE_PATH", "path": path})
        seen_paths.add(path)
        if not Path(path).is_file():
            faults.append({"kind": "MISSING_FILE", "path": path})
        if not isinstance(size, int) or size < 0:
            faults.append({"kind": "INVALID_SIZE", "path": path, "bytes": size}); continue
        if Path(path).is_file() and Path(path).stat().st_size != size:
            faults.append({"kind": "SIZE_MISMATCH", "path": path, "bytes": size})
        total += size
        sizes[row.get("shard_id")] = size
        alignment = row.get("alignment")
        if not isinstance(alignment, int) or alignment <= 0:
            faults.append({"kind": "INVALID_ALIGNMENT", "path": path})
    if total > args.target_bytes:
        faults.append({"kind": "CAPACITY_EXCEEDED", "bytes": total, "capacity": args.target_bytes})

    tensor_count = tensor_bytes = 0
    names = defaultdict(int)
    unknown_qtypes, overlaps = [], []
    spans = defaultdict(list)
    index_present = args.index is not None and args.index.is_file()
    if index_present:
        for row in read_jsonl(args.index):
            tensor_count += 1
            name = row.get("name")
            if isinstance(name, str):
                names[name] += 1
            nbytes, offset = row.get("nbytes"), row.get("offset")
            if row.get("type") is None or row.get("unknown_qtype") or nbytes is None:
                unknown_qtypes.append({"name": name, "type": row.get("type")}); continue
            if not isinstance(nbytes, int) or nbytes < 0 or not isinstance(offset, int) or offset < 0:
                faults.append({"kind": "INVALID_TENSOR_SPAN", "row": row}); continue
            shard = row.get("shard_id")
            if shard not in sizes or offset + nbytes > sizes[shard]:
                faults.append({"kind": "TENSOR_OUT_OF_RANGE", "name": name, "shard_id": shard}); continue
            tensor_bytes += nbytes
            spans[shard].append((offset, offset + nbytes, name))
    for shard, items in spans.items():
        items.sort()
        prev = None
        for item in items:
            if prev and item[0] < prev[1]:
                overlaps.append({"shard_id": shard, "previous": prev[2], "current": item[2]})
            if not prev or item[1] > prev[1]:
                prev = item
    duplicates = {name: n for name, n in names.items() if n > 1}
    verified = bool(rows) and index_present and tensor_count > 0 and not faults and not unknown_qtypes and not overlaps
    report = {
        "schema_version": 2,
        "logical_target": {"label": "Fabric logical capacity", "bytes": args.target_bytes},
        "manifest_rows": len(rows), "manifest_bytes": total,
        "occupied_bytes": total, "unoccupied_bytes": max(0, args.target_bytes - total),
        "occupied_percent": round(100.0 * total / args.target_bytes, 4) if args.target_bytes else 0,
        "tensor_rows": tensor_count, "tensor_logical_bytes": tensor_bytes,
        "duplicate_tensor_names": duplicates,
        "unknown_qtype_count": len(unknown_qtypes), "unknown_qtypes": unknown_qtypes[:100],
        "overlap_count": len(overlaps), "overlaps": overlaps[:100],
        "fault_count": len(faults), "faults": faults[:100],
        "fabric_integration": "NOT_ESTABLISHED",
        "combiner_semantics": "ORACLE_REQUIRED",
        "index_present": index_present,
        "within_capacity": total <= args.target_bytes,
        "coverage_status": "VERIFIED" if verified else "UNVERIFIED",
        "release": "HELD",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(args.out), "coverage_status": report["coverage_status"], "fault_count": len(faults)}))
    return 0 if verified else 2


if __name__ == "__main__":
    raise SystemExit(main())
