#!/usr/bin/env python3
"""Fail-closed NU-3200 shard/tensor coverage reconciler.

Consumes a JSONL shard manifest and, optionally, a JSONL tensor index produced by
an independent GGUF metadata reader. It never treats logical capacity as backing.
"""
from __future__ import annotations
import argparse, json
from pathlib import Path

TARGET_GIB = 3200
TARGET_BYTES = TARGET_GIB * 1024**3

def read_jsonl(path: Path):
    with path.open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if line.strip():
                try: yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--index", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--target-bytes", type=int, default=3_200_000_000_000)
    args = ap.parse_args()
    rows = list(read_jsonl(args.manifest))
    faults, seen_paths, total = [], set(), 0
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
        total += size
        alignment = row.get("alignment")
        if not isinstance(alignment, int) or alignment <= 0:
            faults.append({"kind": "INVALID_ALIGNMENT", "path": path})

    tensor_count = 0
    tensor_bytes = 0
    names = {}
    unknown_qtypes = []
    overlaps = []
    if args.index:
        last_by_shard = {}
        for row in read_jsonl(args.index):
            tensor_count += 1
            name = row.get("name")
            if isinstance(name, str): names.setdefault(name, []).append(row)
            nbytes, offset = row.get("nbytes"), row.get("offset")
            if not isinstance(nbytes, int) or nbytes < 0 or not isinstance(offset, int) or offset < 0:
                faults.append({"kind": "INVALID_TENSOR_SPAN", "row": row}); continue
            tensor_bytes += nbytes
            qtype = row.get("type")
            if qtype is None or row.get("type_bytes") is None:
                unknown_qtypes.append({"name": name, "type": qtype})
            shard = row.get("shard_id")
            previous = last_by_shard.get(shard)
            if previous and offset < previous["end"]:
                overlaps.append({"shard_id": shard, "previous": previous, "current": row})
            if shard is not None: last_by_shard[shard] = {"name": name, "start": offset, "end": offset+nbytes}
    duplicates = {name: len(entries) for name, entries in names.items() if len(entries) > 1}
    index_present = args.index is not None and args.index.is_file()
    target_reached = total >= args.target_bytes
    report = {
        "schema_version": 1,
        "logical_target": {"label": "configured target", "bytes": args.target_bytes},
        "manifest_rows": len(rows), "manifest_bytes": total,
        "tensor_rows": tensor_count, "tensor_logical_bytes": tensor_bytes,
        "duplicate_tensor_names": duplicates,
        "unknown_qtype_count": len(unknown_qtypes), "unknown_qtypes": unknown_qtypes[:100],
        "overlap_count": len(overlaps), "overlaps": overlaps[:100],
        "fault_count": len(faults), "faults": faults[:100],
        "fabric_integration": "NOT_ESTABLISHED",
        "combiner_semantics": "ORACLE_REQUIRED",
        "index_present": index_present,
        "target_reached": target_reached,
        "coverage_status": "VERIFIED" if rows and index_present and target_reached and not faults and not unknown_qtypes and not overlaps else "UNVERIFIED",
        "release": "HELD"
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(args.out), "coverage_status": report["coverage_status"], "fault_count": len(faults)}))
    return 0 if report["coverage_status"] == "VERIFIED" else 2

if __name__ == "__main__":
    raise SystemExit(main())
