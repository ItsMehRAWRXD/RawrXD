#!/usr/bin/env python3
"""Build a deterministic tensor index from discovered shard JSONL records.

The input is intentionally schema-tolerant: records may expose ``path`` or
``file``, ``bytes`` or ``size``. Duplicate paths are collapsed while byte
shortfall remains explicit in the summary.
"""
import argparse
import hashlib
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--discovery", type=Path, required=True)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--target-bytes", type=int, default=3200 * 1024**3)
    args = parser.parse_args()

    unique = {}
    for line in args.discovery.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        path = str(record.get("path", record.get("file", "")))
        if not path:
            continue
        key = str(Path(path).resolve()).casefold()
        unique.setdefault(key, record)

    args.index.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    with args.index.open("w", encoding="utf-8", newline="\n") as output:
        for shard_index, record in enumerate(sorted(unique.values(), key=lambda r: str(r.get("path", r.get("file", ""))).casefold())):
            path = str(record.get("path", record.get("file", "")))
            shard_id = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]
            size = int(record.get("bytes", record.get("size", 0)))
            total += size
            tensors = record.get("tensors", [])
            if not tensors:
                tensors = [{"name": "", "qtype": -1, "dims": [], "offset": 0, "nbytes": size}]
            for tensor in tensors:
                output.write(json.dumps({
                    "shard_index": shard_index,
                    "shard_id": shard_id,
                    "path": path,
                    "name": str(tensor.get("name", "")),
                    "type": int(tensor.get("qtype", tensor.get("type", -1))),
                    "dims": tensor.get("dims", []),
                    "offset": int(tensor.get("offset", 0)),
                    "nbytes": tensor.get("nbytes"),
                }, separators=(",", ":")) + "\n")

    summary = {
        "unique_shards": len(unique),
        "total_bytes": total,
        "target_bytes": args.target_bytes,
        "unoccupied_bytes": max(0, args.target_bytes - total),
        "coverage": "PASS" if 0 < total <= args.target_bytes else "HELD",
        "index_path": str(args.index),
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, separators=(",", ":")))
    return 0 if 0 < total <= args.target_bytes else 2


if __name__ == "__main__":
    raise SystemExit(main())
