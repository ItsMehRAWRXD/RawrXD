#!/usr/bin/env python3
"""
model_inventory.py — Complete model collection inventory with fingerprinting.

Scans all model files across F:, G:, and ollama, records path, size, SHA-256,
and detects near-duplicates (same base name, same size family, shard families).

Output: acceptance/gd_inventory.json
"""

import hashlib
import json
import os
import sys
from pathlib import Path
from collections import defaultdict

ROOTS = [
    Path("F:/rawrxd/models"),
    Path("F:/ollamamodels"),
    Path("G:/ColibriModels"),
    Path("G:/RawrXD-Recovery-Backup"),
    Path("F:/rawrxd/deep2-reconciliation/upstream/llama.cpp/models"),
]

EXTENSIONS = {".gguf", ".safetensors", ".bin", ".pt", ".model"}

OUTPUT = Path("acceptance/gd_inventory.json")
OUTPUT.parent.mkdir(parents=True, exist_ok=True)


def sha256(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            data = f.read(chunk)
            if not data:
                break
            h.update(data)
    return h.hexdigest()


def shard_family(path: Path):
    """Return (base_name, shard_index, shard_count) for -NNNNN-of-MMMMM.gguf names."""
    name = path.name
    import re
    m = re.search(r"-(\d{5})-of-(\d{5})\.gguf$", name)
    if m:
        base = name[: m.start()]
        return (base, int(m.group(1)), int(m.group(2)))
    return (name, None, None)


def main():
    inventory = []
    seen = set()
    size_families = defaultdict(list)  # size -> [paths]
    shard_groups = defaultdict(list)   # base_name -> [(idx, count, path)]

    for root in ROOTS:
        if not root.exists():
            print(f"SKIP (missing): {root}")
            continue
        for f in root.rglob("*"):
            if not f.is_file():
                continue
            if f.suffix.lower() not in EXTENSIONS:
                continue
            try:
                st = f.stat()
            except OSError:
                continue
            size = st.st_size
            digest = sha256(f)
            entry = {
                "path": str(f),
                "root": str(root),
                "name": f.name,
                "size": size,
                "sha256": digest,
                "suffix": f.suffix.lower(),
            }
            inventory.append(entry)
            seen.add(digest)
            size_families[size].append(str(f))
            base, idx, count = shard_family(f)
            if idx is not None:
                shard_groups[base].append({"index": idx, "count": count, "path": str(f)})

    # Sort by size descending for digestion prioritization
    inventory.sort(key=lambda e: -e["size"])

    # Duplicate detection by SHA-256
    by_hash = defaultdict(list)
    for e in inventory:
        by_hash[e["sha256"]].append(e["path"])
    duplicates = {h: p for h, p in by_hash.items() if len(p) > 1}

    # Near-duplicate detection: same basename, different size (quantization variants)
    by_base = defaultdict(list)
    for e in inventory:
        base, _, _ = shard_family(Path(e["path"]))
        by_base[base].append(e)

    report = {
        "generated": "2026-12-18T13:00:00Z",
        "roots": [str(r) for r in ROOTS],
        "total_files": len(inventory),
        "total_bytes": sum(e["size"] for e in inventory),
        "unique_hashes": len(seen),
        "duplicate_hash_groups": len(duplicates),
        "near_duplicate_bases": len(
            {b: v for b, v in by_base.items() if len(v) > 1}
        ),
        "shard_families": len(shard_groups),
        "inventory": inventory,
        "duplicates_by_hash": duplicates,
        "near_duplicates_by_base": {
            b: v for b, v in by_base.items() if len(v) > 1
        },
        "shard_families_detail": dict(shard_groups),
    }

    with open(OUTPUT, "w") as f:
        json.dump(report, f, indent=2)

    print(f"Total files: {report['total_files']}")
    print(f"Total bytes: {report['total_bytes']:,}  (~{report['total_bytes'] / (1024**4):.2f} TB)")
    print(f"Unique hashes: {report['unique_hashes']}")
    print(f"Duplicate hash groups: {report['duplicate_hash_groups']}")
    print(f"Near-duplicate bases: {report['near_duplicate_bases']}")
    print(f"Shard families: {report['shard_families']}")
    print(f"Written: {OUTPUT}")


if __name__ == "__main__":
    main()
