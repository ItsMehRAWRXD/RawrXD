#!/usr/bin/env python3
import argparse, json
from collections import defaultdict
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--manifest', required=True)
    ap.add_argument('--index', required=True)
    ap.add_argument('--target-bytes', type=int, default=3200 * 1024**3)
    ap.add_argument('--out', required=True)
    args = ap.parse_args()
    manifest, total = {}, 0
    for line in Path(args.manifest).read_text(encoding='utf-8').splitlines():
        if line.strip():
            row = json.loads(line); sid = str(row.get('shard_id', '')); size = int(row.get('bytes', 0))
            manifest[sid] = {'path': row.get('path', ''), 'bytes': size, 'backend': row.get('backend', '')}; total += size
    counts, indexed = defaultdict(int), defaultdict(int); orphans = set()
    for line in Path(args.index).read_text(encoding='utf-8').splitlines():
        if not line.strip(): continue
        row = json.loads(line); sid = str(row.get('shard_id', ''))
        if sid not in manifest: orphans.add(sid); continue
        counts[sid] += 1; indexed[sid] += int(row.get('nbytes') or 0)
    empty = [sid for sid in manifest if counts[sid] == 0]
    report = {'schema_version': 1, 'manifest_shards': len(manifest), 'manifest_bytes': total,
              'capacity_bytes': args.target_bytes, 'occupied_bytes': total, 'unoccupied_bytes': max(0, args.target_bytes-total),
              'empty_or_unindexed_shards': empty, 'orphan_index_shards': sorted(orphans),
              'shards': [{'shard_id': sid, **manifest[sid], 'indexed_tensors': counts[sid], 'indexed_nbytes': indexed[sid]} for sid in sorted(manifest)],
              'fabric_integration': 'NOT_ESTABLISHED', 'combiner_semantics': 'ORACLE_REQUIRED', 'release_decision': 'HELD'}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True); Path(args.out).write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(f"Wrote {args.out}")
    raise SystemExit(1 if empty or orphans or total > args.target_bytes else 0)

if __name__ == '__main__': main()
