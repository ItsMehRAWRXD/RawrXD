#!/usr/bin/env python3
"""Estimate tensor spans from sorted GGUF offsets and flag invalid ranges."""
import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--combo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    report = json.loads(args.combo.read_text(encoding="utf-8-sig"))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    rows = 0
    invalid = 0
    with args.out.open("w", encoding="utf-8", newline="\n") as output:
        for shard in report.get("shards", []):
            shard_bytes = int(shard.get("bytes", shard.get("observed_bytes", 0)))
            path = str(shard.get("path", ""))
            tensors = sorted(shard.get("tensors", []), key=lambda item: int(item.get("offset", 0)))
            for index, tensor in enumerate(tensors):
                offset = int(tensor.get("offset", 0))
                next_offset = int(tensors[index + 1].get("offset", shard_bytes)) if index + 1 < len(tensors) else shard_bytes
                nbytes = tensor.get("nbytes")
                out_of_bounds = offset < 0 or next_offset < offset or next_offset > shard_bytes or (nbytes is not None and offset + int(nbytes) > next_offset)
                if out_of_bounds:
                    invalid += 1
                record = {
                    "path": path,
                    "name": str(tensor.get("name", "")),
                    "qtype": int(tensor.get("qtype", -1)),
                    "dims": tensor.get("dims", []),
                    "offset": offset,
                    "next_offset": next_offset,
                    "span_bytes": max(0, next_offset - offset),
                    "nbytes": nbytes,
                    "out_of_bounds": out_of_bounds,
                }
                output.write(json.dumps(record, separators=(",", ":")) + "\n")
                rows += 1
    print(f"Wrote {rows} tensor spans to {args.out} (out_of_bounds={invalid})")
    return 2 if invalid else 0


if __name__ == "__main__":
    raise SystemExit(main())
