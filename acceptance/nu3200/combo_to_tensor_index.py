#!/usr/bin/env python3
"""Convert a combo GGUF report into deterministic tensor_index.jsonl."""
import argparse
import hashlib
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
    with args.out.open("w", encoding="utf-8", newline="\n") as output:
        for shard_index, shard in enumerate(report.get("shards", [])):
            path = str(shard.get("path", ""))
            shard_id = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]
            for tensor in shard.get("tensors", []):
                dims = [int(value) for value in tensor.get("dims", [])]
                elements = 1
                for dimension in dims:
                    elements *= dimension
                record = {
                    "shard_index": shard_index,
                    "shard_id": shard_id,
                    "path": path,
                    "name": str(tensor.get("name", "")),
                    "type": int(tensor.get("qtype", -1)),
                    "dims": dims,
                    "nelements": elements,
                    "offset": int(tensor.get("offset", 0)),
                    "logical_offset": tensor.get("logical_offset"),
                    "nbytes": tensor.get("nbytes"),
                    "unknown_qtype": tensor.get("nbytes") is None,
                }
                output.write(json.dumps(record, separators=(",", ":")) + "\n")
                rows += 1
    print(f"Wrote {rows} tensor records to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
