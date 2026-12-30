#!/usr/bin/env python3
"""Regression for the NU combiner MASM modules and their oracle."""
import copy
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nu_combiner_semantics_oracle as oracle  # noqa: E402
from test_nu3200_layout import write_shard  # noqa: E402


def run(exe, out, shards, window=0):
    return subprocess.run([exe, "--out", str(out), "--window", str(window), *map(str, shards)],
                          capture_output=True).returncode


def main():
    exe = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        a = root / "a-00001-of-00002.gguf"
        b = root / "a-00002-of-00002.gguf"
        c = root / "other.gguf"
        write_shard(a, 0, 2, 3, [("blk.0.attn", 12, [256, 512]), ("blk.0.norm", 0, [256])])
        write_shard(b, 1, 2, 3, [("blk.1.ffn", 14, [256, 200, 2])])
        write_shard(c, 0, 1, 2, [("blk.0.attn", 8, [128, 64]), ("emb", 1, [128, 16])])
        shards = [a, b, c]
        trace_path = root / "trace.json"
        m = oracle.Model(shards)
        mapped = sum(h["size"] for _, _, h in m.shards)
        for window in (0, 70000):
            assert run(exe, trace_path, shards, window) == 0
            trace = json.loads(trace_path.read_text(encoding="utf-8"))
            want = oracle.expected(m, window)
            result = oracle.verify(trace, want, mapped)
            assert result["status"] == "PASS", result["findings"]
            assert result["combiner_semantics"] == "LAYOUT_VERIFIED"
            assert result["read_coverage"] == ("SAMPLED" if window else "FULL")
            assert trace["tensors"][0]["global_status"] == oracle.AMBIGUOUS
            assert trace["tensors"][0]["dispatch"]["chunks"] > 1

        for path in (("tensors", 0, "logical"), ("tensors", 1, "route", "backend"),
                     ("tensors", 2, "dispatch", "chunks"), ("aggregate", "bytes"), ("aggregate", "ok")):
            bad = copy.deepcopy(trace)
            node = bad
            for k in path[:-1]:
                node = node[k]
            node[path[-1]] += 1
            assert oracle.verify(bad, want, mapped)["status"] == "FAIL", path
        bad = copy.deepcopy(trace)
        bad["aggregate"]["sha256"] = oracle.ZERO
        assert oracle.verify(bad, want, mapped)["status"] == "FAIL"

        data = a.read_bytes()
        broken = root / "broken.gguf"
        broken.write_bytes(data[: len(data) // 2])
        assert run(exe, trace_path, [broken]) == 1
        broken.write_bytes(b"NOPE" + data[4:])
        assert run(exe, trace_path, [broken]) == 1
        broken.write_bytes(data[:8] + struct.pack("<Q", 1 << 40) + data[16:])
        assert run(exe, trace_path, [broken]) == 1
        assert run(exe, trace_path, [root / "absent.gguf"]) == 1
    print("NU_COMBINER=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
