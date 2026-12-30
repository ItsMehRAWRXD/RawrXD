#!/usr/bin/env python3
"""Regression for gguf_3200g_header_dump and the combiner oracle."""
import copy
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nu3200_combiner_oracle as oracle  # noqa: E402


def gstr(s):
    b = s.encode()
    return struct.pack("<Q", len(b)) + b


def write_shard(path, no, count, total, tensors):
    kv = gstr("general.architecture") + struct.pack("<I", 8) + gstr("test")
    kv += gstr("split.no") + struct.pack("<IH", 2, no)
    kv += gstr("split.count") + struct.pack("<IH", 2, count)
    kv += gstr("split.tensors.count") + struct.pack("<Ii", 5, total)
    kv += gstr("tokenizer.list") + struct.pack("<IIQ", 9, 8, 2) + gstr("a") + gstr("bc")
    table, payload = b"", b""
    for name, qtype, dims in tensors:
        elems, block = oracle.BLOCKS[qtype]
        n = dims[0] // elems * block
        for d in dims[1:]:
            n *= d
        table += gstr(name) + struct.pack("<I", len(dims)) + b"".join(struct.pack("<Q", d) for d in dims)
        table += struct.pack("<IQ", qtype, len(payload))
        payload += bytes((i * 31 + no) & 0xFF for i in range(n))
        payload += b"\0" * (-len(payload) % 32)
    head = struct.pack("<IIQQ", 0x46554747, 3, len(tensors), 5) + kv + table
    head += b"\0" * (-len(head) % 32)
    path.write_bytes(head + payload)


def run(exe, root, shards):
    manifest = root / "fabric_manifest.bin"
    proc = subprocess.run([exe, "--format", "json", "--align", "4096", "--header-cap", "1048576",
                           "--target-gib", "3200", "--manifest-out", str(manifest), *map(str, shards)],
                          capture_output=True)
    return proc.returncode, json.loads(proc.stdout.decode("utf-8")), manifest


def main():
    exe = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        a = root / "m-00001-of-00002.gguf"
        b = root / "m-00002-of-00002.gguf"
        c = root / "single.gguf"
        write_shard(a, 0, 2, 3, [("blk.0.attn", 12, [256, 64]), ("blk.0.norm", 0, [256])])
        write_shard(b, 1, 2, 3, [("blk.1.ffn", 14, [256, 32, 2])])
        write_shard(c, 0, 1, 1, [("emb", 1, [128, 16])])

        code, report, manifest = run(exe, root, [a, b, c])
        assert code == 0, report["summary"]
        data = manifest.read_bytes()
        result = oracle.verify(report, data)
        assert result["status"] == "PASS", result
        assert result["layout_verification"] == "LAYOUT_VERIFIED"
        assert result["combiner_semantics"] == "LAYOUT_VERIFIED"
        s = report["summary"]
        assert s["occupied_bytes"] + s["unoccupied_bytes"] == oracle.CAPACITY
        assert report["unoccupied"]["verified_unmapped"]

        tampered = copy.deepcopy(report)
        tampered["shards"][1]["logical_offset"] += 4096
        assert oracle.verify(tampered, data)["layout_verification"] == "LAYOUT_MISMATCH"
        tampered = copy.deepcopy(report)
        tampered["unoccupied"]["ranges"].pop()
        assert oracle.verify(tampered, data)["status"] == "FAIL"

        code, report, _ = run(exe, root, [a])
        assert code == 1 and report["summary"]["lineage_faults"] == 1
        code, report, _ = run(exe, root, [c, c])
        assert code == 1 and report["shards"][1]["scan_status"] == "duplicate_backing_file"
        code, report, _ = run(exe, root, [c, root / "absent.gguf"])
        assert code == 1 and report["summary"]["missing_shards"] == 1
    print("NU3200_LAYOUT=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
