#!/usr/bin/env python3
"""Independent check of a gguf_3200g_header_dump report.

Re-reads every GGUF shard directly from disk, recomputes the Fabric layout
and tensor placement, and compares them with the report and the RAWFAB01
manifest. Uses only the Python standard library.
"""
import argparse
import hashlib
import json
import mmap
import os
import struct
from pathlib import Path

CAPACITY = 3200 * 1024**3
GRANULE = 65536
BLOCKS = {
    0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24), 8: (32, 34),
    9: (32, 36), 10: (256, 84), 11: (256, 110), 12: (256, 144), 13: (256, 176), 14: (256, 210),
    15: (256, 292), 16: (256, 66), 17: (256, 74), 18: (256, 98), 19: (256, 50), 20: (32, 18),
    21: (256, 110), 22: (256, 82), 23: (256, 136), 24: (1, 1), 25: (1, 2), 26: (1, 4),
    27: (1, 8), 28: (1, 8), 29: (256, 56), 30: (1, 2), 34: (256, 54), 35: (256, 66),
    39: (32, 17), 40: (64, 36), 41: (128, 18),
}
SCALARS = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}


class Reader:
    def __init__(self, buf):
        self.buf, self.pos = buf, 0

    def take(self, fmt):
        value = struct.unpack_from("<" + fmt, self.buf, self.pos)[0]
        self.pos += struct.calcsize("<" + fmt)
        return value

    def string(self):
        n = self.take("Q")
        data = self.buf[self.pos:self.pos + n]
        self.pos += n
        return data.decode("utf-8", "replace")

    def value(self, kind):
        if kind == 8:
            return self.string()
        if kind == 9:
            elem, count = self.take("I"), self.take("Q")
            if elem in SCALARS:
                self.pos += struct.calcsize("<" + SCALARS[elem]) * count
            else:
                for _ in range(count):
                    self.value(elem)
            return None
        return self.take(SCALARS[kind])


def read_header(path):
    size = os.path.getsize(path)
    with open(path, "rb") as f, mmap.mmap(f.fileno(), min(size, 64 << 20), access=mmap.ACCESS_READ) as buf:
        r = Reader(buf)
        if r.take("I") != 0x46554747:
            raise ValueError(f"{path}: bad GGUF magic")
        version, count, kv = r.take("I"), r.take("Q"), r.take("Q")
        meta = {}
        for _ in range(kv):
            key = r.string()
            meta[key] = r.value(r.take("I"))
        tensors = []
        for _ in range(count):
            name = r.string()
            dims = [r.take("Q") for _ in range(r.take("I"))]
            qtype, offset = r.take("I"), r.take("Q")
            elems, block = BLOCKS[qtype]
            nbytes = dims[0] // elems * block
            for d in dims[1:]:
                nbytes *= d
            tensors.append({"name": name, "dims": dims, "qtype": qtype, "offset": offset, "nbytes": nbytes})
        alignment = int(meta.get("general.alignment", 32))
        data_offset = (r.pos + alignment - 1) // alignment * alignment
        for t in tensors:
            t["offset"] += data_offset
        digest = hashlib.sha256(buf[:min(data_offset, size)]).hexdigest()
    return {"size": size, "version": version, "meta": meta, "alignment": alignment,
            "data_offset": data_offset, "tensors": tensors, "header_sha256": digest}


def verify(report, manifest_bytes):
    findings = []

    def expect(cond, what):
        if not cond:
            findings.append(what)

    cursor = occupied = 0
    records = []
    extents = []
    for index, shard in enumerate(report["shards"]):
        path = shard["path"]
        h = read_header(path)
        base = (cursor + GRANULE - 1) // GRANULE * GRANULE
        tag = f"shard {index}"
        expect(shard["present"] and shard["scan_status"] == "ok", f"{tag}: status {shard['scan_status']}")
        expect(shard["fabric_shard_id"] == index, f"{tag}: fabric id")
        expect(shard["logical_offset"] == base, f"{tag}: logical offset")
        expect(shard["length"] == h["size"], f"{tag}: length")
        expect(shard["data_offset"] == h["data_offset"], f"{tag}: data offset")
        expect(shard["header_sha256"] == h["header_sha256"], f"{tag}: header digest")
        expect(shard["split_no"] == h["meta"].get("split.no", 0), f"{tag}: split.no")
        expect(shard["split_count"] == h["meta"].get("split.count", 1), f"{tag}: split.count")
        backing = shard["backing"]
        expect(backing["file_offset"] == 0 and backing["length"] == h["size"], f"{tag}: backing extent")
        expect(backing["mapped_view_matches_file"], f"{tag}: mapped view")
        expect(os.path.basename(backing["mapped_view_file"]).lower() == os.path.basename(path).lower(),
               f"{tag}: mapped view file name")

        n = min(4096, h["size"])
        spots = [("start", 0), ("middle", (h["size"] - n) // 2), ("end", h["size"] - n)]
        probes = shard["read_probes"]
        expect([(p["where"], p["file_offset"]) for p in probes] == spots, f"{tag}: probe positions")
        with open(path, "rb") as f:
            for p in probes:
                f.seek(p["file_offset"])
                data = f.read(p["length"])
                expect(p["logical_offset"] == base + p["file_offset"], f"{tag}: probe logical offset")
                expect(p["matches_direct_read"] and p["shard_table_read_at"] and p["fabric_read_at"]
                       and p["fabric_space_read"], f"{tag}: probe {p['where']} failed")
                expect(hashlib.sha256(data).hexdigest() == p["sha256"], f"{tag}: probe {p['where']} digest")

        expect(len(shard["tensors"]) == len(h["tensors"]), f"{tag}: tensor count")
        for got, want in zip(shard["tensors"], h["tensors"]):
            same = all(got[k] == want[k] for k in ("name", "dims", "qtype", "offset", "nbytes"))
            expect(same and got["logical_offset"] == base + want["offset"], f"{tag}: tensor {want['name']}")
            if want["nbytes"]:
                records.append((base + want["offset"], want["nbytes"], index, want["qtype"], want["offset"]))
        extents.append((base, h["size"]))
        cursor = base + h["size"]
        occupied += h["size"]

    summary = report["summary"]
    expect(summary["capacity_bytes"] == CAPACITY, "capacity")
    expect(summary["occupied_bytes"] == occupied, "occupied total")
    expect(summary["unoccupied_bytes"] == CAPACITY - occupied, "unoccupied total")
    expect(summary["tensor_count"] == sum(len(s["tensors"]) for s in report["shards"]), "tensor total")
    expect(report["fabric_stats"]["mapped_bytes"] == occupied, "fabric mapped bytes")

    gaps, end = [], 0
    for base, size in extents:
        if base > end:
            gaps.append((end, base - end))
        end = base + size
    if end < CAPACITY:
        gaps.append((end, CAPACITY - end))
    free = report["unoccupied"]
    expect([(g["logical_offset"], g["length"]) for g in free["ranges"]] == gaps, "unoccupied ranges")
    expect(free["verified_unmapped"] and all(g["unmapped"] and g["probes"] > 0 for g in free["ranges"]),
           "unoccupied ranges not proven unmapped")

    magic, version, hsize, rsize, count, cap, roff, total = struct.unpack_from("<8sIIIIQQQ", manifest_bytes, 0)
    expect(magic == b"RAWFAB01" and version == 1 and hsize == 64 and rsize == 64, "manifest header")
    expect(cap == CAPACITY and total == len(manifest_bytes) and count == len(records), "manifest size")
    for i, want in enumerate(records[:count]):
        rid, logical, length, sid, dtype, soff = struct.unpack_from("<QQQIIQ", manifest_bytes, roff + 64 * i)
        expect(rid == i + 1 and (logical, length, sid, dtype, soff) == want, f"manifest record {i}")
    expect(report.get("status") == "PASS", "report status")
    return {"schema_version": 1, "status": "FAIL" if findings else "PASS", "findings_count": len(findings),
            "findings": findings[:100], "shards": len(extents), "tensors": len(records),
            "capacity_bytes": CAPACITY, "occupied_bytes": occupied, "unoccupied_bytes": CAPACITY - occupied,
            "occupied_percent": round(100.0 * occupied / CAPACITY, 4),
            "layout_verification": "LAYOUT_MISMATCH" if findings else "LAYOUT_VERIFIED",
            # Combiner semantics are limited to model-byte layout, reads and digests.
            "combiner_semantics": "LAYOUT_MISMATCH" if findings else "LAYOUT_VERIFIED"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--combo", type=Path, required=True)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    report = json.loads(args.combo.read_text(encoding="utf-8-sig"))
    result = verify(report, args.manifest.read_bytes())
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "findings"}))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
