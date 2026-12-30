#!/usr/bin/env python3
"""Independent oracle for the NU combiner MASM modules.

Re-reads the GGUF shards from disk and recomputes every resolver, router,
dispatcher and aggregator result that nu_combiner_run records. The oracle
takes only the shard list and the window size from the caller. Uses only the
Python standard library.
"""
import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from nu3200_combiner_oracle import CAPACITY, GRANULE, read_header  # noqa: E402

CHUNK = 65536
BUDGET = 64 << 20
OK, INVALID, UNMAPPED, NOT_IMPL, CORRUPT, AMBIGUOUS = 0, 1, 4, 5, 9, 10
NONE, CPU, GPU = 0, 1, 2
STRICT = 1
ZERO = "00" * 32


def chunks(n):
    return (n + CHUNK - 1) // CHUNK


class Model:
    def __init__(self, paths):
        self.paths = [str(p) for p in paths]
        self.shards = []
        cursor = 0
        for i, p in enumerate(self.paths):
            h = read_header(p)
            base = (cursor + GRANULE - 1) // GRANULE * GRANULE
            self.shards.append((i, base, h))
            cursor = base + h["size"]

    def locate(self, at, n):
        for i, base, h in self.shards:
            if at < base:
                return None
            off = at - base
            if off < h["size"]:
                return (i, off) if off + n <= h["size"] else None
        return None

    def route(self, at, n, backend=CPU, flags=0):
        r = {"backend": NONE, "reason": 0, "max_chunk": 0, "shard": 0, "logical": at, "length": n,
             "chunks": 0, "status": OK, "flags": flags}
        if n == 0 or at > CAPACITY or n > CAPACITY - at:
            return dict(r, reason=5, status=INVALID)
        if backend > GPU or flags & ~STRICT:
            return dict(r, reason=6, status=INVALID)
        loc = self.locate(at, n)
        if loc is None:
            return dict(r, reason=4, status=UNMAPPED)
        r.update(max_chunk=CHUNK, shard=loc[0], chunks=chunks(n))
        if backend != GPU:
            if flags & STRICT:
                return dict(r, reason=6, status=INVALID)
            return dict(r, backend=CPU, reason=1)
        if flags & STRICT:
            return dict(r, reason=3, status=NOT_IMPL)
        return dict(r, backend=CPU, reason=2)

    def dispatch(self, rid, at, n, route=None, sink=None):
        def fail(status):
            return {"id": rid, "status": status, "backend": NONE, "bytes": 0, "chunks": 0, "sha256": ZERO}
        if route is not None:
            if route["status"]:
                return fail(route["status"])
            if route["backend"] != CPU:
                return fail(NOT_IMPL)
            if (route["logical"], route["length"]) != (at, n):
                return fail(INVALID)
        r = self.route(at, n)
        if r["status"]:
            return fail(r["status"])
        slot, off = self.locate(at, n)
        digest = hashlib.sha256()
        done = count = 0
        with open(self.paths[slot], "rb") as f:
            f.seek(off)
            while done < n:
                block = f.read(min(CHUNK, n - done))
                if not block:
                    raise IOError(f"{self.paths[slot]}: short read")
                digest.update(block)
                if sink is not None:
                    sink.update(block)
                done += len(block)
                count += 1
        return {"id": rid, "status": OK, "backend": CPU, "bytes": done, "chunks": count,
                "sha256": digest.hexdigest()}


class Aggregate:
    def __init__(self):
        self.total = self.ok = self.fail = self.first = self.bytes = 0
        self.h = hashlib.sha256()

    def add(self, c, status=None):
        status = c["status"] if status is None else status
        self.total += 1
        if status:
            self.fail += 1
            self.first = self.first or status
        else:
            self.ok += 1
            self.bytes += c["bytes"]

    def run(self, m, rid, at, n, route=None):
        c = m.dispatch(rid, at, n, route, self.h)
        self.add(c)
        return c

    def receipt(self):
        status = self.first if self.fail else (OK if self.ok else INVALID)
        return {"version": 1, "status": status, "total": self.total, "ok": self.ok, "fail": self.fail,
                "bytes": self.bytes, "sha256": self.h.hexdigest()}


def expected(m, window):
    names = Counter(t["name"] for _, _, h in m.shards for t in h["tensors"])
    agg = Aggregate()
    tensors = []
    for slot, base, h in m.shards:
        local = Counter(t["name"] for t in h["tensors"])
        for t in h["tensors"]:
            i = len(tensors)
            at = base + t["offset"]
            n = min(window, t["nbytes"]) if window else t["nbytes"]
            named = AMBIGUOUS if local[t["name"]] > 1 else OK
            tensors.append({
                "status": OK, "index": i, "shard": slot, "name": t["name"], "qtype": t["qtype"],
                "dims": t["dims"], "offset": t["offset"], "nbytes": t["nbytes"], "logical": at,
                "named_status": named, "named_same": named == OK,
                "global_status": AMBIGUOUS if names[t["name"]] > 1 else OK,
                "route": m.route(at, t["nbytes"]),
                "dispatch": agg.run(m, i, at, n, m.route(at, n)),
            })

    _, b0, h0 = m.shards[0]
    _, bl, hl = m.shards[-1]
    end0, end_all = b0 + h0["size"], bl + hl["size"]
    strict = m.route(b0, 16, GPU, STRICT)
    mix = Aggregate()
    ok = m.route(b0, 16)
    c_ok = mix.run(m, 1, b0, 16, ok)
    mix.add(c_ok, CORRUPT)
    c_strict = mix.run(m, 2, b0, 16, strict)
    c_mismatch = mix.run(m, 3, b0, 8, ok)
    c_unmapped = mix.run(m, 4, end_all, 16)
    c_unrouted = mix.run(m, 5, b0 + 16, min(70000, h0["size"] - 16))
    cases = [
        ("missing_tensor", UNMAPPED),
        ("index_out_of_range", UNMAPPED),
        ("unmapped", m.route(end_all, 16)),
        ("cross_shard_end", m.route(end0 - 1, 2)),
        ("out_of_bounds", m.route(CAPACITY - 8, 16)),
        ("overflow", m.route((1 << 64) - 5, 16)),
        ("zero_length", m.route(b0, 0)),
        ("gpu_fallback", m.route(b0, 16, GPU)),
        ("gpu_strict", strict),
        ("unknown_backend", m.route(b0, 16, 7)),
        ("mix_ok", c_ok),
        ("mix_strict", c_strict),
        ("mix_mismatch", c_mismatch),
        ("mix_unmapped", c_unmapped),
        ("mix_unrouted", c_unrouted),
        ("mix_receipt", mix.receipt()),
        ("add_after_finish", INVALID),
        ("empty_receipt", Aggregate().receipt()),
    ]
    return {
        "schema": "nu_combiner_trace.v1",
        "window": window,
        "shards": [{"path": p, "slot": i, "base": b, "size": h["size"]}
                   for p, (i, b, h) in zip(m.paths, m.shards)],
        "tensors": tensors,
        "aggregate": agg.receipt(),
        "cases": [{"case": k, "result": v} for k, v in cases],
    }


def diff(want, got, where, out):
    if isinstance(want, dict) and isinstance(got, dict):
        for k in sorted(set(want) | set(got)):
            if k not in want or k not in got:
                out.append(f"{where}.{k}: missing")
            else:
                diff(want[k], got[k], f"{where}.{k}", out)
    elif isinstance(want, list) and isinstance(got, list):
        if len(want) != len(got):
            out.append(f"{where}: length {len(got)} != {len(want)}")
        for i, (w, g) in enumerate(zip(want, got)):
            diff(w, g, f"{where}[{i}]", out)
    elif want != got or type(want) is not type(got):
        out.append(f"{where}: {got!r} != {want!r}")


def verify(trace, want, mapped):
    findings = []
    body = {k: v for k, v in trace.items() if k != "fabric"}
    diff(want, body, "trace", findings)
    fab = trace.get("fabric", {})
    if fab.get("mapped_bytes") != mapped:
        findings.append("fabric.mapped_bytes")
    if not 0 < fab.get("peak_view_bytes", 0) <= BUDGET:
        findings.append("fabric.peak_view_bytes")
    if fab.get("whole_shard_views") != 0:
        findings.append("fabric.whole_shard_views")
    if fab.get("shutdown") != 0:
        findings.append("fabric.shutdown")
    if want["aggregate"]["status"] != OK:
        findings.append("aggregate did not succeed")
    return {
        "schema": "nu_combiner_oracle.v1",
        "status": "FAIL" if findings else "PASS",
        "combiner_semantics": "LAYOUT_VERIFIED" if not findings else "LAYOUT_MISMATCH",
        "combiner_scope": "model-byte resolution, routing, reading and verification",
        "shards": len(want["shards"]),
        "tensors": len(want["tensors"]),
        "window": want["window"],
        "verified_bytes": want["aggregate"]["bytes"],
        "tensor_bytes": sum(t["nbytes"] for t in want["tensors"]),
        "read_coverage": "SAMPLED" if want["aggregate"]["bytes"] < sum(t["nbytes"] for t in want["tensors"])
        else "FULL",
        "aggregate_sha256": want["aggregate"]["sha256"],
        "findings_count": len(findings),
        "findings": findings[:100],
        "promote": 0,
        "certified": 0,
        "release": "HELD",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", type=Path, required=True)
    ap.add_argument("--window", type=int, default=0)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("shards", nargs="+")
    a = ap.parse_args()
    m = Model(a.shards)
    want = expected(m, a.window)
    trace = json.loads(a.trace.read_text(encoding="utf-8"))
    result = verify(trace, want, sum(h["size"] for _, _, h in m.shards))
    a.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"COMBINER_ORACLE={result['status']} combiner_semantics={result['combiner_semantics']} "
          f"shards={result['shards']} tensors={result['tensors']} bytes={result['verified_bytes']} "
          f"tensor_bytes={result['tensor_bytes']} read_coverage={result['read_coverage']} "
          f"findings={result['findings_count']} PROMOTE=0 CERTIFIED=0 RELEASE=HELD")
    for f in result["findings"][:20]:
        print(f)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
