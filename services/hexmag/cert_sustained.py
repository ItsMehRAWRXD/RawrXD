#!/usr/bin/env python3
"""HexMag sustained-load certification (CPU only, real bots, real HTTP server).

Starts hexmag_engine.py as a subprocess, drives a fixed number of requests
through /ask with bounded concurrency and then verifies, from counts the
server itself keeps, that nothing was dropped or cross-wired.

Fails (exit 1) on ANY of:
  * a request that errors, times out or returns an unexpected status (dropped);
  * an answer whose engine-stamped question hash differs from the question
    that was sent, or whose content is for the wrong kind of request
    (cross-wired);
  * an unanswerable question that does not get exactly HTTP 422 NoBotError;
  * server accounting that does not match the client's (completed / failed
    counters, queue, pending, workers);
  * p99 latency above --max-p99, or the whole run above --deadline seconds;
  * the engine process not exiting on an interrupt.

The request mix is a deterministic function of the request index, so the run
is reproducible; the only non-deterministic quantity is latency, which is
reported and bounded generously rather than compared tightly.

Writes a JSON receipt (--receipt) with counts and latency percentiles.
"""
import argparse
import asyncio
import hashlib
import json
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(HERE, "hexmag_engine.py")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_request(i: int):
    """Deterministic mix: (question, kind) where kind in parser/editor/none."""
    r = i % 10
    if r < 4:
        return f"request {i}: write a small ASM parser in C++", "parser"
    if r < 8:
        return f"request {i}: build me a text editor", "editor"
    if r == 8:
        return f"request {i}: parse this assembly listing", "parser"
    return f"request {i}: what is the capital of France?", "none"


def pct(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    k = min(len(sorted_vals) - 1, max(0, int(round(p / 100.0 * len(sorted_vals) + 0.5)) - 1))
    return sorted_vals[k]


async def drive(base, total, concurrency, per_request_timeout):
    stats = {"ok": 0, "rejected_expected": 0, "dropped": 0, "cross_wired": 0, "bad_status": 0}
    problems = []
    latencies = []
    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)

    async with httpx.AsyncClient(base_url=base, timeout=per_request_timeout, limits=limits) as c:
        async def one(i):
            question, kind = make_request(i)
            sha = hashlib.sha256(question.encode("utf-8")).hexdigest()
            async with sem:
                t0 = time.perf_counter()
                try:
                    r = await c.post("/ask", json={"question": question, "timeout": per_request_timeout})
                except Exception as exc:  # timeout / connection error = dropped
                    stats["dropped"] += 1
                    problems.append(f"#{i} dropped: {type(exc).__name__}: {exc}")
                    return
                latencies.append(time.perf_counter() - t0)
            if kind == "none":
                detail = r.json().get("detail", {}) if r.headers.get("content-type", "").startswith("application/json") else {}
                if r.status_code == 422 and detail.get("error") == "NoBotError":
                    stats["rejected_expected"] += 1
                else:
                    stats["bad_status"] += 1
                    problems.append(f"#{i} unanswerable got {r.status_code} {r.text[:120]}")
                return
            if r.status_code != 200:
                stats["bad_status"] += 1
                problems.append(f"#{i} status {r.status_code} {r.text[:120]}")
                return
            body = r.json()
            meta = body.get("meta", {})
            marker = "ASM Parser" if kind == "parser" else "Text Editor"
            if meta.get("question_sha256") != sha or marker not in body.get("answer", "") \
                    or meta.get("bot") != "codegen-bot":
                stats["cross_wired"] += 1
                problems.append(f"#{i} cross-wired: sent {kind} sha {sha[:12]} got sha "
                                f"{str(meta.get('question_sha256'))[:12]} bot {meta.get('bot')}")
                return
            stats["ok"] += 1

        await asyncio.gather(*(one(i) for i in range(total)))
    return stats, problems, latencies


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--requests", type=int, default=3000)
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--request-timeout", type=float, default=30.0)
    ap.add_argument("--deadline", type=float, default=240.0, help="hard wall-clock limit for the load phase")
    ap.add_argument("--max-p99", type=float, default=10.0, help="fail if p99 latency (s) exceeds this")
    ap.add_argument("--receipt", default="hexmag_cert_receipt.json")
    args = ap.parse_args()

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
    # Engine output goes to a FILE, never an undrained pipe: a full pipe buffer
    # (~64 KiB, reached after ~1000 access-log lines) blocks the server on write
    # and looks exactly like a hang.
    log = tempfile.NamedTemporaryFile(mode="w+", prefix="hexmag_engine_", suffix=".log", delete=False)
    proc = subprocess.Popen([sys.executable, "-u", ENGINE, "--port", str(port), "--host", "127.0.0.1"],
                            cwd=HERE, stdout=log, stderr=subprocess.STDOUT, text=True,
                            env=env, **kw)
    failures = []
    receipt = {"requests": args.requests, "concurrency": args.concurrency}
    engine_out = ""
    try:
        deadline = time.monotonic() + 120
        ready = False
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                if httpx.get(base + "/health", timeout=2).status_code == 200:
                    ready = True
                    break
            except httpx.TransportError:
                pass
            time.sleep(0.25)
        if not ready:
            failures.append(f"engine not ready (exit={proc.poll()})")
        else:
            t0 = time.monotonic()
            try:
                stats, problems, lat = asyncio.run(asyncio.wait_for(
                    drive(base, args.requests, args.concurrency, args.request_timeout), args.deadline))
            except asyncio.TimeoutError:
                failures.append(f"load phase exceeded the {args.deadline}s deadline")
                stats, problems, lat = {}, [], []
            wall = time.monotonic() - t0
            lat.sort()
            receipt.update(stats)
            receipt["wall_seconds"] = round(wall, 2)
            receipt["throughput_rps"] = round(args.requests / wall, 1) if wall else 0
            receipt["latency_ms"] = {
                "p50": round(pct(lat, 50) * 1000, 1), "p95": round(pct(lat, 95) * 1000, 1),
                "p99": round(pct(lat, 99) * 1000, 1), "max": round((lat[-1] if lat else 0) * 1000, 1),
                "mean": round((statistics.fmean(lat) if lat else 0) * 1000, 1)}
            receipt["problems_sample"] = problems[:20]
            if stats:
                sent = sum(stats.values())
                expect_ok = sum(1 for i in range(args.requests) if make_request(i)[1] != "none")
                expect_rej = args.requests - expect_ok
                if sent != args.requests:
                    failures.append(f"accounted {sent} outcomes for {args.requests} requests")
                for k in ("dropped", "cross_wired", "bad_status"):
                    if stats[k]:
                        failures.append(f"{stats[k]} {k} response(s)")
                if stats["ok"] != expect_ok or stats["rejected_expected"] != expect_rej:
                    failures.append(f"ok={stats['ok']}/{expect_ok} rejected={stats['rejected_expected']}/{expect_rej}")
                if lat and pct(lat, 99) > args.max_p99:
                    failures.append(f"p99 latency {pct(lat, 99):.2f}s > {args.max_p99}s")
                # Server-side accounting must agree with what the client saw.
                h = httpx.get(base + "/health", timeout=10)
                hb = h.json()
                receipt["server_health"] = hb
                if h.status_code != 200 or hb.get("workers") != hb.get("workers_expected"):
                    failures.append(f"unhealthy after load: {h.status_code} {hb}")
                if hb.get("queue") != 0 or hb.get("pending") != 0:
                    failures.append(f"queue/pending not drained: {hb}")
                if hb.get("completed") != expect_ok or hb.get("failed") != expect_rej:
                    failures.append(f"server completed/failed {hb.get('completed')}/{hb.get('failed')} "
                                    f"!= client {expect_ok}/{expect_rej}")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
        try:
            proc.wait(timeout=30)
            receipt["engine_exit_code"] = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            failures.append("engine did not exit within 30s of an interrupt (shutdown hang)")
        log.flush()
        log.close()
        with open(log.name, encoding="utf-8", errors="replace") as f:
            engine_out = f.read()
        if "HexMag workers stopped" not in engine_out:
            failures.append("engine did not report a clean worker shutdown")

    receipt["result"] = "FAIL" if failures else "PASS"
    receipt["failures"] = failures
    with open(args.receipt, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2)
    print(json.dumps(receipt, indent=2))
    if failures:
        print("\n--- engine output (tail) ---\n" + "\n".join(engine_out.splitlines()[-30:]))
        print("\n=== HEXMAG SUSTAINED CERTIFICATION FAILED ===")
        return 1
    print("\n=== HEXMAG SUSTAINED CERTIFICATION PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
