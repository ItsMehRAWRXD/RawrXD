"""HexMag HTTP server: real codegen swarm, readiness, error mapping, shutdown.

Regression coverage for the two defects that made the swarm unusable:
  * shutdown hang - after SIGINT/CTRL_BREAK uvicorn finished but the process
    never exited (unbounded background loop in the same gather);
  * stale answers - every /ask after the first returned the first answer.
All waits here are bounded and fail the test instead of hanging it.
"""
import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
import unittest

import httpx
import uvicorn

from . import _paths  # noqa: F401
import hexmag_engine

ENGINE_PY = os.path.join(_paths.HEXMAG_DIR, "hexmag_engine.py")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sse_events(text: str):
    return [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:")]


class InProcessServerTests(unittest.IsolatedAsyncioTestCase):
    async def test_endpoints_and_clean_shutdown(self):
        port = free_port()
        server = uvicorn.Server(uvicorn.Config(hexmag_engine.app, host="127.0.0.1", port=port,
                                               log_level="warning"))
        task = asyncio.create_task(server.serve())
        base = f"http://127.0.0.1:{port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=10) as c:
                for _ in range(100):                      # bounded readiness wait
                    try:
                        r = await c.get("/health")
                        if r.status_code == 200:
                            break
                    except httpx.TransportError:
                        pass
                    self.assertFalse(task.done(), "server task exited during startup")
                    await asyncio.sleep(0.1)
                else:
                    self.fail("swarm never became ready")
                health = r.json()
                self.assertEqual(health["status"], "ok")
                self.assertGreaterEqual(health["bots"], 1)
                self.assertEqual(health["workers"], health["workers_expected"])

                r = await c.post("/ask", json={"question": "Write a small ASM parser in C++"})
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIn("ASM Parser", r.json()["answer"])
                self.assertEqual(r.json()["meta"]["bot"], "codegen-bot")

                r = await c.post("/ask", json={"question": "Build me a text editor"})
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIn("Text Editor", r.json()["answer"])     # not the stale parser

                r = await c.post("/ask", json={"question": "What is the capital of France?"})
                self.assertEqual(r.status_code, 422, r.text)
                self.assertEqual(r.json()["detail"]["error"], "NoBotError")

                # Concurrent distinct questions each get their own answer.
                qs = ["parser %d" % i if i % 2 else "editor %d" % i for i in range(40)]
                rs = await asyncio.gather(*(c.post("/ask", json={"question": x}) for x in qs))
                for x, r in zip(qs, rs):
                    self.assertEqual(r.status_code, 200, r.text)
                    self.assertIn("ASM Parser" if x.startswith("parser") else "Text Editor",
                                  r.json()["answer"])

                r = await c.post("/agent", json={"goal": "Generate a small ASM parser", "max_time": 10})
                kinds = [e["kind"] for e in sse_events(r.text)]
                self.assertEqual(kinds, ["agent.started", "goal.satisfied"])

                r = await c.post("/agent", json={"goal": "tell me a joke", "max_time": 10})
                ev = sse_events(r.text)
                self.assertEqual([e["kind"] for e in ev], ["agent.started", "agent.failed"])
                self.assertEqual(ev[1]["error"], "NoBotError")
        finally:
            server.should_exit = True
            # The original engine never returned from here (HEX-12).
            await asyncio.wait_for(task, 15)
        eng = hexmag_engine.swarm.engine
        self.assertEqual((eng.workers_alive(), eng.pending(), eng.running), (0, 0, False))


class ProcessShutdownTests(unittest.TestCase):
    """The real entry point exits on an interrupt instead of hanging."""

    def test_engine_process_exits_on_interrupt(self):
        port = free_port()
        kw = {}
        if os.name == "nt":
            kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
        proc = subprocess.Popen([sys.executable, ENGINE_PY, "--port", str(port), "--host", "127.0.0.1"],
                                cwd=_paths.HEXMAG_DIR, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, env=env, **kw)
        try:
            deadline = time.monotonic() + 60
            ready = False
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    if httpx.get(f"http://127.0.0.1:{port}/health", timeout=2).status_code == 200:
                        ready = True
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.25)
            self.assertTrue(ready, f"engine not ready (exit={proc.poll()})")
            r = httpx.post(f"http://127.0.0.1:{port}/ask", json={"question": "parse x86"}, timeout=10)
            self.assertEqual(r.status_code, 200, r.text)

            proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
            out, _ = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
            self.fail("engine process did not exit after interrupt (shutdown hang):\n" + out)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertIn("HexMag workers stopped", out)


if __name__ == "__main__":
    unittest.main()
