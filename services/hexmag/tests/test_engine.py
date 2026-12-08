"""HexMag engine: workers, queue, dispatch, failure, cancellation, shutdown.

The bots below are test fixtures that exercise the engine's contract; the
production swarm (registry + codegen bot) is covered by the registration test
and by test_server.py.
"""
import asyncio
import os
import random
import tempfile
import time
import unittest

from . import _paths  # noqa: F401
from core.contracts import Bot, Event, Finding
from core.registry import load_bots
from run_loop import (
    BotFailure, Engine, EngineNotRunning, EngineStopped, NoAnswerError,
    NoBotError, QueueFull,
)


def q(text: str, kind: str = "llm.question") -> Event:
    return Event(kind=kind, payload={"question": text})


class EchoBot(Bot):
    """Answers 'echo:<question>' after a small random delay."""
    name = "echo-bot"

    def supports(self, event):
        return event.kind == "llm.question" and event.payload["question"].startswith("echo")

    async def run(self, event):
        await asyncio.sleep(random.uniform(0, 0.002))
        return [Finding(bot=self.name, labels={"llm.answer"}, score=1.0,
                        rationale="echo", data={"answer": "A:" + event.payload["question"]})]


class SilentBot(Bot):
    name = "silent-bot"

    def supports(self, event):
        return event.payload.get("question", "").startswith("silent")

    async def run(self, event):
        return []


class RaisingBot(Bot):
    name = "raising-bot"

    def supports(self, event):
        return event.payload.get("question", "").startswith(("boom", "mixed"))

    async def run(self, event):
        raise ValueError("deliberate failure")


class MixedAnswerBot(Bot):
    name = "mixed-answer-bot"

    def supports(self, event):
        return event.payload.get("question", "").startswith("mixed")

    async def run(self, event):
        return [Finding(bot=self.name, labels={"llm.answer"}, score=0.5,
                        rationale="ok", data={"answer": "survivor"})]


class HangingBot(Bot):
    name = "hanging-bot"

    def supports(self, event):
        return event.payload.get("question", "").startswith("hang")

    async def run(self, event):
        await asyncio.Event().wait()   # never set


class GateBot(Bot):
    """Blocks until its gate opens; records the order it ran in."""
    name = "gate-bot"

    def __init__(self):
        self.gate = asyncio.Event()
        self.ran = []

    def supports(self, event):
        return event.payload.get("question", "").startswith("gate")

    async def run(self, event):
        self.ran.append(event.payload["question"])
        await self.gate.wait()
        return [Finding(bot=self.name, labels={"llm.answer"}, score=1.0,
                        rationale="gate", data={"answer": event.payload["question"]})]


async def settle(engine: Engine, timeout: float = 10.0) -> None:
    """Wait (bounded, fail-closed) until every queued event was processed."""
    await asyncio.wait_for(engine.q.join(), timeout)


class EngineTests(unittest.IsolatedAsyncioTestCase):
    async def asyncTearDown(self):
        eng = getattr(self, "engine", None)
        if eng is not None:
            await eng.stop()

    async def make(self, bots, **kw):
        self.engine = Engine(bots, **kw)
        await self.engine.start()
        return self.engine

    # HEX-03 worker initialization
    async def test_workers_start_and_report_alive(self):
        eng = await self.make([EchoBot()], workers=6)
        self.assertTrue(eng.running)
        self.assertEqual(eng.workers_alive(), 6)
        with self.assertRaises(RuntimeError):
            await eng.start()

    async def test_zero_bots_refuses_to_start(self):
        with self.assertRaises(RuntimeError):
            Engine([])

    async def test_add_before_start_is_rejected(self):
        eng = Engine([EchoBot()])
        with self.assertRaises(EngineNotRunning):
            eng.add(q("echo x"))

    # HEX-04 topology / registration
    async def test_registry_loads_codegen_bot_independent_of_cwd(self):
        old = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                bots = load_bots()
            finally:
                os.chdir(old)
        self.assertEqual([b.name for b in bots], ["codegen-bot"])
        codegen = bots[0]
        self.assertTrue(codegen.supports(q("write a parser")))
        self.assertFalse(codegen.supports(q("what is the capital of France")))
        self.assertFalse(codegen.supports(q("write a parser", kind="other.kind")))

    # HEX-08 / HEX-09 producer/consumer, dispatch, completion, correlation
    async def test_each_request_gets_its_own_answer_under_concurrency(self):
        eng = await self.make([EchoBot()], workers=4)
        texts = [f"echo {i}" for i in range(300)]
        futs = [eng.add(q(t)) for t in texts]
        results = await asyncio.wait_for(asyncio.gather(*futs), 20)
        for t, findings in zip(texts, results):
            self.assertEqual([f.data["answer"] for f in findings], ["A:" + t])
        await settle(eng)
        self.assertEqual((eng.completed, eng.failed, eng.pending(), eng.queue_depth()), (300, 0, 0, 0))
        self.assertEqual(eng.event_count, 300)

    async def test_unhandled_question_fails_immediately_not_stale_answer(self):
        eng = await self.make([EchoBot(), SilentBot()], workers=2)
        first = await asyncio.wait_for(eng.add(q("echo first")), 5)
        self.assertEqual(first[0].data["answer"], "A:echo first")
        t0 = time.monotonic()
        with self.assertRaises(NoBotError):
            await asyncio.wait_for(eng.add(q("capital of France")), 5)
        with self.assertRaises(NoAnswerError):
            await asyncio.wait_for(eng.add(q("silent please")), 5)
        self.assertLess(time.monotonic() - t0, 2.0)

    # HEX-10 failure propagation
    async def test_bot_exception_reaches_caller_and_worker_survives(self):
        eng = await self.make([EchoBot(), RaisingBot(), MixedAnswerBot()], workers=1)
        with self.assertRaises(BotFailure) as cm:
            await asyncio.wait_for(eng.add(q("boom")), 5)
        self.assertIn("raising-bot: ValueError: deliberate failure", cm.exception.errors)
        mixed = await asyncio.wait_for(eng.add(q("mixed")), 5)   # one bot fails, one answers
        self.assertEqual([f.data["answer"] for f in mixed], ["survivor"])
        ok = await asyncio.wait_for(eng.add(q("echo after")), 5)
        self.assertEqual(ok[0].data["answer"], "A:echo after")
        self.assertEqual(eng.workers_alive(), 1)

    async def test_hung_bot_is_reported_and_worker_survives(self):
        eng = await self.make([EchoBot(), HangingBot()], workers=1, bot_timeout=0.2)
        with self.assertRaises(BotFailure) as cm:
            await asyncio.wait_for(eng.add(q("hang")), 5)
        self.assertIn("hanging-bot: timed out after 0.2s", cm.exception.errors)
        ok = await asyncio.wait_for(eng.add(q("echo next")), 5)
        self.assertEqual(ok[0].data["answer"], "A:echo next")

    async def test_bounded_queue_applies_backpressure(self):
        gate = GateBot()
        eng = await self.make([gate], workers=1, queue_capacity=2)
        f1 = eng.add(q("gate 1"))
        await asyncio.sleep(0.05)          # worker takes gate 1 off the queue
        f2, f3 = eng.add(q("gate 2")), eng.add(q("gate 3"))
        with self.assertRaises(QueueFull):
            eng.add(q("gate 4"))
        gate.gate.set()
        await asyncio.wait_for(asyncio.gather(f1, f2, f3), 5)

    # HEX-11 cancellation and draining
    async def test_cancelled_request_is_skipped_and_others_complete(self):
        gate = GateBot()
        eng = await self.make([gate], workers=1)
        fa, fb, fc = eng.add(q("gate a")), eng.add(q("gate b")), eng.add(q("gate c"))
        await asyncio.sleep(0.05)
        fb.cancel()                         # caller gave up while queued
        gate.gate.set()
        ra, rc = await asyncio.wait_for(asyncio.gather(fa, fc), 5)
        await settle(eng)
        self.assertEqual(gate.ran, ["gate a", "gate c"])
        self.assertEqual((ra[0].data["answer"], rc[0].data["answer"]), ("gate a", "gate c"))
        self.assertEqual(eng.cancelled, 1)
        self.assertEqual(eng.pending(), 0)

    # HEX-11 / HEX-12 deterministic shutdown
    async def test_stop_fails_inflight_and_queued_events_and_is_idempotent(self):
        gate = GateBot()
        eng = await self.make([gate], workers=1)
        futs = [eng.add(q(f"gate {i}")) for i in range(5)]
        await asyncio.sleep(0.05)           # gate 0 is in flight
        await asyncio.wait_for(eng.stop(), 5)
        for f in futs:
            self.assertTrue(f.done())
            self.assertIsInstance(f.exception(), EngineStopped)
        self.assertEqual((eng.workers_alive(), eng.pending(), eng.queue_depth()), (0, 0, 0))
        self.assertFalse(eng.running)
        await asyncio.wait_for(eng.stop(), 5)
        with self.assertRaises(EngineNotRunning):
            eng.add(q("gate late"))

    # HEX-13 sustained multi-worker workload (CPU only)
    async def test_sustained_mixed_workload(self):
        eng = await self.make([EchoBot(), SilentBot(), RaisingBot(), MixedAnswerBot()],
                              workers=8, queue_capacity=4096)
        kinds = ["echo", "silent", "boom", "mixed", "nobody"]
        expected = {k: 0 for k in kinds}
        got = {k: 0 for k in kinds}
        t0 = time.monotonic()
        for wave in range(10):
            batch = [random.choice(kinds) for _ in range(1000)]
            futs = [eng.add(q(f"{k} {wave}-{i}")) for i, k in enumerate(batch)]
            for k in batch:
                expected[k] += 1
            results = await asyncio.wait_for(asyncio.gather(*futs, return_exceptions=True), 60)
            for (i, k), r in zip(enumerate(batch), results):
                if k == "echo":
                    ok = not isinstance(r, BaseException) and r[0].data["answer"] == f"A:echo {wave}-{i}"
                elif k == "mixed":
                    ok = not isinstance(r, BaseException) and r[0].data["answer"] == "survivor"
                elif k == "silent":
                    ok = isinstance(r, NoAnswerError)
                elif k == "boom":
                    ok = isinstance(r, BotFailure)
                else:
                    ok = isinstance(r, NoBotError)
                got[k] += 1 if ok else 0
        elapsed = time.monotonic() - t0
        await settle(eng)
        self.assertEqual(got, expected)
        self.assertEqual(eng.completed + eng.failed, 10000)
        self.assertEqual((eng.pending(), eng.queue_depth(), eng.workers_alive()), (0, 0, 8))
        print(f"\n[HEX-13] 10000 requests / 8 workers in {elapsed:.2f}s "
              f"({10000 / elapsed:.0f} req/s); completed={eng.completed} failed={eng.failed}")


if __name__ == "__main__":
    unittest.main()
