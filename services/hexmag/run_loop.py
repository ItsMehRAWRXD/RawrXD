"""HexMag swarm execution engine.

Producer/consumer design:

* Producers (the HTTP endpoints, IDE clients, tests) call ``Engine.add()``.
  Every submitted event gets its own ``asyncio.Future`` that resolves to the
  findings produced for *that* event only, or to an explicit error.
* Consumers are ``workers`` asyncio tasks started by ``Engine.start()``. Each
  worker takes one event from the queue, dispatches it to every bot that
  supports it, and resolves that event's future.
* ``Engine.stop()`` stops the workers deterministically and fails every
  still-queued event with ``EngineStopped`` so no caller waits forever.

The previous loop had no correlation between a request and its answer: every
caller polled the shared ``history`` list for *any* ``llm.answer``, so after
the first answer every later question got the same stale answer, and several
callers plus a background loop all popped from one list concurrently. A
question no bot could answer was silently swallowed and the caller waited out
its whole timeout. That is fixed here: no bot / no answer / bot failure are
explicit errors delivered to the waiting caller immediately.
"""
from __future__ import annotations

import asyncio
import hashlib
import itertools
from collections import deque
from typing import Deque, Dict, List, Optional, Sequence

from core.contracts import Bot, Event, Finding
from core.registry import load_bots

DEFAULT_WORKERS = 4
DEFAULT_QUEUE_CAPACITY = 1024
DEFAULT_BOT_TIMEOUT = 30.0
HISTORY_LIMIT = 1000


class EngineError(RuntimeError):
    """Base class for failures delivered to a waiting caller."""


class NoBotError(EngineError):
    """No loaded bot supports the event kind / content."""


class NoAnswerError(EngineError):
    """Bots ran without error but none produced an ``llm.answer`` finding."""


class BotFailure(EngineError):
    """Every bot that handled the event raised or timed out."""

    def __init__(self, message: str, errors: Sequence[str]):
        super().__init__(message)
        self.errors = list(errors)


class EngineStopped(EngineError):
    """The engine stopped before the event was processed."""


class EngineNotRunning(EngineError):
    """add() was called while no worker is running."""


class QueueFull(EngineError):
    """The bounded task queue is at capacity (back-pressure)."""


class Engine:
    """The main execution engine for the HexMag swarm."""

    def __init__(
        self,
        bots: Optional[List[Bot]] = None,
        *,
        workers: int = DEFAULT_WORKERS,
        queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
        bot_timeout: float = DEFAULT_BOT_TIMEOUT,
    ):
        if workers < 1:
            raise ValueError("workers must be >= 1")
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be >= 1")
        self.bots: List[Bot] = list(bots) if bots is not None else load_bots()
        if not self.bots:
            # A zero-bot swarm can only answer from canned text; refuse to run.
            raise RuntimeError(
                "HexMag engine has no bots loaded (services/hexmag/bots); refusing to start"
            )
        self.worker_count = workers
        self.queue_capacity = queue_capacity
        self.bot_timeout = bot_timeout
        self.q: Optional[asyncio.Queue] = None
        self.history: Deque[Finding] = deque(maxlen=HISTORY_LIMIT)
        self.event_count = 0      # events taken off the queue
        self.completed = 0        # futures resolved with findings
        self.failed = 0           # futures resolved with an error
        self.cancelled = 0        # events whose caller gave up before dispatch
        self._ids = itertools.count(1)
        self._pending: Dict[int, asyncio.Future] = {}
        self._workers: List[asyncio.Task] = []
        self._running = False
        print(f"Engine initialized with {len(self.bots)} bots.")

    # ------------------------------------------------------------------ state
    @property
    def running(self) -> bool:
        return self._running

    def workers_alive(self) -> int:
        return sum(1 for t in self._workers if not t.done())

    def queue_depth(self) -> int:
        return self.q.qsize() if self.q is not None else 0

    def pending(self) -> int:
        return len(self._pending)

    # -------------------------------------------------------------- lifecycle
    async def start(self) -> None:
        """Start the worker tasks. Returns once every worker is scheduled."""
        if self._running:
            raise RuntimeError("engine already running")
        self.q = asyncio.Queue(maxsize=self.queue_capacity)
        self._running = True
        ready = [asyncio.Event() for _ in range(self.worker_count)]
        self._workers = [
            asyncio.create_task(self._worker(i, ready[i]), name=f"hexmag-worker-{i}")
            for i in range(self.worker_count)
        ]
        # Each worker sets its flag as the first statement of its coroutine, so
        # this completes as soon as every worker task has actually started.
        await asyncio.gather(*(e.wait() for e in ready))
        dead = [t for t in self._workers if t.done()]
        if dead:
            self._running = False
            raise RuntimeError(f"{len(dead)} HexMag worker(s) died during start")

    async def stop(self) -> None:
        """Stop workers and fail every queued event. Deterministic and idempotent."""
        if not self._workers and not self._running:
            return
        self._running = False
        for t in self._workers:
            t.cancel()
        # Workers handle CancelledError by failing their in-flight event; wait
        # for all of them so nothing runs after stop() returns.
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers = []
        # Drain: every still-queued event's caller is told the engine stopped.
        if self.q is not None:
            while True:
                try:
                    event_id, _event = self.q.get_nowait()
                except asyncio.QueueEmpty:
                    break
                self._fail(event_id, EngineStopped("engine stopped before the event was processed"))
                self.q.task_done()
        for event_id in list(self._pending):
            self._fail(event_id, EngineStopped("engine stopped"))

    # --------------------------------------------------------------- producer
    def add(self, event: Event) -> "asyncio.Future[List[Finding]]":
        """Queue an event; the returned future resolves to that event's findings."""
        if not self._running or self.q is None:
            raise EngineNotRunning("HexMag engine is not running")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        event_id = next(self._ids)
        try:
            self.q.put_nowait((event_id, event))
        except asyncio.QueueFull:
            raise QueueFull(f"HexMag queue full ({self.queue_capacity} events)") from None
        self._pending[event_id] = fut
        return fut

    # --------------------------------------------------------------- consumer
    async def _worker(self, index: int, ready: asyncio.Event) -> None:
        assert self.q is not None
        ready.set()
        while True:
            event_id, event = await self.q.get()
            try:
                await self._process(event_id, event)
            except asyncio.CancelledError:
                self._fail(event_id, EngineStopped("engine stopped while the event was running"))
                self.q.task_done()
                raise
            except Exception as exc:  # engine bug: never leave a caller hanging
                self._fail(event_id, EngineError(f"engine error: {exc!r}"))
            self.q.task_done()

    async def _process(self, event_id: int, event: Event) -> None:
        fut = self._pending.get(event_id)
        if fut is None or fut.done():
            # The caller timed out / disconnected before dispatch.
            self._pending.pop(event_id, None)
            self.cancelled += 1
            return
        self.event_count += 1

        handlers = [b for b in self.bots if b.supports(event)]
        if not handlers:
            self._fail(event_id, NoBotError(f"no loaded bot supports event kind '{event.kind}' for this input"))
            return

        results = await asyncio.gather(
            *(asyncio.wait_for(b.run(event), self.bot_timeout) for b in handlers),
            return_exceptions=True,
        )
        findings: List[Finding] = []
        errors: List[str] = []
        for bot, res in zip(handlers, results):
            if isinstance(res, asyncio.TimeoutError):
                errors.append(f"{bot.name}: timed out after {self.bot_timeout}s")
            elif isinstance(res, BaseException):
                # Includes a bot that cancelled itself; an engine stop cancels
                # the gather itself and never reaches this loop.
                errors.append(f"{bot.name}: {type(res).__name__}: {res}")
            elif isinstance(res, list):
                findings.extend(res)
            else:
                errors.append(f"{bot.name}: returned {type(res).__name__}, expected list[Finding]")
        for msg in errors:
            print(f"Bot error: {msg}")

        # Provenance: stamp every finding with the event it was produced for, so
        # callers (and the sustained certification) can prove an answer was not
        # delivered to the wrong request.
        question = str(event.payload.get("question", ""))
        qsha = hashlib.sha256(question.encode("utf-8")).hexdigest()
        for f in findings:
            f.data["engine_event_id"] = event_id
            f.data["engine_question_sha256"] = qsha

        if not findings and errors:
            self._fail(event_id, BotFailure("all handling bots failed", errors))
            return
        self.history.extend(findings)
        if event.kind == "llm.question" and not any("llm.answer" in f.labels for f in findings):
            self._fail(event_id, NoAnswerError("bots ran but produced no llm.answer for this question"))
            return
        fut = self._pending.pop(event_id, None)
        if fut is not None and not fut.done():
            fut.set_result(findings)
            self.completed += 1

    def _fail(self, event_id: int, exc: BaseException) -> None:
        fut = self._pending.pop(event_id, None)
        if fut is not None and not fut.done():
            fut.set_exception(exc)
            self.failed += 1
