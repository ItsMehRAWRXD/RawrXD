#!/usr/bin/env python3
"""
Run the swarm as a single AI-model reachable from any IDE.

$ python hexmag_engine.py [--port 8000]      (worker count: HEXMAG_WORKERS, default 4)
-> http://localhost:8000/ask (see OpenAPI schema at /docs)

Lifecycle: the engine's worker tasks are started and stopped by the ASGI
lifespan, so they live exactly as long as the HTTP server. The previous
version ran an unconditional ``while True`` background loop next to
``server.serve()`` in one ``asyncio.gather``; when the server shut down
(Ctrl+C / SIGINT) the loop never ended and the process hung forever after
"Finished server process".
"""
import argparse
import asyncio
import json
import os
import sqlite3
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, Set

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

# Real engine only. A missing core module is a broken install, not something
# to paper over with stand-in classes.
from core.contracts import Event, Finding
from run_loop import (
    DEFAULT_WORKERS,
    BotFailure,
    Engine,
    EngineError,
    EngineNotRunning,
    EngineStopped,
    NoAnswerError,
    NoBotError,
    QueueFull,
)

DB_FILE = "hexmag.sqlite"


def _sse(payload: Dict[str, Any]) -> str:
    """Encode a payload as a Server-Sent Events data frame."""
    return f"data: {json.dumps(payload)}\n\n"


class AskRequest(BaseModel):
    question: str
    code: Optional[str] = None
    timeout: float = 25.0


class AskResponse(BaseModel):
    answer: str
    sources: List[str]
    meta: Dict[str, Any]


class AgentRequest(BaseModel):
    goal: str
    max_time: float = 30.0


def _error_status(exc: EngineError) -> int:
    if isinstance(exc, (NoBotError, NoAnswerError)):
        return 422          # the swarm cannot answer this input
    if isinstance(exc, BotFailure):
        return 502          # the bots that should answer failed
    if isinstance(exc, (QueueFull, EngineNotRunning, EngineStopped)):
        return 503          # back-pressure / not serving
    return 500


def _error_detail(exc: EngineError) -> Dict[str, Any]:
    detail: Dict[str, Any] = {"error": type(exc).__name__, "message": str(exc)}
    if isinstance(exc, BotFailure):
        detail["bot_errors"] = exc.errors
    return detail


class SwarmModel:
    """Owns the HexMag engine and exposes an awaitable ask() helper."""

    def __init__(self, engine: Optional[Engine] = None) -> None:
        self.engine = engine if engine is not None else Engine(
            workers=int(os.environ.get("HEXMAG_WORKERS", DEFAULT_WORKERS))
        )
        self.db_init()

    def db_init(self) -> None:
        with sqlite3.connect(DB_FILE) as c:
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY,
                    ts REAL,
                    bot TEXT,
                    score REAL,
                    labels TEXT,
                    rationale TEXT,
                    data TEXT
                )
                """
            )

    async def solve(self, question: str, timeout: float) -> List[Finding]:
        """Submit one question and wait (bounded) for ITS findings only."""
        fut = self.engine.add(Event(kind="llm.question", payload={"question": question}, source="API/IDE"))
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            # wait_for cancelled the future; the engine skips it if not yet
            # dispatched, so the queue does not keep work for a gone caller.
            raise HTTPException(status_code=504, detail="Swarm did not produce an answer in time") from None

    async def ask(self, question: str, code: Optional[str], timeout: float) -> AskResponse:
        prompt = question
        if code:
            prompt = f"{question}\n\nCode context:\n```\n{code}\n```"
        t0 = time.time()
        findings = await self.solve(prompt, timeout)

        sources: Set[str] = set()
        answer: Optional[Finding] = None
        for item in findings:
            if "web.content" in item.labels and item.data.get("url"):
                sources.add(item.data["url"])
            if "search.results" in item.labels:
                sources.update(item.data.get("links", []))
            if "llm.answer" in item.labels and (answer is None or item.score > answer.score):
                answer = item
        assert answer is not None  # the engine fails the future otherwise
        return AskResponse(
            answer=answer.data["answer"],
            sources=sorted(sources)[:10],
            meta={
                "bot": answer.bot,
                "event_id": answer.data.get("engine_event_id"),
                "question_sha256": answer.data.get("engine_question_sha256"),
                "events_processed": self.engine.event_count,
                "findings": len(findings),
                "elapsed": round(time.time() - t0, 2),
            },
        )


swarm = SwarmModel()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await swarm.engine.start()
    print(f"HexMag workers started: {swarm.engine.workers_alive()}/{swarm.engine.worker_count}")
    try:
        yield
    finally:
        await swarm.engine.stop()
        print("HexMag workers stopped")


app = FastAPI(title="HexMag-Swarm-as-Model", version="1.1.0", lifespan=lifespan)


@app.exception_handler(EngineError)
async def engine_error_handler(_request, exc: EngineError):
    return JSONResponse(status_code=_error_status(exc), content={"detail": _error_detail(exc)})


@app.post("/ask", response_model=AskResponse)
async def ask_endpoint(req: AskRequest) -> AskResponse:
    return await swarm.ask(req.question, req.code, req.timeout)


@app.post("/agent")
async def agent_endpoint(req: AgentRequest) -> StreamingResponse:
    """Stream the swarm working toward a goal as Server-Sent Events.

    Emits agent.started, then exactly one terminal event:
    goal.satisfied (a bot answered THIS goal), agent.failed (no bot / no
    answer / bot failure, with the reason) or agent.timeout.
    """
    # Submit before streaming so back-pressure / not-running is an HTTP error.
    fut = swarm.engine.add(Event(kind="llm.question", payload={"question": req.goal}, source="API/agent"))

    async def event_stream():
        try:
            yield _sse({"kind": "agent.started", "goal": req.goal})
            try:
                findings = await asyncio.wait_for(asyncio.shield(fut), req.max_time)
            except asyncio.TimeoutError:
                yield _sse({"kind": "agent.timeout", "max_time": req.max_time})
                return
            except EngineError as exc:
                yield _sse({"kind": "agent.failed", **_error_detail(exc)})
                return
            best = max((f for f in findings if "llm.answer" in f.labels), key=lambda f: f.score)
            yield _sse({"kind": "goal.satisfied", "bot": best.bot, "answer": best.data.get("answer", "")})
        finally:
            # Client disconnect / timeout: drop the work if not yet dispatched.
            if not fut.done():
                fut.cancel()

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.get("/health")
def health() -> JSONResponse:
    # Ready only when the engine runs with every worker alive and bots
    # loaded; otherwise 503 so readiness probes never pass on a dead swarm.
    eng = swarm.engine
    alive = eng.workers_alive()
    ready = eng.running and alive == eng.worker_count and len(eng.bots) > 0
    body = {
        "status": "ok" if ready else "unavailable",
        "queue": eng.queue_depth(),
        "pending": eng.pending(),
        "bots": len(eng.bots),
        "workers": alive,
        "workers_expected": eng.worker_count,
        "completed": eng.completed,
        "failed": eng.failed,
    }
    return JSONResponse(status_code=200 if ready else 503, content=body)


async def run(port: int = 8000, host: str = "0.0.0.0") -> None:
    config = uvicorn.Config(app, host=host, port=port)
    server = uvicorn.Server(config)
    await server.serve()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000, help="Port to run the server on")
    parser.add_argument("--host", default="0.0.0.0", help="Interface to bind")
    args = parser.parse_args()

    asyncio.run(run(port=args.port, host=args.host))
