"""Drive the codegen bot through the real engine (no HTTP). Exit 0 only on success.

    python test_codegen_direct.py [small|large]
"""
import asyncio
import os
import sys

# Add the current directory to sys.path so we can import core and bots
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.contracts import Event
from run_loop import Engine


async def test_codegen(size: str = "small") -> bool:
    print("Initializing Engine...")
    engine = Engine(workers=1)
    print(f"Loaded bots: {[b.name for b in engine.bots]}")
    await engine.start()
    try:
        question = f"Write me a C++ ASM parser (size: {size})"
        event = Event(kind="llm.question", payload={"question": question, "size": size})
        print(f"Sending event: {question}")
        findings = await asyncio.wait_for(engine.add(event), 30)
    finally:
        await engine.stop()

    ok = False
    for finding in findings:
        if finding.bot != "codegen-bot":
            continue
        print("\n--- Finding from codegen-bot ---")
        print(f"Rationale: {finding.rationale}")
        print(f"Code Snippet (first 100 chars):\n{finding.data['answer'][:100]}...")
        marker = "Large / Enterprise" if size == "large" else "Small"
        ok = marker in finding.data["answer"]
        print(f"\n{'SUCCESS' if ok else 'FAILURE'}: expected the {marker} version")
    if not findings:
        print("\nFAILURE: No finding produced by codegen-bot")
    return ok


if __name__ == "__main__":
    size = sys.argv[1] if len(sys.argv) > 1 else "small"
    sys.exit(0 if asyncio.run(test_codegen(size)) else 1)
