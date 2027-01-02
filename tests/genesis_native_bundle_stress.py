#!/usr/bin/env python3
"""One hosted executable, real production code: lexical state + token admission
and page boundaries + two actual synthesis entrypoints. Independent fixture
oracle; NOT a Digest/RAMF or natural conversation acceptance run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src/asm/genesis/v3"
SOURCES = ("gv3_native_bundle.c", "gv3_aixd_ir.c", "gv3_lang_synth.c", "gv3_py_synth.c")
HEADERS = ("gv3_native_bundle.h", "gv3_lang_sense_types.h", "gv3_lang_senses.h",
           "gv3_context_tokens.h", "gv3_aixd_ir.h", "gv3_lang_synth.h",
           "gv3_py_synth.h", "gv3_py_scalar.h", "gv3.h", "gv3_sem.h")
DRIVER = ROOT / "tests/genesis_native_bundle_driver.c"
TARGET = 100123
CAP = 2_000_000
SEED = 921027
LEX = re.compile(r"(?:[A-Za-z0-9_-]|(?<=[0-9])\.(?=[0-9]))+")
SENSES = [("thread", "material", "sewing", "needle"),
          ("thread", "execution", "scheduler", "concurrent"),
          ("graph", "chart", "plot", "sales"),
          ("graph", "nodes", "vertices", "edges"),
          ("token", "text", "vocabulary", "text"),
          ("token", "coin", "arcade", "voucher")]

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def check(condition, message):
    if not condition:
        raise RuntimeError(message)

def run(ubsan):
    rng = random.Random(SEED)
    with tempfile.TemporaryDirectory(prefix="genesis-bundle-") as d:
        exe = Path(d) / ("bundle.exe" if os.name == "nt" else "bundle")
        cc = os.environ.get("CC", "cc")
        flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
        if ubsan:
            flags += ["-fsanitize=undefined", "-fno-sanitize-recover=undefined"]
        subprocess.run([cc, *flags, "-I", str(SRC), *[str(SRC / f) for f in SOURCES],
                        str(DRIVER), "-o", str(exe)], check=True, timeout=120)
        identity = sha(exe)
        command, expected = [], []
        turns = tokens = 0
        index = None
        # Explicit topics, same-subject domain switches, and explanations
        # containing foreign-domain cue words. Oracle generated independently
        # from fixture selection (not from returned labels or native scorer).
        for n in range(TARGET):
            if n % 3 == 0:
                index = rng.randrange(len(SENSES))
                word, label, c1, c2 = SENSES[index]
                prompt = f"What does {word} mean with {rng.choice([c1,c2])}?"
            elif n % 3 == 1:
                index ^= 1
                word, label, c1, c2 = SENSES[index]
                prompt = f"What about in {rng.choice([c1,c2])}?"
            else:
                word, label, _, _ = SENSES[index]
                foreign = SENSES[(index+2)%len(SENSES)][2]
                prompt = rng.choice(["Explain that meaning more", f"How does it relate to {foreign}?"])
            turns += 1
            tokens += len(LEX.findall(prompt))
            command.append(f"T\t{CAP}\t{prompt}")
            expected.append(f"1\t{index}\t{turns}\t{tokens}\t{word}\t{label}")
        # Same process: resource refusal must not advance focus or counters.
        command += [f"T\t{tokens}\tWhat does graph mean with edges?",
                    f"T\t{CAP}\t" + "a"*32,
                    f"R\t{turns}\t{tokens}\t{CAP}\tthread\tunknown"]
        unchanged = f"{turns}\t{tokens}\t{word}\t{label}"
        expected += [f"-3\t-1\t{unchanged}", f"-2\t-1\t{unchanged}", f"0\t-1\t{unchanged}"]
        # Adjacent production synthesis/lexer operations in that executable.
        page_text = "alpha 12.25 beta_gamma delta"
        command += [f"P\t0\t2\t{page_text}", "S\tpython\tfn calc(x: i64, y: i64) -> i64 { return (x + 3) * y; }",
                    "N\tWrite a Python function calc(x, y) that returns x // y."]
        expected += [f"1\t{page_text.index(' beta')}\t2"]
        # No shell, no external model, no runtime substitution; compare every record.
        def invoke(rows):
            check(sha(exe) == identity, "executable changed before run")
            result = subprocess.run([str(exe)], input="\n".join(rows)+"\n", text=True,
                                    capture_output=True, check=True, timeout=240)
            check(not result.stderr, f"unexpected stderr: {result.stderr}")
            check(sha(exe) == identity, "executable changed after run")
            return result.stdout.splitlines()
        actual = invoke(command)
        check(len(actual) == len(command), "missing/excess/duplicate output")
        for i, (observed, wanted) in enumerate(zip(actual, expected), 1):
            check(observed == wanted, f"record {i}: {observed!r} != {wanted!r}")
        execution_checks = 0
        for row, oracle in zip(actual[-2:], (lambda x,y:(x+3)*y, lambda x,y:x//y)):
            rc, payload = row.split("\t")
            check(rc == "1", f"synthesis rejected: {row}")
            source = bytes.fromhex(payload).decode()
            env = {"__builtins__": {}}
            exec(compile(source, "<generated-fixture>", "exec"), env)
            for _ in range(200):
                x, y = rng.randrange(-100,101), rng.choice([i for i in range(-30,31) if i])
                check(env["calc"](x,y)==oracle(x,y), "emitted calculation mismatch")
                execution_checks += 1
        # Explicit caller-supplied checkpoint only (not disk/RAMF persistence).
        restart = invoke([f"R\t{turns}\t{tokens}\t{CAP}\t{word}\t{label}",
                          f"T\t{CAP}\tExplain that meaning more"])
        check(restart == [f"1\t-1\t{unchanged}",
              f"1\t{index}\t{turns+1}\t{tokens+4}\t{word}\t{label}"], "restore mismatch")
        return dict(status="PASS", scope="Hosted native component executable; supplied fixture dictionary; no Digest, RAMF, full DLG or Windows product evidence",
                    executable_sha256=identity, executable_bytes=exe.stat().st_size, ubsan=ubsan,
                    seed=SEED, uninterrupted_fixture_turns=TARGET, matched_turns=TARGET,
                    lexical_tokens=tokens, token_cap=CAP, transactional_rejection_checks=3,
                    lexical_page_checks=1, synthesis_execution_checks=execution_checks,
                    caller_checkpoint_restore_checks=2, engine_persistence_verified=False,
                    windows_native_verified=False,
                    sources_sha256={f:sha(SRC/f) for f in SOURCES+HEADERS},
                    driver_sha256=sha(DRIVER), oracle_sha256=sha(Path(__file__)))
if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--ubsan", action="store_true")
    p.add_argument("--receipt", type=Path)
    a=p.parse_args()
    report=run(a.ubsan)
    data=json.dumps(report,indent=2)+"\n"
    if a.receipt: a.receipt.write_text(data)
    print(data,end="")
