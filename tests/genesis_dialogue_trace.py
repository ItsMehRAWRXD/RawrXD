"""Run real Genesis_Digest DLG01 probes, preserve child diagnostics, and rescore.

This is a diagnostic runner, not a replacement for the canonical DLG suite.
No native executable is bundled or mocked by this runner. A new journal per
iteration keeps each repetition isolated; all 12 turns share that journal.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

CASES = (
    ("thread", "in sewing fabric", "in operating system execution",
     "thread.material", "thread.execution"),
    ("weight", "on a gym scale", "in machine learning",
     "weight.physical", "weight.learned"),
    ("token", "for auth login", "in LLM text", "token.auth", "token.text"),
    ("graph", "as a bar chart", "with nodes and edges", "graph.chart", "graph.nodes"),
)

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(data)
    return h.hexdigest()

# Preserve the caller's control of the test. On Windows, the test child
# must not share the interactive console's Ctrl+C signaling state.
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
TRACE_SCHEMA_VERSION = 4
STATUS_CONTROL_C_EXIT = 0xC000013A

def child_launch_flags(platform):
    return (CREATE_NO_WINDOW | DETACHED_PROCESS) if platform == "nt" else 0

def child_exit_kind(platform, rc):
    if rc is None: return None
    if rc == 0: return "ok"
    if platform == "nt" and rc & 0xffffffff == STATUS_CONTROL_C_EXIT:
        return "console_control_c"
    if platform == "posix" and rc == -2:
        return "signal_interrupt"
    return "nonzero_exit"

def capture(command, timeout):
    started = time.monotonic()
    out = err = b""
    rc = None
    problem = None
    flags = child_launch_flags(os.name)
    # No shell; stdout/stderr remain redirected to the trace. A parent
    # KeyboardInterrupt is not retried or interpreted as a valid reply.
    try:
        p = subprocess.run(command, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, check=False, creationflags=flags)
        rc, out, err = p.returncode, p.stdout, p.stderr
        if rc:
            problem = "child_exit"
    except subprocess.TimeoutExpired as exc:
        out, err = exc.stdout or b"", exc.stderr or b""
        problem = "timeout"
    except OSError as exc:
        problem = "launch_error"
        err = str(exc).encode("utf-8", errors="replace")
    row = dict(returncode=rc, error=problem, launch_platform=os.name,
               creationflags=flags, exit_kind=child_exit_kind(os.name, rc),
               elapsed_s=round(time.monotonic()-started, 6),
               stdout=out.decode("utf-8", errors="replace"),
               stderr=err.decode("utf-8", errors="replace"),
               stdout_sha256=hashlib.sha256(out).hexdigest(), stderr_sha256=hashlib.sha256(err).hexdigest(),
               stdout_b64=base64.b64encode(out).decode("ascii"),
               stderr_b64=base64.b64encode(err).decode("ascii"))
    if problem:
        return row
    try:
        document = json.loads(out.decode("utf-8-sig"))
        turns = document.get("turns") if isinstance(document, dict) else None
        if not isinstance(turns, list) or len(turns) != 1:
            raise ValueError("expected exactly one turn from one-line talk-file")
        turn = turns[0]
        if not isinstance(turn, dict) or any(not isinstance(turn.get(k), str) for k in
                                             ("user", "intent", "senses", "genesis")):
            raise ValueError("missing/invalid turn fields")
        if not turn["genesis"].strip():
            raise ValueError("empty assistant reply")
        row["turn"] = turn
    except (UnicodeError, ValueError, TypeError) as exc:
        row["error"] = "invalid_output"
        row["parse_detail"] = str(exc)
    return row

def score(rows, case):
    term, _, d2, s1, s2 = case
    # Match original DLG01 scorer, except failures never count as replies.
    if len(rows) != 3:
        raise ValueError("expected three process receipts")
    turns = [r.get("turn", {}) if not r.get("error") else {} for r in rows]
    top = [t.get("senses", "").split(",")[0].strip() for t in turns]
    legacy = [top[0].startswith(term+"."),
              top[1].startswith(term+".") and d2.split()[0].lower() in turns[1].get("genesis","").lower(),
              term in turns[2].get("genesis","").lower() and turns[2].get("intent") != "greeting"]
    strict = [top[0] == s1, top[1] == s2 and turns[1].get("intent") == "contextual_domain_switch",
              top[2] == s2 and turns[2].get("intent") == "explanatory_followup"]
    return dict(legacy=[bool(x) for x in legacy], strict=[bool(x) for x in strict])

def run(exe, dictionary, output, iterations, timeout, expected_sha):
    actual = sha(exe)
    if actual.lower() != expected_sha.lower():
        raise ValueError("native executable hash does not equal requested candidate")
    dict_sha = sha(dictionary)
    output.mkdir(parents=True, exist_ok=False)
    manifest = dict(schema_version=TRACE_SCHEMA_VERSION, launch_platform=os.name, child_creationflags=child_launch_flags(os.name), exe_sha256=actual, dictionary_sha256=dict_sha,
                    iterations=iterations, expected_turns=12*iterations,
                    scope="Native DLG01 isolated diagnostic; not the full canonical suite")
    (output/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n",encoding="utf-8")
    groups = []
    all_rows = []
    with (output/"processes.jsonl").open("x", encoding="utf-8") as log:
        for i in range(iterations):
            journal = output/f"journal-{i:03d}"
            journal.mkdir()
            for case in CASES:
                term, d1, d2, _, _ = case
                rows = []
                for j, user in enumerate((f"What does {term} mean {d1}?", f"What about {d2}?", "Explain that meaning more")):
                    prompt = output/f"prompt-{i:03d}-{term}-{j}.txt"
                    prompt.write_text(user+"\n", encoding="utf-8")
                    pre = (sha(exe),sha(dictionary))
                    if pre != (actual,dict_sha):
                        raise RuntimeError("candidate or dictionary changed before process; diagnostic stopped")
                    result = capture([str(exe), "talk-file", str(dictionary), str(journal), str(prompt)], timeout)
                    post = (sha(exe),sha(dictionary))
                    result.update(exe_sha256_before=pre[0],dictionary_sha256_before=pre[1],
                                  exe_sha256_after=post[0],dictionary_sha256_after=post[1])
                    if post != pre:
                        result["error"]="identity_changed"
                    if not result["error"] and result["turn"]["user"] != user:
                        result["error"] = "turn_mismatch"
                    row = dict(iteration=i, case=term, turn_index=j, input=user,
                               journal=journal.name, **result)
                    rows.append(row)
                    all_rows.append(row)
                    log.write(json.dumps(row, ensure_ascii=False)+"\n")
                    log.flush()
                groups.append(dict(iteration=i, case=term, **score(rows, case)))
    errors = [r for r in all_rows if r["error"]]
    legacy = sum(sum(g["legacy"]) for g in groups)
    strict = sum(sum(g["strict"]) for g in groups)
    unchanged = (sha(exe) == actual and sha(dictionary) == dict_sha and
                 not any(r["error"]=="identity_changed" for r in all_rows))
    report = dict(schema_version=TRACE_SCHEMA_VERSION, launch_platform=os.name, child_creationflags=child_launch_flags(os.name), console_interrupts=sum(r["exit_kind"]=="console_control_c" for r in all_rows), processes_sha256=sha(output/"processes.jsonl"), exe_sha256=actual, dictionary_sha256=dict_sha, unchanged_inputs=unchanged,
                  iterations=iterations, turns=len(all_rows), legacy_correct=legacy, strict_correct=strict,
                  denominator=12*iterations, process_errors=len(errors),
                  error_counts={k:sum(r["error"]==k for r in errors) for k in sorted({r["error"] for r in errors})},
                  per_case=groups, pass_diagnostic=unchanged and not errors and legacy==strict==12*iterations,
                  scope="DLG01 diagnostic only; not canonical full-suite certification")
    (output/"summary.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--dictionary", type=Path, required=True)
    p.add_argument("--expected-sha256", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--iterations", type=int, default=6)
    p.add_argument("--timeout", type=float, default=60)
    a=p.parse_args()
    if a.iterations<1 or not 0<a.timeout<=600 or len(a.expected_sha256)!=64:
        p.error("use positive iterations, timeout <=600, and a full candidate SHA256")
    result=run(a.exe.resolve(strict=True),a.dictionary.resolve(strict=True),a.output.resolve(),
               a.iterations,a.timeout,a.expected_sha256)
    print(json.dumps(result, indent=2))
    return 0 if result["pass_diagnostic"] else 1

if __name__=="__main__":
    raise SystemExit(main())
