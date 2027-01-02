"""Run the Windows dialogue diagnostic and independent audit on one real binary.
This is a diagnostic, not a build of the unavailable Digest runtime or full 224-gate exam.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from genesis_dialogue_trace import sha


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--exe', required=True, type=Path)
    p.add_argument('--dictionary', required=True, type=Path)
    p.add_argument('--expected-sha256', required=True)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--iterations', type=int, default=6)
    args = p.parse_args()
    if os.name != 'nt':
        p.error('Windows required; this runner does not substitute a hosted component')
    expected = args.expected_sha256.lower()
    if not re.fullmatch(r'[0-9a-f]{64}', expected) or args.iterations < 1:
        p.error('require full SHA-256 and positive iteration count')
    exe = args.exe.resolve(strict=True)
    dictionary = args.dictionary.resolve(strict=True)
    output = args.output.resolve()
    if sha(exe) != expected:
        p.error('candidate SHA-256 mismatch')
    dictionary_sha = sha(dictionary)
    output.mkdir(parents=True, exist_ok=False)
    tests = Path(__file__).resolve().parent
    trace = output / 'trace'
    identity = ['--exe', str(exe), '--dictionary', str(dictionary), '--expected-sha256', expected]
    stages = [
        ('capture_tests', [str(tests / 'test_genesis_dialogue_trace.py'), '-v'], 180),
        ('rescore_tests', [str(tests / 'test_genesis_dialogue_rescore.py'), '-v'], 180),
        ('native_trace', [str(tests / 'genesis_dialogue_trace.py'), *identity, '--output', str(trace), '--iterations', str(args.iterations)], 12 * args.iterations * 65 + 120),
        ('independent_audit', [str(tests / 'genesis_dialogue_rescore.py'), *identity, '--trace', str(trace)], 180),
    ]
    report = dict(scope='Windows isolated DLG01 diagnostic and independent raw-output audit only', exe_sha256=expected, dictionary_sha256=dictionary_sha, stages=[], passed=False)
    def persist():
        tmp = output / 'verification.tmp'
        tmp.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        tmp.replace(output / 'verification.json')
    persist()
    for name, command, timeout in stages:
        if sha(exe) != expected or sha(dictionary) != dictionary_sha:
            report['error'] = 'candidate or dictionary identity changed'
            persist()
            return 1
        log = output / (name + '.log')
        with log.open('xb') as f:
            try:
                result = subprocess.run([sys.executable, *command], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, timeout=timeout, check=False)
                rc = result.returncode
            except (OSError, subprocess.TimeoutExpired) as exc:
                f.write(str(exc).encode('utf-8', errors='replace'))
                rc = None
        report['stages'].append(dict(name=name, returncode=rc, log_sha256=sha(log)))
        persist()
        if rc != 0:
            return 1
    if sha(exe) != expected or sha(dictionary) != dictionary_sha:
        report['error'] = 'candidate or dictionary identity changed'
        persist()
        return 1
    report['passed'] = True
    persist()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
