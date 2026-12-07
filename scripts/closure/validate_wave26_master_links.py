#!/usr/bin/env python3
"""B241–B260 master-backed inventory checker; no runtime certification."""
import argparse
import pathlib
import re
import sys

MASTER = re.compile(r"^- \\[ \\] \\*\\*(\\d{2}\\.\\d{2})\\*\\* (.+)$", re.M)
HEADER = re.compile(r"^## (Primary|Kicker) B(\\d{3})$", re.M)
ITEM = re.compile(r"^- \\[([ xX])\\] \\*\\*B(\\d{3})\\.(\\d{2})\\*\\* (\\d{2}\\.\\d{2}) (.+?) \\| proof: (.+)$", re.M)

def validate(master, wave):
    original = MASTER.findall(master)
    if len(original) != 465 or len(set(k for k, _ in original)) != 465:
        raise ValueError("invalid canonical master")
    truth = dict(original)
    expected_headers = [("Primary" if n < 251 else "Kicker", str(n)) for n in range(241,261)]
    if HEADER.findall(wave) != expected_headers:
        raise ValueError("invalid headings")
    entries = ITEM.findall(wave)
    if len(entries) != 300:
        raise ValueError("expected 300 entries")
    if sum(line.startswith("- [") for line in wave.splitlines()) != 300:
        raise ValueError("malformed checkboxes")
    seen = set()
    for i, (checked, b, idx, key, desc, proof) in enumerate(entries):
        batch = 241 + i // 15
        slot = i % 15 + 1
        group = ((i // 15) * 5 + (i % 15) // 3) % 31 + 1
        if checked != " " or int(b) != batch or int(idx) != slot:
            raise ValueError("false completion or incorrect numbering")
        if key in seen or truth.get(key) != desc or int(key[:2]) != group:
            raise ValueError("duplicate, altered, unknown or wrong-ledger target")
        if not proof.strip():
            raise ValueError("missing evidence contract")
        seen.add(key)
    if not all(all(f"{g:02d}.{x:02d}" in seen for x in range(1,4)) for g in range(1,7)):
        raise ValueError("six-ledger starter 3/15 missing")
    print("WAVE26_INVENTORY_PASS=300; CERTIFIED=0")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--master", type=pathlib.Path, required=True)
    p.add_argument("--wave", type=pathlib.Path, required=True)
    a=p.parse_args()
    try:
        validate(a.master.read_text(encoding="utf-8"), a.wave.read_text(encoding="utf-8"))
    except (ValueError, OSError) as e:
        print("WAVE26_INVENTORY_FAIL:",e,file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
