#!/usr/bin/env python3
"""Fail-closed source crosswalk for RawrXD Wave 15 (20x15, 300 existing IDs)."""
from __future__ import annotations
import argparse
from pathlib import Path
import re
import sys

BATCH = re.compile(r"^## Batch (\d{2,3}) — (Primary|Kicker) \(15 acceptance checks\)$", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*(W\d{2,3}\.\d{2} · master \d{2}\.\d{2})\*\* (.+?) — \*evidence\*: (.+)$", re.M)
MASTER = re.compile(r"^- \[([ xX])\] \*\*(\d{2}\.\d{2})\*\* (.+)$", re.M)
LANE = re.compile(r"^### (.+)$", re.M)
LANES = (
    "REAP / REAPSELF",
    "Deep2 / inference backend",
    "Beaconism / residency",
    "Original architecture / launcher",
    "Expanded IDE / tools",
    "Production release / services",
)

def validate(master: str, wave: str) -> list[str]:
    errors: list[str] = []
    master_entries = MASTER.findall(master)
    known = {identity: description for checked, identity, description in master_entries if checked == " "}
    if len(master_entries) != 465 or len(known) != 465:
        errors.append("canonical master must contain 465 distinct unchecked IDs")
    batches = list(BATCH.finditer(wave))
    if len(batches) != 20:
        errors.append(f"expected 20 ordered batches, got {len(batches)}")
    seen_master: set[str] = set()
    seen_wave: set[str] = set()
    total = 0
    for index, match in enumerate(batches):
        number = int(match.group(1))
        expected_number = 81 + index
        expected_type = "Primary" if index < 10 else "Kicker"
        if number != expected_number or match.group(2) != expected_type:
            errors.append(f"batch ordering/type mismatch: {number}, {match.group(2)}")
        end = batches[index + 1].start() if index + 1 < len(batches) else len(wave)
        content = wave[match.end():end]
        group_matches = list(LANE.finditer(content))
        expected_lanes = [name for position, name in enumerate(LANES) if position != index % 6]
        actual_lanes = [item.group(1) for item in group_matches]
        if actual_lanes != expected_lanes:
            errors.append(f"batch {number}: expected exactly five ordered lanes")
        all_items = ITEM.findall(content)
        if len(all_items) != 15 or len(re.findall(r"^- \[[^]]*\]", content, re.M)) != 15:
            errors.append(f"batch {number}: must have exactly fifteen checked/unchecked target lines")
        for gidx, lane in enumerate(group_matches):
            stop = group_matches[gidx + 1].start() if gidx + 1 < len(group_matches) else len(content)
            if len(ITEM.findall(content[lane.end():stop])) != 3:
                errors.append(f"batch {number}: lane {lane.group(1)} must have three targets")
        for checked, identity, desc, evidence in all_items:
            total += 1
            match_id = re.fullmatch(r"W(\d{2,3})\.(\d{2}) · master (\d{2}\.\d{2})", identity)
            if not match_id:
                errors.append(f"malformed checkpoint {identity}")
                continue
            local_batch, ordinal, master_id = int(match_id.group(1)), int(match_id.group(2)), match_id.group(3)
            if local_batch != number or int(ordinal) != (total - 1) % 15 + 1:
                errors.append(f"mismatched checkpoint ordinal {identity}")
            if checked != " ":
                errors.append(f"prematurely certified checkpoint {identity}")
            if identity in seen_wave:
                errors.append(f"duplicate checkpoint {identity}")
            seen_wave.add(identity)
            if master_id in seen_master:
                errors.append(f"duplicate canonical master crosswalk {master_id}")
            seen_master.add(master_id)
            if known.get(master_id) != desc:
                errors.append(f"checkpoint {identity} does not preserve canonical master description")
            if not evidence.strip():
                errors.append(f"checkpoint {identity} missing evidence expectation")
    if total != 300 or len(seen_wave) != 300 or len(seen_master) != 300:
        errors.append(f"wave must contain 300 unique IDs: observed {total}, {len(seen_master)} master mappings")
    if len(known) == 465 and len(seen_master) != 300:
        errors.append("remaining 165 canonical requirements were not accounted for")
    return errors

def main() -> int:
    parser = argparse.ArgumentParser()
    root = Path(__file__).resolve().parents[2]
    parser.add_argument("--master", type=Path, default=root / "docs/closure/31_batch_465_target_ledger_20261207.md")
    parser.add_argument("--wave", type=Path, default=root / "docs/closure/wave15_batches_81_100_300_evidence_rotation_20261207.md")
    args = parser.parse_args()
    errors = validate(args.master.read_text(encoding="utf-8"), args.wave.read_text(encoding="utf-8"))
    for error in errors:
        print("FAIL:", error, file=sys.stderr)
    if errors:
        print(f"WAVE15_VALIDATION=FAIL errors={len(errors)}")
        return 1
    print("WAVE15_VALIDATION=PASS TARGETS=300 CANONICAL_TARGETS=465 CERTIFIED=0")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
