#!/usr/bin/env python3
"""Validate RawrXD closure target inventory and source-bound acceptance receipts.

Dependency-free. Source commits alone never mark a target certified.
"""
import argparse
import json
import re
import sys
import subprocess
from pathlib import Path

TARGET_RE = re.compile(r'^- \[([ xX])\] \*\*(\d{2}\.\d{2})\*\*\s+(.+)$', re.M)
BATCH_RE = re.compile(r'^## Batch (\d{2}) / 31\b', re.M)
SHA_RE = re.compile(r'^[0-9a-f]{40}REQUIRED = ('commit_sha', 'test', 'test_result', 'receipt_sha', 'receipt_uri')
# Minimum independent evidence gates are imposed by the validator, never
# chosen by the producer of a certification record. These are floors, not
# substitutes for the detailed per-target acceptance contract in the ledger.
POLICY = {
    1: ('ci', 'package_only', 'codec_parity'),
    2: ('ci', 'native_parity', 'amd_hardware'),
    3: ('ci', 'concurrency', 'memory_bounds', 'amd_hardware'),
    4: ('ci', 'native_architecture'),
    5: ('ci', 'native_gui', 'agent_e2e'),
    6: ('ci', 'release_artifact', 'native_gui', 'amd_hardware'),
    7: ('ci', 'quant_parity', 'amd_hardware'),
    8: ('ci', 'ssm_parity', 'amd_hardware'),
    9: ('ci', 'moe_parity', 'amd_hardware'),
    10: ('ci', 'entropy_parity', 'amd_hardware'),
    11: ('ci', 'dual_gpu', 'memory_bounds'),
    12: ('ci', 'cpu_reference'),
    13: ('ci', 'kv_parity'),
    14: ('ci', 'tokenizer_parity'),
    15: ('ci', 'architecture_matrix'),
    16: ('ci', 'api_e2e'),
    17: ('ci', 'provider_e2e'),
    18: ('ci', 'agent_e2e'),
    19: ('ci', 'dap_e2e'),
    20: ('ci', 'terminal_e2e'),
    21: ('ci', 'browser_e2e'),
    22: ('ci', 'vision_e2e'),
    23: ('ci', 'sunshine_e2e'),
    24: ('ci', 'model_rom'),
    25: ('ci', 'emulator_e2e'),
    26: ('ci', 'model_loader'),
    27: ('ci', 'patch_rollback'),
    28: ('ci', 'tts_e2e'),
    29: ('ci', 'security'),
    30: ('ci', 'native_build'),
    31: ('ci', 'native_gui', 'amd_hardware', 'release_artifact'),
}


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON evidence key: ' + key)
        result[key] = value
    return result



def inventory(text):
    batches = [int(m.group(1)) for m in BATCH_RE.finditer(text)]
    if batches != list(range(1, 32)):
        raise ValueError('Expected precisely 31 ordered batches (01..31)')
    targets = {}
    for match in TARGET_RE.finditer(text):
        checked, target_id, description = match.groups()
        if target_id in targets:
            raise ValueError('Duplicate target: ' + target_id)
        if not description.strip():
            raise ValueError('Empty target: ' + target_id)
        targets[target_id] = {'checked': checked.lower() == 'x', 'description': description}
    expected = {f'{batch:02d}.{item:02d}' for batch in range(1, 32) for item in range(1, 16)}
    if set(targets) != expected:
        missing = sorted(expected - set(targets))
        unexpected = sorted(set(targets) - expected)
        raise ValueError(f'Expected 465 unique targets; missing={missing[:8]}, extra={unexpected[:8]}')
    return targets


def check_evidence(targets, evidence, source_sha):
    if not SHA_RE.fullmatch(source_sha):
        raise ValueError('A full lower-case 40-character source SHA is required')
    if not isinstance(evidence, dict) or not isinstance(evidence.get('targets'), dict):
        raise ValueError('Evidence must have a targets object')
    if evidence.get('source_sha') != source_sha:
        raise ValueError('Evidence source SHA does not match the expected checkout SHA')
    claimed = evidence['targets']
    if set(claimed) - set(targets):
        raise ValueError('Evidence references unknown targets: ' + ', '.join(sorted(set(claimed) - set(targets))))
    certified = []
    for name, record in claimed.items():
        if not isinstance(record, dict):
            raise ValueError(name + ': evidence record must be an object')
        status = record.get('status', 'BLOCKED')
        if status not in ('BLOCKED', 'SOURCE_COMMITTED', 'TESTED', 'HARDWARE_VERIFIED', 'CERTIFIED'):
            raise ValueError(name + ': unknown status ' + str(status))
        if status != 'CERTIFIED':
            if targets[name]['checked']:
                raise ValueError(name + ': checked but not certified')
            continue
        for key in REQUIRED:
            if not isinstance(record.get(key), str) or not record[key].strip():
                raise ValueError(name + ': missing required ' + key)
        if not SHA_RE.fullmatch(record['commit_sha']) or record['receipt_sha'] != source_sha:
            raise ValueError(name + ': invalid commit or source-bound receipt SHA')
        if record['test_result'] != 'PASS':
            raise ValueError(name + ': test result is not PASS')
        gates = record.get('gates')
        if not isinstance(gates, dict) or not gates:
            raise ValueError(name + ': no individually evidenced acceptance gates')
        required_gates = record.get('required_gates')
        if not isinstance(required_gates, list) or not required_gates:
            raise ValueError(name + ': missing required gates')
        if any(not isinstance(x, str) or not x.strip() for x in required_gates):
            raise ValueError(name + ': invalid gate identifier')
        if len(set(required_gates)) != len(required_gates):
            raise ValueError(name + ': duplicate required gates')
        mandated = POLICY[int(name[:2])]
        if not set(mandated).issubset(set(required_gates)):
            raise ValueError(name + ': missing policy-mandated gates: ' +
                             ', '.join(sorted(set(mandated) - set(required_gates))))
        for gate in required_gates:
            proof = gates.get(gate)
            if not isinstance(proof, dict) or proof.get('result') != 'PASS' or proof.get('source_sha') != source_sha:
                raise ValueError(name + ': missing/mismatched gate ' + gate)
            if not isinstance(proof.get('receipt_uri'), str) or not proof['receipt_uri'].strip():
                raise ValueError(name + ': gate has no receipt URI: ' + gate)
            if gate in ARTIFACT_GATES | HARDWARE_GATES:
                digest = proof.get('binary_sha256')
                if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                    raise ValueError(name + ': missing binary SHA-256 for gate ' + gate)
            if gate in HARDWARE_GATES:
                ids = proof.get('device_ids')
                if (not isinstance(ids, list) or not ids or
                    any(not isinstance(v, str) or not v.strip() for v in ids) or
                    len(set(ids)) != len(ids)):
                    raise ValueError(name + ': missing/invalid hardware identity for gate ' + gate)
                hardware_receipt = proof.get('hardware_receipt_sha256')
                if (not isinstance(hardware_receipt, str) or
                    not SHA256_RE.fullmatch(hardware_receipt)):
                    raise ValueError(name + ': missing hardware receipt digest for gate ' + gate)
            if gate in ARTIFACT_GATES | HARDWARE_GATES:
                digest = proof.get('binary_sha256')
                if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                    raise ValueError(name + ': missing binary SHA-256 for gate ' + gate)
            if gate in HARDWARE_GATES:
                ids = proof.get('device_ids')
                if (not isinstance(ids, list) or not ids or
                    any(not isinstance(v, str) or not v.strip() for v in ids) or
                    len(set(ids)) != len(ids)):
                    raise ValueError(name + ': missing/invalid hardware identity for gate ' + gate)
                hardware_receipt = proof.get('hardware_receipt_sha256')
                if (not isinstance(hardware_receipt, str) or
                    not SHA256_RE.fullmatch(hardware_receipt)):
                    raise ValueError(name + ': missing hardware receipt digest for gate ' + gate)
        certified.append(name)
        if not targets[name]['checked']:
            raise ValueError(name + ': certified evidence is not yet reflected by checked ledger target')
    for name, target in targets.items():
        if target['checked'] and name not in certified:
            raise ValueError(name + ': checked without valid source-bound CERTIFIED evidence')
    return certified


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ledger', type=Path, required=True)
    p.add_argument('--evidence', type=Path)
    p.add_argument('--source-sha')
    p.add_argument('--verify-head', action='store_true',
                   help='Require provided source SHA to equal this checkout git HEAD')
    p.add_argument('--require-certified', action='store_true', help='Fail unless all 465 targets are certified')
    args = p.parse_args(argv)
    try:
        targets = inventory(args.ledger.read_text(encoding='utf-8'))
        if args.evidence is None:
            if args.source_sha or args.require_certified or any(t['checked'] for t in targets.values()):
                raise ValueError('Evidence is mandatory for certification or checked targets')
            print('INVENTORY_VALID=465; CERTIFIED=0; PROMOTE=0')
            return 0
        if not args.source_sha:
            raise ValueError('--source-sha is mandatory when evidence is provided')
        if args.verify_head:
            actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                             cwd=args.ledger.parent, text=True).strip()
            if actual != args.source_sha:
                raise ValueError('Source SHA does not match git HEAD')
        certified = check_evidence(targets, json.loads(args.evidence.read_text(encoding='utf-8'),
                                        object_pairs_hook=reject_duplicate_keys), args.source_sha)
        if args.require_certified and len(certified) != 465:
            raise ValueError(f'Only {len(certified)}/465 independently certified')
        print(f'INVENTORY_VALID=465; CERTIFIED={len(certified)}; PROMOTE={int(len(certified) == 465)}')
        return 0
    except (ValueError, OSError, UnicodeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print('CLOSURE_EVIDENCE_REJECTED: ' + str(exc), file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
)
SHA256_RE = re.compile(r'^[0-9a-f]{64}REQUIRED = ('commit_sha', 'test', 'test_result', 'receipt_sha', 'receipt_uri')
# Minimum independent evidence gates are imposed by the validator, never
# chosen by the producer of a certification record. These are floors, not
# substitutes for the detailed per-target acceptance contract in the ledger.
POLICY = {
    1: ('ci', 'package_only', 'codec_parity'),
    2: ('ci', 'native_parity', 'amd_hardware'),
    3: ('ci', 'concurrency', 'memory_bounds', 'amd_hardware'),
    4: ('ci', 'native_architecture'),
    5: ('ci', 'native_gui', 'agent_e2e'),
    6: ('ci', 'release_artifact', 'native_gui', 'amd_hardware'),
    7: ('ci', 'quant_parity', 'amd_hardware'),
    8: ('ci', 'ssm_parity', 'amd_hardware'),
    9: ('ci', 'moe_parity', 'amd_hardware'),
    10: ('ci', 'entropy_parity', 'amd_hardware'),
    11: ('ci', 'dual_gpu', 'memory_bounds'),
    12: ('ci', 'cpu_reference'),
    13: ('ci', 'kv_parity'),
    14: ('ci', 'tokenizer_parity'),
    15: ('ci', 'architecture_matrix'),
    16: ('ci', 'api_e2e'),
    17: ('ci', 'provider_e2e'),
    18: ('ci', 'agent_e2e'),
    19: ('ci', 'dap_e2e'),
    20: ('ci', 'terminal_e2e'),
    21: ('ci', 'browser_e2e'),
    22: ('ci', 'vision_e2e'),
    23: ('ci', 'sunshine_e2e'),
    24: ('ci', 'model_rom'),
    25: ('ci', 'emulator_e2e'),
    26: ('ci', 'model_loader'),
    27: ('ci', 'patch_rollback'),
    28: ('ci', 'tts_e2e'),
    29: ('ci', 'security'),
    30: ('ci', 'native_build'),
    31: ('ci', 'native_gui', 'amd_hardware', 'release_artifact'),
}


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON evidence key: ' + key)
        result[key] = value
    return result



def inventory(text):
    batches = [int(m.group(1)) for m in BATCH_RE.finditer(text)]
    if batches != list(range(1, 32)):
        raise ValueError('Expected precisely 31 ordered batches (01..31)')
    targets = {}
    for match in TARGET_RE.finditer(text):
        checked, target_id, description = match.groups()
        if target_id in targets:
            raise ValueError('Duplicate target: ' + target_id)
        if not description.strip():
            raise ValueError('Empty target: ' + target_id)
        targets[target_id] = {'checked': checked.lower() == 'x', 'description': description}
    expected = {f'{batch:02d}.{item:02d}' for batch in range(1, 32) for item in range(1, 16)}
    if set(targets) != expected:
        missing = sorted(expected - set(targets))
        unexpected = sorted(set(targets) - expected)
        raise ValueError(f'Expected 465 unique targets; missing={missing[:8]}, extra={unexpected[:8]}')
    return targets


def check_evidence(targets, evidence, source_sha):
    if not SHA_RE.fullmatch(source_sha):
        raise ValueError('A full lower-case 40-character source SHA is required')
    if not isinstance(evidence, dict) or not isinstance(evidence.get('targets'), dict):
        raise ValueError('Evidence must have a targets object')
    if evidence.get('source_sha') != source_sha:
        raise ValueError('Evidence source SHA does not match the expected checkout SHA')
    claimed = evidence['targets']
    if set(claimed) - set(targets):
        raise ValueError('Evidence references unknown targets: ' + ', '.join(sorted(set(claimed) - set(targets))))
    certified = []
    for name, record in claimed.items():
        if not isinstance(record, dict):
            raise ValueError(name + ': evidence record must be an object')
        status = record.get('status', 'BLOCKED')
        if status not in ('BLOCKED', 'SOURCE_COMMITTED', 'TESTED', 'HARDWARE_VERIFIED', 'CERTIFIED'):
            raise ValueError(name + ': unknown status ' + str(status))
        if status != 'CERTIFIED':
            if targets[name]['checked']:
                raise ValueError(name + ': checked but not certified')
            continue
        for key in REQUIRED:
            if not isinstance(record.get(key), str) or not record[key].strip():
                raise ValueError(name + ': missing required ' + key)
        if not SHA_RE.fullmatch(record['commit_sha']) or record['receipt_sha'] != source_sha:
            raise ValueError(name + ': invalid commit or source-bound receipt SHA')
        if record['test_result'] != 'PASS':
            raise ValueError(name + ': test result is not PASS')
        gates = record.get('gates')
        if not isinstance(gates, dict) or not gates:
            raise ValueError(name + ': no individually evidenced acceptance gates')
        required_gates = record.get('required_gates')
        if not isinstance(required_gates, list) or not required_gates or len(set(required_gates)) != len(required_gates):
            raise ValueError(name + ': missing/duplicate required gates')
        if any(not isinstance(x, str) or not x.strip() for x in required_gates):
            raise ValueError(name + ': invalid gate identifier')
        mandated = POLICY[int(name[:2])]
        if not set(mandated).issubset(set(required_gates)):
            raise ValueError(name + ': missing policy-mandated gates: ' +
                             ', '.join(sorted(set(mandated) - set(required_gates))))
        for gate in required_gates:
            proof = gates.get(gate)
            if not isinstance(proof, dict) or proof.get('result') != 'PASS' or proof.get('source_sha') != source_sha:
                raise ValueError(name + ': missing/mismatched gate ' + gate)
            if not isinstance(proof.get('receipt_uri'), str) or not proof['receipt_uri'].strip():
                raise ValueError(name + ': gate has no receipt URI: ' + gate)
            if gate in ARTIFACT_GATES | HARDWARE_GATES:
                digest = proof.get('binary_sha256')
                if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                    raise ValueError(name + ': missing binary SHA-256 for gate ' + gate)
            if gate in HARDWARE_GATES:
                ids = proof.get('device_ids')
                if (not isinstance(ids, list) or not ids or
                    any(not isinstance(v, str) or not v.strip() for v in ids) or
                    len(set(ids)) != len(ids)):
                    raise ValueError(name + ': missing/invalid hardware identity for gate ' + gate)
                hardware_receipt = proof.get('hardware_receipt_sha256')
                if (not isinstance(hardware_receipt, str) or
                    not SHA256_RE.fullmatch(hardware_receipt)):
                    raise ValueError(name + ': missing hardware receipt digest for gate ' + gate)
        certified.append(name)
        if not targets[name]['checked']:
            raise ValueError(name + ': certified evidence is not yet reflected by checked ledger target')
    for name, target in targets.items():
        if target['checked'] and name not in certified:
            raise ValueError(name + ': checked without valid source-bound CERTIFIED evidence')
    return certified


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ledger', type=Path, required=True)
    p.add_argument('--evidence', type=Path)
    p.add_argument('--source-sha')
    p.add_argument('--verify-head', action='store_true',
                   help='Require provided source SHA to equal this checkout git HEAD')
    p.add_argument('--require-certified', action='store_true', help='Fail unless all 465 targets are certified')
    args = p.parse_args(argv)
    try:
        targets = inventory(args.ledger.read_text(encoding='utf-8'))
        if args.evidence is None:
            if args.source_sha or args.require_certified or any(t['checked'] for t in targets.values()):
                raise ValueError('Evidence is mandatory for certification or checked targets')
            print('INVENTORY_VALID=465; CERTIFIED=0; PROMOTE=0')
            return 0
        if not args.source_sha:
            raise ValueError('--source-sha is mandatory when evidence is provided')
        if args.verify_head:
            actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                             cwd=args.ledger.parent, text=True).strip()
            if actual != args.source_sha:
                raise ValueError('Source SHA does not match git HEAD')
        certified = check_evidence(targets, json.loads(args.evidence.read_text(encoding='utf-8'),
                                        object_pairs_hook=reject_duplicate_keys), args.source_sha)
        if args.require_certified and len(certified) != 465:
            raise ValueError(f'Only {len(certified)}/465 independently certified')
        print(f'INVENTORY_VALID=465; CERTIFIED={len(certified)}; PROMOTE={int(len(certified) == 465)}')
        return 0
    except (ValueError, OSError, UnicodeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print('CLOSURE_EVIDENCE_REJECTED: ' + str(exc), file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
)
ARTIFACT_GATES = frozenset({
    'native_gui', 'release_artifact', 'native_build', 'native_parity',
    'quant_parity', 'ssm_parity', 'moe_parity', 'entropy_parity',
    'dual_gpu', 'model_rom', 'emulator_e2e', 'model_loader'
})
HARDWARE_GATES = frozenset({'amd_hardware', 'dual_gpu'})
REQUIRED = ('commit_sha', 'test', 'test_result', 'receipt_sha', 'receipt_uri')
# Minimum independent evidence gates are imposed by the validator, never
# chosen by the producer of a certification record. These are floors, not
# substitutes for the detailed per-target acceptance contract in the ledger.
POLICY = {
    1: ('ci', 'package_only', 'codec_parity'),
    2: ('ci', 'native_parity', 'amd_hardware'),
    3: ('ci', 'concurrency', 'memory_bounds', 'amd_hardware'),
    4: ('ci', 'native_architecture'),
    5: ('ci', 'native_gui', 'agent_e2e'),
    6: ('ci', 'release_artifact', 'native_gui', 'amd_hardware'),
    7: ('ci', 'quant_parity', 'amd_hardware'),
    8: ('ci', 'ssm_parity', 'amd_hardware'),
    9: ('ci', 'moe_parity', 'amd_hardware'),
    10: ('ci', 'entropy_parity', 'amd_hardware'),
    11: ('ci', 'dual_gpu', 'memory_bounds'),
    12: ('ci', 'cpu_reference'),
    13: ('ci', 'kv_parity'),
    14: ('ci', 'tokenizer_parity'),
    15: ('ci', 'architecture_matrix'),
    16: ('ci', 'api_e2e'),
    17: ('ci', 'provider_e2e'),
    18: ('ci', 'agent_e2e'),
    19: ('ci', 'dap_e2e'),
    20: ('ci', 'terminal_e2e'),
    21: ('ci', 'browser_e2e'),
    22: ('ci', 'vision_e2e'),
    23: ('ci', 'sunshine_e2e'),
    24: ('ci', 'model_rom'),
    25: ('ci', 'emulator_e2e'),
    26: ('ci', 'model_loader'),
    27: ('ci', 'patch_rollback'),
    28: ('ci', 'tts_e2e'),
    29: ('ci', 'security'),
    30: ('ci', 'native_build'),
    31: ('ci', 'native_gui', 'amd_hardware', 'release_artifact'),
}


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON evidence key: ' + key)
        result[key] = value
    return result



def inventory(text):
    batches = [int(m.group(1)) for m in BATCH_RE.finditer(text)]
    if batches != list(range(1, 32)):
        raise ValueError('Expected precisely 31 ordered batches (01..31)')
    targets = {}
    for match in TARGET_RE.finditer(text):
        checked, target_id, description = match.groups()
        if target_id in targets:
            raise ValueError('Duplicate target: ' + target_id)
        if not description.strip():
            raise ValueError('Empty target: ' + target_id)
        targets[target_id] = {'checked': checked.lower() == 'x', 'description': description}
    expected = {f'{batch:02d}.{item:02d}' for batch in range(1, 32) for item in range(1, 16)}
    if set(targets) != expected:
        missing = sorted(expected - set(targets))
        unexpected = sorted(set(targets) - expected)
        raise ValueError(f'Expected 465 unique targets; missing={missing[:8]}, extra={unexpected[:8]}')
    return targets


def check_evidence(targets, evidence, source_sha):
    if not SHA_RE.fullmatch(source_sha):
        raise ValueError('A full lower-case 40-character source SHA is required')
    if not isinstance(evidence, dict) or not isinstance(evidence.get('targets'), dict):
        raise ValueError('Evidence must have a targets object')
    if evidence.get('source_sha') != source_sha:
        raise ValueError('Evidence source SHA does not match the expected checkout SHA')
    claimed = evidence['targets']
    if set(claimed) - set(targets):
        raise ValueError('Evidence references unknown targets: ' + ', '.join(sorted(set(claimed) - set(targets))))
    certified = []
    for name, record in claimed.items():
        if not isinstance(record, dict):
            raise ValueError(name + ': evidence record must be an object')
        status = record.get('status', 'BLOCKED')
        if status not in ('BLOCKED', 'SOURCE_COMMITTED', 'TESTED', 'HARDWARE_VERIFIED', 'CERTIFIED'):
            raise ValueError(name + ': unknown status ' + str(status))
        if status != 'CERTIFIED':
            if targets[name]['checked']:
                raise ValueError(name + ': checked but not certified')
            continue
        for key in REQUIRED:
            if not isinstance(record.get(key), str) or not record[key].strip():
                raise ValueError(name + ': missing required ' + key)
        if not SHA_RE.fullmatch(record['commit_sha']) or record['receipt_sha'] != source_sha:
            raise ValueError(name + ': invalid commit or source-bound receipt SHA')
        if record['test_result'] != 'PASS':
            raise ValueError(name + ': test result is not PASS')
        gates = record.get('gates')
        if not isinstance(gates, dict) or not gates:
            raise ValueError(name + ': no individually evidenced acceptance gates')
        required_gates = record.get('required_gates')
        if not isinstance(required_gates, list) or not required_gates or len(set(required_gates)) != len(required_gates):
            raise ValueError(name + ': missing/duplicate required gates')
        if any(not isinstance(x, str) or not x.strip() for x in required_gates):
            raise ValueError(name + ': invalid gate identifier')
        mandated = POLICY[int(name[:2])]
        if not set(mandated).issubset(set(required_gates)):
            raise ValueError(name + ': missing policy-mandated gates: ' +
                             ', '.join(sorted(set(mandated) - set(required_gates))))
        for gate in required_gates:
            proof = gates.get(gate)
            if not isinstance(proof, dict) or proof.get('result') != 'PASS' or proof.get('source_sha') != source_sha:
                raise ValueError(name + ': missing/mismatched gate ' + gate)
            if not isinstance(proof.get('receipt_uri'), str) or not proof['receipt_uri'].strip():
                raise ValueError(name + ': gate has no receipt URI: ' + gate)
            if gate in ARTIFACT_GATES | HARDWARE_GATES:
                digest = proof.get('binary_sha256')
                if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                    raise ValueError(name + ': missing binary SHA-256 for gate ' + gate)
            if gate in HARDWARE_GATES:
                ids = proof.get('device_ids')
                if (not isinstance(ids, list) or not ids or
                    any(not isinstance(v, str) or not v.strip() for v in ids) or
                    len(set(ids)) != len(ids)):
                    raise ValueError(name + ': missing/invalid hardware identity for gate ' + gate)
                hardware_receipt = proof.get('hardware_receipt_sha256')
                if (not isinstance(hardware_receipt, str) or
                    not SHA256_RE.fullmatch(hardware_receipt)):
                    raise ValueError(name + ': missing hardware receipt digest for gate ' + gate)
        certified.append(name)
        if not targets[name]['checked']:
            raise ValueError(name + ': certified evidence is not yet reflected by checked ledger target')
    for name, target in targets.items():
        if target['checked'] and name not in certified:
            raise ValueError(name + ': checked without valid source-bound CERTIFIED evidence')
    return certified


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ledger', type=Path, required=True)
    p.add_argument('--evidence', type=Path)
    p.add_argument('--source-sha')
    p.add_argument('--verify-head', action='store_true',
                   help='Require provided source SHA to equal this checkout git HEAD')
    p.add_argument('--require-certified', action='store_true', help='Fail unless all 465 targets are certified')
    args = p.parse_args(argv)
    try:
        targets = inventory(args.ledger.read_text(encoding='utf-8'))
        if args.evidence is None:
            if args.source_sha or args.require_certified or any(t['checked'] for t in targets.values()):
                raise ValueError('Evidence is mandatory for certification or checked targets')
            print('INVENTORY_VALID=465; CERTIFIED=0; PROMOTE=0')
            return 0
        if not args.source_sha:
            raise ValueError('--source-sha is mandatory when evidence is provided')
        if args.verify_head:
            actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                             cwd=args.ledger.parent, text=True).strip()
            if actual != args.source_sha:
                raise ValueError('Source SHA does not match git HEAD')
        certified = check_evidence(targets, json.loads(args.evidence.read_text(encoding='utf-8'),
                                        object_pairs_hook=reject_duplicate_keys), args.source_sha)
        if args.require_certified and len(certified) != 465:
            raise ValueError(f'Only {len(certified)}/465 independently certified')
        print(f'INVENTORY_VALID=465; CERTIFIED={len(certified)}; PROMOTE={int(len(certified) == 465)}')
        return 0
    except (ValueError, OSError, UnicodeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print('CLOSURE_EVIDENCE_REJECTED: ' + str(exc), file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
