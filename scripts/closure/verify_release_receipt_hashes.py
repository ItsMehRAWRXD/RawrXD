#!/usr/bin/env python3
"""Fail-closed release artifact AND acceptance receipt byte-integrity verifier.

This verifies manifests and bytes, not runtime behavior or GPU correctness.
No successful invocation may claim product or production certification.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

HEX40 = re.compile(r'^[0-9a-f]{40}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
REQUIRED_RECEIPTS = frozenset({
    'RECEIPT_001.txt', 'RECEIPT_002_crash_filter.txt', 'INTEGRATION_RECEIPT.txt'
})


def reject_duplicate_keys(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError('Duplicate manifest key: ' + key)
        data[key] = value
    return data


def safe_relative(value, basename_only=False):
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError('Empty or padded relative filename')
    if '\\' in value or ':' in value or value.startswith('/') or '\x00' in value:
        raise ValueError('Unsafe absolute/Windows path')
    p = PurePosixPath(value)
    if any(part in ('', '.', '..') for part in value.split('/')) or not p.parts:
        raise ValueError('Unsafe traversal or empty path component')
    if basename_only and len(p.parts) != 1:
        raise ValueError('Artifact must be a basename')
    if any(part.endswith((' ', '.')) for part in p.parts):
        raise ValueError('Unsafe trailing filename character')
    return p.parts


def resolve_under(root, name, basename_only=False):
    parts = safe_relative(name, basename_only)
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Release root is not a directory')
    result = root
    for part in parts:
        result = result / part
        if result.is_symlink():
            raise ValueError('Redirected artifact or receipt path')
    if not result.is_file() or not result.resolve(strict=True).is_relative_to(root):
        raise ValueError('Missing or escaping artifact/receipt')
    return result


def verify_entries(entries, root, key, basename_only):
    if not isinstance(entries, list) or not entries:
        raise ValueError('Missing nonempty ' + key + ' inventory')
    seen = set()
    names = set()
    for row in entries:
        if not isinstance(row, dict) or set(row) != {key, 'sha256'}:
            raise ValueError('Invalid ' + key + ' record structure')
        name, digest = row[key], row['sha256']
        parts = safe_relative(name, basename_only)
        canonical = '/'.join(parts).casefold()
        if canonical in seen:
            raise ValueError('Duplicate ' + key + ' entry: ' + name)
        seen.add(canonical)
        names.add('/'.join(parts))
        if not isinstance(digest, str) or not HEX64.fullmatch(digest):
            raise ValueError('Invalid SHA-256 for ' + name)
        path = resolve_under(root, name, basename_only)
        before = path.stat()
        if before.st_size <= 0:
            raise ValueError('Empty release file: ' + name)
        sha = hashlib.sha256()
        with path.open('rb') as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                sha.update(block)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError('Release file changed during validation: ' + name)
        if sha.hexdigest() != digest:
            raise ValueError('Hash mismatch for ' + name)
    return names


def verify(manifest, artifacts, receipts, source_sha, checkout=None):
    if not isinstance(source_sha, str) or not HEX40.fullmatch(source_sha):
        raise ValueError('Expected lowercase full source SHA')
    path = Path(manifest)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError('Missing, redirected or oversized release manifest')
    payload = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=reject_duplicate_keys)
    if not isinstance(payload, dict) or payload.get('commit_sha') != source_sha:
        raise ValueError('Manifest does not match source SHA')
    if payload.get('certified') not in (None, False, 0):
        raise ValueError('Manifest falsely requests production certification')
    if checkout is not None:
        root = Path(checkout).resolve(strict=True)
        actual = subprocess.check_output(['git', '-C', str(root), 'rev-parse', '--verify', 'HEAD'], text=True).strip()
        if actual != source_sha:
            raise ValueError('Source SHA does not match git HEAD')
        if subprocess.run(['git', '-C', str(root), 'diff', '--quiet', 'HEAD', '--'], check=False).returncode:
            raise ValueError('Tracked source differs from requested SHA')
    artifact_names = verify_entries(payload.get('artifacts'), artifacts, 'name', True)
    receipt_names = verify_entries(payload.get('receipts'), receipts, 'path', False)
    if not REQUIRED_RECEIPTS.issubset(receipt_names):
        raise ValueError('Missing mandatory legacy receipts: ' + ','.join(sorted(REQUIRED_RECEIPTS - receipt_names)))
    return len(artifact_names), len(receipt_names)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--artifacts-dir', required=True)
    parser.add_argument('--receipts-dir', required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--checkout')
    args = parser.parse_args(argv)
    try:
        a, r = verify(args.manifest, args.artifacts_dir, args.receipts_dir, args.source_sha, args.checkout)
        print(f'RELEASE_EVIDENCE_BYTES=PASS ARTIFACTS={a} RECEIPTS={r} CERTIFIED=0 PROMOTE=0')
        return 0
    except (ValueError, OSError, TypeError, UnicodeError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print('RELEASE_EVIDENCE_BYTES=FAIL: ' + str(exc), file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
