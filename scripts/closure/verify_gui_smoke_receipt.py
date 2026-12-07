#!/usr/bin/env python3
"""Verify a *smoke-only* native GUI receipt against this checkout and actual PE bytes.

This is read-only. A valid receipt is not proof that GUI interaction, inference,
hardware parity, or production release certification occurred.
"""
import argparse
import datetime
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

SHA40 = re.compile(r'^[0-9a-f]{40}$')
SHA64 = re.compile(r'^[0-9a-f]{64}$')
NAMES = re.compile(r'^RawrXD(?:-Win32IDE(?:-Native(?:-Ext)?)?|-Chromatic)?\.exe$', re.I)


def no_duplicate_keys(pairs):
    values = {}
    for k, v in pairs:
        if k in values:
            raise ValueError('Duplicate receipt key: ' + k)
        values[k] = v
    return values


def positive_integer(value, key):
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(key + ' must be a positive integer')


def verify_pe(path):
    with path.open('rb') as stream:
        header = stream.read(64)
        if len(header) != 64 or header[:2] != b'MZ':
            raise ValueError('Missing DOS executable header')
        pe_offset = struct.unpack_from('<I', header, 0x3c)[0]
        if pe_offset < 64 or pe_offset > 1024 * 1024:
            raise ValueError('Invalid PE header offset')
        stream.seek(pe_offset)
        pe = stream.read(26)
        if len(pe) != 26 or pe[:4] != b'PE\x00\x00':
            raise ValueError('Invalid PE signature')
        machine = struct.unpack_from('<H', pe, 4)[0]
        optional_magic = struct.unpack_from('<H', pe, 24)[0]
        if (machine, optional_magic) not in ((0x8664, 0x20b), (0x14c, 0x10b)):
            raise ValueError('Unrecognized or mismatched PE architecture')
        return machine


def check_receipt(checkout, receipt_path, source_sha, allowed_build_root=None):
    checkout = Path(checkout).resolve(strict=True)
    if not checkout.is_dir():
        raise ValueError('Checkout is not a directory')
    # An explicitly selected out-of-tree build (e.g. E:\\reap_build) can be
    # verified, but an untrusted receipt may not authorize its own location.
    admitted_roots = [checkout]
    if allowed_build_root is not None:
        build_root = Path(allowed_build_root).resolve(strict=True)
        if not build_root.is_dir() or build_root == build_root.parent:
            raise ValueError('External build root must be a real specific directory')
        admitted_roots.append(build_root)
    if not SHA40.fullmatch(source_sha):
        raise ValueError('Expected source SHA must be 40 lowercase hex digits')
    # The receipt must be tied to the *checked out* source, not an arbitrary SHA.
    git_sha = subprocess.check_output(['git', '-C', str(checkout),
          'rev-parse', '--verify', 'HEAD'], text=True, stderr=subprocess.PIPE).strip()
    if git_sha != source_sha:
        raise ValueError('Provided source SHA does not match checkout HEAD')
    if subprocess.run(['git', '-C', str(checkout), 'diff', '--quiet', 'HEAD', '--'],
                      check=False).returncode:
        raise ValueError('Tracked checkout source differs from HEAD')
    raw = json.loads(Path(receipt_path).read_text(encoding='utf-8'),
                     object_pairs_hook=no_duplicate_keys)
    if not isinstance(raw, dict):
        raise ValueError('Receipt must be a JSON object')
    required = ('kind', 'source_sha', 'executable', 'executable_sha256',
                'executable_bytes', 'process_id', 'main_window_handle',
                'elapsed_ms', 'observed_utc', 'result', 'certification')
    for key in required:
        if key not in raw:
            raise ValueError('Missing receipt field: ' + key)
    if (raw['kind'] != 'native_win32_gui_smoke' or
        raw['result'] != 'GUI_WINDOW_OBSERVED' or
        raw['certification'] != 'smoke_only'):
        raise ValueError('Receipt is not an admitted native GUI smoke record')
    if raw['source_sha'] != source_sha:
        raise ValueError('Receipt source SHA mismatch')
    if not isinstance(raw['executable'], str):
        raise ValueError('Executable must be a path string')
    exe_literal = Path(raw['executable'])
    if not exe_literal.is_absolute() or not NAMES.fullmatch(exe_literal.name):
        raise ValueError('Unrecognized or non-absolute native IDE executable path')
    if exe_literal.is_symlink():
        raise ValueError('Symlinked native IDE executable is not accepted')
    exe = exe_literal.resolve(strict=True)
    if not exe.is_file() or not any(exe.is_relative_to(root) for root in admitted_roots):
        raise ValueError('Executable escapes the selected checkout and authorized build root')
    size = exe.stat().st_size
    positive_integer(raw['executable_bytes'], 'executable_bytes')
    if raw['executable_bytes'] != size:
        raise ValueError('Executable byte size changed since GUI smoke')
    if not isinstance(raw['executable_sha256'], str) or not SHA64.fullmatch(raw['executable_sha256']):
        raise ValueError('Malformed executable SHA-256')
    actual = hashlib.sha256()
    with exe.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            actual.update(block)
    if actual.hexdigest() != raw['executable_sha256']:
        raise ValueError('Executable SHA-256 changed since GUI smoke')
    verify_pe(exe)
    positive_integer(raw['process_id'], 'process_id')
    positive_integer(raw['main_window_handle'], 'main_window_handle')
    elapsed = raw['elapsed_ms']
    if isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) or not 0 < elapsed < 120000:
        raise ValueError('Invalid GUI observation elapsed time')
    if not isinstance(raw['observed_utc'], str):
        raise ValueError('Invalid observation timestamp')
    try:
        seen = datetime.datetime.fromisoformat(raw['observed_utc'].replace('Z', '+00:00'))
    except ValueError as exc:
        raise ValueError('Malformed observation timestamp') from exc
    if seen.tzinfo is None or seen.utcoffset() != datetime.timedelta(0):
        raise ValueError('GUI smoke observation timestamp must be UTC')
    return {'source_sha': source_sha, 'executable_sha256': actual.hexdigest(),
            'executable_bytes': size, 'result': 'GUI_RECEIPT_INTEGRITY_PASS',
            'certification': 'smoke_only'}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--checkout', required=True)
    p.add_argument('--receipt', required=True)
    p.add_argument('--source-sha', required=True)
    p.add_argument('--build-root', help='Explicitly authorize an out-of-checkout native build tree')
    a = p.parse_args(argv)
    try:
        print(json.dumps(check_receipt(a.checkout, a.receipt, a.source_sha, a.build_root), sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, subprocess.CalledProcessError) as exc:
        print('GUI_RECEIPT_REJECTED: ' + str(exc), file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
