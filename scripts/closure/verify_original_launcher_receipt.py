#!/usr/bin/env python3
"""Independently check a RawrXD original STARTUP.ps1 GUI-lifecycle smoke receipt.

This verifies documentary evidence bound to a clean checkout and executable;
no JSON receipt can independently prove a process/window really existed.
Never promote a smoke receipt into hardware or production certification.
"""
import argparse
import datetime
import hashlib
import json
import math
import re
import struct
import subprocess
import sys
from pathlib import Path

SHA40 = re.compile(r'^[0-9a-f]{40}$')
SHA64 = re.compile(r'^[0-9a-f]{64}$')
EXE = re.compile(r'^RawrXD(?:-Win32IDE(?:-Native(?:-Ext)?)?|-Chromatic)?\.exe$', re.I)
FIELDS = frozenset({
    'kind', 'certification', 'source_sha', 'executable', 'executable_sha256',
    'launcher', 'launcher_process_id', 'native_process_id', 'window_handle',
    'close_method', 'launcher_exit_code', 'native_exit_code', 'elapsed_ms',
    'observed_utc', 'result',
})


def distinct_keys(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('Duplicate evidence key: ' + name)
        result[name] = value
    return result


def positive_int(value, label):
    if type(value) is not int or value <= 0:
        raise ValueError(label + ' must be a positive integer')


def pe_gui_x64(path):
    """Check PE32+ x64 GUI structure, not whether the binary is runnable."""
    size = path.stat().st_size
    with path.open('rb') as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b'MZ':
            raise ValueError('Executable lacks DOS signature')
        offset = struct.unpack_from('<I', dos, 0x3c)[0]
        if offset < 64 or offset > 1024 * 1024 or offset > size - 24:
            raise ValueError('Invalid PE offset')
        stream.seek(offset)
        coff = stream.read(24)
        if len(coff) != 24 or coff[:4] != b'PE\x00\x00':
            raise ValueError('Invalid PE signature')
        machine, section_count = struct.unpack_from('<HH', coff, 4)
        optional_bytes, characteristics = struct.unpack_from('<HH', coff, 20)
        if machine != 0x8664 or not 1 <= section_count <= 96:
            raise ValueError('Expected x64 PE with sections')
        if optional_bytes < 70 or optional_bytes > 4096:
            raise ValueError('Invalid PE optional header length')
        if characteristics & 0x0002 == 0 or characteristics & 0x2000:
            raise ValueError('Expected executable PE, not DLL')
        optional = stream.read(optional_bytes)
        if len(optional) != optional_bytes or struct.unpack_from('<H', optional)[0] != 0x20b:
            raise ValueError('Expected PE32+ optional header')
        if struct.unpack_from('<H', optional, 68)[0] != 2:
            raise ValueError('Expected Windows GUI subsystem')
        if offset + 24 + optional_bytes + 40 * section_count > size:
            raise ValueError('Truncated PE section table')


def check(checkout, receipt_file, expected_sha, build_root=None):
    if not isinstance(expected_sha, str) or not SHA40.fullmatch(expected_sha):
        raise ValueError('Expected a complete lowercase source SHA')
    root = Path(checkout).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Checkout must be a directory')
    actual_sha = subprocess.check_output(['git', '-C', str(root), 'rev-parse', '--verify', 'HEAD'],
                                         text=True, stderr=subprocess.PIPE).strip()
    if actual_sha != expected_sha:
        raise ValueError('Receipt expected SHA differs from checkout HEAD')
    if subprocess.run(['git', '-C', str(root), 'diff', '--quiet', 'HEAD', '--'],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        raise ValueError('Tracked checkout is dirty')
    receipt = Path(receipt_file)
    if receipt.is_symlink() or not receipt.is_file() or receipt.stat().st_size > 65536:
        raise ValueError('Missing, linked or oversized receipt')
    record = json.loads(receipt.read_text(encoding='utf-8'), object_pairs_hook=distinct_keys)
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise ValueError('Missing or unexpected launcher receipt fields')
    if (record['kind'], record['certification'], record['result'], record['close_method']) != (
        'original_launcher_gui_lifecycle_smoke', 'smoke_only',
        'LAUNCHER_GUI_LIFECYCLE_OBSERVED', 'WM_CLOSE'):
        raise ValueError('Receipt does not describe the original GUI lifecycle smoke')
    if record['source_sha'] != expected_sha:
        raise ValueError('Receipt source SHA mismatch')
    launcher = record['launcher']
    if not isinstance(launcher, str) or not Path(launcher).is_absolute():
        raise ValueError('Original launcher must be an absolute path')
    launcher_path = Path(launcher)
    if launcher_path.is_symlink() or launcher_path.resolve(strict=True) != root / 'STARTUP.ps1':
        raise ValueError('Original launcher is not checkout STARTUP.ps1')
    if not launcher_path.is_file():
        raise ValueError('Original launcher missing')
    executable = record['executable']
    if not isinstance(executable, str) or not Path(executable).is_absolute():
        raise ValueError('Native executable must be absolute')
    exe_path = Path(executable)
    if not EXE.fullmatch(exe_path.name) or exe_path.is_symlink():
        raise ValueError('Unrecognized or linked native IDE executable')
    exe_path = exe_path.resolve(strict=True)
    admitted = [root]
    if build_root is not None:
        external = Path(build_root).resolve(strict=True)
        if not external.is_dir() or external == external.parent:
            raise ValueError('Build root must be a specific directory')
        admitted.append(external)
    if not exe_path.is_file() or not any(exe_path.is_relative_to(parent) for parent in admitted):
        raise ValueError('Native executable outside authorized source/build root')
    digest = record['executable_sha256']
    if not isinstance(digest, str) or not SHA64.fullmatch(digest):
        raise ValueError('Invalid executable SHA-256')
    sha = hashlib.sha256()
    with exe_path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(chunk)
    if sha.hexdigest() != digest:
        raise ValueError('Native executable no longer matches receipt')
    pe_gui_x64(exe_path)
    positive_int(record['launcher_process_id'], 'launcher_process_id')
    positive_int(record['native_process_id'], 'native_process_id')
    positive_int(record['window_handle'], 'window_handle')
    if record['launcher_process_id'] == record['native_process_id']:
        raise ValueError('Launcher and native child cannot share a PID')
    if type(record['native_exit_code']) is not int or record['native_exit_code'] != 0:
        raise ValueError('Native child did not exit cleanly')
    if type(record['launcher_exit_code']) is not int or record['launcher_exit_code'] != 0:
        raise ValueError('Launcher did not propagate clean exit')
    elapsed = record['elapsed_ms']
    if type(elapsed) not in (int, float) or not math.isfinite(elapsed) or not 0 < elapsed <= 150000:
        raise ValueError('Invalid GUI lifecycle elapsed time')
    stamp = record['observed_utc']
    if not isinstance(stamp, str):
        raise ValueError('Malformed observation timestamp')
    try:
        observed = datetime.datetime.fromisoformat(stamp.replace('Z', '+00:00'))
    except ValueError as exc:
        raise ValueError('Malformed observation timestamp') from exc
    if observed.utcoffset() != datetime.timedelta(0):
        raise ValueError('Observation timestamp must be UTC')
    if observed > datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5):
        raise ValueError('Future-dated observation timestamp')
    return {'source_sha': expected_sha, 'executable_sha256': digest,
            'result': 'LAUNCHER_RECEIPT_INTEGRITY_PASS', 'certification': 'smoke_only'}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--checkout', required=True)
    p.add_argument('--receipt', required=True)
    p.add_argument('--source-sha', required=True)
    p.add_argument('--build-root')
    options = p.parse_args(argv)
    try:
        print(json.dumps(check(options.checkout, options.receipt, options.source_sha,
                               options.build_root), sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, subprocess.CalledProcessError,
            json.JSONDecodeError) as exc:
        print('LAUNCHER_RECEIPT_REJECTED: ' + str(exc), file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
