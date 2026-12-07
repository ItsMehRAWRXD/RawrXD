#!/usr/bin/env python3
"""Read-only change-overlap diagnostic for concurrent RawrXD closure branches.

This script does not merge, checkout, reset, stage or modify repository files.
It reports file overlap and the ancestry of the proposed head relative to base.
File overlap is a conservative warning, not proof of a textual merge conflict.
"""
import argparse
import json
import subprocess
import sys

def git(repo, *args):
    proc = subprocess.run(['git', '-C', str(repo), *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, check=False)
    if proc.returncode:
        raise ValueError('git ' + ' '.join(args[:2]) + ': ' + proc.stderr.strip())
    return proc.stdout.strip()

def paths(repo, old, new):
    # -z preserves whitespace and newlines in repository file names.
    raw = subprocess.run(
        ['git', '-C', str(repo), 'diff', '--name-only', '-z', '--no-renames', old, new],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if raw.returncode:
        raise ValueError('git diff failed: ' + raw.stderr.decode('utf-8', 'replace'))
    return set(x.decode('utf-8', 'surrogateescape') for x in raw.stdout.split(b'\0') if x)

def inspect(repo, base, head, peers):
    base_sha = git(repo, 'rev-parse', '--verify', base + '^{commit}')
    head_sha = git(repo, 'rev-parse', '--verify', head + '^{commit}')
    merge_base = git(repo, 'merge-base', base_sha, head_sha)
    proposed = paths(repo, merge_base, head_sha)
    concurrent_base_changes = paths(repo, merge_base, base_sha)
    details = []
    for peer in peers:
        peer_sha = git(repo, 'rev-parse', '--verify', peer + '^{commit}')
        shared_ancestor = git(repo, 'merge-base', base_sha, peer_sha)
        peer_changes = paths(repo, shared_ancestor, peer_sha)
        # Overlap is a warning, not equivalence of line-level conflicts.
        details.append({'ref': peer, 'sha': peer_sha, 'common_ancestor': shared_ancestor,
                        'overlap': sorted(proposed & peer_changes),
                        'changed_file_count': len(peer_changes)})
    return {'base': base_sha, 'head': head_sha, 'merge_base': merge_base,
            'head_is_up_to_date': merge_base == base_sha,
            'proposed_file_count': len(proposed),
            'base_overlap': sorted(proposed & concurrent_base_changes),
            'peers': details,
            'safe_to_merge': False,
            'note': 'Diagnostic only. Read current GitHub status/CI and reconcile edits before merge.'}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', default='.')
    p.add_argument('--base', required=True)
    p.add_argument('--head', required=True)
    p.add_argument('--peer', action='append', default=[])
    p.add_argument('--fail-on-overlap', action='store_true')
    args = p.parse_args(argv)
    try:
        report = inspect(args.repo, args.base, args.head, args.peer)
        print(json.dumps(report, indent=2, ensure_ascii=True))
        if args.fail_on_overlap and (report['base_overlap'] or
                                    any(p['overlap'] for p in report['peers'])):
            return 3
        return 0
    except (OSError, ValueError) as exc:
        print('CONFLICT_DIAGNOSTIC_FAILED: ' + str(exc), file=sys.stderr)
        return 2

if __name__ == '__main__':
    sys.exit(main())
