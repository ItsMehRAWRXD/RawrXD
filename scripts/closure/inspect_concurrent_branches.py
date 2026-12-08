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

def inspect(repo, base, head, peers, expected=None):
    expected = expected or {}
    if len(peers) != len(set(peers)):
        raise ValueError('Duplicate peer ref would distort overlap analysis')
    if any(peer in ('base', 'head') for peer in peers):
        raise ValueError('Peer ref collides with reserved base/head lease alias')
    if base == head or base in peers or head in peers:
        raise ValueError('Base, head and peer refs must be distinct')

    base_sha = git(repo, 'rev-parse', '--verify', base + '^{commit}')
    head_sha = git(repo, 'rev-parse', '--verify', head + '^{commit}')
    actual = {'base': base_sha, 'head': head_sha}
    for ref in peers:
        actual[ref] = git(repo, 'rev-parse', '--verify', ref + '^{commit}')
    # Leases may name the inspected base/head by their literal ref names as
    # well as by the reserved 'base'/'head' aliases; both resolve to the SHAs
    # read above. Refs outside base/head/peers remain uninspected and rejected.
    actual.setdefault(base, base_sha)
    actual.setdefault(head, head_sha)
    for ref, sha in expected.items():
        if ref not in actual:
            raise ValueError('Expected SHA refers to uninspected ref: ' + ref)
        if actual[ref] != sha:
            raise ValueError('Moving ref: ' + ref + ' was ' + sha + ', now ' + actual[ref])
    merge_base = git(repo, 'merge-base', base_sha, head_sha)
    # Already-upstream heads must not be replayed as new work.
    head_already_upstream = merge_base == head_sha
    peer_intersections = []
    for i, left in enumerate(peers):
        for right in peers[i + 1:]:
            left_sha, right_sha = actual[left], actual[right]
            shared = git(repo, 'merge-base', left_sha, right_sha)
            left_paths = paths(repo, shared, left_sha)
            right_paths = paths(repo, shared, right_sha)
            peer_intersections.append({
                'left': left, 'right': right,
                'common_ancestor': shared,
                'overlap': sorted(left_paths & right_paths),
            })
    proposed = paths(repo, merge_base, head_sha)
    concurrent_base_changes = paths(repo, merge_base, base_sha)
    details = []
    for peer in peers:
        peer_sha = actual[peer]
        shared_ancestor = git(repo, 'merge-base', base_sha, peer_sha)
        peer_changes = paths(repo, shared_ancestor, peer_sha)
        # Overlap is a warning, not equivalence of line-level conflicts.
        details.append({'ref': peer, 'sha': peer_sha, 'common_ancestor': shared_ancestor,
                        'overlap': sorted(proposed & peer_changes),
                        'changed_file_count': len(peer_changes)})
    # Re-read leased refs after all comparisons; reject changes during analysis.
    # This is only an inspection-window guarantee, not an atomic remote merge lock.
    for ref, sha in expected.items():
        selected = base if ref == 'base' else head if ref == 'head' else ref
        current = git(repo, 'rev-parse', '--verify', selected + '^{commit}')
        if current != sha:
            raise ValueError('Moving ref during inspection: ' + ref)
    return {'base': base_sha, 'head': head_sha, 'merge_base': merge_base,
            'head_is_up_to_date': merge_base == base_sha,
            'head_already_upstream': head_already_upstream,
            'peer_refs_are_distinct': True,
            'proposed_file_count': len(proposed),
            'base_overlap': sorted(proposed & concurrent_base_changes),
            'peers': details,
            'peer_intersections': peer_intersections,
            'safe_to_merge': False,
            'note': 'Diagnostic only. Read current GitHub status/CI and reconcile edits before merge.'}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', default='.')
    p.add_argument('--base', required=True)
    p.add_argument('--head', required=True)
    p.add_argument('--peer', action='append', default=[])
    p.add_argument('--fail-on-overlap', action='store_true')
    p.add_argument('--require-clean-worktree', action='store_true',
                   help='Fail if uncommitted or untracked local files could contaminate reconciliation')
    p.add_argument('--fail-on-integrated', action='store_true',
                   help='Return 3 for a head already incorporated by the base')
    p.add_argument('--fail-on-stale', action='store_true',
                   help='Return 3 if the proposed head does not contain the current base')
    p.add_argument('--expect-sha', action='append', default=[], metavar='REF=SHA',
                   help='Ref lease: abort if any checked ref moved from its previously inspected SHA')
    args = p.parse_args(argv)
    try:
        expected = {}
        for item in args.expect_sha:
            if '=' not in item:
                raise ValueError('Expected ref lease must use REF=40-character-SHA')
            ref, sha = item.rsplit('=', 1)
            if not ref or len(sha) != 40 or any(c not in '0123456789abcdef' for c in sha):
                raise ValueError('Expected ref lease must use REF=40-character-lowercase-SHA')
            if ref in expected:
                raise ValueError('Duplicate expected ref lease: ' + ref)
            expected[ref] = sha
        if args.require_clean_worktree:
            status = git(args.repo, 'status', '--porcelain', '--untracked-files=all')
            if status:
                raise ValueError('Working tree is not clean; refusing reconciliation')
        report = inspect(args.repo, args.base, args.head, args.peer, expected)
        print(json.dumps(report, indent=2, ensure_ascii=True))
        if args.fail_on_integrated and report['head_already_upstream']:
            return 3
        if args.fail_on_stale and not report['head_is_up_to_date']:
            return 3
        if args.fail_on_overlap and (report['base_overlap'] or
                                    any(p['overlap'] for p in report['peers']) or
                                    any(p['overlap'] for p in report['peer_intersections'])):
            return 3
        return 0
    except (OSError, ValueError) as exc:
        print('CONFLICT_DIAGNOSTIC_FAILED: ' + str(exc), file=sys.stderr)
        return 2

if __name__ == '__main__':
    sys.exit(main())
