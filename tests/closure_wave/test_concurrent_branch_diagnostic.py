"""Filesystem-level git regression for read-only closure change-overlap analyzer."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts' / 'closure' / 'inspect_concurrent_branches.py'
spec = importlib.util.spec_from_file_location('conflicts', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def run(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()

class GitOverlapTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        run(self.repo, 'init', '-q')
        run(self.repo, 'config', 'user.email', 'test@example.invalid')
        run(self.repo, 'config', 'user.name', 'Fixture')
        (self.repo / 'shared.txt').write_text('original\n', encoding='utf-8')
        run(self.repo, 'add', '.')
        run(self.repo, 'commit', '-qm', 'initial')
        self.original = run(self.repo, 'rev-parse', 'HEAD')
        run(self.repo, 'branch', 'base')
        run(self.repo, 'branch', 'proposed')
        run(self.repo, 'branch', 'peer')

    def change(self, branch, file, value):
        run(self.repo, 'checkout', '-q', branch)
        (self.repo / file).write_text(value, encoding='utf-8')
        run(self.repo, 'add', '.')
        run(self.repo, 'commit', '-qm', 'fixture change')

    def test_detects_parallel_file_overlap_without_modifying_git(self):
        self.change('proposed', 'shared.txt', 'proposed\n')
        self.change('peer', 'shared.txt', 'peer\n')
        before = run(self.repo, 'status', '--porcelain')
        report = module.inspect(self.repo, 'base', 'proposed', ['peer'])
        self.assertEqual(report['peers'][0]['overlap'], ['shared.txt'])
        self.assertFalse(report['safe_to_merge'])
        self.assertEqual(run(self.repo, 'status', '--porcelain'), before)

    def test_disjoint_changes_are_not_called_conflicts(self):
        self.change('proposed', 'new-one.txt', 'one\n')
        self.change('peer', 'new-two.txt', 'two\n')
        report = module.inspect(self.repo, 'base', 'proposed', ['peer'])
        self.assertEqual(report['peers'][0]['overlap'], [])
        self.assertFalse(report['safe_to_merge'])

    def test_moving_base_reports_stale_head(self):
        self.change('proposed', 'other.txt', 'other\n')
        self.change('base', 'shared.txt', 'advanced\n')
        report = module.inspect(self.repo, 'base', 'proposed', [])
        self.assertFalse(report['head_is_up_to_date'])
        self.assertEqual(report['base_overlap'], [])

    def test_same_file_changed_on_moving_base_warns(self):
        self.change('proposed', 'shared.txt', 'proposed\n')
        self.change('base', 'shared.txt', 'base\n')
        report = module.inspect(self.repo, 'base', 'proposed', [])
        self.assertEqual(report['base_overlap'], ['shared.txt'])

    def test_names_with_spaces_remain_intact(self):
        self.change('proposed', 'tensor owner.txt', 'proposed\n')
        self.change('peer', 'tensor owner.txt', 'peer\n')
        report = module.inspect(self.repo, 'base', 'proposed', ['peer'])
        self.assertEqual(report['peers'][0]['overlap'], ['tensor owner.txt'])


    def test_moving_base_during_inspection_rejected_without_explicit_lease(self):
        # A normal read-only invocation must never certify stale comparisons.
        from unittest.mock import patch
        real_git = module.git
        seen = 0

        def moving(*args):
            nonlocal seen
            if len(args) >= 4 and args[1:4] == ('rev-parse', '--verify', 'base^{commit}'):
                seen += 1
                if seen == 2:
                    return '0' * 40
            return real_git(*args)

        with patch.object(module, 'git', side_effect=moving):
            with self.assertRaisesRegex(ValueError, 'Moving ref during inspection: base'):
                module.inspect(self.repo, 'base', 'proposed', [])

    def test_moving_peer_during_inspection_rejected_without_explicit_lease(self):
        from unittest.mock import patch
        real_git = module.git
        seen = 0

        def moving(*args):
            nonlocal seen
            if len(args) >= 4 and args[1:4] == ('rev-parse', '--verify', 'peer^{commit}'):
                seen += 1
                if seen == 2:
                    return 'f' * 40
            return real_git(*args)

        with patch.object(module, 'git', side_effect=moving):
            with self.assertRaisesRegex(ValueError, 'Moving ref during inspection: peer'):
                module.inspect(self.repo, 'base', 'proposed', ['peer'])

    def test_moving_head_during_inspection_rejected_without_explicit_lease(self):
        from unittest.mock import patch
        real_git = module.git
        seen = 0

        def moving(*args):
            nonlocal seen
            if len(args) >= 4 and args[1:4] == ('rev-parse', '--verify', 'proposed^{commit}'):
                seen += 1
                if seen == 2:
                    return 'e' * 40
            return real_git(*args)

        with patch.object(module, 'git', side_effect=moving):
            with self.assertRaisesRegex(ValueError, 'Moving ref during inspection: head'):
                module.inspect(self.repo, 'base', 'proposed', [])

    def test_expected_ref_lease_detects_moving_branch(self):
        self.change('proposed', 'shared.txt', 'change\\n')
        initial_head = run(self.repo, 'rev-parse', 'proposed')
        run(self.repo, 'checkout', '-q', 'proposed')
        (self.repo / 'another.txt').write_text('new\\n', encoding='utf-8')
        run(self.repo, 'add', '.')
        run(self.repo, 'commit', '-qm', 'second')
        with self.assertRaisesRegex(ValueError, 'Moving ref'):
            module.inspect(self.repo, 'base', 'proposed', [],
                           {'proposed': initial_head})

    def test_expected_current_head_is_accepted(self):
        self.change('proposed', 'other.txt', 'ok\\n')
        expected = {'base': run(self.repo, 'rev-parse', 'base'),
                    'proposed': run(self.repo, 'rev-parse', 'proposed')}
        report = module.inspect(self.repo, 'base', 'proposed', [], expected)
        self.assertEqual(report['head'], expected['proposed'])

    def test_uninspected_ref_lease_rejected(self):
        with self.assertRaisesRegex(ValueError, 'uninspected ref'):
            module.inspect(self.repo, 'base', 'proposed', [],
                           {'unlisted': self.original})

    def test_stale_strict_exit_code(self):
        self.change('proposed', 'other.txt', 'other\\n')
        self.change('base', 'shared.txt', 'advanced\\n')
        status = module.main(['--repo', str(self.repo), '--base', 'base',
                              '--head', 'proposed', '--fail-on-stale'])
        self.assertEqual(status, 3)

    def test_overlap_strict_exit_code(self):
        self.change('proposed', 'shared.txt', 'proposed\\n')
        self.change('peer', 'shared.txt', 'peer\\n')
        status = module.main(['--repo', str(self.repo), '--base', 'base',
                              '--head', 'proposed', '--peer', 'peer',
                              '--fail-on-overlap'])
        self.assertEqual(status, 3)

    def test_malformed_ref_lease_fails_closed(self):
        status = module.main(['--repo', str(self.repo), '--base', 'base',
                              '--head', 'proposed', '--expect-sha', 'base=bad'])
        self.assertEqual(status, 2)


    def test_peer_to_peer_intersection_is_reported(self):
        run(self.repo, 'branch', 'second-peer')
        self.change('peer', 'shared.txt', 'peer content\\n')
        self.change('second-peer', 'shared.txt', 'second content\\n')
        report = module.inspect(self.repo, 'base', 'proposed',
                                ['peer', 'second-peer'])
        self.assertEqual(report['peer_intersections'][0]['overlap'], ['shared.txt'])

    def test_integrated_head_is_identified(self):
        self.change('proposed', 'other.txt', 'added\\n')
        run(self.repo, 'checkout', '-q', 'base')
        run(self.repo, 'merge', '--ff-only', 'proposed')
        report = module.inspect(self.repo, 'base', 'proposed', [])
        self.assertTrue(report['head_already_upstream'])
        self.assertEqual(module.main(['--repo', str(self.repo), '--base', 'base',
                          '--head', 'proposed', '--fail-on-integrated']), 3)

    def test_nonintegrated_head_not_marked_duplicate(self):
        self.change('proposed', 'other.txt', 'added\\n')
        report = module.inspect(self.repo, 'base', 'proposed', [])
        self.assertFalse(report['head_already_upstream'])

    def test_peer_overlap_fails_strict_gate(self):
        run(self.repo, 'branch', 'second-peer')
        self.change('peer', 'shared.txt', 'first\\n')
        self.change('second-peer', 'shared.txt', 'second\\n')
        status = module.main(['--repo', str(self.repo), '--base', 'base',
                '--head', 'proposed', '--peer', 'peer',
                '--peer', 'second-peer', '--fail-on-overlap'])
        self.assertEqual(status, 3)


    def test_dirty_checkout_rejected_without_mutation(self):
        (self.repo / 'untracked.txt').write_text('local edit\\n', encoding='utf-8')
        before = run(self.repo, 'status', '--porcelain')
        exit_code = module.main(['--repo', str(self.repo), '--base', 'base',
                                 '--head', 'proposed', '--require-clean-worktree'])
        self.assertEqual(exit_code, 2)
        self.assertEqual(run(self.repo, 'status', '--porcelain'), before)

    def test_clean_checkout_passes_strict_worktree_gate(self):
        self.assertEqual(module.main(['--repo', str(self.repo), '--base', 'base',
                          '--head', 'proposed', '--require-clean-worktree']), 0)


    def test_reserved_peer_aliases_rejected(self):
        for peer in ('base', 'head'):
            with self.subTest(peer=peer):
                with self.assertRaisesRegex(ValueError, 'reserved'):
                    module.inspect(self.repo, 'base', 'proposed', [peer])

    def test_repeated_peer_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate peer'):
            module.inspect(self.repo, 'base', 'proposed', ['peer', 'peer'])

    def test_head_cannot_duplicate_peer_ref(self):
        with self.assertRaisesRegex(ValueError, 'must be distinct'):
            module.inspect(self.repo, 'base', 'proposed', ['proposed'])

    def test_base_cannot_duplicate_head_ref(self):
        with self.assertRaisesRegex(ValueError, 'must be distinct'):
            module.inspect(self.repo, 'base', 'base', [])

if __name__ == '__main__':
    unittest.main()
