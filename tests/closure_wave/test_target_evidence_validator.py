"""Regression tests for strict closure ledger and receipt admission."""
import importlib.util
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[2] / 'scripts' / 'closure' / 'validate_target_evidence.py'
spec = importlib.util.spec_from_file_location('closure_validator', MODULE)
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)
SHA = 'a' * 40
IDS = [f'{i:02d}.{j:02d}' for i in range(1, 32) for j in range(1, 16)]


def ledger():
    return ''.join(
        f'## Batch {i:02d} / 31 — Closure\n' +
        ''.join(f'- [ ] **{i:02d}.{j:02d}** Verify item\n' for j in range(1, 16))
        for i in range(1, 32)
    )


class ClosureEvidenceTest(unittest.TestCase):
    def test_exact_inventory(self):
        self.assertEqual(len(validator.inventory(ledger())), 465)

    def test_missing_target_fails(self):
        with self.assertRaisesRegex(ValueError, 'missing='):
            validator.inventory(ledger().replace('- [ ] **31.15** Verify item\n', ''))

    def test_duplicate_target_fails(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            validator.inventory(ledger() + '- [ ] **01.01** Duplicate\n')

    def test_bad_source_binding_fails(self):
        with self.assertRaisesRegex(ValueError, 'does not match'):
            validator.check_evidence(validator.inventory(ledger()), {'source_sha': 'b' * 40, 'targets': {}}, SHA)

    def test_unverified_checked_target_fails(self):
        changed = ledger().replace('- [ ] **01.01**', '- [x] **01.01**')
        with self.assertRaisesRegex(ValueError, 'without valid'):
            validator.check_evidence(validator.inventory(changed), {'source_sha': SHA, 'targets': {}}, SHA)

    def test_claim_without_gates_fails(self):
        record = dict(status='CERTIFIED', commit_sha=SHA, test='smoke',
                      test_result='PASS', receipt_sha=SHA, receipt_uri='ci/run')
        with self.assertRaisesRegex(ValueError, 'no individually evidenced'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'01.01': record}}, SHA)

    def test_cross_commit_gate_fails(self):
        record = dict(status='CERTIFIED', commit_sha=SHA, test='smoke',
                      test_result='PASS', receipt_sha=SHA, receipt_uri='ci/run',
                      required_gates=['ci'], gates={'ci': {'result': 'PASS',
                      'source_sha': 'b' * 40, 'receipt_uri': 'ci/run'}})
        with self.assertRaisesRegex(ValueError, 'mismatched gate'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'01.01': record}}, SHA)

    def test_valid_individual_certification(self):
        changed = ledger().replace('- [ ] **01.01**', '- [x] **01.01**')
        record = dict(status='CERTIFIED', commit_sha=SHA, test='smoke',
                      test_result='PASS', receipt_sha=SHA, receipt_uri='ci/run',
                      required_gates=['ci'], gates={'ci': {'result': 'PASS',
                      'source_sha': SHA, 'receipt_uri': 'ci/run'}})
        self.assertEqual(validator.check_evidence(validator.inventory(changed),
           {'source_sha': SHA, 'targets': {'01.01': record}}, SHA), ['01.01'])


if __name__ == '__main__':
    unittest.main()
