"""Regression tests for strict closure ledger and receipt admission."""
import importlib.util
import ast
import json
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[2] / 'scripts' / 'closure' / 'validate_target_evidence_mandatory_gates.py'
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
                      required_gates=list(validator.POLICY[1]),
                      gates={gate: {'result': 'PASS',
                              'source_sha': ('b' * 40 if gate == 'ci' else SHA),
                              'receipt_uri': 'ci/run'} for gate in validator.POLICY[1]})
        with self.assertRaisesRegex(ValueError, 'mismatched gate'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'01.01': record}}, SHA)

    def test_valid_individual_certification(self):
        changed = ledger().replace('- [ ] **01.01**', '- [x] **01.01**')
        record = dict(status='CERTIFIED', commit_sha=SHA, test='smoke',
                      test_result='PASS', receipt_sha=SHA, receipt_uri='ci/run',
                      required_gates=list(validator.POLICY[1]),
                      gates={name: {'result': 'PASS', 'source_sha': SHA, 'receipt_uri': 'ci/run'}
                             for name in validator.POLICY[1]})
        self.assertEqual(validator.check_evidence(validator.inventory(changed),
           {'source_sha': SHA, 'targets': {'01.01': record}}, SHA), ['01.01'])


    def test_self_selected_ci_only_cannot_certify_beaconism(self):
        target = validator.inventory(ledger())
        record = dict(status='CERTIFIED', commit_sha=SHA, test='smoke',
                      test_result='PASS', receipt_sha=SHA, receipt_uri='ci/run',
                      required_gates=['ci'], gates={'ci': {'result': 'PASS',
                      'source_sha': SHA, 'receipt_uri': 'ci/run'}})
        with self.assertRaisesRegex(ValueError, 'policy-mandated'):
            validator.check_evidence(target, {'source_sha': SHA,
                'targets': {'03.01': record}}, SHA)

    def test_every_batch_has_mandatory_policy(self):
        self.assertEqual(set(validator.POLICY), set(range(1, 32)))
        self.assertTrue(all('ci' in value for value in validator.POLICY.values()))

    def test_duplicate_json_certification_keys_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate JSON'):
            json.loads('{"source_sha":"first","source_sha":"second","targets":{}}',
                       object_pairs_hook=validator.reject_duplicate_keys)

    def test_duplicate_nested_evidence_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate JSON'):
            json.loads('{"targets":{"03.01":{"status":"CERTIFIED","status":"BLOCKED"}}}',
                       object_pairs_hook=validator.reject_duplicate_keys)

    def test_missing_mandated_hardware_evidence_fails(self):
        record = dict(status='CERTIFIED', commit_sha=SHA, test='smoke',
                      test_result='PASS', receipt_sha=SHA, receipt_uri='ci/run',
                      required_gates=['ci', 'concurrency', 'memory_bounds'],
                      gates={gate: {'result': 'PASS', 'source_sha': SHA,
                             'receipt_uri': 'ci/run'}
                             for gate in ('ci', 'concurrency', 'memory_bounds')})
        with self.assertRaisesRegex(ValueError, 'amd_hardware'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'03.01': record}}, SHA)


    def record_for(self, batch, include_binary=True, include_hardware=True):
        gates = {}
        for gate in validator.POLICY[batch]:
            proof = {'result': 'PASS', 'source_sha': SHA, 'receipt_uri': 'ci/run'}
            if gate in validator.ARTIFACT_GATES | validator.HARDWARE_GATES and include_binary:
                proof['binary_sha256'] = 'c' * 64
            if gate in validator.HARDWARE_GATES and include_hardware:
                proof['device_ids'] = ['AMD Radeon AI PRO R9700', 'AMD RX 7800 XT']
                proof['hardware_receipt_sha256'] = 'd' * 64
            gates[gate] = proof
        return dict(status='CERTIFIED', commit_sha=SHA, test='hardware',
                    test_result='PASS', receipt_sha=SHA, receipt_uri='ci/run',
                    required_gates=list(gates), gates=gates)

    def test_beaconism_requires_hardware_identity(self):
        record = self.record_for(3, include_hardware=False)
        with self.assertRaisesRegex(ValueError, 'hardware identity'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'03.01': record}}, SHA)

    def test_gpu_certification_requires_binary_sha256(self):
        record = self.record_for(2, include_binary=False)
        with self.assertRaisesRegex(ValueError, 'binary SHA-256'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'02.01': record}}, SHA)

    def test_hardware_evidence_requires_receipt_digest(self):
        record = self.record_for(3)
        del record['gates']['amd_hardware']['hardware_receipt_sha256']
        with self.assertRaisesRegex(ValueError, 'hardware receipt digest'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'03.01': record}}, SHA)

    def test_hardware_device_ids_cannot_repeat(self):
        record = self.record_for(3)
        record['gates']['amd_hardware']['device_ids'] = ['R9700', 'R9700']
        with self.assertRaisesRegex(ValueError, 'hardware identity'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'03.01': record}}, SHA)

    def test_gui_certification_requires_executable_digest(self):
        record = self.record_for(5)
        record['gates']['native_gui'].pop('binary_sha256')
        with self.assertRaisesRegex(ValueError, 'binary SHA-256'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'05.01': record}}, SHA)

    def test_source_bound_gpu_receipt_schema_accepts_complete_record(self):
        checked = ledger().replace('- [ ] **03.01**', '- [x] **03.01**')
        record = self.record_for(3)
        self.assertEqual(validator.check_evidence(validator.inventory(checked),
            {'source_sha': SHA, 'targets': {'03.01': record}}, SHA), ['03.01'])


    def test_validator_source_parses_as_one_module(self):
        source = MODULE.read_text(encoding='utf-8')
        parsed = ast.parse(source, filename=str(MODULE))
        names = [node for node in parsed.body
                 if isinstance(node, ast.FunctionDef) and node.name == 'check_evidence']
        self.assertEqual(len(names), 1)
        self.assertEqual(source.count("if __name__ == '__main__':"), 1)
        self.assertEqual(source.count("SHA_RE = re.compile"), 1)

    def test_unhashable_required_gate_is_rejected_cleanly(self):
        record = self.record_for(1)
        record['required_gates'] = [['unhashable'], 'ci']
        with self.assertRaisesRegex(ValueError, 'invalid gate identifier'):
            validator.check_evidence(validator.inventory(ledger()),
                {'source_sha': SHA, 'targets': {'01.01': record}}, SHA)

    def test_malformed_sha_regex_rejected(self):
        self.assertIsNone(validator.SHA_RE.fullmatch('a' * 39))
        self.assertIsNone(validator.SHA_RE.fullmatch('a' * 41))
        self.assertIsNotNone(validator.SHA_RE.fullmatch('a' * 40))

if __name__ == '__main__':
    unittest.main()
