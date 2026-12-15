"""Actual temporary-file regression tests for release receipt byte binding."""
import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/closure/verify_release_receipt_hashes.py'
spec = importlib.util.spec_from_file_location('receipt_hashes', SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
SHA = 'a' * 40


class ReleaseHashesTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.artifacts = self.root / 'artifacts'
        self.receipts = self.root / 'receipts'
        self.artifacts.mkdir()
        self.receipts.mkdir()
        self.executable = self.artifacts / 'RawrXD-Win32IDE.exe'
        self.executable.write_bytes(b'PE-fixture-not-runnable')
        rows = []
        for name in sorted(mod.REQUIRED_RECEIPTS):
            file = self.receipts / name
            file.write_text('TEST RECEIPT ' + name)
            rows.append({'path': name, 'sha256': hashlib.sha256(file.read_bytes()).hexdigest()})
        self.data = {'commit_sha': SHA, 'certified': 0,
                     'artifacts': [{'name': self.executable.name,
                                    'sha256': hashlib.sha256(self.executable.read_bytes()).hexdigest()}],
                     'receipts': rows}
        self.manifest = self.root / 'manifest.json'
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps(self.data))

    def verify(self):
        return mod.verify(self.manifest, self.artifacts, self.receipts, SHA)

    def test_valid_bytes_accept_smoke_only(self):
        self.assertEqual(self.verify(), (1, 3))

    def test_modified_receipt_rejected(self):
        (self.receipts / 'RECEIPT_001.txt').write_text('tampered')
        with self.assertRaisesRegex(ValueError, 'Hash mismatch'):
            self.verify()

    def test_modified_artifact_rejected(self):
        self.executable.write_bytes(b'modified')
        with self.assertRaisesRegex(ValueError, 'Hash mismatch'):
            self.verify()

    def test_missing_receipt_rejected(self):
        (self.receipts / 'INTEGRATION_RECEIPT.txt').unlink()
        with self.assertRaisesRegex(ValueError, 'Missing'):
            self.verify()

    def test_legacy_receipt_not_optional(self):
        self.data['receipts'].pop()
        self.save()
        with self.assertRaisesRegex(ValueError, 'mandatory legacy'):
            self.verify()

    def test_duplicate_case_insensitive_paths_rejected(self):
        self.data['receipts'].append(dict(self.data['receipts'][0]))
        self.data['receipts'][-1]['path'] = self.data['receipts'][0]['path'].swapcase()
        self.save()
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.verify()

    def test_absolute_or_traversal_rejected(self):
        for value in ('../outside', 'a/../b', '/etc/passwd', 'C:/windows', 'folder\\file'):
            with self.subTest(value=value):
                self.data['receipts'][0]['path'] = value
                self.save()
                with self.assertRaises(ValueError):
                    self.verify()

    def test_symlinked_receipt_rejected(self):
        file = self.receipts / 'RECEIPT_001.txt'
        target = self.root / 'external'
        target.write_bytes(file.read_bytes())
        file.unlink()
        file.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'Redirected'):
            self.verify()

    def test_duplicate_json_keys_rejected(self):
        self.manifest.write_text('{"commit_sha":"' + SHA + '","commit_sha":"' + SHA + '"}')
        with self.assertRaisesRegex(ValueError, 'Duplicate manifest'):
            self.verify()

    def test_wrong_commit_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Manifest does not match'):
            mod.verify(self.manifest, self.artifacts, self.receipts, 'b'*40)

    def test_forced_certification_rejected(self):
        self.data['certified'] = True
        self.save()
        with self.assertRaisesRegex(ValueError, 'falsely requests'):
            self.verify()

    def test_empty_asset_rejected(self):
        self.executable.write_bytes(b'')
        self.data['artifacts'][0]['sha256'] = hashlib.sha256(b'').hexdigest()
        self.save()
        with self.assertRaisesRegex(ValueError, 'Empty release file'):
            self.verify()

    def test_disallow_unknown_artifact_fields(self):
        self.data['artifacts'][0]['fake_status'] = 'PASS'
        self.save()
        with self.assertRaisesRegex(ValueError, 'record structure'):
            self.verify()

    def test_checkout_head_binding(self):
        checkout = self.root / 'source'
        checkout.mkdir()
        subprocess.run(['git', '-C', str(checkout), 'init', '-q'], check=True)
        subprocess.run(['git', '-C', str(checkout), 'config', 'user.name', 'Test'], check=True)
        subprocess.run(['git', '-C', str(checkout), 'config', 'user.email', 'test@example.invalid'], check=True)
        (checkout/'file').write_text('clean')
        subprocess.run(['git', '-C', str(checkout), 'add', 'file'], check=True)
        subprocess.run(['git', '-C', str(checkout), 'commit', '-qm', 'fixture'], check=True)
        actual = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip()
        self.data['commit_sha'] = actual
        self.save()
        self.assertEqual(mod.verify(self.manifest, self.artifacts, self.receipts, actual, checkout), (1, 3))
        (checkout/'file').write_text('dirty')
        with self.assertRaisesRegex(ValueError, 'Tracked source differs'):
            mod.verify(self.manifest, self.artifacts, self.receipts, actual, checkout)


if __name__ == '__main__':
    unittest.main()
