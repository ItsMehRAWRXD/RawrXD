"""Temporary Git checkout and structured PE fixtures; no fake runtime GUI PASS."""
import datetime
import hashlib
import importlib.util
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/closure/verify_original_launcher_receipt.py'
spec = importlib.util.spec_from_file_location('launcher_evidence', SCRIPT)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class OriginalLauncherReceiptTests(unittest.TestCase):
    def setUp(self):
        context = tempfile.TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.root = Path(context.name) / 'repo'
        self.root.mkdir()
        self.exe = self.root / 'RawrXD-Win32IDE-Native.exe'
        data = bytearray(1024)
        data[0:2] = b'MZ'
        struct.pack_into('<I', data, 0x3c, 128)
        data[128:132] = b'PE\x00\x00'
        struct.pack_into('<H', data, 132, 0x8664)
        struct.pack_into('<H', data, 134, 1)
        struct.pack_into('<H', data, 148, 240)
        struct.pack_into('<H', data, 150, 2)
        struct.pack_into('<H', data, 152, 0x20b)
        struct.pack_into('<H', data, 152 + 68, 2)
        self.exe.write_bytes(data)
        self.launcher = self.root / 'STARTUP.ps1'
        self.launcher.write_text('# test-only launcher fixture')
        for args in [('init', '-q'), ('config', 'user.name', 'Test'),
                     ('config', 'user.email', 'test@example.invalid'),
                     ('add', 'STARTUP.ps1'), ('commit', '-qm', 'fixture')]:
            subprocess.run(['git', '-C', str(self.root), *args], check=True)
        self.sha = subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'], text=True).strip()
        self.record = dict(kind='original_launcher_gui_lifecycle_smoke',
                           certification='smoke_only', source_sha=self.sha,
                           executable=str(self.exe),
                           executable_sha256=hashlib.sha256(self.exe.read_bytes()).hexdigest(),
                           launcher=str(self.launcher), launcher_process_id=123,
                           native_process_id=124, window_handle=500,
                           close_method='WM_CLOSE', launcher_exit_code=0,
                           native_exit_code=0, elapsed_ms=100.5,
                           observed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                           result='LAUNCHER_GUI_LIFECYCLE_OBSERVED')
        self.receipt = self.root / 'receipt.json'
        self.save()

    def save(self):
        self.receipt.write_text(json.dumps(self.record))

    def check(self, **kwargs):
        return v.check(self.root, self.receipt, self.sha, **kwargs)

    def test_valid_smoke_metadata(self):
        result = self.check()
        self.assertEqual(result['result'], 'LAUNCHER_RECEIPT_INTEGRITY_PASS')
        self.assertEqual(result['certification'], 'smoke_only')

    def test_executable_tampering_rejected(self):
        self.exe.write_bytes(self.exe.read_bytes() + b'X')
        with self.assertRaisesRegex(ValueError, 'no longer matches'):
            self.check()

    def test_dirty_tracked_launcher_rejected(self):
        self.launcher.write_text('modified')
        with self.assertRaisesRegex(ValueError, 'dirty'):
            self.check()

    def test_wrong_source_sha_rejected(self):
        self.record['source_sha'] = 'b' * 40
        self.save()
        with self.assertRaisesRegex(ValueError, 'source SHA mismatch'):
            self.check()

    def test_bad_source_checkout_rejected(self):
        with self.assertRaisesRegex(ValueError, 'differs from checkout HEAD'):
            v.check(self.root, self.receipt, 'c' * 40)

    def test_duplicate_json_key_rejected(self):
        contents = self.receipt.read_text()
        self.receipt.write_text(contents[:-1] + ',"result":"LAUNCHER_GUI_LIFECYCLE_OBSERVED"}')
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.check()

    def test_forged_certification_rejected(self):
        self.record['certification'] = 'production'
        self.save()
        with self.assertRaisesRegex(ValueError, 'lifecycle smoke'):
            self.check()

    def test_mismatched_launcher_path_rejected(self):
        self.record['launcher'] = str(self.exe)
        self.save()
        with self.assertRaisesRegex(ValueError, 'not checkout'):
            self.check()

    def test_identical_process_ids_rejected(self):
        self.record['native_process_id'] = 123
        self.save()
        with self.assertRaisesRegex(ValueError, 'share a PID'):
            self.check()

    def test_bool_pid_rejected(self):
        self.record['native_process_id'] = True
        self.save()
        with self.assertRaisesRegex(ValueError, 'positive integer'):
            self.check()

    def test_nonzero_native_exit_rejected(self):
        self.record['native_exit_code'] = 1
        self.save()
        with self.assertRaisesRegex(ValueError, 'exit cleanly'):
            self.check()

    def test_nan_elapsed_rejected(self):
        self.record['elapsed_ms'] = float('nan')
        self.save()
        with self.assertRaisesRegex(ValueError, 'elapsed time'):
            self.check()

    def test_future_observation_rejected(self):
        self.record['observed_utc'] = (datetime.datetime.now(datetime.timezone.utc)
                                       + datetime.timedelta(days=1)).isoformat()
        self.save()
        with self.assertRaisesRegex(ValueError, 'Future-dated'):
            self.check()

    def test_console_pe_rejected(self):
        contents = bytearray(self.exe.read_bytes())
        struct.pack_into('<H', contents, 152 + 68, 3)
        self.exe.write_bytes(contents)
        self.record['executable_sha256'] = hashlib.sha256(contents).hexdigest()
        self.save()
        with self.assertRaisesRegex(ValueError, 'Windows GUI subsystem'):
            self.check()

    def test_external_build_requires_explicit_authorization(self):
        external = self.root.parent / 'build'
        external.mkdir()
        moved = external / self.exe.name
        self.exe.rename(moved)
        self.record['executable'] = str(moved)
        self.save()
        with self.assertRaisesRegex(ValueError, 'outside authorized'):
            self.check()
        self.assertEqual(self.check(build_root=external)['certification'], 'smoke_only')

    def test_symlinked_executable_rejected(self):
        original = self.root / 'original.exe'
        self.exe.rename(original)
        self.exe.symlink_to(original)
        with self.assertRaisesRegex(ValueError, 'linked native'):
            self.check()

    def test_extra_status_key_rejected(self):
        self.record['hardware_certified'] = True
        self.save()
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            self.check()


if __name__ == '__main__':
    unittest.main()
