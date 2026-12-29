"""Independent smoke-receipt integrity checks using real local git and PE-shaped fixtures.

A structurally valid PE fixture is NOT a runnable GUI. These tests establish
verification logic only, never the runtime behavior of RawrXD-Win32IDE.
"""
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

FILE = Path(__file__).resolve().parents[2] / 'scripts' / 'closure' / 'verify_gui_smoke_receipt.py'
spec = importlib.util.spec_from_file_location('gui_receipt', FILE)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class GuiReceiptTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'checkout'
        self.repo.mkdir()
        self.cmd('init', '-q')
        self.cmd('config', 'user.name', 'Fixture')
        self.cmd('config', 'user.email', 'fixture@example.invalid')
        (self.repo / 'file.cpp').write_text('int main() { return 0; }\n')
        self.cmd('add', '.')
        self.cmd('commit', '-qm', 'initial')
        self.source = self.cmd('rev-parse', 'HEAD')
        self.exe = self.repo / 'build_native' / 'bin' / 'Release' / 'RawrXD-Win32IDE-Native.exe'
        self.exe.parent.mkdir(parents=True)
        data = bytearray(512)
        data[:2] = b'MZ'
        struct.pack_into('<I', data, 0x3c, 0x80)
        data[0x80:0x84] = b'PE\x00\x00'
        struct.pack_into('<H', data, 0x84, 0x8664)
        struct.pack_into('<H', data, 0x86, 1)  # one section
        struct.pack_into('<H', data, 0x94, 0xf0)  # optional-header size
        struct.pack_into('<H', data, 0x96, 0x0002)  # executable-image flag
        struct.pack_into('<H', data, 0x98, 0x20b)
        struct.pack_into('<H', data, 0xdc, 2)  # Windows GUI subsystem
        self.exe.write_bytes(data)
        self.record = {
            'kind': 'native_win32_gui_smoke',
            'source_sha': self.source,
            'executable': str(self.exe),
            'executable_sha256': hashlib.sha256(data).hexdigest(),
            'executable_bytes': len(data),
            'process_id': 321,
            'main_window_handle': 999,
            'elapsed_ms': 125.5,
            'observed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'result': 'GUI_WINDOW_OBSERVED',
            'certification': 'smoke_only'
        }
        self.receipt = self.root / 'gui.json'
        self.save()

    def cmd(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args],
                                       text=True).strip()

    def save(self):
        self.receipt.write_text(json.dumps(self.record), encoding='utf-8')

    def check(self):
        return verifier.check_receipt(self.repo, self.receipt, self.source)

    def test_valid_structural_receipt_is_smoke_only(self):
        self.assertEqual(self.check()['certification'], 'smoke_only')

    def test_changed_binary_rejected(self):
        self.exe.write_bytes(self.exe.read_bytes() + b'garbage')
        with self.assertRaisesRegex(ValueError, 'byte size changed'):
            self.check()

    def test_same_size_binary_mutation_rejected(self):
        data = bytearray(self.exe.read_bytes())
        data[-1] ^= 1
        self.exe.write_bytes(data)
        with self.assertRaisesRegex(ValueError, 'SHA-256 changed'):
            self.check()

    def test_fake_binary_rejected(self):
        self.exe.write_bytes(b'not a PE')
        self.record['executable_sha256'] = hashlib.sha256(b'not a PE').hexdigest()
        self.record['executable_bytes'] = len(b'not a PE')
        self.save()
        with self.assertRaisesRegex(ValueError, 'DOS executable'):
            self.check()

    def test_wrong_source_sha_rejected(self):
        self.record['source_sha'] = 'b' * 40
        self.save()
        with self.assertRaisesRegex(ValueError, 'Receipt source SHA mismatch'):
            self.check()

    def test_dirty_tracked_checkout_rejected(self):
        (self.repo / 'file.cpp').write_text('uncommitted\n')
        with self.assertRaisesRegex(ValueError, 'Tracked checkout'):
            self.check()

    def test_outside_checkout_rejected(self):
        outside = self.root / self.exe.name
        outside.write_bytes(self.exe.read_bytes())
        self.record['executable'] = str(outside)
        self.save()
        with self.assertRaisesRegex(ValueError, 'escapes'):
            self.check()

    def test_explicit_out_of_tree_build_authorized(self):
        # Users often compile on a separate NVMe; receipt path alone must
        # never grant that permission. An explicit trusted root can.
        build = self.root / 'external-build'
        build.mkdir()
        alternate = build / self.exe.name
        alternate.write_bytes(self.exe.read_bytes())
        self.record['executable'] = str(alternate)
        self.save()
        with self.assertRaisesRegex(ValueError, 'escapes'):
            self.check()
        result = verifier.check_receipt(self.repo, self.receipt, self.source,
                                        allowed_build_root=build)
        self.assertEqual(result['certification'], 'smoke_only')

    def test_out_of_tree_wrong_root_fails(self):
        build = self.root / 'external-build'
        other = self.root / 'unrelated-build'
        build.mkdir()
        other.mkdir()
        alternate = build / self.exe.name
        alternate.write_bytes(self.exe.read_bytes())
        self.record['executable'] = str(alternate)
        self.save()
        with self.assertRaisesRegex(ValueError, 'escapes'):
            verifier.check_receipt(self.repo, self.receipt, self.source,
                                   allowed_build_root=other)

    def test_out_of_tree_build_root_rejects_filesystem_root(self):
        with self.assertRaisesRegex(ValueError, 'specific directory'):
            verifier.check_receipt(self.repo, self.receipt, self.source,
                                   allowed_build_root=self.root.anchor)

    def test_wrong_kind_cannot_claim_success(self):
        self.record['certification'] = 'production'
        self.save()
        with self.assertRaisesRegex(ValueError, 'smoke record'):
            self.check()

    def test_missing_window_rejected(self):
        self.record['main_window_handle'] = 0
        self.save()
        with self.assertRaisesRegex(ValueError, 'positive integer'):
            self.check()

    def test_wrong_pe_architecture_rejected(self):
        data = bytearray(self.exe.read_bytes())
        struct.pack_into('<H', data, 0x84, 0x14c)
        self.exe.write_bytes(data)
        self.record['executable_sha256'] = hashlib.sha256(data).hexdigest()
        self.save()
        with self.assertRaisesRegex(ValueError, 'PE architecture'):
            self.check()

    def test_duplicate_json_key_rejected(self):
        self.receipt.write_text('{"source_sha":"a","source_sha":"b"}')
        with self.assertRaisesRegex(ValueError, 'Duplicate receipt key'):
            self.check()

    def test_invalid_timestamp_rejected(self):
        self.record['observed_utc'] = '2026-12-07T07:00:00'
        self.save()
        with self.assertRaisesRegex(ValueError, 'must be UTC'):
            self.check()

    def test_invalid_child_pid_rejected(self):
        self.record['process_id'] = True
        self.save()
        with self.assertRaisesRegex(ValueError, 'positive integer'):
            self.check()


    def rehash(self):
        self.record['executable_sha256'] = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.save()

    def test_console_subsystem_rejected(self):
        data = bytearray(self.exe.read_bytes())
        struct.pack_into('<H', data, 0xdc, 3)
        self.exe.write_bytes(data)
        self.rehash()
        with self.assertRaisesRegex(ValueError, 'Windows GUI'):
            self.check()

    def test_missing_executable_characteristic_rejected(self):
        data = bytearray(self.exe.read_bytes())
        struct.pack_into('<H', data, 0x96, 0)
        self.exe.write_bytes(data)
        self.rehash()
        with self.assertRaisesRegex(ValueError, 'executable image'):
            self.check()

    def test_no_sections_rejected(self):
        data = bytearray(self.exe.read_bytes())
        struct.pack_into('<H', data, 0x86, 0)
        self.exe.write_bytes(data)
        self.rehash()
        with self.assertRaisesRegex(ValueError, 'section count'):
            self.check()

    def test_truncated_section_table_rejected(self):
        data = bytearray(self.exe.read_bytes())
        struct.pack_into('<H', data, 0x86, 10)
        self.exe.write_bytes(data)
        self.rehash()
        with self.assertRaisesRegex(ValueError, 'section table'):
            self.check()

    def test_requested_architecture_mismatch_rejected(self):
        with self.assertRaisesRegex(ValueError, 'requested GUI architecture'):
            verifier.check_receipt(self.repo, self.receipt, self.source, arch='Win32')


    def test_future_timestamp_rejected(self):
        self.record['observed_utc'] = (
            datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=1)).isoformat()
        self.save()
        with self.assertRaisesRegex(ValueError, 'in the future'):
            self.check()


    def test_nonfinite_elapsed_nan_rejected(self):
        self.record['elapsed_ms'] = float('nan')
        self.save()
        with self.assertRaisesRegex(ValueError, 'elapsed time'):
            self.check()

    def test_nonfinite_elapsed_infinity_rejected(self):
        self.record['elapsed_ms'] = float('inf')
        self.save()
        with self.assertRaisesRegex(ValueError, 'elapsed time'):
            self.check()

    def test_linked_build_directory_rejected(self):
        actual = self.repo / 'actual-release'
        actual.mkdir()
        native = actual / self.exe.name
        native.write_bytes(self.exe.read_bytes())
        alias = self.repo / 'linked-build'
        alias.symlink_to(actual, target_is_directory=True)
        self.record['executable'] = str(alias / native.name)
        self.save()
        with self.assertRaisesRegex(ValueError, 'Redirected executable'):
            self.check()

    def test_symlinked_receipt_rejected(self):
        target = self.root / 'real-receipt.json'
        target.write_bytes(self.receipt.read_bytes())
        self.receipt.unlink()
        self.receipt.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'redirected'):
            self.check()

    def test_oversized_receipt_rejected(self):
        self.receipt.write_bytes(b' ' * 65537)
        with self.assertRaisesRegex(ValueError, 'oversized'):
            self.check()


if __name__ == '__main__':
    unittest.main()
