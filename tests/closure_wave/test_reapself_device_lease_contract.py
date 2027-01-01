"""Source-contract regressions for the REAPSELF owned GPU-lease paths.

This guards integration of the actual PackageReader implementation. It is not
a replacement for native runtime CTest, GPU parity, or AMD device-loss tests.
"""
from pathlib import Path
import re
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "src/deep2/ReapSelfContainedCodec.hpp"


class ReapDeviceLeaseContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = SOURCE.read_text(encoding="utf-8")
        begin = text.index("bool decodeRangeToDevice(")
        end = text.index("using AssembleFn", begin)
        cls.acquire = text[begin:end]
        cls.assemble = text[end:text.index("class ScratchLease", end)]

    def test_empty_device_range_rejected(self):
        self.assertIn('if (bytes == 0)', self.acquire)
        self.assertIn('empty_device_range', self.acquire)
        self.assertNotIn('if (bytes == 0) return true', self.acquire)

    def test_caller_owned_output_never_overwritten(self):
        self.assertIn('if (!out.empty()) return false', self.acquire)

    def test_multiple_decoder_paths_apply_owned_lease_gate(self):
        self.assertGreaterEqual(self.acquire.count('acceptOwned('), 5)
        self.assertIn('out.push_back({lease, logical, count})', self.acquire)

    def test_unique_release_on_failure(self):
        self.assertIn('auto releaseAcquired', self.acquire)
        self.assertIn('if (!seen)', self.acquire)
        self.assertIn('gpuLeaseRelease_(lease)', self.acquire)

    def test_duplicate_batch_handle_not_published(self):
        self.assertIn('if (leases[j] == lease)', self.acquire)
        self.assertIn('if (duplicate) { complete = false; continue; }', self.acquire)
        self.assertIn('if (!complete) releaseAcquired();', self.acquire)

    def test_unpublished_handle_retired(self):
        self.assertIn('auto releaseUnpublished', self.acquire)
        self.assertGreaterEqual(self.acquire.count('releaseUnpublished(lease)'), 3)

    def test_assembler_guards_coverage_and_duplicate_leases(self):
        self.assertIn('span.logicalOffset > UINT64_MAX - span.decodedBytes', self.assemble)
        self.assertIn('spans[j].lease == span.lease', self.assemble)
        self.assertIn('cursor != offset + bytes', self.assemble)
        self.assertIn('if (!valid || cursor != offset + bytes)', self.assemble)

    def test_assembler_retires_failing_inputs_uniquely(self):
        self.assertIn('auto releaseUnique', self.assemble)
        self.assertIn('if (!seen) releaseDeviceLease(spans[i].lease)', self.assemble)
        self.assertGreaterEqual(self.assemble.count('releaseUnique();'), 3)

    def test_multiple_fragments_cannot_alias_assembled_output(self):
        self.assertIn('if (spans.size() > 1)', self.assemble)
        self.assertIn('if (span.lease == assembled)', self.assemble)


if __name__ == "__main__":
    unittest.main()
