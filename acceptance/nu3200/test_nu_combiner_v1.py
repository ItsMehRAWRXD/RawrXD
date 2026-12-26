#!/usr/bin/env python3
"""Synthetic unit tests for NU_COMBINER_CONTRACT_V1; not real-shard acceptance."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nu_combiner_v1 as nu

class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.a = self.root / "a.gguf"
        self.b = self.root / "b.gguf"
        self.a.write_bytes(b"HEAD" + bytes(range(64)))
        self.b.write_bytes(b"GGUF" + b"Z" * 64)

    def tearDown(self):
        self.tmp.cleanup()

    def report(self):
        return {"shards": [
            {"path": str(self.a), "offset_basis": "absolute_file",
             "tensors": [{"name": "a", "qtype": 0, "dims": [4], "offset": 4}]},
            {"path": str(self.b), "offset_basis": "absolute_file",
             "tensors": [{"name": "b", "qtype": 0, "dims": [4], "offset": 4}]},
        ]}

    def test_f32_size(self):
        self.assertEqual(nu.tensor_nbytes(0, [4]), 16)

    def test_q4k_size(self):
        self.assertEqual(nu.tensor_nbytes(12, [256, 2]), 288)

    def test_unknown_quant_rejected(self):
        with self.assertRaises(nu.ContractError):
            nu.tensor_nbytes(999, [256])

    def test_nondivisible_quant_rejected(self):
        with self.assertRaises(nu.ContractError):
            nu.tensor_nbytes(12, [255])

    def test_catalog_and_byte_exact_reads(self):
        tensors, summary = nu.build_catalog(self.report())
        self.assertEqual(summary["tensor_count"], 2)
        self.assertEqual(tensors[0].logical_offset, 0)
        self.assertEqual(tensors[1].logical_offset, 64)
        self.assertEqual(nu.read_logical(tensors, 0, 16), bytes(range(16)))
        self.assertEqual(nu.read_logical(tensors, 64, 16), b"Z" * 16)

    def test_unmapped_alignment_gap_rejected(self):
        tensors, _ = nu.build_catalog(self.report())
        with self.assertRaisesRegex(nu.ContractError, "unmapped"):
            nu.read_logical(tensors, 16, 1)

    def test_data_relative_offset(self):
        report = {"shards": [{
            "path": str(self.a), "offset_basis": "gguf_data_relative", "data_offset": 4,
            "tensors": [{"name": "relative", "qtype": 0, "dims": [4], "offset": 0}],
        }]}
        tensors, _ = nu.build_catalog(report)
        self.assertEqual(tensors[0].file_offset, 4)

    def test_overlap_rejected(self):
        report = {"shards": [{
            "path": str(self.a), "tensors": [
                {"name": "first", "qtype": 0, "dims": [4], "offset": 4},
                {"name": "second", "qtype": 0, "dims": [4], "offset": 8},
            ],
        }]}
        with self.assertRaisesRegex(nu.ContractError, "overlapping"):
            nu.build_catalog(report)

    def test_missing_shard_rejected(self):
        with self.assertRaisesRegex(nu.ContractError, "missing shard"):
            nu.build_catalog({"shards": [{"path": str(self.root / "missing"), "tensors": []}]})

if __name__ == "__main__":
    unittest.main(verbosity=2)
