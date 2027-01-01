#!/usr/bin/env python3
"""Source-contract guard: no unchecked second fallback in chat/FIM execution.

This is static CI coverage, NOT a live provider integration or health test.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src/agentic/BackendRouter.cpp"

METHODS = ("ChatSync", "ChatStream", "FIMSync", "FIMStream")

def body(source: str, method: str) -> str:
    anchor = re.search(
        rf"(?:InferenceResult|bool)\s+BackendRouter::{method}\s*\(",
        source
    )
    if not anchor:
        raise ValueError(f"missing router method {method}")
    opening = source.find("{", anchor.end())
    if opening < 0:
        raise ValueError(f"missing body for {method}")
    depth = 1
    for end in range(opening + 1, len(source)):
        if source[end] == "{":
            depth += 1
        elif source[end] == "}":
            depth -= 1
            if depth == 0:
                return source[opening:end]
    raise ValueError(f"unterminated router method {method}")

class BackendSelectionContract(unittest.TestCase):
    def test_all_four_requests_use_one_authoritative_selection(self):
        code = SOURCE.read_text(encoding="utf-8-sig")
        for method in METHODS:
            with self.subTest(method=method):
                request = body(code, method)
                self.assertEqual(request.count("SelectBackendForRequest(failover_info)"), 1)
                self.assertEqual(request.count("GetBackendPtr(selected)"), 1)
                self.assertNotIn("GetBackendPtr(BackendKind::Ollama)", request)
                self.assertNotIn("did_failover =", request)
                self.assertIn("if (!backend)", request)
                self.assertLess(request.index("if (failover_info)"),
                                request.index("if (!m_initialized.load())"))
    def test_auto_selector_checks_both_health_and_unavailable(self):
        code = SOURCE.read_text(encoding="utf-8-sig")
        start = code.index("BackendKind BackendRouter::SelectBackendForRequest(")
        end = code.index("void BackendRouter::RouteToBackend(", start)
        chooser = code[start:end]
        self.assertIn("m_deep2->CheckHealth()", chooser)
        self.assertIn("m_ollama->CheckHealth()", chooser)
        self.assertIn("AutoRouteChoice::Unavailable", chooser)
        self.assertIn("BackendKind::Unknown", chooser)
        self.assertIn("*failover_info = FailoverInfo{}", chooser)

if __name__ == "__main__":
    unittest.main()
