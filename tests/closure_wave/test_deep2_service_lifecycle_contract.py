"""Source-level contract for Deep2 shared-engine lifecycle synchronization.

These checks prevent accidental removal of production locking. They are not
an execution-level concurrency or model parity certificate.
"""
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "src/deep2/Deep2InferenceService.cpp"

def method(source, name, next_name):
    start = source.index(name)
    end = source.index(next_name, start) if next_name else len(source)
    return source[start:end]

class Deep2ServiceLifecycleContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SOURCE.read_text(encoding="utf-8")

    def test_generation_has_exclusive_lock(self):
        body = method(self.text, "std::string Deep2InferenceService::generateText(",
                      "void Deep2InferenceService::requestCancellation()")
        self.assertIn("lock(generationMutex_)", body)
        self.assertIn("ActiveGuard", body)
        self.assertIn("catch (...)", body)

    def test_model_load_serializes_generation_and_initialization(self):
        body = method(self.text, "bool Deep2InferenceService::loadModel(",
                      "std::string Deep2InferenceService::generateText(")
        self.assertIn("std::scoped_lock lock(initMutex_, generationMutex_)", body)
        self.assertLess(body.index("std::scoped_lock lock"), body.index("engine_.unloadModel()"))

    def test_configuration_serializes_with_engine(self):
        body = method(self.text, "void Deep2InferenceService::configureGeneration(",
                      "void Deep2InferenceService::shutdown()")
        self.assertIn("std::scoped_lock lock(initMutex_, generationMutex_)", body)
        self.assertLess(body.index("std::scoped_lock lock"), body.index("engine_.configureGeneration"))

    def test_shutdown_serializes_without_spin(self):
        body = method(self.text, "void Deep2InferenceService::shutdown()", None)
        self.assertIn("std::scoped_lock lock(initMutex_, generationMutex_)", body)
        self.assertNotIn("while (generationActive_.load())", body)
        self.assertLess(body.index("std::scoped_lock lock"), body.index("engine_.unloadModel()"))

if __name__ == "__main__":
    unittest.main()
