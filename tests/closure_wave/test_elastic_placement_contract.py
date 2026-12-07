"""Guard the exact production placement setter/getter against unsafe drift.

This is a source-integration contract, not a substitute for the native
ElasticResidencyManager behavioral test and real dual-AMD stress.
"""
from pathlib import Path
import unittest

CPP = Path(__file__).resolve().parents[2] / 'src/deep2/ElasticResidencyManager.cpp'
NATIVE = Path(__file__).resolve().parent / 'elastic_placement_lease_regression.cpp'


class PlacementContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = CPP.read_text(encoding='utf-8')
        begin = data.index('bool ElasticResidencyManager::SetPlannedPlacement(')
        mid = data.index('std::vector<std::string> ElasticResidencyManager::ListTensorNames()', begin)
        cls.setter = data[begin:mid]
        start = data.index('int ElasticResidencyManager::GetPlannedGpu(')
        end = data.index('// ============================================================================', start)
        cls.getter = data[start:end]
        cls.native = NATIVE.read_text(encoding='utf-8')

    def test_setter_checks_slot_before_mutation(self):
        self.assertIn('if (plannedGpu < -2 || plannedGpu >= 8) return false;', self.setter)

    def test_setter_rejects_shutdown(self):
        self.assertIn('!initialized_.load(std::memory_order_acquire)', self.setter)
        self.assertIn('shutdownRequested_.load(std::memory_order_acquire)', self.setter)

    def test_setter_rejects_borrowed_lease(self):
        self.assertIn('t.leaseCount.load(std::memory_order_acquire) != 0', self.setter)
        self.assertIn('t.inFlightOps.load(std::memory_order_acquire) != 0', self.setter)

    def test_setter_serializes_plan_and_pin(self):
        self.assertIn('lock(tensorsMutex_)', self.setter)
        self.assertLess(self.setter.index('lock(tensorsMutex_)'),
                        self.setter.index('t.plannedGpu = plannedGpu;'))
        self.assertIn('t.policyPinned = pinned;', self.setter)

    def test_getter_uses_same_lock(self):
        self.assertIn('lock(tensorsMutex_)', self.getter)
        self.assertNotIn('auto t = FindTensor(name)', self.getter)

    def test_getter_returns_unset_on_teardown(self):
        self.assertIn('shutdownRequested_.load(std::memory_order_acquire)', self.getter)
        self.assertIn('return -2;', self.getter)

    def test_native_regression_exercises_lease_lifecycle(self):
        for phrase in ('AcquireTensor("placement-guard"', 'ReleaseTensorLease(',
                       'reject placement mutation while borrowed',
                       'reject duplicate retirement', 'allow placement after lease release'):
            self.assertIn(phrase, self.native)

    def test_native_regression_exercises_invalid_shutdown(self):
        self.assertIn('reject placement after shutdown', self.native)
        self.assertIn('no stale placement after shutdown', self.native)


if __name__ == '__main__':
    unittest.main()
