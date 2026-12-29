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
        readiness_start = data.index('bool ElasticResidencyManager::IsTensorReadyForCompute(')
        readiness_end = data.index('// ============================================================================', readiness_start)
        cls.readiness = data[readiness_start:readiness_end]
        hot_start = data.index('bool ElasticResidencyManager::WaitHotReady(')
        hot_end = data.index('// ============================================================================', hot_start)
        cls.hotwait = data[hot_start:hot_end]
        shutdown_start = data.index('void ElasticResidencyManager::Shutdown()')
        shutdown_end = data.index('if (schedulerThread_.joinable())', shutdown_start)
        cls.shutdown = data[shutdown_start:shutdown_end]
        unbind_start = data.index('void ElasticResidencyManager::UnbindFromGpuCompute(')
        unbind_end = data.index('// ============================================================================', unbind_start)
        cls.unbind = data[unbind_start:unbind_end]
        evict_start = data.index('void ElasticResidencyManager::EvictAllHot()')
        evict_end = data.index('// ============================================================================', evict_start)
        cls.evict = data[evict_start:evict_end]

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


    def test_readiness_rejects_missing_backing_and_shutdown(self):
        for phrase in ('lock(tensorsMutex_)', 'shutdownRequested_.load',
                       't.gpuData && t.gpuBytes != 0',
                       't.stagedData && t.stagedAllocated != 0',
                       't.compressedData && t.compressedAllocated != 0'):
            self.assertIn(phrase, self.readiness)

    def test_hot_wait_predicate_stops_on_failure_and_shutdown(self):
        for phrase in ('stateCv_.wait_until(lock, deadline, terminal)',
                       'ResidencyState::Failed', 'shutdownRequested_.load',
                       'initialized_.load', 't->gpuData != nullptr',
                       't->gpuBytes != 0'):
            self.assertIn(phrase, self.hotwait)

    def test_shutdown_wakes_hot_waiters(self):
        self.assertIn('queueCv_.notify_all();', self.shutdown)
        self.assertIn('stateCv_.notify_all();', self.shutdown)

    def test_native_readiness_regression_covers_cold_warm_shutdown(self):
        for phrase in ('cold tensor cannot claim compute backing',
                       'zero-timeout cold GPU wait is not a success',
                       'warm tensor has real CPU backing',
                       'warm CPU tensor must not falsely claim Hot GPU residency',
                       'shutdown invalidates compute-readiness',
                       'shutdown rejects Hot-ready wait'):
            self.assertIn(phrase, self.native)

    def test_bulk_eviction_avoids_reentrant_lock(self):
        self.assertIn('TryTransitionLocked(t, ResidencyState::Hot, ResidencyState::Evicting)', self.evict)
        self.assertNotIn('TryTransition(t.name,', self.evict)

    def test_bulk_eviction_dispatches_after_releasing_tensor_lock(self):
        self.assertIn('std::vector<std::string> victims;', self.evict)
        self.assertIn('EnqueueRequest(TransferRequest::Type::VramToRam, name, 100)', self.evict)
        self.assertLess(self.evict.index('victims.push_back(t.name);'),
                        self.evict.index('EnqueueRequest('))

    def test_bulk_evict_respects_borrow_and_policy_pins(self):
        for phrase in ('t.policyPinned', 't.leaseCount.load(std::memory_order_acquire) != 0',
                       't.inFlightOps.load(std::memory_order_acquire) != 0',
                       'telemetry_.evictionLeaseSkips.fetch_add'):
            self.assertIn(phrase, self.evict)

    def test_gpu_unbind_respects_borrow_and_transfer(self):
        for phrase in ('t.policyPinned', 't.leaseCount.load(std::memory_order_acquire) != 0',
                       't.inFlightOps.load(std::memory_order_acquire) != 0'):
            self.assertIn(phrase, self.unbind)
        self.assertIn('manager.EvictAllHot();', self.native)
        self.assertIn('manager.UnbindFromGpuCompute("placement-guard");', self.native)

if __name__ == '__main__':
    unittest.main()
