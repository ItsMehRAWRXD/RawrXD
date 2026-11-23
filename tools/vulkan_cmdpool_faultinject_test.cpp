// vulkan_cmdpool_faultinject_test.cpp -- Sprint9 B05-T1/T2
//
// Deterministic fault-injection coverage for
// VulkanCompute::InitializeCommandBufferPool / CleanupCommandBufferPool.
//
// This translation unit is compiled ONLY into the dedicated fault-injection
// target (RAWRXD_VULKAN_FAULT_INJECTION). Production builds never see it, and
// the production VulkanCompute carries no active injection code.
//
// It drives every initialization stage and asserts the fail-closed contract:
//   S1  vkAllocateCommandBuffers failure      -> returns false, pool stays empty
//   S2  vkCreateFence failure at index k       -> returns false, prefix+buffers rolled back
//   S3  std::bad_alloc during prepare          -> returns false, nothing acquired
//   S4  std::bad_alloc during publish          -> returns false, members untouched (empty)
//   S5  pool_size == 0                          -> returns false
//   S6  repeated initialization                -> second call rejected, first pool intact
//   REC  recovery after each failure           -> a clean re-init succeeds
//
// For the publish-failure path (S4) the test verifies actual ownership state
// (command_buffer_pool_ empty AND availability queue empty) and not merely the
// boolean result, then proves the resources were released by re-initializing.
//
// If no usable Vulkan device is present the test reports BLOCKED (exit 2),
// never PASS.

#include <cstdio>
#include <cstdint>

#include "include/vulkan_compute.h"

namespace {
int g_failures = 0;
int g_checks = 0;

void Check(bool ok, const char* what) {
    ++g_checks;
    if (!ok) ++g_failures;
    std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
}
}  // namespace

int main() {
    std::printf("=== RAWRXD B05 command-buffer pool fault injection ===\n");

    VulkanCompute vk;
    if (!vk.Initialize()) {
        std::printf("CMDPOOL_FI_RESULT=BLOCKED (no usable Vulkan device)\n");
        return 2;
    }

    // Initialize() already published a pool of 4; drain it so each stage below
    // starts from the same empty, well-defined state.
    vk.TestCleanupCommandBufferPool();
    Check(!vk.TestPoolPopulated(), "baseline: pool empty after cleanup");
    Check(vk.TestAvailableCount() == 0, "baseline: availability queue empty");

    // --- S5: pool_size == 0 (validation guard) ---
    vk.SetFaultStageForTest(0);
    Check(vk.TestInitCommandBufferPool(0) == false, "S5: pool_size==0 rejected");
    Check(!vk.TestPoolPopulated(), "S5: pool still empty after rejection");

    // --- S1: vkAllocateCommandBuffers failure (before real allocation) ---
    vk.SetFaultStageForTest(1);
    Check(vk.TestInitCommandBufferPool(4) == false, "S1: allocation failure returns false");
    Check(!vk.TestPoolPopulated(), "S1: pool empty after allocation failure (nothing acquired)");
    Check(vk.TestAvailableCount() == 0, "S1: availability queue empty after allocation failure");
    vk.SetFaultStageForTest(0);
    Check(vk.TestInitCommandBufferPool(4) == true, "REC-S1: recovery init succeeds");

    // --- S2: vkCreateFence failure at index 2 (real prefix created) ---
    vk.TestCleanupCommandBufferPool();
    vk.SetFaultStageForTest(2, /*fence_fail_index=*/2);
    Check(vk.TestInitCommandBufferPool(4) == false, "S2: fence failure returns false");
    Check(!vk.TestPoolPopulated(), "S2: pool empty after fence failure (rolled back)");
    Check(vk.TestAvailableCount() == 0, "S2: availability queue empty after fence failure");
    vk.SetFaultStageForTest(0);
    Check(vk.TestInitCommandBufferPool(4) == true, "REC-S2: recovery init succeeds");

    // --- S3: std::bad_alloc during prepare (before any Vulkan allocation) ---
    vk.TestCleanupCommandBufferPool();
    vk.SetFaultStageForTest(3);
    Check(vk.TestInitCommandBufferPool(4) == false, "S3: prepare bad_alloc returns false");
    Check(!vk.TestPoolPopulated(), "S3: pool empty after prepare failure");
    vk.SetFaultStageForTest(0);
    Check(vk.TestInitCommandBufferPool(4) == true, "REC-S3: recovery init succeeds");

    // --- S4: std::bad_alloc during publish (members must be untouched) ---
    vk.TestCleanupCommandBufferPool();
    vk.SetFaultStageForTest(4);
    Check(vk.TestInitCommandBufferPool(4) == false, "S4: publish bad_alloc returns false");
    Check(!vk.TestPoolPopulated(), "S4: command_buffer_pool_ restored empty after publish failure");
    Check(vk.TestAvailableCount() == 0, "S4: availability queue restored empty after publish failure");
    vk.SetFaultStageForTest(0);
    Check(vk.TestInitCommandBufferPool(4) == true, "REC-S4: recovery init succeeds after publish failure");

    // --- S6: repeated initialization while a pool is live ---
    vk.TestCleanupCommandBufferPool();
    vk.SetFaultStageForTest(0);
    Check(vk.TestInitCommandBufferPool(4) == true, "S6: first init succeeds");
    Check(vk.TestPoolPopulated() && vk.TestAvailableCount() == 4, "S6: first pool fully published (4 available)");
    Check(vk.TestInitCommandBufferPool(4) == false, "S6: duplicate init rejected while live");
    Check(vk.TestPoolPopulated() && vk.TestAvailableCount() == 4,
          "S6: first pool unchanged after rejected duplicate (no index duplication)");
    vk.TestCleanupCommandBufferPool();
    Check(!vk.TestPoolPopulated() && vk.TestAvailableCount() == 0,
          "S6: cleanup fully drains pool and queue");

    // Final state: clean. Destructor runs Cleanup() -> CleanupCommandBufferPool()
    // on an empty pool (safe, idempotent).
    std::printf("CMDPOOL_FI_CHECKS=%d CMDPOOL_FI_FAILURES=%d\n", g_checks, g_failures);
    std::printf("CMDPOOL_FI_RESULT=%s (failures=%d)\n",
                g_failures == 0 ? "PASS" : "FAIL", g_failures);
    return g_failures == 0 ? 0 : 1;
}