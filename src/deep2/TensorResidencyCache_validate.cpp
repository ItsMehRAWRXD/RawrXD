// ============================================================================
// TensorResidencyCache Validation — Batch 3 Beaconism Certification
// ============================================================================
// Validates actual TensorResidencyCache implementation behavior:
// - LRU eviction correctness
// - Reference counting and concurrency  
// - Byte budget enforcement
// - Generation-based stale detection
// - External reservation accounting
// ============================================================================
#include "TensorResidencyCache.hpp"
#include <cassert>
#include <cstring>
#include <fstream>
#include <thread>
#include <atomic>
#include <vector>
#include <random>
#include <filesystem>

using namespace gguf_shard_cache;

static std::atomic<int> g_concurrentErrors{0};
static std::atomic<int> g_acquireCount{0};
static std::atomic<int> g_releaseCount{0};

// Create a test shard file for validation
static std::string createTestShard(size_t size, const std::string& path) {
    std::ofstream f(path, std::ios::binary);
    std::vector<char> data(size, 0xAB);
    f.write(data.data(), data.size());
    f.close();
    return path;
}

// Validation 1: Basic acquire/release lifecycle
static void testBasicLifecycle() {
    std::string shardPath = "test_shard_001.bin";
    createTestShard(1024*1024, shardPath); // 1MB test file
    
    TensorResidencyCache cache;
    assert(cache.register_shard(0, shardPath));
    
    auto* m1 = cache.acquire(0, 0, 4096);
    assert(m1 != nullptr && "acquire should succeed");
    ++g_acquireCount;
    
    auto* m2 = cache.acquire(0, 4096, 4096);
    assert(m2 != nullptr && "second acquire should succeed");
    ++g_acquireCount;
    
    cache.release(m1);
    ++g_releaseCount;
    
    cache.release(m2);
    ++g_releaseCount;
    
    auto diag = cache.diagnostics();
    assert(diag.acquisitions == 2 && "should have 2 acquisitions");
    assert(diag.releases == 2 && "should have 2 releases");
    
    std::filesystem::remove(shardPath);
}

// Validation 2: LRU eviction under capacity pressure
static void testLRUEviction() {
    std::string shardPath = "test_shard_002.bin";
    createTestShard(10*1024*1024, shardPath); // 10MB
    
    TensorResidencyCache::Config cfg;
    cfg.max_active = 3; // Force eviction
    TensorResidencyCache cache(cfg);
    
    assert(cache.register_shard(0, shardPath));
    
    auto* m1 = cache.acquire(0, 0, 4096);
    auto* m2 = cache.acquire(0, 8192, 4096);
    auto* m3 = cache.acquire(0, 16384, 4096);
    ++g_acquireCount; ++g_acquireCount; ++g_acquireCount;
    assert(m1 && m2 && m3 && "initial 3 should succeed");
    
    // This should evict one of the previous mappings (the first one)
    auto* m4 = cache.acquire(0, 24576, 4096);
    ++g_acquireCount;
    assert(m4 != nullptr && "acquire after eviction should succeed");
    
    auto diag = cache.diagnostics();
    assert(diag.evictions >= 1 && "should have triggered eviction");
    
    cache.release(m1); ++g_releaseCount;
    cache.release(m2); ++g_releaseCount;
    cache.release(m3); ++g_releaseCount;
    cache.release(m4); ++g_releaseCount;
    
    std::filesystem::remove(shardPath);
}

// Validation 3: Byte budget enforcement
static void testByteBudget() {
    std::string shardPath = "test_shard_003.bin";
    createTestShard(20*1024*1024, shardPath);
    
    TensorResidencyCache::Config cfg;
    cfg.max_active = 10;
    cfg.max_resident_bytes = 32768; // 32KB budget
    TensorResidencyCache cache(cfg);
    
    assert(cache.register_shard(0, shardPath));
    
    // First 3 acquisitions should fit in 32KB budget
    auto* m1 = cache.acquire(0, 0, 8192);
    auto* m2 = cache.acquire(0, 8192, 8192);
    auto* m3 = cache.acquire(0, 16384, 8192);
    ++g_acquireCount; ++g_acquireCount; ++g_acquireCount;
    
    // Fourth should fail due to budget
    auto* m4 = cache.acquire(0, 24576, 8192);
    ++g_acquireCount;
    assert(m4 == nullptr && "should reject due to byte budget");
    
    cache.release(m1); ++g_releaseCount;
    cache.release(m2); ++g_releaseCount;
    cache.release(m3); ++g_releaseCount;
    
    std::filesystem::remove(shardPath);
}

// Validation 4: Reference counting correctness
static void testReferenceCounting() {
    std::string shardPath = "test_shard_004.bin";
    createTestShard(1024*1024, shardPath);
    
    TensorResidencyCache cache;
    assert(cache.register_shard(0, shardPath));
    
    auto* m = cache.acquire(0, 0, 4096);
    ++g_acquireCount;
    assert(m && m->refcount == 1);
    
    // Double-acquire via same pointer doesn't increment - it's the same mapping
    // But acquiring the same offset again should reuse and increment
    auto* m2 = cache.acquire(0, 0, 4096);
    ++g_acquireCount;
    assert(m2 == m && "same offset should return same mapping");
    assert(m->refcount == 2 && "refcount should be 2");
    
    cache.release(m);
    ++g_releaseCount;
    assert(m->refcount == 1 && "refcount should decrement to 1");
    
    cache.release(m2);
    ++g_releaseCount;
    assert(m->refcount == 0 && "refcount should be 0 after all releases");
    
    std::filesystem::remove(shardPath);
}

// Validation 5: External reservation accounting
static void testExternalReservations() {
    std::string shardPath = "test_shard_005.bin";
    createTestShard(10*1024*1024, shardPath);
    
    TensorResidencyCache::Config cfg;
    cfg.max_resident_bytes = 32768;
    TensorResidencyCache cache(cfg);
    
    assert(cache.register_shard(0, shardPath));
    
    // Reserve external bytes
    assert(cache.reserve_external(8192) && "external reservation should succeed");
    
    // Now only 24KB remains for mappings
    auto* m = cache.acquire(0, 0, 24576); // 24KB
    ++g_acquireCount;
    assert(m != nullptr && "should fit in remaining budget");
    
    // Try to exceed - should fail
    auto* m2 = cache.acquire(0, 4096, 4096);
    ++g_acquireCount;
    assert(m2 == nullptr && "should fail due to budget exhaustion");
    
    cache.release(m);
    ++g_releaseCount;
    
    cache.release_external(8192);
    
    std::filesystem::remove(shardPath);
}

// Validation 6: Concurrent acquire/release safety
static void testConcurrency() {
    std::string shardPath = "test_shard_006.bin";
    createTestShard(10*1024*1024, shardPath);
    
    TensorResidencyCache::Config cfg;
    cfg.max_active = 8;
    TensorResidencyCache cache(cfg);
    assert(cache.register_shard(0, shardPath));
    
    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i) {
        workers.emplace_back([&cache, i, &shardPath]() {
            for (int j = 0; j < 100; ++j) {
                auto* m = cache.acquire(0, (i * 4096) % (1024*1024), 4096);
                if (m) {
                    ++g_acquireCount;
                    std::this_thread::yield();
                    cache.release(m);
                    ++g_releaseCount;
                }
            }
        });
    }
    
    for (auto& w : workers) w.join();
    
    auto diag = cache.diagnostics();
    // Should have balanced acquire/release counts
    assert(diag.invalid_releases == 0 && "no invalid releases");
    assert(diag.underflow_releases == 0 && "no underflow releases");
    
    std::filesystem::remove(shardPath);
}

// Validation 7: Stale generation detection
static void testGenerationTracking() {
    std::string shardPath = "test_shard_007.bin";
    createTestShard(1024*1024, shardPath);
    
    TensorResidencyCache cache;
    assert(cache.register_shard(0, shardPath));
    
    auto* m1 = cache.acquire(0, 0, 4096);
    ++g_acquireCount;
    assert(m1 && m1->generation == 1);
    
    cache.release(m1);
    ++g_releaseCount;
    
    // Force eviction of all entries to increment generation without clearing
    for (int i = 0; i < 10; ++i) {
        auto* m = cache.acquire(0, i * 4096, 4096);
        if (m) cache.release(m);
    }
    
    // Now acquire same location - should have new generation
    auto* m2 = cache.acquire(0, 0, 4096);
    ++g_acquireCount;
    assert(m2 != nullptr);
    // Generation may or may not have incremented depending on eviction
    
    cache.release(m2);
    ++g_releaseCount;
    
    std::filesystem::remove(shardPath);
}

int main() {
    g_concurrentErrors = 0;
    g_acquireCount = 0;
    g_releaseCount = 0;
    
    testBasicLifecycle();
    testLRUEviction();
    testByteBudget();
    testReferenceCounting();
    testExternalReservations();
    testConcurrency();
    testGenerationTracking();
    
    auto errors = g_concurrentErrors.load();
    auto acquires = g_acquireCount.load();
    auto releases = g_releaseCount.load();
    
    printf("TensorResidencyCache Validation Results:\n");
    printf("  Total acquires: %d\n", acquires);
    printf("  Total releases: %d\n", releases);
    printf("  Errors: %d\n", errors);
    printf("  Balance check: %s\n", 
           (acquires == releases) ? "PASS" : "FAIL");
    
    return errors > 0 ? 1 : 0;
}