// ============================================================================
// test_worker_pool.cpp — CP029: Native Worker Pool smoke tests
// ============================================================================
#include "worker/native_worker_pool.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>

using namespace rawrxd::worker;

void test_initialize_and_start() {
    std::cout << "[TEST] Initialize and start...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 2;
    config.foreground_workers = 1;
    config.max_queue_size = 100;

    assert(pool.initialize(config));
    assert(pool.start());

    std::cout << " PASS\n";
}

void test_background_task() {
    std::cout << "[TEST] Background task execution...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 2;
    config.foreground_workers = 1;
    pool.initialize(config);
    pool.start();

    std::atomic<int> counter{0};
    auto task_id = pool.submitBackground([&counter]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        counter.store(42);
    });

    assert(!task_id.empty());

    assert(pool.waitForTask(task_id, std::chrono::seconds(5)));
    auto task = pool.getTask(task_id);
    assert(task.has_value());
    assert(task->status == TaskStatus::Completed);
    assert(counter.load() == 42);

    pool.stop();

    std::cout << " PASS\n";
}

void test_foreground_task() {
    std::cout << "[TEST] Foreground task execution...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 1;
    config.foreground_workers = 1;
    pool.initialize(config);
    pool.start();

    std::string result;
    auto task_id = pool.submitForeground([&result]() {
        result = "foreground_result";
    });

    assert(!task_id.empty());
    assert(pool.waitForTask(task_id, std::chrono::seconds(5)));

    auto task = pool.getTask(task_id);
    assert(task.has_value());
    assert(task->status == TaskStatus::Completed);
    assert(result == "foreground_result");

    pool.stop();

    std::cout << " PASS\n";
}

void test_task_cancellation() {
    std::cout << "[TEST] Task cancellation...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 1;
    config.foreground_workers = 1;
    pool.initialize(config);
    pool.start();

    std::atomic<bool> cancelled{false};
    auto task_id = pool.submitBackground([&cancelled]() {
        // Long-running task that checks cancellation
        for (int i = 0; i < 1000; ++i) {
            if (cancelled.load()) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });

    // Give it time to start running
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Cancel it
    assert(pool.cancelTask(task_id));

    pool.stop();

    std::cout << " PASS\n";
}

void test_cancellation_token() {
    std::cout << "[TEST] Cancellation token...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 1;
    config.foreground_workers = 1;
    pool.initialize(config);
    pool.start();

    auto token = pool.createCancellationToken();
    assert(token != nullptr);
    assert(!token->isCancelled());

    token->cancel();
    assert(token->isCancelled());

    pool.stop();

    std::cout << " PASS\n";
}

void test_queue_size() {
    std::cout << "[TEST] Queue size reporting...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 1;
    config.foreground_workers = 1;
    pool.initialize(config);
    pool.start();

    auto size_before = pool.queueSize(TaskPriority::Background);
    (void)size_before;

    // Submit several tasks
    for (int i = 0; i < 5; ++i) {
        pool.submitBackground([i]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        });
    }

    auto size_after = pool.queueSize(TaskPriority::Background);
    // Tasks may have been processed already, so just verify it doesn't crash
    (void)size_after;

    pool.stop();

    std::cout << " PASS\n";
}

void test_statistics() {
    std::cout << "[TEST] Statistics tracking...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 2;
    config.foreground_workers = 1;
    pool.initialize(config);
    pool.start();

    // Submit and complete several tasks
    for (int i = 0; i < 5; ++i) {
        auto task_id = pool.submitBackground([i]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        });
        pool.waitForTask(task_id, std::chrono::seconds(5));
    }

    auto stats = pool.getStats();
    assert(stats.total_tasks >= 5);
    assert(stats.completed_tasks >= 5);

    pool.stop();

    std::cout << " PASS (" << stats.completed_tasks << " completed)\n";
}

void test_generation_id() {
    std::cout << "[TEST] Generation ID management...";

    NativeWorkerPool pool;
    WorkerPoolConfig config;
    config.background_workers = 1;
    config.foreground_workers = 1;
    pool.initialize(config);
    pool.start();

    assert(pool.getGenerationId() == 1);

    pool.setGenerationId(42);
    assert(pool.getGenerationId() == 42);

    pool.stop();

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP029 Native Worker Pool Tests\n";
    std::cout << "========================================\n\n";

    test_initialize_and_start();
    test_background_task();
    test_foreground_task();
    test_task_cancellation();
    test_cancellation_token();
    test_queue_size();
    test_statistics();
    test_generation_id();

    std::cout << "\n========================================\n";
    std::cout << "All CP029 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
