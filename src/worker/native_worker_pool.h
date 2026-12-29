// ============================================================================
// src/worker/native_worker_pool.h — CP029: Parallel Native Workspace Processing
// ============================================================================
// Native background worker pool, bounded priority queues, priority-based
// scheduling, foreground editor prioritization, cancellation tokens, immutable
// workspace snapshots, generation-aware result publication, backpressure
// handling, and high-resolution performance telemetry.
//
// Native C++17 implementation with zero external dependencies beyond the
// standard library.
//
// Copyright (c) 2026 RawrXD Project — All rights reserved.
// ============================================================================
#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <queue>
#include <memory>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <optional>
#include <functional>
#include <thread>
#include <future>

namespace rawrxd::worker {

// ============================================================================
// Data structures
// ============================================================================

enum class TaskPriority : uint8_t {
    Background = 0,
    Normal = 1,
    Foreground = 2,
    Critical = 3
};

enum class TaskStatus : uint8_t {
    Queued = 0,
    Running = 1,
    Completed = 2,
    Failed = 3,
    Cancelled = 4
};

struct Task {
    std::string task_id;
    std::function<void()> work;
    TaskPriority priority = TaskPriority::Normal;
    TaskStatus status = TaskStatus::Queued;
    std::chrono::steady_clock::time_point queued_at;
    std::optional<std::chrono::steady_clock::time_point> started_at;
    std::optional<std::chrono::steady_clock::time_point> completed_at;
    std::string result;
    std::string error_message;
    bool cancelled = false;
    uint64_t generation_id = 0;
    uint64_t duration_us = 0;
};

struct CancellationToken {
    std::atomic<bool> cancelled{false};

    bool isCancelled() const { return cancelled.load(); }
    void cancel() { cancelled.store(true); }
};

struct WorkerStats {
    uint64_t total_tasks = 0;
    uint64_t completed_tasks = 0;
    uint64_t failed_tasks = 0;
    uint64_t cancelled_tasks = 0;
    uint64_t background_tasks = 0;
    uint64_t foreground_tasks = 0;
    double avg_task_duration_us = 0.0;
    double p95_task_duration_us = 0.0;
    double p99_task_duration_us = 0.0;
    uint64_t max_concurrent_tasks = 0;
    uint64_t current_concurrent_tasks = 0;
    uint64_t backpressure_events = 0;
};

struct WorkerPoolConfig {
    size_t background_workers = 4;
    size_t foreground_workers = 2;
    size_t max_queue_size = 10000;
    uint64_t task_timeout_ms = 30000;
    bool enable_backpressure = true;
};

// ============================================================================
// NativeWorkerPool — CP029 core class
// ============================================================================

class NativeWorkerPool {
public:
    NativeWorkerPool();
    ~NativeWorkerPool();

    // Initialize the worker pool with the given configuration.
    bool initialize(const WorkerPoolConfig& config);

    // Start worker threads.
    bool start();

    // Stop all workers and drain queues.
    void stop();

    // Submit a task for background execution.
    std::string submitBackground(std::function<void()> work,
                                  uint64_t generation_id = 0);

    // Submit a task for foreground (high priority) execution.
    std::string submitForeground(std::function<void()> work,
                                  uint64_t generation_id = 0);

    // Submit a task with explicit priority.
    std::string submit(std::function<void()> work,
                        TaskPriority priority,
                        uint64_t generation_id = 0);

    // Get task status and result.
    std::optional<Task> getTask(const std::string& task_id) const;

    // Wait for a task to complete (with timeout).
    bool waitForTask(const std::string& task_id,
                      std::chrono::milliseconds timeout);

    // Cancel a task.
    bool cancelTask(const std::string& task_id);

    // Create a cancellation token.
    std::shared_ptr<CancellationToken> createCancellationToken();

    // Get current statistics.
    WorkerStats getStats() const;

    // Get number of queued tasks by priority.
    size_t queueSize(TaskPriority priority) const;

    // Set generation ID for result publication gating.
    void setGenerationId(uint64_t generation_id);

    // Get current generation ID.
    uint64_t getGenerationId() const { return m_generation_id; }

private:
    // Internal helpers
    std::string generateTaskId();
    void workerThreadFunc(size_t worker_index, bool is_foreground);
    void processTask(Task& task);
    void updateStatsOnComplete(const Task& task);
    void enforceBackpressure();

    // State
    WorkerPoolConfig m_config;
    std::atomic<bool> m_running{false};

    // Priority queues (higher priority first)
    std::priority_queue<std::pair<uint64_t, std::shared_ptr<Task>>,
                        std::vector<std::pair<uint64_t, std::shared_ptr<Task>>>,
                        std::greater<std::pair<uint64_t, std::shared_ptr<Task>>>>
        m_background_queue;
    std::priority_queue<std::pair<uint64_t, std::shared_ptr<Task>>,
                        std::vector<std::pair<uint64_t, std::shared_ptr<Task>>>,
                        std::greater<std::pair<uint64_t, std::shared_ptr<Task>>>>
        m_foreground_queue;

    mutable std::mutex m_queue_mutex;
    std::condition_variable m_queue_cv;

    std::vector<std::thread> m_workers;
    std::vector<std::shared_ptr<CancellationToken>> m_cancellation_tokens;
    mutable std::mutex m_tokens_mutex;

    std::unordered_map<std::string, std::shared_ptr<Task>> m_tasks;
    mutable std::mutex m_tasks_mutex;

    WorkerStats m_stats;
    std::atomic<uint64_t> m_next_task_id{1};
    std::atomic<uint64_t> m_generation_id{1};
    std::atomic<size_t> m_current_concurrent{0};

    // Sequencing for priority queue (lower sequence = higher priority)
    std::atomic<uint64_t> m_sequence_counter{0};
};

// ============================================================================
// Inline helpers
// ============================================================================

inline std::string NativeWorkerPool::generateTaskId() {
    return "task_" + std::to_string(m_next_task_id.fetch_add(1)) + "_" +
           std::to_string(std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count());
}

} // namespace rawrxd::worker
