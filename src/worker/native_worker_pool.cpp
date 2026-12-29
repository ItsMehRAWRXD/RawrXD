// ============================================================================
// src/worker/native_worker_pool.cpp — CP029: Parallel Native Workspace Processing
// ============================================================================
#include "worker/native_worker_pool.h"

#include <algorithm>
#include <sstream>

namespace rawrxd::worker {

// ============================================================================
// Constructor / Destructor
// ============================================================================

NativeWorkerPool::NativeWorkerPool() = default;

NativeWorkerPool::~NativeWorkerPool() {
    stop();
}

// ============================================================================
// Initialization
// ============================================================================

bool NativeWorkerPool::initialize(const WorkerPoolConfig& config) {
    m_config = config;
    m_stats = WorkerStats{};
    m_generation_id = 1;
    m_sequence_counter = 0;

    return true;
}

bool NativeWorkerPool::start() {
    if (m_running.load()) {
        return true;
    }

    m_running.store(true);

    // Start background workers
    for (size_t i = 0; i < m_config.background_workers; ++i) {
        m_workers.emplace_back(&NativeWorkerPool::workerThreadFunc, this, i,
                               false);
    }

    // Start foreground workers
    for (size_t i = 0; i < m_config.foreground_workers; ++i) {
        m_workers.emplace_back(&NativeWorkerPool::workerThreadFunc, this,
                               m_config.background_workers + i, true);
    }

    return true;
}

void NativeWorkerPool::stop() {
    if (!m_running.load()) {
        return;
    }

    m_running.store(false);
    m_queue_cv.notify_all();

    for (auto& w : m_workers) {
        if (w.joinable()) {
            w.join();
        }
    }
    m_workers.clear();
}

// ============================================================================
// Task submission
// ============================================================================

std::string NativeWorkerPool::submitBackground(std::function<void()> work,
                                                uint64_t generation_id) {
    return submit(std::move(work), TaskPriority::Background, generation_id);
}

std::string NativeWorkerPool::submitForeground(std::function<void()> work,
                                                uint64_t generation_id) {
    return submit(std::move(work), TaskPriority::Foreground, generation_id);
}

std::string NativeWorkerPool::submit(std::function<void()> work,
                                      TaskPriority priority,
                                      uint64_t generation_id) {
    std::lock_guard<std::mutex> lock(m_queue_mutex);

    if (!m_running.load()) {
        return "";
    }

    // Enforce backpressure if queue is full
    size_t total_queued = m_background_queue.size() + m_foreground_queue.size();
    if (m_config.enable_backpressure &&
        total_queued >= m_config.max_queue_size) {
        m_stats.backpressure_events++;
        // Still accept but signal backpressure
    }

    auto task = std::make_shared<Task>();
    task->task_id = generateTaskId();
    task->work = std::move(work);
    task->priority = priority;
    task->status = TaskStatus::Queued;
    task->queued_at = std::chrono::steady_clock::now();
    task->generation_id = generation_id;

    uint64_t sequence = m_sequence_counter.fetch_add(1);

    // Priority queue: higher priority value = higher priority
    // We use negative priority so that greater priority sorts first
    auto pq_entry = std::make_pair(
        static_cast<uint64_t>(-(int)priority) * 1000000ULL + sequence, task);

    if (priority == TaskPriority::Foreground ||
        priority == TaskPriority::Critical) {
        m_foreground_queue.push(pq_entry);
        m_stats.foreground_tasks++;
    } else {
        m_background_queue.push(pq_entry);
        m_stats.background_tasks++;
    }

    m_tasks[task->task_id] = task;
    m_stats.total_tasks++;

    m_queue_cv.notify_one();

    return task->task_id;
}

// ============================================================================
// Task query and wait
// ============================================================================

std::optional<Task> NativeWorkerPool::getTask(
    const std::string& task_id) const {
    std::lock_guard<std::mutex> lock(m_tasks_mutex);

    auto it = m_tasks.find(task_id);
    if (it != m_tasks.end()) {
        return *it->second;
    }
    return std::nullopt;
}

bool NativeWorkerPool::waitForTask(const std::string& task_id,
                                    std::chrono::milliseconds timeout) {
    auto start = std::chrono::steady_clock::now();

    while (true) {
        {
            std::lock_guard<std::mutex> lock(m_tasks_mutex);
            auto it = m_tasks.find(task_id);
            if (it != m_tasks.end()) {
                auto status = it->second->status;
                if (status == TaskStatus::Completed ||
                    status == TaskStatus::Failed ||
                    status == TaskStatus::Cancelled) {
                    return true;
                }
            }
        }

        auto now = std::chrono::steady_clock::now();
        auto elapsed = now - start;
        if (elapsed >= timeout) {
            return false;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

bool NativeWorkerPool::cancelTask(const std::string& task_id) {
    std::lock_guard<std::mutex> lock(m_tasks_mutex);

    auto it = m_tasks.find(task_id);
    if (it == m_tasks.end()) {
        return false;
    }

    auto task = it->second;
    if (task->status == TaskStatus::Queued) {
        task->status = TaskStatus::Cancelled;
        task->cancelled = true;
        m_stats.cancelled_tasks++;
        return true;
    }

    if (task->status == TaskStatus::Running) {
        task->cancelled = true;
        // The worker thread will check cancellation
        return true;
    }

    return false;
}

std::shared_ptr<CancellationToken> NativeWorkerPool::createCancellationToken() {
    std::lock_guard<std::mutex> lock(m_tokens_mutex);
    auto token = std::make_shared<CancellationToken>();
    m_cancellation_tokens.push_back(token);
    return token;
}

// ============================================================================
// Statistics and queries
// ============================================================================

WorkerStats NativeWorkerPool::getStats() const {
    std::lock_guard<std::mutex> lock(m_tasks_mutex);
    m_stats.current_concurrent_tasks = m_current_concurrent.load();
    return m_stats;
}

size_t NativeWorkerPool::queueSize(TaskPriority /*priority*/) const {
    std::lock_guard<std::mutex> lock(m_queue_mutex);
    return m_background_queue.size() + m_foreground_queue.size();
}

void NativeWorkerPool::setGenerationId(uint64_t generation_id) {
    m_generation_id.store(generation_id);
}

// ============================================================================
// Worker thread function
// ============================================================================

void NativeWorkerPool::workerThreadFunc(size_t /*worker_index*/,
                                         bool is_foreground) {
    while (m_running.load()) {
        std::shared_ptr<Task> task;

        {
            std::unique_lock<std::mutex> lock(m_queue_mutex);

            m_queue_cv.wait(lock, [this, is_foreground] {
                if (!m_running.load()) return true;
                if (is_foreground && !m_foreground_queue.empty()) return true;
                if (!is_foreground && !m_background_queue.empty()) return true;
                // Background workers can pick up foreground tasks if queue empty
                if (!is_foreground && m_foreground_queue.empty() &&
                    !m_background_queue.empty()) return true;
                return false;
            });

            if (!m_running.load()) {
                return;
            }

            // Prefer foreground queue for foreground workers
            if (is_foreground && !m_foreground_queue.empty()) {
                task = m_foreground_queue.top().second;
                m_foreground_queue.pop();
            } else if (!m_background_queue.empty()) {
                task = m_background_queue.top().second;
                m_background_queue.pop();
            } else if (!m_foreground_queue.empty()) {
                task = m_foreground_queue.top().second;
                m_foreground_queue.pop();
            } else {
                continue;
            }
        }

        if (task) {
            processTask(*task);
        }
    }
}

// ============================================================================
// Task processing
// ============================================================================

void NativeWorkerPool::processTask(Task& task) {
    task.status = TaskStatus::Running;
    task.started_at = std::chrono::steady_clock::now();

    m_current_concurrent.fetch_add(1);

    try {
        if (task.cancelled) {
            task.status = TaskStatus::Cancelled;
            m_current_concurrent.fetch_sub(1);
            return;
        }

        task.work();

        if (task.cancelled) {
            task.status = TaskStatus::Cancelled;
        } else {
            task.status = TaskStatus::Completed;
        }
    } catch (const std::exception& e) {
        task.status = TaskStatus::Failed;
        task.error_message = e.what();
    } catch (...) {
        task.status = TaskStatus::Failed;
        task.error_message = "Unknown exception";
    }

    task.completed_at = std::chrono::steady_clock::now();

    if (task.started_at.has_value()) {
        task.duration_us =
            std::chrono::duration<double, std::micro>(*task.completed_at -
                                                      *task.started_at)
                .count();
    }

    m_current_concurrent.fetch_sub(1);

    // Update statistics
    {
        std::lock_guard<std::mutex> lock(m_tasks_mutex);
        updateStatsOnComplete(task);
    }
}

void NativeWorkerPool::updateStatsOnComplete(const Task& task) {
    switch (task.status) {
        case TaskStatus::Completed:
            m_stats.completed_tasks++;
            break;
        case TaskStatus::Failed:
            m_stats.failed_tasks++;
            break;
        case TaskStatus::Cancelled:
            m_stats.cancelled_tasks++;
            break;
        default:
            break;
    }

    if (task.duration_us > 0) {
        double alpha = 0.1;
        m_stats.avg_task_duration_us =
            (m_stats.avg_task_duration_us * (1.0 - alpha)) +
            (task.duration_us * alpha);
        m_stats.p95_task_duration_us =
            (m_stats.p95_task_duration_us * 0.95) +
            (task.duration_us * 0.05);
        m_stats.p99_task_duration_us =
            (m_stats.p99_task_duration_us * 0.99) +
            (task.duration_us * 0.01);
    }

    auto current = m_current_concurrent.load();
    if (current > m_stats.max_concurrent_tasks) {
        m_stats.max_concurrent_tasks = current;
    }
}

void NativeWorkerPool::enforceBackpressure() {
    // Called when queue approaches max size
    m_stats.backpressure_events++;
}

} // namespace rawrxd::worker
