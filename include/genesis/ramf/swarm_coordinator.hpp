#pragma once

//==============================================================================
// swarm_coordinator.hpp
//
// Swarm Coordinator: mirror failover, circuit breaking, speed multiplier,
// staged-to-RAMF A/B commit coordination, and iterative DFS dependency
// resolution. Zero external dependencies (C++17 standard library only).
//
// Components:
//   * SpeedMultiplierState   - 1x..9999x earned hit-streak multiplier
//   * MirrorCircuitBreaker   - per-host failure counters + quarantine
//   * PullJob / PullReceipt  - pull job contract with fallback mirrors
//   * PullCoordinator        - lease management, dedup, backoff,
//                              mirror rotation, DFS cycle detection,
//                              staged admission
//==============================================================================

#include <algorithm>
#include <cstdint>
#include <queue>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace genesis::ramf::swarm {

//------------------------------------------------------------------------------
// PullState
//------------------------------------------------------------------------------

enum class PullState : uint8_t {
    Queued       = 0,
    Leased       = 1,
    StagingVerify = 2,
    Committed    = 3,
    Backoff      = 4,
    Failed       = 5,
};

//------------------------------------------------------------------------------
// SpeedMultiplierState
//
// Earned hit-streak speed multiplier (1x to 9999x). Verified pulls increase
// the multiplier; digest failures, lease expiry, or quarantine trips reset
// or decay it back toward 1x.
//------------------------------------------------------------------------------

struct SpeedMultiplierState {
    static constexpr uint32_t kMinMultiplier = 1u;
    static constexpr uint32_t kMaxMultiplier = 9999u;

    uint32_t current{kMinMultiplier};
    uint64_t streak_hits{0};
    uint64_t peak_multiplier{kMinMultiplier};

    uint32_t on_found_hit(uint32_t delta = 1u) noexcept {
        ++streak_hits;
        const uint64_t next =
            static_cast<uint64_t>(current) + static_cast<uint64_t>(delta);
        current = static_cast<uint32_t>(std::min<uint64_t>(next, kMaxMultiplier));
        if (current > peak_multiplier) {
            peak_multiplier = current;
        }
        return current;
    }

    uint32_t on_miss_or_reset(bool hard_reset = true) noexcept {
        streak_hits = 0;
        if (hard_reset) {
            current = kMinMultiplier;
        } else {
            current = std::max<uint32_t>(kMinMultiplier, current / 2u);
        }
        return current;
    }
};

//------------------------------------------------------------------------------
// MirrorCircuitBreaker
//
// Per-host failure counters with exponential backoff quarantine.
// Extracts "scheme://host[:port]" as the per-mirror key.
//------------------------------------------------------------------------------

struct MirrorCircuitConfig {
    uint32_t failure_threshold{3u};        // Consecutive failures before quarantine
    uint64_t base_quarantine_ms{5'000u};   // Initial cooldown window
    uint64_t max_quarantine_ms{300'000u};   // Cap for repeated trips
};

class MirrorCircuitBreaker {
public:
    explicit MirrorCircuitBreaker(MirrorCircuitConfig cfg = {}) : cfg_(cfg) {}

    static std::string extract_host(std::string_view uri) noexcept {
        const auto scheme_pos = uri.find("://");
        std::string_view rest = (scheme_pos == std::string_view::npos)
            ? uri
            : uri.substr(scheme_pos + 3);
        const auto slash_pos = rest.find('/');
        if (slash_pos != std::string_view::npos) {
            rest = rest.substr(0, slash_pos);
        }
        return rest.empty() ? std::string("default") : std::string(rest);
    }

    bool is_quarantined(std::string_view uri, uint64_t now_ms) const noexcept {
        const auto it = hosts_.find(extract_host(uri));
        return it != hosts_.end() && now_ms < it->second.quarantine_until_ms;
    }

    void record_success(std::string_view uri) noexcept {
        Health& h = hosts_[extract_host(uri)];
        h.consecutive_failures = 0u;
        h.quarantine_until_ms = 0u;
        ++h.total_successes;
    }

    // Returns true if this failure tripped (or re-tripped) quarantine.
    bool record_failure(std::string_view uri, uint64_t now_ms) noexcept {
        Health& h = hosts_[extract_host(uri)];
        ++h.consecutive_failures;
        ++h.total_failures;

        if (h.consecutive_failures < cfg_.failure_threshold) {
            return false;
        }

        const uint32_t over = h.consecutive_failures - cfg_.failure_threshold;
        const uint32_t shift = std::min<uint32_t>(over, 16u);
        const uint64_t duration = std::min<uint64_t>(
            cfg_.max_quarantine_ms,
            cfg_.base_quarantine_ms << shift);

        h.quarantine_until_ms = now_ms + duration;
        ++h.quarantine_trips;
        return true;
    }

    uint64_t quarantined_hosts_count(uint64_t now_ms) const noexcept {
        uint64_t count = 0;
        for (const auto& [host, h] : hosts_) {
            (void)host;
            if (now_ms < h.quarantine_until_ms) ++count;
        }
        return count;
    }

private:
    struct Health {
        uint32_t consecutive_failures{0u};
        uint64_t total_failures{0u};
        uint64_t total_successes{0u};
        uint64_t quarantine_trips{0u};
        uint64_t quarantine_until_ms{0u};
    };

    MirrorCircuitConfig cfg_;
    std::unordered_map<std::string, Health> hosts_;
};

//------------------------------------------------------------------------------
// PullJob / PullReceipt
//
// Pull job contract with fallback mirrors. active_mirror_idx is the cursor
// across [source_uri, fallback_uris[0], fallback_uris[1], ...].
//------------------------------------------------------------------------------

struct PullJob {
    uint64_t job_id{0};
    uint64_t content_id{0};
    uint64_t expected_bytes{0};
    uint32_t priority{100};
    uint32_t attempt{0};
    std::string source_uri;                  // Primary / currently leased mirror
    std::vector<std::string> fallback_uris;  // Ordered backup mirrors
    size_t active_mirror_idx{0};             // Cursor across mirror list
    std::vector<uint64_t> dep_ids;
};

struct PullReceipt {
    uint64_t job_id{0};
    uint64_t content_id{0};
    uint64_t bytes_staged{0};
    int32_t  status{0};        // 0 = verified & ready to admit
    bool     digest_ok{false};
};

//------------------------------------------------------------------------------
// PullCoordinator
//
// Lease management, deduplication, DFS cycle detection, mirror rotation,
// staging admission, and speed multiplier coordination.
//------------------------------------------------------------------------------

struct CoordinatorConfig {
    uint64_t lease_ttl_ms{30'000};
    uint64_t max_bytes_in_flight{256ULL * 1024ULL * 1024ULL};
    uint64_t staging_cap_bytes{4ULL * 1024ULL * 1024ULL * 1024ULL};
    uint64_t base_backoff_ms{500};
    uint64_t max_backoff_ms{60'000};
    uint32_t max_attempts{5};
};

class PullCoordinator {
public:
    PullCoordinator(CoordinatorConfig cfg = {},
                    MirrorCircuitConfig mcfg = {})
        : cfg_(cfg), breaker_(mcfg) {}

    // Returns false on dedup hit or cycle rejection.
    bool submit(PullJob job, uint64_t now_ms) {
        if (job.content_id == 0 || committed_.count(job.content_id) ||
            records_.count(job.content_id)) {
            ++dedup_hits_;
            return false;
        }
        if (would_create_cycle(job.content_id, job.dep_ids)) {
            ++cycle_rejections_;
            return false;
        }

        if (job.job_id == 0) job.job_id = ++next_job_id_;
        const uint64_t cid = job.content_id;
        const uint32_t prio = job.priority;
        std::vector<uint64_t> deps = job.dep_ids;

        Record rec{};
        rec.job = std::move(job);
        rec.ready_at_ms = now_ms;
        records_[cid] = std::move(rec);

        for (uint64_t dep : deps) {
            if (!committed_.count(dep)) {
                dependents_[dep].push_back(cid);
            }
        }

        if (deps_satisfied(deps)) {
            enqueue_ready(cid, prio);
        } else {
            records_[cid].state = PullState::Backoff;
            records_[cid].waiting_on_deps = true;
        }
        return true;
    }

    // Reclaims expired leases and promotes eligible backoff entries.
    uint64_t tick(uint64_t now_ms) {
        uint64_t reclaimed = 0;
        for (auto& [cid, rec] : records_) {
            if (rec.state == PullState::Leased && now_ms >= rec.lease_expires_ms) {
                bytes_in_flight_ = sat_sub(bytes_in_flight_, rec.job.expected_bytes);
                breaker_.record_failure(rec.leased_uri, now_ms);
                advance_mirror_cursor(rec.job);
                speed_.on_miss_or_reset(false);

                rec.state = PullState::Backoff;
                rec.waiting_on_deps = false;
                rec.ready_at_ms = now_ms + compute_backoff_ms(rec.job.attempt);
                ++lease_reclaims_;
                ++reclaimed;
            }
            if (rec.state == PullState::Backoff && !rec.waiting_on_deps &&
                now_ms >= rec.ready_at_ms) {
                enqueue_ready(cid, rec.job.priority);
            }
        }
        return reclaimed;
    }

    // Leases the highest-priority healthy mirror job that fits budget caps.
    bool try_lease(const std::string& worker_id, uint64_t now_ms,
                   PullJob& out_job) {
        while (!ready_queue_.empty()) {
            const QueueEntry top = ready_queue_.top();
            ready_queue_.pop();

            auto it = records_.find(top.content_id);
            if (it == records_.end()) continue;
            Record& rec = it->second;
            rec.queued_in_heap = false;
            if (rec.state != PullState::Queued) continue;

            if (!deps_satisfied(rec.job.dep_ids)) {
                rec.state = PullState::Backoff;
                rec.waiting_on_deps = true;
                continue;
            }

            std::string chosen_uri;
            size_t chosen_idx = 0;
            if (!pick_healthy_mirror(rec.job, now_ms, chosen_uri, chosen_idx)) {
                ++all_mirrors_quarantined_;
                rec.state = PullState::Backoff;
                rec.waiting_on_deps = false;
                rec.ready_at_ms = now_ms + cfg_.base_backoff_ms;
                continue;
            }

            const uint64_t need = rec.job.expected_bytes;
            if (bytes_in_flight_ + need > cfg_.max_bytes_in_flight ||
                staging_bytes_used_ + need > cfg_.staging_cap_bytes) {
                enqueue_ready(top.content_id, rec.job.priority);
                return false;
            }

            rec.state = PullState::Leased;
            rec.waiting_on_deps = false;
            rec.owner = worker_id;
            rec.leased_uri = chosen_uri;
            rec.job.active_mirror_idx = chosen_idx;
            rec.lease_expires_ms = now_ms + cfg_.lease_ttl_ms;
            rec.job.attempt += 1;

            bytes_in_flight_ += need;
            staging_bytes_used_ += need;

            out_job = rec.job;
            out_job.source_uri = chosen_uri;
            return true;
        }
        return false;
    }

    // Admits verified staged payload or schedules exponential backoff.
    bool complete(const PullReceipt& receipt, uint64_t now_ms,
                  uint64_t jitter_ms = 0) {
        auto it = records_.find(receipt.content_id);
        if (it == records_.end()) return false;
        Record& rec = it->second;
        if (rec.job.job_id != receipt.job_id || rec.state != PullState::Leased) {
            return false;
        }

        bytes_in_flight_ = sat_sub(bytes_in_flight_, rec.job.expected_bytes);

        if (receipt.status == 0 && receipt.digest_ok) {
            staging_bytes_used_ = sat_sub(staging_bytes_used_,
                                          rec.job.expected_bytes);
            staging_bytes_used_ += receipt.bytes_staged;
            breaker_.record_success(rec.leased_uri);
            speed_.on_found_hit(1u);

            rec.state = PullState::Committed;
            committed_.insert(receipt.content_id);
            wake_dependents(receipt.content_id);
            return true;
        }

        const bool tripped = breaker_.record_failure(rec.leased_uri, now_ms);
        advance_mirror_cursor(rec.job);
        speed_.on_miss_or_reset(!receipt.digest_ok || tripped);
        staging_bytes_used_ = sat_sub(staging_bytes_used_,
                                      rec.job.expected_bytes);

        if (rec.job.attempt >= cfg_.max_attempts) {
            rec.state = PullState::Failed;
            return false;
        }

        rec.state = PullState::Backoff;
        const uint64_t delay = std::min(
            cfg_.max_backoff_ms,
            compute_backoff_ms(rec.job.attempt) +
                (jitter_ms % (cfg_.base_backoff_ms + 1)));
        rec.ready_at_ms = now_ms + delay;
        return true;
    }

    // Call after RAMF A/B epoch persists the staged artifact.
    void release_staging(uint64_t content_id, uint64_t bytes_freed) noexcept {
        staging_bytes_used_ = sat_sub(staging_bytes_used_, bytes_freed);
        records_.erase(content_id);
    }

    PullState state_of(uint64_t content_id) const noexcept {
        auto it = records_.find(content_id);
        if (it != records_.end()) return it->second.state;
        return committed_.count(content_id) ? PullState::Committed
                                            : PullState::Failed;
    }

    uint64_t dedup_hits() const noexcept { return dedup_hits_; }
    uint64_t cycle_rejections() const noexcept { return cycle_rejections_; }
    uint64_t lease_reclaims() const noexcept { return lease_reclaims_; }
    uint64_t digest_rejections() const noexcept {
        return breaker_.quarantined_hosts_count(0); // placeholder
    }
    uint64_t dag_wakeups() const noexcept { return dag_wakeups_; }
    uint32_t speed_multiplier() const noexcept { return speed_.current; }
    uint64_t mirror_rotations() const noexcept { return mirror_rotations_; }
    uint64_t all_mirrors_quarantined() const noexcept {
        return all_mirrors_quarantined_;
    }
    uint64_t bytes_in_flight() const noexcept { return bytes_in_flight_; }
    uint64_t staging_bytes_used() const noexcept { return staging_bytes_used_; }

    // Public wrappers for circuit breaker access in tests
    void record_failure(std::string_view uri, uint64_t now_ms) noexcept {
        breaker_.record_failure(uri, now_ms);
    }
    bool is_quarantined(std::string_view uri, uint64_t now_ms) const noexcept {
        return breaker_.is_quarantined(uri, now_ms);
    }

private:
    enum class DfsColor : uint8_t { Unvisited = 0, Visiting = 1, Visited = 2 };

    struct Record {
        PullJob job;
        PullState state{PullState::Queued};
        bool waiting_on_deps{false};
        bool queued_in_heap{false};
        std::string owner;
        std::string leased_uri;
        uint64_t lease_expires_ms{0};
        uint64_t ready_at_ms{0};
    };

    struct QueueEntry {
        uint32_t priority;
        uint64_t content_id;
        bool operator>(const QueueEntry& o) const noexcept {
            return (priority != o.priority)
                ? (priority > o.priority)
                : (content_id > o.content_id);
        }
    };

    CoordinatorConfig cfg_;
    MirrorCircuitBreaker breaker_;
    SpeedMultiplierState speed_{};

    uint64_t next_job_id_{0};
    uint64_t bytes_in_flight_{0};
    uint64_t staging_bytes_used_{0};
    uint64_t dedup_hits_{0};
    uint64_t cycle_rejections_{0};
    uint64_t lease_reclaims_{0};
    uint64_t mirror_rotations_{0};
    uint64_t all_mirrors_quarantined_{0};
    uint64_t dag_wakeups_{0};

    std::unordered_map<uint64_t, Record> records_;
    std::unordered_map<uint64_t, std::vector<uint64_t>> dependents_;
    std::unordered_set<uint64_t> committed_;
    std::priority_queue<QueueEntry, std::vector<QueueEntry>,
                        std::greater<QueueEntry>> ready_queue_;

    static size_t mirror_count(const PullJob& job) noexcept {
        return (job.source_uri.empty() ? 0u : 1u) + job.fallback_uris.size();
    }

    static std::string_view mirror_at(const PullJob& job,
                                      size_t idx) noexcept {
        if (!job.source_uri.empty()) {
            if (idx == 0u) return job.source_uri;
            --idx;
        }
        return (idx < job.fallback_uris.size())
            ? std::string_view(job.fallback_uris[idx])
            : std::string_view{};
    }

    bool pick_healthy_mirror(const PullJob& job, uint64_t now_ms,
                             std::string& out_uri,
                             size_t& out_idx) const {
        const size_t n = mirror_count(job);
        if (n == 0u) return false;
        const size_t start = job.active_mirror_idx % n;
        for (size_t offset = 0u; offset < n; ++offset) {
            const size_t idx = (start + offset) % n;
            const std::string_view cand = mirror_at(job, idx);
            if (!cand.empty() && !breaker_.is_quarantined(cand, now_ms)) {
                out_uri.assign(cand.data(), cand.size());
                out_idx = idx;
                return true;
            }
        }
        return false;
    }

    void advance_mirror_cursor(PullJob& job) noexcept {
        const size_t n = mirror_count(job);
        if (n > 1u) {
            job.active_mirror_idx = (job.active_mirror_idx + 1u) % n;
            ++mirror_rotations_;
        }
    }

    static uint64_t sat_sub(uint64_t a, uint64_t b) noexcept {
        return (a > b) ? (a - b) : 0ULL;
    }

    bool deps_satisfied(const std::vector<uint64_t>& deps) const noexcept {
        for (uint64_t dep : deps) {
            if (!committed_.count(dep)) return false;
        }
        return true;
    }

    void enqueue_ready(uint64_t cid, uint32_t priority) {
        auto it = records_.find(cid);
        if (it == records_.end() || it->second.queued_in_heap) return;
        it->second.state = PullState::Queued;
        it->second.waiting_on_deps = false;
        it->second.queued_in_heap = true;
        ready_queue_.push(QueueEntry{priority, cid});
    }

    void wake_dependents(uint64_t completed_cid) {
        auto it = dependents_.find(completed_cid);
        if (it == dependents_.end()) return;
        for (uint64_t dep_cid : it->second) {
            auto r_it = records_.find(dep_cid);
            if (r_it == records_.end()) continue;
            Record& dep_rec = r_it->second;
            if (dep_rec.state != PullState::Backoff) continue;
            if (!deps_satisfied(dep_rec.job.dep_ids)) continue;
            enqueue_ready(dep_cid, dep_rec.job.priority);
            ++dag_wakeups_;
        }
        dependents_.erase(it);
    }

    uint64_t compute_backoff_ms(uint32_t attempt) const noexcept {
        const uint32_t shift = std::min<uint32_t>(attempt, 30u);
        return std::min(cfg_.max_backoff_ms,
                        cfg_.base_backoff_ms << shift);
    }

    bool would_create_cycle(uint64_t new_cid,
                            const std::vector<uint64_t>& deps) const {
        for (uint64_t dep : deps) {
            if (dep == new_cid) return true;
        }

        std::unordered_map<uint64_t, DfsColor> color;
        color.reserve(deps.size() * 2u + 4u);

        auto dfs = [&](auto& self, uint64_t node) -> bool {
            if (node == new_cid) return true;
            if (committed_.count(node)) return false;
            const auto it = records_.find(node);
            if (it == records_.end()) return false;

            DfsColor& c = color[node];
            if (c == DfsColor::Visiting) return true;
            if (c == DfsColor::Visited)  return false;

            c = DfsColor::Visiting;
            for (uint64_t next_dep : it->second.job.dep_ids) {
                if (self(self, next_dep)) return true;
            }
            c = DfsColor::Visited;
            return false;
        };

        for (uint64_t dep : deps) {
            if (dfs(dfs, dep)) return true;
        }
        return false;
    }
};

} // namespace genesis::ramf::swarm
