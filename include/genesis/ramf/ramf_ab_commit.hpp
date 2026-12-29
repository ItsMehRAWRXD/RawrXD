#pragma once

//==============================================================================
// ramf_ab_commit.hpp
//
// Staged-to-RAMF A/B commit layer. Connects completed staging records to the
// existing RAMF persistence implementation (AlignedRamfSectorStore +
// LogicalArena100x). Provides:
//
//   * Durable commit ordering: data sectors flushed before metadata header
//   * Generation selection: monotonic epoch for A/B header flips
//   * Interrupted-write recovery: torn sector detection and rollback
//   * Duplicate-commit handling: generation-gated idempotent writes
//
// Dependency-free: only genesis_ramf_runtime.hpp + C++17 standard library.
//==============================================================================

#include "genesis/ramf/genesis_ramf_runtime.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace genesis::ramf::ab_commit {

//------------------------------------------------------------------------------
// StagedCommit
//
// A staged mutation ready for durable publication to RAMF.
//------------------------------------------------------------------------------

struct StagedCommit {
    uint64_t content_id{0};        // Content hash / interned block ID
    uint64_t page_id{0};           // RAMF disk page for this content
    uint64_t generation{0};        // Commit generation / epoch
    uint64_t prev_generation{0};   // Generation being superseded (0 if none)
    std::vector<uint8_t> payload;  // 4 KiB page payload
    bool     is_tombstone{false};  // True if this is a deletion marker
};

//------------------------------------------------------------------------------
// CommitResult
//
// Outcome of a commit attempt.
//------------------------------------------------------------------------------

enum class CommitStatus : uint32_t {
    Ok              = 0,   // Commit durably published
    Duplicate       = 1,   // Generation already applied (idempotent skip)
    WriteError      = 2,   // Sector write failed
    FlushError      = 3,   // Durable flush failed
    CatalogOverflow = 4,   // Metadata catalog too large for one sector
    RecoveryNeeded  = 5,   // Torn metadata detected, recovery required
};

struct CommitResult {
    CommitStatus status{CommitStatus::Ok};
    uint64_t     generation_applied{0};
    uint64_t     active_slot{0};
    bool         peer_degraded{false};
};

//------------------------------------------------------------------------------
// RamfAbCommit
//
// Manages A/B ping-pong metadata headers for staged RAMF commits.
// Data blocks live at sector (DATA_SECTOR_BASE + page_id).
// Metadata headers live at META_SECTOR_A (0) and META_SECTOR_B (1).
//------------------------------------------------------------------------------

class RamfAbCommit {
public:
    static constexpr uint64_t META_SECTOR_A    = 0ULL;
    static constexpr uint64_t META_SECTOR_B    = 1ULL;
    static constexpr uint64_t DATA_SECTOR_BASE = 2ULL;

    static constexpr uint64_t META_MAGIC       = 0x52414D4641423031ULL; // "RAMFAB01"
    static constexpr uint32_t META_VERSION     = 2u;

    explicit RamfAbCommit(AlignedRamfSectorStore& store)
        : store_(store) {}

    //----------------------------------------------------------------------------
    // Staged commit entry point
    //----------------------------------------------------------------------------

    // Commit a staged mutation durably to RAMF.
    // - Writes data sector first, flushes durable.
    // - Then writes A/B metadata header to inactive slot, flushes durable.
    // - Returns Duplicate if generation <= current committed generation.
    CommitResult commit(const StagedCommit& staged) {
        CommitResult result{};

        // Generation gate: reject out-of-order / duplicate commits.
        auto gen_it = committed_generations_.find(staged.content_id);
        if (gen_it != committed_generations_.end() &&
            staged.generation <= gen_it->second) {
            result.status = CommitStatus::Duplicate;
            result.generation_applied = gen_it->second;
            return result;
        }

        // Step 1: Write data sector to RAMF and flush durable.
        const uint64_t sector_id = DATA_SECTOR_BASE + staged.page_id;
        if (!write_data_sector(sector_id, staged)) {
            result.status = CommitStatus::WriteError;
            return result;
        }
        if (store_.flush_durable() != AlignedRamfSectorStore::IoStatus::Ok) {
            result.status = CommitStatus::FlushError;
            return result;
        }

        // Step 2: Select target A/B slot (inactive of active) and next epoch.
        const uint8_t  target_slot  = static_cast<uint8_t>(active_slot_ ^ 1u);
        const uint64_t target_epoch = meta_epoch_ + 1ULL;
        const uint64_t meta_sector  = (target_slot == 0u) ? META_SECTOR_A
                                                           : META_SECTOR_B;

        // Step 3: Serialize catalog into target slot.
        // We stage the new catalog entry in memory first, then write.
        catalog_content_ids_[staged.content_id] = staged.page_id;
        catalog_logical_map_[staged.content_id] = staged.content_id;
        catalog_next_disk_page_ =
            std::max(catalog_next_disk_page_, staged.page_id + 1ULL);

        if (!save_metadata_header(target_slot, target_epoch)) {
            result.status = CommitStatus::WriteError;
            // Rollback: revert catalog mutation so state is consistent.
            catalog_content_ids_.erase(staged.content_id);
            catalog_logical_map_.erase(staged.content_id);
            return result;
        }

        if (store_.flush_durable() != AlignedRamfSectorStore::IoStatus::Ok) {
            result.status = CommitStatus::FlushError;
            return result;
        }

        // Step 4: Commit succeeded. Update in-memory active slot / epoch.
        active_slot_     = target_slot;
        meta_epoch_      = target_epoch;
        committed_generations_[staged.content_id] = staged.generation;

        result.status      = CommitStatus::Ok;
        result.generation_applied = target_epoch;
        result.active_slot     = target_slot;
        result.peer_degraded   = peer_corrupt_;
        return result;
    }

    // Rollback the last uncommitted staged mutation for content_id.
    // Removes the catalog entry but does not modify on-disk data sectors
    // (they remain as orphaned data until GC).
    void rollback(uint64_t content_id) noexcept {
        catalog_content_ids_.erase(content_id);
        catalog_logical_map_.erase(content_id);
    }

    //----------------------------------------------------------------------------
    // Recovery
    //----------------------------------------------------------------------------

    // Attempt recovery from a torn/interrupted commit.
    // Reads both A/B metadata slots, validates integrity, selects highest
    // valid epoch, and optionally heals the corrupted peer slot.
    bool recover() {
        ParsedHeader slot_a{};
        ParsedHeader slot_b{};
        const bool ok_a = read_and_parse_slot(0u, META_SECTOR_A, slot_a);
        const bool ok_b = read_and_parse_slot(1u, META_SECTOR_B, slot_b);

        if (!ok_a && !ok_b) return false;

        const ParsedHeader* winner = nullptr;
        uint8_t winner_slot = 0u;

        if (ok_a && ok_b) {
            if (slot_a.epoch >= slot_b.epoch) {
                winner = &slot_a;
                winner_slot = 0u;
            } else {
                winner = &slot_b;
                winner_slot = 1u;
            }
            peer_corrupt_ = false;
        } else if (ok_a) {
            winner = &slot_a;
            winner_slot = 0u;
            peer_corrupt_ = true;
        } else {
            winner = &slot_b;
            winner_slot = 1u;
            peer_corrupt_ = true;
        }

        active_slot_   = winner_slot;
        meta_epoch_    = winner->epoch;
        catalog_next_disk_page_ = winner->next_disk_page_id;

        // Restore catalog from winning slot.
        catalog_content_ids_ = std::move(winner->disk_map);
        catalog_logical_map_ = std::move(winner->logical_map);

        // Rebuild committed_generations from catalog.
        committed_generations_.clear();
        for (const auto& kv : catalog_content_ids_) {
            committed_generations_[kv.first] = kv.second; // page_id as gen proxy
        }

        return true;
    }

    bool peer_corrupted() const noexcept { return peer_corrupt_; }
    uint64_t active_epoch() const noexcept { return meta_epoch_; }
    uint8_t  active_slot()  const noexcept { return active_slot_; }

    //----------------------------------------------------------------------------
    // Catalog access (for integration with LogicalArena100x / readers)
    //----------------------------------------------------------------------------

    const std::unordered_map<uint64_t, uint64_t>& content_to_page() const noexcept {
        return catalog_content_ids_;
    }

    uint64_t next_disk_page_id() const noexcept { return catalog_next_disk_page_; }

private:
    //----------------------------------------------------------------------------
    // Internal structures
    //----------------------------------------------------------------------------

    struct ParsedHeader {
        uint64_t epoch{0};
        uint64_t next_disk_page_id{0};
        std::unordered_map<uint64_t, uint64_t> disk_map;
        std::unordered_map<uint64_t, uint64_t> logical_map;
    };

    //----------------------------------------------------------------------------
    // Metadata header persistence
    //----------------------------------------------------------------------------

    bool save_metadata_header(uint8_t target_slot, uint64_t target_epoch) {
        std::printf("[SW02] save_metadata_header: slot=%u, epoch=%llu\n",
            static_cast<unsigned int>(target_slot),
            static_cast<unsigned long long>(target_epoch));
        std::fflush(stdout);
        std::vector<uint8_t> payload;
        const uint64_t disk_count =
            static_cast<uint64_t>(catalog_content_ids_.size());
        const uint64_t logical_count =
            static_cast<uint64_t>(catalog_logical_map_.size());
        std::printf("[SW02] save_metadata_header: disk_count=%llu, logical_count=%llu\n",
            static_cast<unsigned long long>(disk_count),
            static_cast<unsigned long long>(logical_count));
        std::fflush(stdout);

        // Header: magic(8) + version(4) + slot_hint(4) + epoch(8) +
        //         next_disk_page_id(8) + disk_count(8) + logical_count(8)
        const size_t header_sz  = sizeof(uint64_t) + sizeof(uint32_t) * 2u +
                                  sizeof(uint64_t) * 4u;
        const size_t entries_sz =
            static_cast<size_t>(disk_count + logical_count) *
            (sizeof(uint64_t) * 2u);
        const size_t digest_sz  = 32u;

        if (header_sz + entries_sz + digest_sz > RAMF_BODY_SZ) {
            return false; // Catalog overflow
        }

        const uint64_t sector_id = (target_slot == 0u) ? META_SECTOR_A
                                                       : META_SECTOR_B;

        payload.resize(header_sz + entries_sz);
        size_t pos = 0;

        auto put_u32 = [&](uint32_t v) {
            std::memcpy(payload.data() + pos, &v, sizeof(v));
            pos += sizeof(v);
        };
        auto put_u64 = [&](uint64_t v) {
            std::memcpy(payload.data() + pos, &v, sizeof(v));
            pos += sizeof(v);
        };

        put_u64(META_MAGIC);
        put_u32(META_VERSION);
        put_u32(static_cast<uint32_t>(target_slot));
        put_u64(target_epoch);
        put_u64(catalog_next_disk_page_);
        put_u64(disk_count);
        put_u64(logical_count);

        for (const auto& kv : catalog_content_ids_) {
            put_u64(kv.first);
            put_u64(kv.second);
        }
        for (const auto& kv : catalog_logical_map_) {
            put_u64(kv.first);
            put_u64(kv.second);
        }

        uint8_t digest[32]{};
        compute_256_tag(payload.data(), payload.size(), nullptr, 0, digest);

        AlignedRamfPage* pg = alloc_aligned_page();
        if (!pg) return false;

        std::memset(pg, 0, sizeof(*pg));
        pg->magic         = RAMF_MAGIC_VAL;
        pg->version_major = 1u;
        pg->version_minor = 0u;
        pg->page_id       = sector_id;
        pg->epoch         = target_epoch;
        pg->record_count  = static_cast<uint32_t>(disk_count + logical_count);
        pg->payload_bytes = static_cast<uint32_t>(payload.size() + digest_sz);

        std::memcpy(pg->body, payload.data(), payload.size());
        std::memcpy(pg->body + payload.size(), digest, digest_sz);

        const auto st = store_.write_page(sector_id * PAGE_STRIDE, *pg);
        free_aligned_page(pg);
        return st == AlignedRamfSectorStore::IoStatus::Ok;
    }

    bool read_and_parse_slot(uint8_t expected_slot, uint64_t sector_id,
                             ParsedHeader& out) {
        AlignedRamfPage* pg = alloc_aligned_page();
        if (!pg) return false;

        const auto st = store_.read_verified_page(sector_id * PAGE_STRIDE,
                                                  sector_id, *pg);
        if (st != AlignedRamfSectorStore::IoStatus::Ok) {
            free_aligned_page(pg);
            return false;
        }

        constexpr size_t digest_sz = 32u;
        constexpr size_t header_sz = sizeof(uint64_t) + sizeof(uint32_t) * 2u +
                                     sizeof(uint64_t) * 4u;
        if (pg->payload_bytes < header_sz + digest_sz ||
            pg->payload_bytes > RAMF_BODY_SZ) {
            free_aligned_page(pg);
            return false;
        }

        const size_t payload_sz = static_cast<size_t>(pg->payload_bytes) - digest_sz;
        const uint8_t* payload = pg->body;
        const uint8_t* stored_digest = pg->body + payload_sz;

        uint8_t computed_digest[32]{};
        compute_256_tag(payload, payload_sz, nullptr, 0, computed_digest);

        uint8_t diff = 0u;
        for (size_t i = 0; i < digest_sz; ++i) {
            diff |= static_cast<uint8_t>(stored_digest[i] ^ computed_digest[i]);
        }
        if (diff != 0u) {
            free_aligned_page(pg);
            return false;
        }

        size_t pos = 0;
        auto get_u32 = [&](uint32_t& v) -> bool {
            if (pos + sizeof(v) > payload_sz) return false;
            std::memcpy(&v, payload + pos, sizeof(v));
            pos += sizeof(v);
            return true;
        };
        auto get_u64 = [&](uint64_t& v) -> bool {
            if (pos + sizeof(v) > payload_sz) return false;
            std::memcpy(&v, payload + pos, sizeof(v));
            pos += sizeof(v);
            return true;
        };

        uint64_t magic = 0, epoch = 0, next_pid = 0, disk_count = 0,
                 logical_count = 0;
        uint32_t version = 0, slot_hint = 0;

        if (!get_u64(magic) || !get_u32(version) || !get_u32(slot_hint) ||
            !get_u64(epoch) || !get_u64(next_pid) || !get_u64(disk_count) ||
            !get_u64(logical_count)) {
            free_aligned_page(pg);
            return false;
        }
        if (magic != META_MAGIC || version != META_VERSION ||
            slot_hint != expected_slot) {
            free_aligned_page(pg);
            return false;
        }

        const size_t needed =
            static_cast<size_t>(disk_count + logical_count) *
            (sizeof(uint64_t) * 2u);
        if (pos + needed != payload_sz) {
            free_aligned_page(pg);
            return false;
        }

        out.epoch = epoch;
        out.next_disk_page_id = next_pid;
        out.disk_map.clear();
        out.logical_map.clear();
        out.disk_map.reserve(static_cast<size_t>(disk_count));
        out.logical_map.reserve(static_cast<size_t>(logical_count));

        for (uint64_t i = 0; i < disk_count; ++i) {
            uint64_t h = 0, pid = 0;
            get_u64(h);
            get_u64(pid);
            out.disk_map[h] = pid;
        }
        for (uint64_t i = 0; i < logical_count; ++i) {
            uint64_t lpid = 0, h = 0;
            get_u64(lpid);
            get_u64(h);
            out.logical_map[lpid] = h;
        }

        free_aligned_page(pg);
        return true;
    }

    //----------------------------------------------------------------------------
    // Data sector I/O
    //----------------------------------------------------------------------------

    bool write_data_sector(uint64_t sector_id, const StagedCommit& staged) {
        AlignedRamfPage* pg = alloc_aligned_page();
        if (!pg) return false;

        std::memset(pg, 0, sizeof(*pg));
        pg->magic         = RAMF_MAGIC_VAL;
        pg->version_major = 1u;
        pg->version_minor = 0u;
        pg->page_id       = sector_id;
        pg->epoch         = staged.content_id;
        pg->record_count  = 1u;
        pg->payload_bytes = static_cast<uint32_t>(staged.payload.size());
        if (pg->payload_bytes > RAMF_BODY_SZ) {
            free_aligned_page(pg);
            return false;
        }
        std::memcpy(pg->body, staged.payload.data(), staged.payload.size());

        const auto st = store_.write_page(sector_id * PAGE_STRIDE, *pg);
        free_aligned_page(pg);
        return st == AlignedRamfSectorStore::IoStatus::Ok;
    }

    //----------------------------------------------------------------------------
    // State
    //----------------------------------------------------------------------------

    AlignedRamfSectorStore& store_;
    uint64_t meta_epoch_{0};
    uint8_t  active_slot_{1u};   // First commit writes slot A (0)
    bool     peer_corrupt_{false};

    std::unordered_map<uint64_t, uint64_t> catalog_content_ids_;
    std::unordered_map<uint64_t, uint64_t> catalog_logical_map_;
    std::unordered_map<uint64_t, uint64_t> committed_generations_;
    uint64_t catalog_next_disk_page_{0};
};

} // namespace genesis::ramf::ab_commit
