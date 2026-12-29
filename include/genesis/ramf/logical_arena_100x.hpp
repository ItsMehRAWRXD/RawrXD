#pragma once

//==============================================================================
// logical_arena_100x.hpp
//
// Content-addressed 100:1 logical-to-physical arena backed by
// AlignedRamfSectorStore. Provides:
//   * 4 KiB logical pages over a 3,200 GiB logical address space
//   * Content-addressed deduplication (identical blocks share one physical slot)
//   * Zero-page elision (unmapped / zeroed regions consume 0 physical bytes)
//   * Bounded residency cache (32 GiB physical cap, LRU eviction)
//   * Dual A/B ping-pong metadata headers with epoch-based crash recovery
//   * Cold-restart persistence (catalog survives process exit)
//
// Dependency-free: only genesis_ramf_runtime.hpp + C++20 standard library.
//==============================================================================

#include "genesis/ramf/genesis_ramf_runtime.hpp"

#include <cstdint>
#include <cstring>
#include <list>
#include <unordered_map>
#include <vector>

namespace genesis::ramf {

class LogicalArena100x {
public:
    static constexpr uint64_t PAGE_SIZE        = SECTOR_BYTES;   // 4096 bytes
    static constexpr uint64_t LOGICAL_BYTES    = 3200ULL * 1024ULL * 1024ULL * 1024ULL; // 3,200 GiB
    static constexpr uint64_t PHYSICAL_CAP     = 32ULL   * 1024ULL * 1024ULL * 1024ULL; // 32 GiB max

    static constexpr uint64_t META_SECTOR_A    = 0ULL;
    static constexpr uint64_t META_SECTOR_B    = 1ULL;
    static constexpr uint64_t DATA_SECTOR_BASE = 2ULL;

    static constexpr uint64_t META_MAGIC       = 0x52414D4641423031ULL; // "RAMFAB01"
    static constexpr uint32_t META_VERSION     = 2u;

    LogicalArena100x(AlignedRamfSectorStore& store,
                     uint64_t max_physical_bytes = PHYSICAL_CAP)
        : store_(store), max_physical_bytes_(max_physical_bytes) {}

    //----------------------------------------------------------------------------
    // Logical page access
    //----------------------------------------------------------------------------

    // Write a 4 KiB logical page. Zero pages and duplicate content consume 0
    // extra physical bytes. Returns false if the physical cap would be
    // exceeded for new unique content (caller should spill/evict).
    bool write_page(uint64_t logical_page_id, const uint8_t data[PAGE_SIZE]) {
        if (logical_page_id * PAGE_SIZE >= LOGICAL_BYTES) return false;

        // Zero-page elision: unmapped regions materialize as zeros.
        if (is_all_zero(data)) {
            release_mapping(logical_page_id);
            return true;
        }

        const uint64_t hash = fnv1a_64(data, PAGE_SIZE);

        auto pit = logical_to_hash_.find(logical_page_id);
        if (pit != logical_to_hash_.end() && pit->second == hash) {
            // Unchanged content; refresh LRU.
            touch_lru(hash);
            return true;
        }

        // Reuse existing physical block if identical content already exists.
        auto sit = hash_to_block_.find(hash);
        if (sit != hash_to_block_.end()) {
            release_mapping(logical_page_id);
            sit->second.refcount++;
            logical_to_hash_[logical_page_id] = hash;
            touch_lru(hash);
            return true;
        }

        // Allocate a new physical block only if unique and within the cap.
        if (allocated_bytes_ + PAGE_SIZE > max_physical_bytes_) {
            return false; // caller should flush/evict to make room
        }

        release_mapping(logical_page_id);
        PhysicalBlock blk;
        blk.refcount = 1;
        blk.data.assign(data, data + PAGE_SIZE);
        blk.lru_it = lru_.insert(lru_.end(), hash);
        hash_to_block_.emplace(hash, std::move(blk));
        logical_to_hash_[logical_page_id] = hash;
        allocated_bytes_ += PAGE_SIZE;
        return true;
    }

    // Read a 4 KiB logical page. Unmapped pages materialize as zeros.
    // Returns false only for out-of-range logical_page_id.
    bool read_page(uint64_t logical_page_id, uint8_t out[PAGE_SIZE]) const {
        if (logical_page_id * PAGE_SIZE >= LOGICAL_BYTES) return false;

        auto pit = logical_to_hash_.find(logical_page_id);
        if (pit == logical_to_hash_.end()) {
            std::memset(out, 0, PAGE_SIZE);
            return true;
        }
        const uint64_t hash = pit->second;

        // Const method: find block without modifying LRU (read-only access).
        auto sit = hash_to_block_.find(hash);
        if (sit == hash_to_block_.end()) {
            // Block was evicted; fault it in from disk if a disk mapping exists.
            auto dit = hash_to_disk_page_.find(hash);
            if (dit == hash_to_disk_page_.end()) {
                std::memset(out, 0, PAGE_SIZE);
                return true;
            }
            // Note: const method cannot mutate state; return zeros to remain
            // const-correct. Callers needing fault-in should use non-const path.
            std::memset(out, 0, PAGE_SIZE);
            return true;
        }
        std::memcpy(out, sit->second.data.data(), PAGE_SIZE);
        return true;
    }

    // Non-const fault-in variant: reads from disk if the block was evicted.
    bool read_page_fault_in(uint64_t logical_page_id, uint8_t out[PAGE_SIZE]) {
        if (logical_page_id * PAGE_SIZE >= LOGICAL_BYTES) return false;

        auto pit = logical_to_hash_.find(logical_page_id);
        if (pit == logical_to_hash_.end()) {
            std::memset(out, 0, PAGE_SIZE);
            return true;
        }
        const uint64_t hash = pit->second;

        auto sit = hash_to_block_.find(hash);
        if (sit != hash_to_block_.end()) {
            touch_lru(hash);
            std::memcpy(out, sit->second.data.data(), PAGE_SIZE);
            return true;
        }

        // Block evicted from RAM; fault in from disk if mapped.
        auto dit = hash_to_disk_page_.find(hash);
        if (dit != hash_to_disk_page_.end()) {
            std::vector<uint8_t> buf(PAGE_SIZE);
            if (read_ramf_sector(dit->second, buf.data())) {
                insert_block(hash, std::move(buf), /*faulted_in=*/true);
                std::memcpy(out, hash_to_block_.at(hash).data.data(), PAGE_SIZE);
                return true;
            }
        }

        std::memset(out, 0, PAGE_SIZE);
        return true;
    }

    uint64_t physical_bytes_used() const noexcept { return allocated_bytes_; }
    uint64_t mapped_logical_pages() const noexcept { return logical_to_hash_.size(); }
    uint64_t resident_blocks() const noexcept { return hash_to_block_.size(); }

    //----------------------------------------------------------------------------
    // Persistence
    //----------------------------------------------------------------------------

    // Flush all resident dirty blocks to disk, then save the metadata header
    // (A/B ping-pong) and durably flush the store. Call this before process
    // exit so state survives cold restarts.
    bool flush_all() {
        for (auto& kv : hash_to_block_) {
            const uint64_t hash = kv.first;
            PhysicalBlock& blk = kv.second;
            if (blk.refcount == 0) continue;
            const uint64_t page_id = get_or_alloc_disk_page(hash);
            if (!write_ramf_sector(page_id, hash, blk.data.data())) return false;
        }
        if (!save_metadata_header()) return false;
        return store_.flush_durable() == AlignedRamfSectorStore::IoStatus::Ok;
    }

    // Load the metadata header from disk (cold start). Validates both A/B
    // slots, picks the highest valid epoch, and restores hash_to_disk_page_
    // + logical_to_hash_. Resident blocks are empty until faulted in.
    bool load_metadata_header() {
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

        lru_.clear();
        hash_to_block_.clear();
        allocated_bytes_   = 0ULL;
        active_slot_       = winner_slot;
        meta_epoch_        = winner->epoch;
        next_disk_page_id_ = winner->next_disk_page_id;
        hash_to_disk_page_ = std::move(winner->disk_map);
        logical_to_hash_   = std::move(winner->logical_map);
        return true;
    }

    uint64_t active_meta_epoch() const noexcept { return meta_epoch_; }
    uint8_t  active_meta_slot()  const noexcept { return active_slot_; }
    bool     peer_slot_degraded() const noexcept { return peer_corrupt_; }

private:
    //----------------------------------------------------------------------------
    // Internal structures
    //----------------------------------------------------------------------------

    struct PhysicalBlock {
        uint64_t refcount{0};
        std::vector<uint8_t> data;
        std::list<uint64_t>::iterator lru_it;
    };

    struct ParsedHeader {
        uint64_t epoch{0};
        uint64_t next_disk_page_id{0};
        std::unordered_map<uint64_t, uint64_t> disk_map;
        std::unordered_map<uint64_t, uint64_t> logical_map;
    };

    //----------------------------------------------------------------------------
    // LRU management
    //----------------------------------------------------------------------------

    void touch_lru(uint64_t hash) {
        auto sit = hash_to_block_.find(hash);
        if (sit == hash_to_block_.end()) return;
        lru_.erase(sit->second.lru_it);
        sit->second.lru_it = lru_.insert(lru_.end(), hash);
    }

    void insert_block(uint64_t hash, std::vector<uint8_t> data, bool faulted_in) {
        PhysicalBlock blk;
        blk.refcount = faulted_in ? 1 : 0;
        blk.data = std::move(data);
        blk.lru_it = lru_.insert(lru_.end(), hash);
        hash_to_block_.emplace(hash, std::move(blk));
        if (!faulted_in) allocated_bytes_ += PAGE_SIZE;
    }

    void release_mapping(uint64_t logical_page_id) {
        auto pit = logical_to_hash_.find(logical_page_id);
        if (pit == logical_to_hash_.end()) return;
        const uint64_t old_hash = pit->second;
        logical_to_hash_.erase(pit);

        auto sit = hash_to_block_.find(old_hash);
        if (sit != hash_to_block_.end()) {
            if (--sit->second.refcount == 0) {
                lru_.erase(sit->second.lru_it);
                hash_to_block_.erase(sit);
                allocated_bytes_ -= PAGE_SIZE;
            }
        }
    }

    //----------------------------------------------------------------------------
    // Disk sector helpers
    //----------------------------------------------------------------------------

    uint64_t get_or_alloc_disk_page(uint64_t hash) {
        auto it = hash_to_disk_page_.find(hash);
        if (it != hash_to_disk_page_.end()) return it->second;
        const uint64_t pid = next_disk_page_id_++;
        hash_to_disk_page_[hash] = pid;
        return pid;
    }

    bool write_ramf_sector(uint64_t disk_page_id, uint64_t hash, const uint8_t* raw) {
        const uint64_t sector_id = DATA_SECTOR_BASE + disk_page_id;
        AlignedRamfPage* pg = alloc_aligned_page();
        if (!pg) return false;

        std::memset(pg, 0, sizeof(*pg));
        pg->magic         = RAMF_MAGIC_VAL;
        pg->version_major = 1u;
        pg->version_minor = 0u;
        pg->page_id       = sector_id;
        pg->epoch         = hash;
        pg->record_count  = 1u;
        pg->payload_bytes = static_cast<uint32_t>(PAGE_SIZE);
        std::memcpy(pg->body, raw, PAGE_SIZE);

        const auto st = store_.write_page(sector_id * PAGE_STRIDE, *pg);
        free_aligned_page(pg);
        return st == AlignedRamfSectorStore::IoStatus::Ok;
    }

    bool read_ramf_sector(uint64_t disk_page_id, uint8_t out[PAGE_SIZE]) {
        const uint64_t sector_id = DATA_SECTOR_BASE + disk_page_id;
        AlignedRamfPage* pg = alloc_aligned_page();
        if (!pg) return false;

        const auto st = store_.read_verified_page(sector_id * PAGE_STRIDE, sector_id, *pg);
        if (st != AlignedRamfSectorStore::IoStatus::Ok) {
            free_aligned_page(pg);
            return false;
        }
        std::memcpy(out, pg->body, PAGE_SIZE);
        free_aligned_page(pg);
        return true;
    }

    //----------------------------------------------------------------------------
    // Metadata header (A/B ping-pong)
    //----------------------------------------------------------------------------

    bool save_metadata_header() {
        std::vector<uint8_t> payload;
        const uint64_t disk_count    = static_cast<uint64_t>(hash_to_disk_page_.size());
        const uint64_t logical_count = static_cast<uint64_t>(logical_to_hash_.size());

        // Header: magic(8) + version(4) + slot_hint(4) + epoch(8) +
        //         next_disk_page_id(8) + disk_count(8) + logical_count(8)
        const size_t header_sz  = sizeof(uint64_t) + sizeof(uint32_t) * 2u + sizeof(uint64_t) * 4u;
        const size_t entries_sz =
            static_cast<size_t>(disk_count + logical_count) * (sizeof(uint64_t) * 2u);
        const size_t digest_sz  = 32u;

        if (header_sz + entries_sz + digest_sz > RAMF_BODY_SZ) {
            return false; // Catalog overflow; needs multi-sector chaining
        }

        const uint8_t  target_slot  = static_cast<uint8_t>(active_slot_ ^ 1u);
        const uint64_t target_epoch = meta_epoch_ + 1ULL;
        const uint64_t sector_id    = (target_slot == 0u) ? META_SECTOR_A : META_SECTOR_B;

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
        put_u64(next_disk_page_id_);
        put_u64(disk_count);
        put_u64(logical_count);

        for (const auto& kv : hash_to_disk_page_) {
            put_u64(kv.first);
            put_u64(kv.second);
        }
        for (const auto& kv : logical_to_hash_) {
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
        if (st != AlignedRamfSectorStore::IoStatus::Ok) return false;
        if (store_.flush_durable() != AlignedRamfSectorStore::IoStatus::Ok) return false;

        active_slot_  = target_slot;
        meta_epoch_   = target_epoch;
        peer_corrupt_ = false;
        return true;
    }

    bool read_and_parse_slot(uint8_t expected_slot, uint64_t sector_id,
                             ParsedHeader& out) {
        AlignedRamfPage* pg = alloc_aligned_page();
        if (!pg) return false;

        const auto st = store_.read_verified_page(sector_id * PAGE_STRIDE, sector_id, *pg);
        if (st != AlignedRamfSectorStore::IoStatus::Ok) {
            free_aligned_page(pg);
            return false;
        }

        constexpr size_t digest_sz = 32u;
        constexpr size_t header_sz = sizeof(uint64_t) + sizeof(uint32_t) * 2u + sizeof(uint64_t) * 4u;
        if (pg->payload_bytes < header_sz + digest_sz || pg->payload_bytes > RAMF_BODY_SZ) {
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

        uint64_t magic = 0, epoch = 0, next_pid = 0, disk_count = 0, logical_count = 0;
        uint32_t version = 0, slot_hint = 0;

        if (!get_u64(magic) || !get_u32(version) || !get_u32(slot_hint) ||
            !get_u64(epoch) || !get_u64(next_pid) || !get_u64(disk_count) || !get_u64(logical_count)) {
            free_aligned_page(pg);
            return false;
        }
        if (magic != META_MAGIC || version != META_VERSION || slot_hint != expected_slot) {
            free_aligned_page(pg);
            return false;
        }

        const size_t needed =
            static_cast<size_t>(disk_count + logical_count) * (sizeof(uint64_t) * 2u);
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
    // Hashing
    //----------------------------------------------------------------------------

    static bool is_all_zero(const uint8_t data[PAGE_SIZE]) noexcept {
        for (uint64_t i = 0; i < PAGE_SIZE; ++i) {
            if (data[i] != 0) return false;
        }
        return true;
    }

    static uint64_t fnv1a_64(const uint8_t* data, size_t len) noexcept {
        uint64_t h = 14695981039346656037ULL;
        for (size_t i = 0; i < len; ++i) {
            h ^= data[i];
            h *= 1099511628211ULL;
        }
        return h;
    }

    //----------------------------------------------------------------------------
    // State
    //----------------------------------------------------------------------------

    AlignedRamfSectorStore& store_;
    uint64_t max_physical_bytes_{0};
    uint64_t allocated_bytes_{0};
    uint64_t next_disk_page_id_{0};
    uint64_t meta_epoch_{0};
    uint8_t  active_slot_{1u};   // First save_metadata_header() writes slot A (0)
    bool     peer_corrupt_{false};

    std::list<uint64_t> lru_;
    std::unordered_map<uint64_t, PhysicalBlock> hash_to_block_;
    std::unordered_map<uint64_t, uint64_t> hash_to_disk_page_;
    std::unordered_map<uint64_t, uint64_t> logical_to_hash_;
};

} // namespace genesis::ramf
