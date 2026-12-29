#include "RampRecon.h"

#include "../fabric/fabric_store.h"

#include <algorithm>
#include <cstring>
#include <limits>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace rawrxd::reap {

namespace {

constexpr char kRamfPageMagic[4] = {'R', 'A', 'M', 'F'};
constexpr char kProgressMagic[8] = {'R', 'A', 'M', 'P', 'P', 'R', 'G', '1'};

#pragma pack(push, 1)
struct ProgressRecord {
    char          magic[8];
    std::uint32_t version;
    std::uint32_t complete;
    std::uint64_t ramf_pages_total;
    std::uint64_t ramf_pages_processed;
    std::uint64_t records_reconstructed;
    std::uint64_t last_ramf_lba;
    std::uint64_t wal_lsn_at_start;
    std::uint32_t crc32;
};
#pragma pack(pop)
static_assert(sizeof(ProgressRecord) == 60, "ProgressRecord must be 60 bytes");

std::uint32_t crc32_bytes(std::uint32_t crc, const void* data, std::size_t len) noexcept {
    const auto* p = static_cast<const std::uint8_t*>(data);
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= p[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
        }
    }
    return crc;
}

bool file_exists(const std::wstring& path) noexcept {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

RidxPostingStore::TokenDigest digest_for(std::uint64_t token_id) noexcept {
    RidxPostingStore::TokenDigest td{};
    td.sig_hi = token_id;
    td.sig_lo = 0;
    td.bucket_idx = static_cast<std::uint32_t>(token_id & (kRidxBucketCount - 1));
    return td;
}

bool page_is_blank(const RamfPage& page) noexcept {
    const auto* p = reinterpret_cast<const std::uint8_t*>(&page);
    return std::all_of(p, p + sizeof(page), [](std::uint8_t b) { return b == 0; });
}

bool page_is_valid(const RamfPage& page) noexcept {
    return std::memcmp(page.header.magic, kRamfPageMagic, sizeof(kRamfPageMagic)) == 0 &&
           page.header.version == kRamfVersion &&
           page.header.entry_count <= kRamfEntriesPerPage &&
           page.header.crc32 == ramf_page_crc(page);
}

} // namespace

std::uint32_t ramf_page_crc(const RamfPage& page) noexcept {
    RamfPageHeader hdr{};
    std::memcpy(&hdr, &page.header, sizeof(hdr));
    hdr.crc32 = 0;
    const std::size_t count = std::min<std::size_t>(hdr.entry_count, kRamfEntriesPerPage);
    std::uint32_t crc = crc32_bytes(0xFFFFFFFFu, &hdr, sizeof(hdr));
    crc = crc32_bytes(crc, page.entries, count * sizeof(RamfPostingEntry));
    return crc ^ 0xFFFFFFFFu;
}

// ---------------------------------------------------------------------------
// Constructor & Destructor
// ---------------------------------------------------------------------------
RampReconEngine::RampReconEngine(std::uint32_t shard_slot, std::size_t max_resident_pages)
    : shard_slot_(shard_slot),
      max_resident_pages_(std::clamp<std::size_t>(max_resident_pages, kRampMinResidentPages,
                                                  kRidxMaxResidentPages)),
      ridx_staging_pages_(max_resident_pages_ - 4),
      wal_pages_(4),
      ridx_store_(shard_slot_, max_resident_pages_),
      ridx_temp_store_(shard_slot_, ridx_staging_pages_),
      wal_journal_(shard_slot_, wal_pages_) {}

RampReconEngine::~RampReconEngine() {
    close();
}

void RampReconEngine::close() {
    ridx_store_.close();
    ridx_temp_store_.close();
    wal_journal_.close();
    if (ramf_store_ != nullptr) {
        FabricStoreClose(ramf_store_);
        ramf_store_ = nullptr;
    }
    initialized_ = false;
    rebuilding_ = false;
    complete_ = false;
    has_progress_ = false;
    ramf_page_lbas_.clear();
    next_page_idx_ = 0;
}

bool RampReconEngine::open_wal() {
    if (wal_journal_.is_open()) {
        return true;
    }
    if (file_exists(wal_path_)) {
        return wal_journal_.open(wal_path_);
    }
    return wal_journal_.create_or_format(wal_path_, capacity_bytes_);
}

bool RampReconEngine::open_live_for_query() {
    update_peak();
    ridx_temp_store_.close();
    wal_journal_.close();
    rebuilding_ = false;
    if (!ridx_store_.open(ridx_path_)) {
        return false;
    }
    update_peak();
    return true;
}

void RampReconEngine::update_peak() {
    std::size_t combined = 0;
    if (ridx_temp_store_.is_open()) {
        combined += ridx_temp_store_.stats().peak_resident_pages;
    }
    if (wal_journal_.is_open()) {
        combined += wal_journal_.stats().peak_resident_pages;
    }
    if (ridx_store_.is_open()) {
        combined += ridx_store_.stats().peak_resident_pages;
    }
    stats_.peak_resident_pages = std::max(stats_.peak_resident_pages, combined);
}

// ---------------------------------------------------------------------------
// Initialize
// ---------------------------------------------------------------------------
bool RampReconEngine::initialize(const std::wstring& ramf_path,
                                 const std::wstring& ridx_path,
                                 const std::wstring& wal_path,
                                 std::uint64_t        capacity_bytes) {
    close();
    ramf_path_      = ramf_path;
    ridx_path_      = ridx_path;
    ridx_temp_path_ = ridx_path + L".recon_temp";
    wal_path_       = wal_path;
    capacity_bytes_ = capacity_bytes;
    progress_ = RampReconProgress{};
    stats_ = RampReconStats{};

    if (capacity_bytes_ < (kRidxDataStartLba + 1) * kRidxPageSize) {
        return false;
    }

    ramf_store_ = FabricStoreOpen(ramf_path_.c_str());
    if (ramf_store_ == nullptr) {
        return false;
    }

    const ProgressState state = load_progress();
    if (state == ProgressState::kCorrupt) {
        close();
        return false;
    }
    has_progress_ = state == ProgressState::kLoaded;

    const bool live_ok = file_exists(ridx_path_)
        ? ridx_store_.open(ridx_path_)
        : ridx_store_.create_or_format(ridx_path_, capacity_bytes_);
    if (!live_ok) {
        close();
        return false;
    }
    update_peak();
    ridx_store_.close();

    if (!open_wal()) {
        close();
        return false;
    }

    initialized_ = true;
    if (has_progress_ && progress_.reconstruction_complete) {
        if (!open_live_for_query()) {
            close();
            return false;
        }
        complete_ = true;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------
bool RampReconEngine::reconstruct() {
    if (!initialized_ || !begin_rebuild()) {
        return false;
    }
    return run_pages(std::numeric_limits<std::uint64_t>::max());
}

bool RampReconEngine::reconstruct_pages(std::uint64_t max_pages) {
    if (!initialized_ || max_pages == 0) {
        return false;
    }
    if (!rebuilding_) {
        const bool pending = has_progress_ && !progress_.reconstruction_complete;
        if (!(pending ? continue_rebuild() : begin_rebuild())) {
            return false;
        }
    }
    return run_pages(max_pages);
}

bool RampReconEngine::resume() {
    if (!initialized_ || !has_progress_) {
        return false;
    }
    if (complete_) {
        return true;
    }
    if (!rebuilding_ && !continue_rebuild()) {
        return false;
    }
    return run_pages(std::numeric_limits<std::uint64_t>::max());
}

bool RampReconEngine::begin_rebuild() {
    ridx_store_.close();
    ridx_temp_store_.close();
    rebuilding_ = false;
    complete_ = false;

    if (!phase_enumerate_ramf_pages() || !open_wal()) {
        return false;
    }
    // Discard WAL entries left over from an abandoned rebuild.
    wal_journal_.rollback_prepared();
    const Lsn start = wal_journal_.stats().max_lsn;
    if (!wal_journal_.checkpoint(start) || !wal_journal_.commit()) {
        return false;
    }
    if (!ridx_temp_store_.create_or_format(ridx_temp_path_, capacity_bytes_)) {
        return false;
    }

    progress_ = RampReconProgress{};
    progress_.ramf_pages_total = ramf_page_lbas_.size();
    progress_.wal_lsn_at_start = start;
    next_page_idx_ = 0;
    rebuilding_ = true;
    update_peak();
    if (!save_progress()) {
        return false;
    }
    has_progress_ = true;
    return true;
}

bool RampReconEngine::continue_rebuild() {
    ridx_store_.close();
    if (!phase_enumerate_ramf_pages() || !open_wal()) {
        return false;
    }
    if (progress_.ramf_pages_total != ramf_page_lbas_.size() ||
        progress_.ramf_pages_processed > progress_.ramf_pages_total) {
        return false;
    }
    const auto processed = static_cast<std::size_t>(progress_.ramf_pages_processed);
    if (processed > 0 && ramf_page_lbas_[processed - 1] != progress_.last_ramf_lba) {
        return false;
    }

    // A missing staging file means the previous run stopped during promotion.
    if (!file_exists(ridx_temp_path_)) {
        return begin_rebuild();
    }
    if (!ridx_temp_store_.open(ridx_temp_path_)) {
        return false;
    }
    next_page_idx_ = processed;
    rebuilding_ = true;
    if (!replay_wal()) {
        ridx_temp_store_.close();
        rebuilding_ = false;
        return false;
    }
    update_peak();
    return true;
}

bool RampReconEngine::replay_wal() {
    std::vector<WalReplayEntry> pending;
    if (!wal_journal_.pending_entries(pending)) {
        return false;
    }
    if (wal_journal_.rollback_prepared() > 0 && !wal_journal_.commit()) {
        return false;
    }
    for (const WalReplayEntry& item : pending) {
        if (item.entry.op_type != WalOpType::kInsertSlot) {
            continue;
        }
        RidxPostingStore::TokenDigest td{};
        td.bucket_idx = item.entry.bucket_idx;
        td.sig_hi = item.payload.token_sig_hi;
        td.sig_lo = item.payload.token_sig_lo;
        if (!ridx_temp_store_.insert_raw_posting(td, item.payload.record_id_tagged & kRidxRecordIdMask)) {
            return false;
        }
        stats_.wal_entries_replayed++;
    }
    return pending.empty() || ridx_temp_store_.commit();
}

// ---------------------------------------------------------------------------
// RAMF scanning
// ---------------------------------------------------------------------------
bool RampReconEngine::read_ramf_page(std::uint64_t lba, RamfPage& page) const {
    std::uint64_t bytes_read = 0;
    return FabricStoreReadAt(ramf_store_, lba * kRamfPageSize, &page, kRamfPageSize, &bytes_read) != 0 &&
           bytes_read == kRamfPageSize;
}

bool RampReconEngine::phase_enumerate_ramf_pages() {
    ramf_page_lbas_.clear();
    stats_.ramf_pages_scanned = 0;
    const std::uint64_t max_pages = FabricStoreQuerySize(ramf_store_) / kRamfPageSize;
    if (max_pages == 0) {
        return false;
    }
    RamfPage page{};
    for (std::uint64_t lba = 1; lba < max_pages; ++lba) {
        if (!read_ramf_page(lba, page)) {
            return false;
        }
        if (page_is_blank(page)) {
            break;
        }
        if (!page_is_valid(page)) {
            return false;
        }
        ramf_page_lbas_.push_back(lba);
        stats_.ramf_pages_scanned++;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Reconstruction
// ---------------------------------------------------------------------------
bool RampReconEngine::run_pages(std::uint64_t max_pages) {
    std::uint64_t done = 0;
    while (next_page_idx_ < ramf_page_lbas_.size() && done < max_pages) {
        const std::uint64_t lba = ramf_page_lbas_[next_page_idx_];
        if (!reconstruct_single_page(lba)) {
            update_peak();
            return false;
        }
        progress_.ramf_pages_processed++;
        progress_.last_ramf_lba = lba;
        next_page_idx_++;
        done++;
        update_peak();
        if (stats_.peak_resident_pages > max_resident_pages_) {
            return false;
        }
        if (progress_.ramf_pages_processed % kRampCheckpointInterval == 0 &&
            !phase_checkpoint_progress()) {
            return false;
        }
    }
    if (next_page_idx_ < ramf_page_lbas_.size()) {
        return phase_checkpoint_progress();
    }
    return finish_rebuild();
}

bool RampReconEngine::reconstruct_single_page(std::uint64_t ramf_lba) {
    RamfPage page{};
    if (!read_ramf_page(ramf_lba, page) || !page_is_valid(page)) {
        return false;
    }

    // Write-ahead: make the whole page's inserts durable in the WAL first.
    const Lsn txn = wal_journal_.begin_transaction();
    std::uint32_t logged = 0;
    for (std::uint32_t i = 0; i < page.header.entry_count; ++i) {
        const RamfPostingEntry entry = page.entries[i];
        if (!Rambridge::in_range(entry.record_id)) {
            stats_.rambridge_invalid_addrs++;
            continue;
        }
        const auto td = digest_for(entry.token_id);
        RidxPostingSlot slot{};
        slot.token_sig_hi = td.sig_hi;
        slot.token_sig_lo = td.sig_lo;
        slot.record_id_tagged = entry.record_id;
        if (!wal_journal_.log_insert_slot(txn, td.bucket_idx, ramf_lba,
                                          static_cast<std::uint16_t>(i), slot)) {
            return false;
        }
        logged++;
    }
    if (logged > 0 && (!wal_journal_.commit_transaction(txn) || !wal_journal_.commit())) {
        return false;
    }
    stats_.wal_entries_logged += logged;

    for (std::uint32_t i = 0; i < page.header.entry_count; ++i) {
        const RamfPostingEntry entry = page.entries[i];
        if (!Rambridge::in_range(entry.record_id)) {
            continue;
        }
        if (!ridx_temp_store_.insert_raw_posting(digest_for(entry.token_id), entry.record_id)) {
            return false;
        }
        stats_.records_inserted++;
        progress_.records_reconstructed++;
    }

    stats_.ramf_pages_reconstructed++;
    return true;
}

bool RampReconEngine::phase_checkpoint_progress() {
    if (!ridx_temp_store_.commit()) {
        return false;
    }
    if (!wal_journal_.checkpoint(wal_journal_.stats().max_lsn) || !wal_journal_.commit()) {
        return false;
    }
    return save_progress();
}

// ---------------------------------------------------------------------------
// Promotion
// ---------------------------------------------------------------------------
bool RampReconEngine::finish_rebuild() {
    if (progress_.ramf_pages_processed != progress_.ramf_pages_total) {
        return false;
    }
    if (progress_.records_reconstructed > 0 && ridx_temp_store_.stats().live_postings == 0) {
        return false;
    }
    if (!phase_checkpoint_progress() || !promote_temp_to_live()) {
        return false;
    }
    progress_.reconstruction_complete = true;
    if (!save_progress()) {
        progress_.reconstruction_complete = false;
        return false;
    }
    if (!open_live_for_query()) {
        return false;
    }
    complete_ = true;
    return true;
}

bool RampReconEngine::promote_temp_to_live() {
    const std::uint64_t expected = ridx_temp_store_.stats().live_postings;
    if (!ridx_temp_store_.commit()) {
        return false;
    }
    update_peak();
    ridx_temp_store_.close();
    wal_journal_.close();
    rebuilding_ = false;

    // Reopen from disk to confirm the staged index persisted intact.
    if (!ridx_temp_store_.open(ridx_temp_path_)) {
        return false;
    }
    const bool intact = ridx_temp_store_.stats().live_postings == expected;
    ridx_temp_store_.close();
    if (!intact) {
        return false;
    }

    if (!MoveFileExW(ridx_temp_path_.c_str(), ridx_path_.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        // The live index is untouched. Restore the rebuild state for a retry.
        if (open_wal() && ridx_temp_store_.open(ridx_temp_path_)) {
            rebuilding_ = true;
        } else {
            ridx_temp_store_.close();
            wal_journal_.close();
        }
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Progress persistence
// ---------------------------------------------------------------------------
bool RampReconEngine::save_progress() const {
    ProgressRecord rec{};
    std::memcpy(rec.magic, kProgressMagic, sizeof(kProgressMagic));
    rec.version = 1;
    rec.complete = progress_.reconstruction_complete ? 1u : 0u;
    rec.ramf_pages_total = progress_.ramf_pages_total;
    rec.ramf_pages_processed = progress_.ramf_pages_processed;
    rec.records_reconstructed = progress_.records_reconstructed;
    rec.last_ramf_lba = progress_.last_ramf_lba;
    rec.wal_lsn_at_start = progress_.wal_lsn_at_start;
    rec.crc32 = crc32_bytes(0xFFFFFFFFu, &rec, offsetof(ProgressRecord, crc32)) ^ 0xFFFFFFFFu;

    const std::wstring path = wal_path_ + L".progress";
    const std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const bool ok = WriteFile(h, &rec, sizeof(rec), &written, nullptr) && written == sizeof(rec) &&
                    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || !MoveFileExW(tmp.c_str(), path.c_str(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

RampReconEngine::ProgressState RampReconEngine::load_progress() {
    const std::wstring path = wal_path_ + L".progress";
    if (!file_exists(path)) {
        return ProgressState::kMissing;
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return ProgressState::kCorrupt;
    }
    ProgressRecord rec{};
    LARGE_INTEGER size{};
    DWORD got = 0;
    const bool ok = GetFileSizeEx(h, &size) && size.QuadPart == sizeof(rec) &&
                    ReadFile(h, &rec, sizeof(rec), &got, nullptr) && got == sizeof(rec);
    CloseHandle(h);
    if (!ok || std::memcmp(rec.magic, kProgressMagic, sizeof(kProgressMagic)) != 0 ||
        rec.version != 1 || rec.complete > 1 ||
        rec.crc32 != (crc32_bytes(0xFFFFFFFFu, &rec, offsetof(ProgressRecord, crc32)) ^ 0xFFFFFFFFu)) {
        return ProgressState::kCorrupt;
    }
    progress_.ramf_pages_total = rec.ramf_pages_total;
    progress_.ramf_pages_processed = rec.ramf_pages_processed;
    progress_.records_reconstructed = rec.records_reconstructed;
    progress_.last_ramf_lba = rec.last_ramf_lba;
    progress_.wal_lsn_at_start = rec.wal_lsn_at_start;
    progress_.reconstruction_complete = rec.complete == 1;
    return ProgressState::kLoaded;
}

// ---------------------------------------------------------------------------
// Query support
// ---------------------------------------------------------------------------
bool RampReconEngine::is_complete() const noexcept {
    return complete_;
}

RampReconStats RampReconEngine::stats() const noexcept {
    RampReconStats st = stats_;
    if (ridx_store_.is_open()) {
        st.peak_resident_pages = std::max(st.peak_resident_pages, ridx_store_.stats().peak_resident_pages);
    }
    return st;
}

RampReconProgress RampReconEngine::progress() const noexcept {
    return progress_;
}

std::vector<RecordID> RampReconEngine::query(std::string_view token,
                                              std::size_t      top_k,
                                              RecordID         after_record_id) const {
    return ridx_store_.query(token, top_k, after_record_id);
}

std::vector<RecordID> RampReconEngine::query_token_id(std::uint64_t token_id,
                                                       std::size_t   top_k,
                                                       RecordID      after_record_id) const {
    return ridx_store_.query_raw(digest_for(token_id), top_k, after_record_id);
}

} // namespace rawrxd::reap
