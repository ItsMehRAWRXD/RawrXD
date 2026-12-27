#include "CompactPosting.h"
#include <algorithm>
#include <stdexcept>
#include <sstream>

CompactPostingIndex::CompactPostingIndex(const std::string& /*scope*/)
{
}

CompactPostingIndex::TokenID CompactPostingIndex::get_or_create_token(const std::string& token)
{
    auto it = token_to_id_.find(token);
    if (it != token_to_id_.end())
        return it->second;

    TokenID newId = static_cast<TokenID>(token_to_id_.size());
    token_to_id_.emplace(token, newId);
    id_to_token_.push_back(token);
    return newId;
}

void CompactPostingIndex::add_record(RecordID rec, const std::string& token)
{
    TokenID tid = get_or_create_token(token);
    auto& vec = postings_[tid];
    auto pos = std::lower_bound(vec.begin(), vec.end(), rec);
    if (pos == vec.end() || *pos != rec) {
        vec.insert(pos, rec);
    }
}

void CompactPostingIndex::remove_record(RecordID rec, const std::string& token)
{
    auto it = token_to_id_.find(token);
    if (it == token_to_id_.end()) return;
    TokenID tid = it->second;
    auto& vec = postings_[tid];
    auto pos = std::lower_bound(vec.begin(), vec.end(), rec);
    if (pos != vec.end() && *pos == rec) {
        vec.erase(pos);
    }
    if (vec.empty()) postings_.erase(tid);
}

void CompactPostingIndex::supersede_record(RecordID oldRec, RecordID newRec, const std::string& token)
{
    remove_record(oldRec, token);
    add_record(newRec, token);
}

const std::vector<CompactPostingIndex::RecordID>&
CompactPostingIndex::query(const std::string& token) const
{
    static const std::vector<RecordID> empty;
    auto it = token_to_id_.find(token);
    if (it == token_to_id_.end()) return empty;
    auto jt = postings_.find(it->second);
    if (jt == postings_.end()) return empty;
    return jt->second;
}

void CompactPostingIndex::save(std::ostream& out) const
{
    uint32_t ntokens = static_cast<uint32_t>(token_to_id_.size());
    out.write(reinterpret_cast<const char*>(&ntokens), sizeof(ntokens));
    for (const auto& t : id_to_token_) {
        uint32_t len = static_cast<uint32_t>(t.size());
        out.write(reinterpret_cast<const char*>(&len), sizeof(len));
        out.write(t.data(), len);
    }

    uint32_t npostings = static_cast<uint32_t>(postings_.size());
    out.write(reinterpret_cast<const char*>(&npostings), sizeof(npostings));
    for (const auto& kv : postings_) {
        out.write(reinterpret_cast<const char*>(&kv.first), sizeof(kv.first));
        uint32_t nids = static_cast<uint32_t>(kv.second.size());
        out.write(reinterpret_cast<const char*>(&nids), sizeof(nids));
        out.write(reinterpret_cast<const char*>(kv.second.data()), nids * sizeof(RecordID));
    }
}

void CompactPostingIndex::load(std::istream& in)
{
    token_to_id_.clear();
    id_to_token_.clear();
    postings_.clear();

    uint32_t ntokens; in.read(reinterpret_cast<char*>(&ntokens), sizeof(ntokens));
    for (uint32_t i = 0; i < ntokens; ++i) {
        uint32_t len; in.read(reinterpret_cast<char*>(&len), sizeof(len));
        std::string token(len, '\0');
        in.read(&token[0], len);
        token_to_id_.emplace(token, i);
        id_to_token_.push_back(std::move(token));
    }

    uint32_t npostings; in.read(reinterpret_cast<char*>(&npostings), sizeof(npostings));
    for (uint32_t i = 0; i < npostings; ++i) {
        TokenID tid; in.read(reinterpret_cast<char*>(&tid), sizeof(tid));
        uint32_t nids; in.read(reinterpret_cast<char*>(&nids), sizeof(nids));
        std::vector<RecordID> vec(nids);
        in.read(reinterpret_cast<char*>(vec.data()), nids * sizeof(RecordID));
        postings_.emplace(tid, std::move(vec));
    }
}

size_t CompactPostingIndex::memory_bytes() const
{
    size_t sz = 0;
    // Token dictionary: one string object + one TokenID per distinct token
    sz += token_to_id_.size() * sizeof(typename decltype(token_to_id_)::value_type);
    // Actual string character data stored in the dictionary
    for (const auto& kv : token_to_id_)
        sz += kv.first.capacity();
    // Reverse table for persistence
    sz += id_to_token_.capacity() * sizeof(std::string);
    for (const auto& t : id_to_token_)
        sz += t.capacity();
    // Posting lists: bucket array overhead + actual RecordID payload
    sz += postings_.size() * sizeof(typename decltype(postings_)::value_type);
    for (const auto& kv : postings_)
        sz += kv.second.size() * sizeof(RecordID);
    return sz;
}
