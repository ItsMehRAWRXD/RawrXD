#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>
#include <istream>
#include <ostream>

class CompactPostingIndex {
public:
    using RecordID = uint64_t;
    using TokenID  = uint32_t;

    CompactPostingIndex() = default;
    explicit CompactPostingIndex(const std::string& scope);

    void load(std::istream& in);
    void save(std::ostream& out) const;

    void add_record(RecordID rec, const std::string& token);
    void remove_record(RecordID rec, const std::string& token);
    void supersede_record(RecordID oldRec, RecordID newRec, const std::string& token);

    const std::vector<RecordID>& query(const std::string& token) const;

    size_t memory_bytes() const;
    size_t num_tokens() const { return token_to_id_.size(); }
    size_t num_postings() const { return postings_.size(); }

private:
    std::unordered_map<std::string, TokenID> token_to_id_;
    std::vector<std::string>                id_to_token_;

    std::unordered_map<TokenID, std::vector<RecordID>> postings_;

    TokenID get_or_create_token(const std::string& token);
};
