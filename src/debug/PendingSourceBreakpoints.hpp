#pragma once
#include "DapBreakpointValidation.hpp"
#include <cstdint>
#include <map>
#include <set>
#include <string>

namespace RawrXD { namespace Debug {

// A request inventory, not evidence that a native debuggee breakpoint exists.
// Keeping a set for each source prevents one file/line request replacing another.
class PendingSourceBreakpoints {
public:
    bool insert(const std::string& file, uint32_t line) {
        if (!ValidSourceBreakpoint(file, line)) return false;
        return entries_[file].insert(line).second;
    }
    bool contains(const std::string& file, uint32_t line) const {
        const auto it = entries_.find(file);
        return it != entries_.end() && it->second.count(line) != 0;
    }
    bool erase(const std::string& file, uint32_t line) {
        auto it = entries_.find(file);
        if (it == entries_.end() || !it->second.erase(line)) return false;
        if (it->second.empty()) entries_.erase(it);
        return true;
    }
    void clear() noexcept { entries_.clear(); }
    size_t count() const noexcept {
        size_t n=0;
        for (const auto& entry : entries_) n += entry.second.size();
        return n;
    }
private:
    std::map<std::string,std::set<uint32_t>> entries_;
};

}} // namespace RawrXD::Debug
