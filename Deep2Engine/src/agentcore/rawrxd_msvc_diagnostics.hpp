#pragma once
// RawrXD native MSVC diagnostic extraction. C++20, standard library only.
//
// This is the parser that the Deep2 autonomous repair state machine uses to
// turn a raw build log into structured diagnostics. It was written as a
// standalone drop-in and is installed here unchanged in its public shape:
//
//   rawrxd::build::parse_msvc_diagnostics(output)
//   rawrxd::build::primary_candidates(diagnostics)
//
// Three things were added on integration, because the repair loop needs them:
//
//   * severity is normalised to lower case, so a log that says "Warning" is
//     filtered the same way as one that says "warning";
//   * a "no location" form is recognised, so MSBuild diagnostics that carry no
//     file position are still captured instead of being dropped;
//   * RepeatedFailureDetector, which recognises the same failure coming back
//     after a repair attempt so the loop can abort instead of spinning.
//
// The parser never authorises a mutation. It only turns evidence into
// structure; the authorisation gate, the mutation ledger and the rollback
// remain the only things allowed to change a file.

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace rawrxd::build {

struct Diagnostic {
    std::string file, code, message, severity;
    unsigned line = 0, column = 0;
    std::size_t occurrence = 0;
    bool likely_cascade = false;
};

inline std::string trim(std::string s) {
    const auto a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    const auto b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

inline std::vector<Diagnostic> parse_msvc_diagnostics(std::string_view output) {
    // Matches source.cpp(12,3): error C2065: ..., and LINK : fatal error LNK1120: ...
    static const std::regex pattern(
        R"(^(.*?)\s*:\s*(fatal error|error|warning)\s+(C[0-9]{4,5}|LNK[0-9]{4,5}|D[0-9]{4,5}|MSB[0-9]{4,5}|RC[0-9]{4,5})\s*:\s*(.*)$)",
        std::regex_constants::icase);
    // The form MSBuild uses when the diagnostic has no source position:
    //   error MSB1009: Project file does not exist.
    static const std::regex patternNoLocation(
        R"(^(fatal error|error|warning)\s+(C[0-9]{4,5}|LNK[0-9]{4,5}|D[0-9]{4,5}|MSB[0-9]{4,5}|RC[0-9]{4,5})\s*:\s*(.*)$)",
        std::regex_constants::icase);
    static const std::regex location(R"(^(.*)\(([0-9]+)(?:,([0-9]+))?\)$)");
    std::vector<Diagnostic> result;
    std::unordered_set<std::string> seen;
    std::size_t start = 0, occurrence = 0;
    while (start < output.size()) {
        auto end = output.find('\n', start);
        if (end == std::string_view::npos) end = output.size();
        std::string raw = trim(std::string(output.substr(start, end - start)));
        start = end + (end < output.size() ? 1 : 0);
        std::smatch match;
        if (!std::regex_match(raw, match, pattern)) {
            if (!std::regex_match(raw, match, patternNoLocation)) continue;
            // Rebuild the match so the shared parsing below does not care which
            // form matched.
            Diagnostic d;
            d.file = "";
            d.severity = match[1].str();
            d.code = match[2].str();
            d.message = trim(match[3].str());
            d.occurrence = occurrence++;
            std::transform(d.severity.begin(), d.severity.end(), d.severity.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            std::transform(d.code.begin(), d.code.end(), d.code.begin(),
                           [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
            const std::string key = d.file + "\x1f" + std::to_string(d.line) + "\x1f" + d.code + "\x1f" + d.message;
            if (!seen.insert(key).second) continue;
            d.likely_cascade = d.code == "LNK1120" || d.code == "C1003";
            result.push_back(std::move(d));
            continue;
        }
        Diagnostic d;
        d.file = trim(match[1].str());
        d.severity = match[2].str();
        d.code = match[3].str();
        d.message = trim(match[4].str());
        d.occurrence = occurrence++;
        std::transform(d.severity.begin(), d.severity.end(), d.severity.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        std::transform(d.code.begin(), d.code.end(), d.code.begin(),
                       [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        std::smatch loc;
        if (std::regex_match(d.file, loc, location)) {
            // The sub-match results hold iterators into d.file, so the parts
            // have to be copied out before d.file is reassigned. Assigning
            // first would leave the iterators pointing at a string that was
            // just overwritten or freed, and the diagnostic would be dropped
            // whenever the path was short enough to live in the small-string
            // buffer.
            const std::string filePart = trim(loc[1].str());
            const std::string linePart = loc[2].str();
            const std::string columnPart = loc[3].matched ? loc[3].str() : std::string();
            d.file = filePart;
            try {
                d.line = static_cast<unsigned>(std::stoul(linePart));
                if (!columnPart.empty()) d.column = static_cast<unsigned>(std::stoul(columnPart));
            } catch (...) { continue; }
        }
        const std::string key = d.file + "\x1f" + std::to_string(d.line) + "\x1f" +
                                d.code + "\x1f" + d.message;
        if (!seen.insert(key).second) continue;
        // These are frequently downstream summaries; retain but deprioritize.
        d.likely_cascade = d.code == "LNK1120" || d.code == "C1003";
        result.push_back(std::move(d));
    }
    return result;
}

inline std::vector<Diagnostic> primary_candidates(const std::vector<Diagnostic>& diagnostics,
                                                   std::size_t limit = 8) {
    std::vector<Diagnostic> out;
    for (const auto& d : diagnostics) {
        if (d.severity == "warning" || d.likely_cascade) continue;
        out.push_back(d);
    }
    // Retain source order; ranking is deliberately heuristic, not proof of causality.
    if (out.size() > limit) out.resize(limit);
    return out;
}

// A stable signature for a set of diagnostics. Two build attempts that failed
// the same way produce the same signature, which is what lets the repair loop
// recognise that a repair did not actually change anything.
inline std::string failure_signature(const std::vector<Diagnostic>& diagnostics) {
    std::vector<std::string> parts;
    parts.reserve(diagnostics.size());
    for (const auto& d : diagnostics) {
        parts.push_back(d.file + ":" + std::to_string(d.line) + ":" + d.code + ":" + d.message);
    }
    std::sort(parts.begin(), parts.end());
    std::string joined;
    for (const auto& part : parts) {
        joined += part;
        joined += "\n";
    }
    return joined;
}

// Recognises the same failure coming back after a repair attempt.
//
// The repair loop is allowed to try the same thing again, but not forever: if
// the same signature shows up too many times, the loop aborts and the
// project is rolled back to the state it was in before the first repair.
class RepeatedFailureDetector {
public:
    // Records the diagnostics of one build attempt.
    void observe(const std::vector<Diagnostic>& diagnostics) {
        const std::string signature = failure_signature(diagnostics);
        m_current = signature;
        ++m_counts[signature];
    }

    // How many times the current signature has been seen.
    std::size_t currentOccurrences() const {
        const auto it = m_counts.find(m_current);
        return it == m_counts.end() ? 0 : it->second;
    }

    // True when the current signature has been seen at least `limit` times.
    bool repeated(std::size_t limit) const { return currentOccurrences() >= limit; }

    const std::string& currentSignature() const { return m_current; }

private:
    std::string m_current;
    std::unordered_map<std::string, std::size_t> m_counts;
};

} // namespace rawrxd::build
