// AgenticMemorySystem Implementation (Core Functions)
#include "agentic_memory_system.h"
#include "genesis/ramf_v3_abi.hpp"
#include "genesis/ramf_integrity.hpp"
#include "genesis/ramf_integrity_binding.hpp"
#include "genesis/ramf_sha256_native.hpp"
#include "genesis/ramf_crc64_stream_native.hpp"
#include <iostream>
#include <algorithm>
#include <cmath>
#include <random>
#include <sstream>
#include <iomanip>
#include <cctype>
#include <fstream>
#include <array>
#include <cstring>
#include <atomic>
#include <mutex>
#include <unordered_set>
#include <regex>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#endif

namespace {
std::atomic<int> g_ramf_v3_failure_after{-1};
std::atomic<std::size_t> g_ramf_v3_max_image_bytes{0};
std::atomic<std::size_t> g_ramf_v3_max_resident_bytes{0};
std::atomic<bool> g_ramf_v3_commit_failure{false};
std::mutex g_ramf_commit_mutex;
std::mutex g_ramf_replay_mutex;
std::mutex g_ramf_page_registry_mutex;
std::unordered_map<std::string, std::weak_ptr<const std::array<std::byte, 4096>>> g_ramf_page_registry;
std::size_t g_ramf_page_registry_bytes = 0;
std::size_t g_ramf_page_registry_budget = 0;

std::string ramfPageKey(const std::filesystem::path& path, std::uint32_t sectionId, std::uint64_t pageIndex) {
    std::error_code ec;
    const auto canonical = std::filesystem::weakly_canonical(path, ec);
    return (ec ? path.lexically_normal() : canonical).string() + ":" + std::to_string(sectionId) + ":" + std::to_string(pageIndex);
}

class RamfWriterLock {
public:
    explicit RamfWriterLock(const std::filesystem::path& path) {
#ifdef _WIN32
        std::error_code ec; const auto canonical = std::filesystem::weakly_canonical(path, ec);
        const auto lockPath = std::filesystem::path((ec ? path : canonical).string() + ".writer.lock");
        handle = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
        owned = handle != INVALID_HANDLE_VALUE;
#else
        stream.open(path.string() + ".writer.lock", std::ios::out | std::ios::app);
        owned = stream.good();
#endif
    }
    ~RamfWriterLock() {
#ifdef _WIN32
        if (owned) CloseHandle(handle);
#else
        if (stream.is_open()) stream.close();
#endif
    }
    explicit operator bool() const { return owned; }
private:
#ifdef _WIN32
    HANDLE handle = INVALID_HANDLE_VALUE;
#else
    std::ofstream stream;
#endif
    bool owned = false;
};

// Simple UUID v4 generator
std::string generateUuid() {
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    static std::uniform_int_distribution<uint16_t> dist(0, 0xffff);
    
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (int i = 0; i < 8; ++i) ss << dist(gen);
    ss << "-";
    for (int i = 0; i < 4; ++i) ss << dist(gen);
    ss << "-";
    ss << "4"; // version 4
    for (int i = 0; i < 3; ++i) ss << (dist(gen) & 0x0fff);
    ss << "-";
    ss << (dist(gen) & 0x3fff | 0x8000); // variant 1
    for (int i = 0; i < 3; ++i) ss << dist(gen);
    ss << "-";
    for (int i = 0; i < 6; ++i) ss << dist(gen);
    return ss.str();
}

std::vector<std::string> indexTokens(const std::string& text) {
    std::vector<std::string> tokens; std::string token;
    for (const unsigned char c : text) {
        if (std::isalnum(c)) token.push_back(static_cast<char>(std::tolower(c)));
        else if (!token.empty()) { tokens.push_back(token); token.clear(); }
    }
    if (!token.empty()) tokens.push_back(token);
    return tokens;
}
void addPosting(std::vector<std::uint32_t>& postings, std::uint32_t handle) { postings.push_back(handle); }
void removePosting(std::vector<std::uint32_t>& postings, std::uint32_t handle) { postings.erase(std::remove(postings.begin(), postings.end(), handle), postings.end()); }

// Simple FNV-1a 64-bit hash (replaces QCryptographicHash::Sha256 for content hashing)
std::string hashString(const std::string& content) {
    const uint64_t fnv_prime = 1099511628211ull;
    uint64_t hash = 1469598103934ull;
    
    for (unsigned char c : content) {
        hash ^= c;
        hash *= fnv_prime;
    }
    
    std::stringstream ss;
    ss << std::hex << std::setfill('0') << std::setw(16) << hash;
    return ss.str();
}

// Case-insensitive string contains
bool containsCI(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    if (haystack.size() < needle.size()) return false;
    
    for (size_t i = 0; i <= haystack.size() - needle.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (std::tolower(haystack[i + j]) != std::tolower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

// Split string by whitespace
std::vector<std::string> splitWhitespace(const std::string& str) {
    std::vector<std::string> words;
    std::istringstream iss(str);
    std::string word;
    while (iss >> word) {
        words.push_back(word);
    }
    return words;
}

} // namespace

bool AgenticMemorySystem::learnStatement(const std::string& statement, const std::string& scope)
{
    if (statement.empty() || scope.empty()) return false;
    static const std::regex kind(R"(^\s*A\s+([A-Za-z][A-Za-z0-9_-]*)\s+is\s+a\s+type\s+of\s+([A-Za-z][A-Za-z0-9_-]*)\.?\s*$)", std::regex::icase);
    static const std::regex location(R"(^\s*([A-Za-z][A-Za-z0-9_-]*)\s+is\s+found\s+in\s+the\s+([A-Za-z][A-Za-z0-9_-]*)\s+region\.?\s*$)", std::regex::icase);
    static const std::regex rule(R"(^\s*All\s+([A-Za-z][A-Za-z0-9_-]*)\s+in\s+the\s+([A-Za-z][A-Za-z0-9_-]*)\s+region\s+([A-Za-z][A-Za-z0-9_-]*)\s+when\s+heated\.?\s*$)", std::regex::icase);
    std::smatch m; json meta{{"scope",scope},{"learned",true}};
    if (std::regex_match(statement,m,kind)) { meta["relation"]="is_a"; meta["subject"]=m[1].str(); meta["object"]=m[2].str(); }
    else if (std::regex_match(statement,m,location)) { meta["relation"]="located_in"; meta["subject"]=m[1].str(); meta["object"]=m[2].str(); }
    else if (std::regex_match(statement,m,rule)) { meta["relation"]="heated_property"; meta["subject_type"]=m[1].str(); meta["region"]=m[2].str(); meta["property"]=m[3].str(); }
    else return false;
    storeMemory(MemoryType::Semantic, statement, meta);
    return true;
}

std::string AgenticMemorySystem::answerQuestion(const std::string& question, const std::string& scope) const
{
    static const std::regex q(R"(^\s*What\s+would\s+happen\s+if\s+I\s+heated\s+a\s+([A-Za-z][A-Za-z0-9_-]*)\s*\??\s*$)", std::regex::icase);
    static const std::regex q2(R"(^\s*What\s+color\s+would\s+a\s+heated\s+([A-Za-z][A-Za-z0-9_-]*)\s+emit\s*\??\s*$)", std::regex::icase);
    std::smatch qm; if (!std::regex_match(question,qm,q) && !std::regex_match(question,qm,q2)) return "I don't have enough information to determine that.";
    const std::string entity=qm[1].str(); std::string type, region, property; std::unordered_set<std::string> properties;
    for (const auto& p : m_memories) { const auto& e=*p.second; if (e.tombstoned || (e.scopeId!=scope && e.scopeId!="global")) continue; const auto& md=e.metadata; const auto rel=md.value("relation","");
        if (rel=="is_a" && containsCI(md.value("subject", ""),entity)) type=md.value("object", "");
        if (rel=="located_in" && containsCI(md.value("subject", ""),entity)) region=md.value("object", "");
        if (rel=="heated_property" && containsCI(md.value("region", ""),region) && containsCI(md.value("subject_type", ""),type)) properties.insert(md.value("property", "")); }
    if (properties.size()!=1) return "I don't have enough information to determine that.";
    property=*properties.begin();
    if (type.empty() || region.empty() || property.empty()) return "I don't have enough information to determine that.";
    return "It would " + property + " because " + entity + " is a " + type + " found in the " + region + " region.";
}

AgenticMemorySystem::AgenticMemorySystem()
    : m_systemStartTime(std::chrono::system_clock::now())
{
    std::clog << "[AgenticMemorySystem] Initialized - Ready for memory management" << std::endl;
}

AgenticMemorySystem::~AgenticMemorySystem()
{
    std::clog << "[AgenticMemorySystem] Destroyed - Cleaned up"
              << m_memories.size() << "memories and"
              << m_experiences.size() << "experiences" << std::endl;
}

// ===== MEMORY STORAGE =====

std::string AgenticMemorySystem::storeMemory(
    MemoryType type,
    const std::string& content,
    const json& metadata)
{
    std::string memoryId = generateUuid();

    auto memory = std::make_unique<MemoryEntry>();
    memory->id = memoryId;
    memory->type = type;
    memory->content = content;
    memory->metadata = metadata;
    memory->scopeId = metadata.value("scope", std::string("global"));
    memory->timestamp = std::chrono::system_clock::now();
    memory->relevanceScore = 1.0f;
    memory->accessCount = 0;
    memory->isPinned = false;

    m_memories[memoryId] = std::move(memory);
    const auto handle=static_cast<std::uint32_t>(m_handleToId.size()); m_idToHandle[memoryId]=handle; m_handleToId.push_back(memoryId);
    for (const auto& token : indexTokens(content)) { addPosting(m_keywordIndex[token], handle); addPosting(m_scopeKeywordIndex[m_memories[memoryId]->scopeId][token], handle); }
    m_totalStored++;

    return memoryId;
}

void AgenticMemorySystem::updateMemory(const std::string& memoryId, const std::string& content)
{
    auto it = m_memories.find(memoryId);
    if (it != m_memories.end()) {
        const auto handle=m_idToHandle[memoryId]; for (const auto& token : indexTokens(it->second->content)) { auto gi=m_keywordIndex.find(token); if(gi!=m_keywordIndex.end()) { removePosting(gi->second, handle); if(gi->second.empty()) m_keywordIndex.erase(gi); } auto& scoped=m_scopeKeywordIndex[it->second->scopeId]; auto si=scoped.find(token); if(si!=scoped.end()) { removePosting(si->second, handle); if(si->second.empty()) scoped.erase(si); } }
        it->second->content = content;
        for (const auto& token : indexTokens(content)) { addPosting(m_keywordIndex[token], handle); addPosting(m_scopeKeywordIndex[it->second->scopeId][token], handle); }
    }
}

void AgenticMemorySystem::deleteMemory(const std::string& memoryId)
{
    m_memories.erase(memoryId);
    rebuildDerivedIndexes();
}

void AgenticMemorySystem::pinMemory(const std::string& memoryId, bool pinned)
{
    auto it = m_memories.find(memoryId);
    if (it != m_memories.end()) {
        it->second->isPinned = pinned;
    }
}

bool AgenticMemorySystem::reinforceMemory(const std::string& memoryId, float gain)
{
    auto it = m_memories.find(memoryId);
    if (it == m_memories.end() || it->second->tombstoned || gain < 0.0f) return false;
    it->second->accessCount++;
    it->second->relevanceScore = std::min(1.0f, it->second->relevanceScore + gain);
    return true;
}

std::size_t AgenticMemorySystem::learnSourceSymbols(const std::string& source, const std::string& language, const std::string& scope)
{
    if (source.empty() || language.empty() || scope.empty()) return 0;
    const std::regex cpp(R"((?:^|\n)\s*(?:[A-Za-z_][\w:<>,*&\s]*\s+)?([A-Za-z_]\w*)\s*\([^;\n]*\)\s*\{)");
    const std::regex masm(R"((?:^|\n)\s*([A-Za-z_]\w*)\s+PROC(?:\s|$))", std::regex::icase);
    const auto& pattern = (language == "MASM" || language == "masm") ? masm : cpp;
    std::size_t count=0; for (std::sregex_iterator it(source.begin(), source.end(), pattern), end; it!=end; ++it) {
        const auto symbol=(*it)[1].str(); bool exists=false;
        for (const auto& item:m_memories) if (!item.second->tombstoned && item.second->scopeId==scope && item.second->metadata.value("language",std::string{})==language && item.second->metadata.value("symbol",std::string{})==symbol) { exists=true; break; }
        if (!exists) { json metadata{{"scope",scope},{"language",language},{"symbol",symbol},{"source_hash",rawr::genesis::RamfSha256(reinterpret_cast<const std::byte*>(source.data()),source.size())}}; storeMemory(MemoryType::Semantic, language + " symbol " + symbol, metadata); ++count; }
    }
    return count;
}

std::size_t AgenticMemorySystem::learnSourceRelationships(const std::string& source, const std::string& language, const std::string& scope)
{
    if (source.empty() || language.empty() || scope.empty()) return 0;
    const std::regex cpp(R"((?:^|\n)\s*(?:[A-Za-z_][\w:<>,*&\s]*\s+)?([A-Za-z_]\w*)\s*\([^;\n]*\)\s*\{([^}]*)\})");
    const std::regex call(R"(\b([A-Za-z_]\w*)\s*\()", std::regex::icase);
    const std::regex masmProc(R"(\b([A-Za-z_]\w*)\s+PROC\b([\s\S]*?)\b([A-Za-z_]\w*)\s+ENDP\b)", std::regex::icase);
    const std::regex masmCall(R"(\bcall\s+([A-Za-z_]\w*)\b)", std::regex::icase);
    std::size_t count=0;
    for (std::sregex_iterator it(source.begin(), source.end(), cpp), end; it!=end; ++it) {
        const auto caller=(*it)[1].str(); const auto body=(*it)[2].str();
        for (std::sregex_iterator c(body.begin(), body.end(), call), ce; c!=ce; ++c) {
            const auto callee=(*c)[1].str();
            if (callee==caller || callee=="if" || callee=="for" || callee=="while" || callee=="return") continue;
            bool exists=false; for (const auto& item:m_memories) if (!item.second->tombstoned && item.second->scopeId==scope && item.second->metadata.value("language",std::string{})==language && item.second->metadata.value("relation",std::string{})=="calls" && item.second->metadata.value("caller",std::string{})==caller && item.second->metadata.value("callee",std::string{})==callee) { exists=true; break; }
            if (!exists) { storeMemory(MemoryType::Semantic, language + " call " + caller + " -> " + callee, json{{"scope",scope},{"language",language},{"relation","calls"},{"caller",caller},{"callee",callee},{"source_hash",rawr::genesis::RamfSha256(reinterpret_cast<const std::byte*>(source.data()),source.size())}}); ++count; }
        }
    }
    if (language == "MASM" || language == "masm") {
        count=0;
        for (std::sregex_iterator it(source.begin(), source.end(), masmProc), end; it!=end; ++it) {
            const auto caller=(*it)[1].str(); const auto body=(*it)[2].str();
            for (std::sregex_iterator c(body.begin(), body.end(), masmCall), ce; c!=ce; ++c) {
                const auto callee=(*c)[1].str();
                bool exists=false; for (const auto& item:m_memories) if (!item.second->tombstoned && item.second->scopeId==scope && item.second->metadata.value("language",std::string{})==language && item.second->metadata.value("relation",std::string{})=="calls" && item.second->metadata.value("caller",std::string{})==caller && item.second->metadata.value("callee",std::string{})==callee) { exists=true; break; }
                if (!exists) { storeMemory(MemoryType::Semantic, language + " call " + caller + " -> " + callee, json{{"scope",scope},{"language",language},{"relation","calls"},{"caller",caller},{"callee",callee},{"source_hash",rawr::genesis::RamfSha256(reinterpret_cast<const std::byte*>(source.data()),source.size())}}); ++count; }
            }
        }
    }
    return count;
}

bool AgenticMemorySystem::verifySourceProvenance(const std::string& source, const std::string& scope, const std::string& language) const
{
    const auto digest = rawr::genesis::RamfSha256(reinterpret_cast<const std::byte*>(source.data()), source.size());
    bool found=false;
    for (const auto& item : m_memories) {
        const auto& entry=*item.second;
        if (entry.tombstoned || entry.scopeId!=scope || entry.metadata.value("language",std::string{})!=language) continue;
        if (entry.metadata.value("source_hash",std::string{}) != digest) return false;
        found=true;
    }
    return found;
}

std::size_t AgenticMemorySystem::learnSourceCorpus(const std::vector<std::pair<std::string, std::string>>& files, const std::string& scope)
{
    std::size_t learned=0;
    for (const auto& file : files) {
        learned += learnSourceSymbols(file.first, file.second, scope);
        learned += learnSourceRelationships(file.first, file.second, scope);
    }
    return learned;
}

std::string AgenticMemorySystem::explainSourceRelationship(const std::string& caller, const std::string& callee, const std::string& scope) const
{
    for (const auto& item : m_memories) {
        const auto& entry=*item.second;
        if (entry.tombstoned || entry.scopeId!=scope || entry.metadata.value("relation",std::string{})!="calls") continue;
        if (entry.metadata.value("caller",std::string{})==caller && entry.metadata.value("callee",std::string{})==callee)
            return entry.metadata.value("language",std::string{"source"}) + " procedure " + caller + " calls " + callee + ".";
    }
    return "I don't have enough source evidence to determine that.";
}

std::vector<std::string> AgenticMemorySystem::findSourceCallers(const std::string& callee, const std::string& scope) const
{
    std::vector<std::string> callers;
    for (const auto& item : m_memories) {
        const auto& entry=*item.second;
        if (entry.tombstoned || entry.scopeId!=scope || entry.metadata.value("relation",std::string{})!="calls") continue;
        if (entry.metadata.value("callee",std::string{})==callee) callers.push_back(entry.metadata.value("caller",std::string{}));
    }
    return callers;
}

std::vector<std::string> AgenticMemorySystem::findSourceCallees(const std::string& caller, const std::string& scope) const
{
    std::vector<std::string> callees;
    for (const auto& item : m_memories) {
        const auto& entry=*item.second;
        if (entry.tombstoned || entry.scopeId!=scope || entry.metadata.value("relation",std::string{})!="calls") continue;
        if (entry.metadata.value("caller",std::string{})==caller) callees.push_back(entry.metadata.value("callee",std::string{}));
    }
    return callees;
}

std::vector<std::string> AgenticMemorySystem::findReachableSourceSymbols(const std::string& caller, const std::string& scope, int maxDepth) const
{
    if (maxDepth <= 0) return {};
    std::unordered_map<std::string,std::vector<std::string>> edges;
    for (const auto& item : m_memories) {
        const auto& entry=*item.second;
        if (!entry.tombstoned && entry.scopeId==scope && entry.metadata.value("relation",std::string{})=="calls")
            edges[entry.metadata.value("caller",std::string{})].push_back(entry.metadata.value("callee",std::string{}));
    }
    std::vector<std::string> result, frontier{caller}; std::unordered_set<std::string> seen{caller};
    for (int depth=0; depth<maxDepth && !frontier.empty(); ++depth) {
        std::vector<std::string> next;
        for (const auto& node : frontier) for (const auto& callee : edges[node])
            if (seen.insert(callee).second) { result.push_back(callee); next.push_back(callee); }
        frontier.swap(next);
    }
    return result;
}

std::string AgenticMemorySystem::explainSourcePath(const std::string& caller, const std::string& callee, const std::string& scope, int maxDepth) const
{
    if (caller.empty() || callee.empty() || maxDepth <= 0) return "I don't have enough source evidence to determine that.";
    std::unordered_map<std::string,std::vector<std::string>> edges;
    for (const auto& item : m_memories) { const auto& e=*item.second; if (!e.tombstoned && e.scopeId==scope && e.metadata.value("relation",std::string{})=="calls") edges[e.metadata.value("caller",std::string{})].push_back(e.metadata.value("callee",std::string{})); }
    std::deque<std::vector<std::string>> paths; paths.push_back({caller});
    while (!paths.empty()) { auto path=paths.front(); paths.pop_front(); if (path.back()==callee) { std::string out=path.front(); for (std::size_t i=1;i<path.size();++i) out += " -> " + path[i]; return out; } if (static_cast<int>(path.size())-1>=maxDepth) continue; for (const auto& next:edges[path.back()]) if (std::find(path.begin(),path.end(),next)==path.end()) { auto extended=path; extended.push_back(next); paths.push_back(std::move(extended)); } }
    return "I don't have enough source evidence to determine that.";
}

std::string AgenticMemorySystem::exportSourceGraph(const std::string& scope) const
{
    std::vector<std::string> edges;
    for (const auto& item : m_memories) { const auto& e=*item.second; if (!e.tombstoned && e.scopeId==scope && e.metadata.value("relation",std::string{})=="calls") edges.push_back(e.metadata.value("language",std::string{})+":"+e.metadata.value("caller",std::string{})+"->"+e.metadata.value("callee",std::string{})); }
    std::sort(edges.begin(),edges.end()); std::string out; for (const auto& edge:edges) { if (!out.empty()) out += "\n"; out += edge; } return out;
}

std::string AgenticMemorySystem::hashSourceGraph(const std::string& scope) const
{
    const auto graph=exportSourceGraph(scope);
    return rawr::genesis::RamfSha256(reinterpret_cast<const std::byte*>(graph.data()),graph.size());
}

bool AgenticMemorySystem::validateSourceGraph(const std::string& scope) const
{
    std::unordered_set<std::string> symbols;
    for (const auto& item : m_memories) { const auto& e=*item.second; if (!e.tombstoned && e.scopeId==scope && e.metadata.contains("symbol")) symbols.insert(e.metadata.value("language",std::string{})+":"+e.metadata.value("symbol",std::string{})); }
    for (const auto& item : m_memories) { const auto& e=*item.second; if (e.tombstoned || e.scopeId!=scope || e.metadata.value("relation",std::string{})!="calls") continue; const auto lang=e.metadata.value("language",std::string{}); if (!symbols.count(lang+":"+e.metadata.value("caller",std::string{})) || !symbols.count(lang+":"+e.metadata.value("callee",std::string{}))) return false; }
    return true;
}

// ===== MEMORY RETRIEVAL =====

AgenticMemorySystem::MemoryEntry* AgenticMemorySystem::getMemory(const std::string& memoryId)
{
    auto it = m_memories.find(memoryId);
    if (it != m_memories.end()) {
        it->second->accessCount++;
        m_totalRetrieved++;
        return it->second.get();
    }
    return nullptr;
}

void AgenticMemorySystem::rebuildDerivedIndexes()
{
    m_keywordIndex.clear();
    m_scopeKeywordIndex.clear();
    m_idToHandle.clear(); m_handleToId.clear();
    m_supersededIds.clear();
    std::vector<std::string> ordered; for(const auto& item:m_memories) ordered.push_back(item.first); std::sort(ordered.begin(), ordered.end());
    for(const auto& id:ordered) { m_idToHandle[id]=static_cast<std::uint32_t>(m_handleToId.size()); m_handleToId.push_back(id); }
    for (const auto& item : m_memories) {
        const auto handle=m_idToHandle[item.first]; for (const auto& token : indexTokens(item.second->content)) { addPosting(m_keywordIndex[token], handle); addPosting(m_scopeKeywordIndex[item.second->scopeId][token], handle); }
        if (!item.second->supersedesId.empty()) m_supersededIds.insert(item.second->supersedesId);
    }
    for (auto& item : m_keywordIndex) { std::sort(item.second.begin(), item.second.end()); item.second.erase(std::unique(item.second.begin(), item.second.end()), item.second.end()); }
    for (auto& scope : m_scopeKeywordIndex) for (auto& item : scope.second) { std::sort(item.second.begin(), item.second.end()); item.second.erase(std::unique(item.second.begin(), item.second.end()), item.second.end()); }
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::getMemoriesByType(
    MemoryType type)
{
    std::vector<MemoryEntry*> results;

    for (auto& pair : m_memories) {
        if (pair.second->type == type) {
            results.push_back(pair.second.get());
        }
    }

    return results;
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::getMemoriesByTag(
    const std::string& tag)
{
    std::vector<MemoryEntry*> results;

    for (auto& pair : m_memories) {
        if (pair.second->tags.find(tag) != std::string::npos) {
            results.push_back(pair.second.get());
        }
    }

    return results;
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::searchMemories(
    const std::string& query,
    int limit)
{
    std::vector<MemoryEntry*> results;

    std::unordered_set<std::uint32_t> candidates;
    for (const auto& token : indexTokens(query)) { const auto it=m_keywordIndex.find(token); if(it!=m_keywordIndex.end()) candidates.insert(it->second.begin(),it->second.end()); }
    const auto consider = [&](std::uint32_t handle) {
        if(handle>=m_handleToId.size()) return; const auto& id=m_handleToId[handle];
        const auto it = m_memories.find(id);
        if (it == m_memories.end()) return;
        auto* entry = it->second.get();
        if (!entry->tombstoned && !m_supersededIds.count(entry->id) && containsCI(entry->content, query)) results.push_back(entry);
    };
    if (candidates.empty()) {
        for (const auto& pair : m_memories) consider(m_idToHandle.at(pair.first));
    } else {
    for (const auto handle : candidates) consider(handle);
    }

    // Sort by relevance score
    std::sort(results.begin(), results.end(),
              [](MemoryEntry* a, MemoryEntry* b) {
                  if (a->relevanceScore != b->relevanceScore) return a->relevanceScore > b->relevanceScore;
                  return a->id < b->id;
              });

    if (limit > 0 && (int)results.size() > limit) {
        results.resize(limit);
    }

    return results;
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::searchMemoriesInScope(
    const std::string& query, const std::string& scope, int limit)
{
    std::vector<MemoryEntry*> results;
    std::unordered_set<std::uint32_t> candidates;
    const auto scopeIt = m_scopeKeywordIndex.find(scope);
    if (scopeIt != m_scopeKeywordIndex.end()) for (const auto& token : indexTokens(query)) { const auto it=scopeIt->second.find(token); if(it!=scopeIt->second.end()) candidates.insert(it->second.begin(),it->second.end()); }
    const auto consider = [&](std::uint32_t handle) {
        if(handle>=m_handleToId.size()) return; const auto& id=m_handleToId[handle];
        const auto it = m_memories.find(id);
        if (it == m_memories.end()) return;
        auto* entry = it->second.get();
        if (!entry->tombstoned && !m_supersededIds.count(entry->id) && entry->scopeId == scope && containsCI(entry->content, query)) results.push_back(entry);
    };
    if (candidates.empty()) {
        for (const auto& pair : m_memories) consider(m_idToHandle.at(pair.first));
    } else {
        for (const auto handle : candidates) consider(handle);
    }
    std::sort(results.begin(), results.end(), [](MemoryEntry* a, MemoryEntry* b){ if (a->relevanceScore != b->relevanceScore) return a->relevanceScore > b->relevanceScore; return a->id < b->id; });
    if (limit > 0 && static_cast<int>(results.size()) > limit) results.resize(limit);
    return results;
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::searchMemoriesExhaustive(const std::string& query, int limit) const
{
    std::vector<MemoryEntry*> results;
    for (const auto& pair : m_memories)
        if (!pair.second->tombstoned && !m_supersededIds.count(pair.second->id) && containsCI(pair.second->content, query)) results.push_back(pair.second.get());
    std::sort(results.begin(), results.end(), [](MemoryEntry* a, MemoryEntry* b){ if (a->relevanceScore != b->relevanceScore) return a->relevanceScore > b->relevanceScore; return a->id < b->id; });
    if (limit > 0 && static_cast<int>(results.size()) > limit) results.resize(limit);
    return results;
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::searchMemoriesInScopeExhaustive(const std::string& query, const std::string& scope, int limit) const
{
    std::vector<MemoryEntry*> results;
    for (const auto& pair : m_memories)
        if (!pair.second->tombstoned && !m_supersededIds.count(pair.second->id) && pair.second->scopeId == scope && containsCI(pair.second->content, query)) results.push_back(pair.second.get());
    std::sort(results.begin(), results.end(), [](MemoryEntry* a, MemoryEntry* b){ if (a->relevanceScore != b->relevanceScore) return a->relevanceScore > b->relevanceScore; return a->id < b->id; });
    if (limit > 0 && static_cast<int>(results.size()) > limit) results.resize(limit);
    return results;
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::searchMemoriesInProject(
    const std::string& query, const std::string& scope, const std::string& project, int limit)
{
    auto results = searchMemoriesInScope(query, scope, limit);
    results.erase(std::remove_if(results.begin(), results.end(), [&](MemoryEntry* entry) {
        return entry->metadata.value("project", std::string{}) != project;
    }), results.end());
    return results;
}

std::vector<AgenticMemorySystem::MemoryEntry*> AgenticMemorySystem::getRelevantMemories(
    const std::string& context,
    int limit)
{
    std::vector<MemoryEntry*> results;

    for (auto& pair : m_memories) {
        float similarity = calculateSimilarity(pair.second->content, context);
        pair.second->relevanceScore = similarity;

        if (similarity > 0.5f) {
            results.push_back(pair.second.get());
        }
    }

    // Sort by relevance
    std::sort(results.begin(), results.end(),
              [](MemoryEntry* a, MemoryEntry* b) {
                  return a->relevanceScore > b->relevanceScore;
              });

    if (limit > 0 && (int)results.size() > limit) {
        results.resize(limit);
    }

    return results;
}

// ===== EXPERIENCE MANAGEMENT =====

std::string AgenticMemorySystem::recordExperience(
    const std::string& taskDescription,
    const json& goalState,
    const json& resultState,
    bool successful,
    const std::vector<std::string>& strategiesUsed)
{
    std::string experienceId = generateUuid();

    auto experience = std::make_unique<Experience>();
    experience->experienceId = experienceId;
    experience->taskDescription = taskDescription;
    experience->goalState = goalState;
    experience->resultState = resultState;
    experience->successful = successful;
    experience->successRate = successful ? 1.0f : 0.0f;
    experience->strategiesUsed = strategiesUsed;
    experience->timestamp = std::chrono::system_clock::now();
    experience->usageCount = 0;

    m_experiences[experienceId] = std::move(experience);

    return experienceId;
}

std::vector<AgenticMemorySystem::Experience> AgenticMemorySystem::findSimilarExperiences(
    const std::string& currentTask,
    float minSimilarity)
{
    std::vector<Experience> similar;

    for (auto& pair : m_experiences) {
        float similarity = calculateSimilarity(pair.second->taskDescription, currentTask);

        if (similarity >= minSimilarity) {
            pair.second->similarityToCurrentTask = similarity;
            similar.push_back(*pair.second);
        }
    }

    // Sort by similarity
    std::sort(similar.begin(), similar.end(),
              [](const Experience& a, const Experience& b) {
                  return a.similarityToCurrentTask > b.similarityToCurrentTask;
              });

    return similar;
}

AgenticMemorySystem::Experience* AgenticMemorySystem::getExperience(const std::string& experienceId)
{
    auto it = m_experiences.find(experienceId);
    if (it != m_experiences.end()) {
        return it->second.get();
    }
    return nullptr;
}

void AgenticMemorySystem::recordExperienceUsage(const std::string& experienceId)
{
    auto it = m_experiences.find(experienceId);
    if (it != m_experiences.end()) {
        it->second->usageCount++;
    }
}

std::vector<AgenticMemorySystem::Experience> AgenticMemorySystem::getMostSuccessfulExperiences(
    int limit)
{
    std::vector<Experience> successful;

    for (auto& pair : m_experiences) {
        if (pair.second->successful) {
            successful.push_back(*pair.second);
        }
    }

    // Sort by success rate
    std::sort(successful.begin(), successful.end(),
              [](const Experience& a, const Experience& b) {
                  return a.successRate > b.successRate;
              });

    if (limit > 0 && (int)successful.size() > limit) {
        successful.resize(limit);
    }

    return successful;
}

// ===== PATTERN RECOGNITION =====

std::string AgenticMemorySystem::recordPattern(
    const std::string& description,
    const std::string& category,
    const json& examples)
{
    std::string patternId = generateUuid();

    auto pattern = std::make_unique<Pattern>();
    pattern->patternId = patternId;
    pattern->description = description;
    pattern->category = category;
    pattern->examples = examples;
    pattern->confidence = 0.5f;
    pattern->occurrences = 1;
    pattern->firstObserved = std::chrono::system_clock::now();
    pattern->lastObserved = std::chrono::system_clock::now();

    m_patterns[patternId] = std::move(pattern);

    return patternId;
}

std::vector<AgenticMemorySystem::Pattern> AgenticMemorySystem::detectPatterns(
    const std::string& context)
{
    std::vector<Pattern> detected;

    for (auto& pair : m_patterns) {
        // Simple pattern matching on description
        if (containsCI(pair.second->description, context)) {
            detected.push_back(*pair.second);
        }
    }

    return detected;
}

std::vector<AgenticMemorySystem::Pattern> AgenticMemorySystem::getPatternsForCategory(
    const std::string& category)
{
    std::vector<Pattern> patterns;

    for (auto& pair : m_patterns) {
        if (pair.second->category == category) {
            patterns.push_back(*pair.second);
        }
    }

    return patterns;
}

AgenticMemorySystem::Pattern* AgenticMemorySystem::getPattern(const std::string& patternId)
{
    auto it = m_patterns.find(patternId);
    if (it != m_patterns.end()) {
        return it->second.get();
    }
    return nullptr;
}

float AgenticMemorySystem::getPatternConfidence(const std::string& patternId)
{
    auto it = m_patterns.find(patternId);
    if (it != m_patterns.end()) {
        return it->second->confidence;
    }
    return 0.0f;
}

// ===== LEARNING =====

void AgenticMemorySystem::recordSuccess(
    const std::string& taskDescription,
    const std::string& strategy,
    float effectiveness)
{
    // Record successful experience
    json goal;
    goal["task"] = taskDescription;
    goal["strategy"] = strategy;

    recordExperience(taskDescription, goal, goal, true, {strategy});
}

void AgenticMemorySystem::recordFailure(
    const std::string& taskDescription,
    const std::string& strategy,
    const std::string& failureReason)
{
    json goal;
    goal["task"] = taskDescription;
    goal["strategy"] = strategy;
    goal["failure_reason"] = failureReason;

    recordExperience(taskDescription, goal, goal, false, {strategy});
}

float AgenticMemorySystem::getStrategyEffectiveness(const std::string& strategy) const
{
    int successCount = 0;
    int totalCount = 0;

    for (const auto& pair : m_experiences) {
        for (const auto& usedStrategy : pair.second->strategiesUsed) {
            if (usedStrategy == strategy) {
                totalCount++;
                if (pair.second->successful) {
                    successCount++;
                }
            }
        }
    }

    if (totalCount == 0) return 0.0f;

    return (successCount * 100.0f) / totalCount;
}

std::vector<std::string> AgenticMemorySystem::getRankedStrategies(const std::string& taskType)
{
    std::vector<std::pair<std::string, float>> strategies;

    std::unordered_map<std::string, float> strategyScores;
    std::unordered_map<std::string, int> strategyCounts;

    for (const auto& pair : m_experiences) {
        for (const auto& strategy : pair.second->strategiesUsed) {
            strategyCounts[strategy]++;
            if (pair.second->successful) {
                strategyScores[strategy] += 1.0f;
            }
        }
    }

    for (const auto& pair : strategyScores) {
        float effectiveness = pair.second / strategyCounts[pair.first];
        strategies.push_back({pair.first, effectiveness});
    }

    std::sort(strategies.begin(), strategies.end(),
              [](const auto& a, const auto& b) {
                  return a.second > b.second;
              });

    std::vector<std::string> ranked;
    for (const auto& pair : strategies) {
        ranked.push_back(pair.first);
    }

    return ranked;
}

// ===== CONSOLIDATION =====

void AgenticMemorySystem::consolidateMemories()
{
    updateMemoryDecay();
    std::unordered_map<std::string, std::string> canonical;
    for (auto it = m_memories.begin(); it != m_memories.end(); ) {
        auto& entry = *it->second;
        if (entry.tombstoned || !entry.supersedesId.empty()) { ++it; continue; }
        const auto key = entry.scopeId + "\n" + std::to_string(static_cast<int>(entry.type)) + "\n" + entry.content;
        auto found = canonical.find(key);
        if (found == canonical.end()) { canonical.emplace(key, entry.id); ++it; continue; }
        auto keep = m_memories.find(found->second);
        keep->second->accessCount += entry.accessCount;
        keep->second->relevanceScore = std::max(keep->second->relevanceScore, entry.relevanceScore);
        keep->second->isPinned = keep->second->isPinned || entry.isPinned;
        it = m_memories.erase(it);
    }
    rebuildDerivedIndexes();
}

void AgenticMemorySystem::pruneOldMemories(int ageInDays)
{
    auto now = std::chrono::system_clock::now();
    auto cutoff = now - std::chrono::hours(24 * ageInDays);
    int prunedCount = 0;

    for (auto it = m_memories.begin(); it != m_memories.end(); ) {
        if (it->second->timestamp < cutoff && !it->second->isPinned) {
            it = m_memories.erase(it);
            prunedCount++;
        } else {
            ++it;
        }
    }
    rebuildDerivedIndexes();
}

void AgenticMemorySystem::forgetMemory(const std::string& memoryId)
{
    auto it = m_memories.find(memoryId);
    if (it != m_memories.end()) {
        it->second->tombstoned = true;
        it->second->generation++;
    }
}

std::string AgenticMemorySystem::supersedeMemory(const std::string& memoryId, const std::string& replacement)
{
    auto it = m_memories.find(memoryId);
    if (it == m_memories.end() || it->second->tombstoned || replacement.empty()) return {};
    const auto& prior = *it->second;
    json metadata = prior.metadata;
    metadata["scope"] = prior.scopeId;
    const auto id = storeMemory(prior.type, replacement, metadata);
    auto* next = getMemory(id);
    if (!next) return {};
    next->scopeId = prior.scopeId;
    next->generation = prior.generation + 1;
    next->supersedesId = prior.id;
    m_supersededIds.insert(prior.id);
    next->tags = prior.tags;
    next->isPinned = prior.isPinned;
    next->relevanceScore = prior.relevanceScore;
    return id;
}

float AgenticMemorySystem::getMemoryDecayFactor(const MemoryEntry& entry) const
{
    auto now = std::chrono::system_clock::now();
    auto daysSinceAccess = std::chrono::duration_cast<std::chrono::hours>(
        now - entry.timestamp).count() / 24.0;
    return std::pow(m_decayRate, daysSinceAccess);
}

// ===== STATISTICS =====

json AgenticMemorySystem::getMemoryStatistics() const
{
    json stats;

    stats["total_memories"] = static_cast<int>(m_memories.size());
    stats["total_experiences"] = static_cast<int>(m_experiences.size());
    stats["total_patterns"] = static_cast<int>(m_patterns.size());
    stats["total_stored"] = m_totalStored;
    stats["total_retrieved"] = m_totalRetrieved;
    stats["average_success_rate"] = getAverageSuccessRate();

    return stats;
}

float AgenticMemorySystem::getAverageSuccessRate() const
{
    if (m_experiences.empty()) return 0.0f;

    float total = 0.0f;
    for (const auto& pair : m_experiences) {
        total += pair.second->successRate;
    }

    return total / m_experiences.size();
}

std::string AgenticMemorySystem::getMostCommonSuccessStrategy() const
{
    std::unordered_map<std::string, int> strategyCount;

    for (const auto& pair : m_experiences) {
        if (pair.second->successful) {
            for (const auto& strategy : pair.second->strategiesUsed) {
                strategyCount[strategy]++;
            }
        }
    }

    if (strategyCount.empty()) return "";

    auto maxIt = std::max_element(strategyCount.begin(), strategyCount.end(),
                                  [](const auto& a, const auto& b) {
                                      return a.second < b.second;
                                  });

    return maxIt->first;
}

// ===== EXPORT/IMPORT =====

std::string AgenticMemorySystem::exportMemories() const
{
    json memories = json::array();

    for (const auto& pair : m_memories) {
        json memObj;
        memObj["id"] = pair.second->id;
        memObj["type"] = static_cast<int>(pair.second->type);
        memObj["content"] = pair.second->content;
        memObj["metadata"] = pair.second->metadata;
        memObj["relevanceScore"] = pair.second->relevanceScore;
        memObj["accessCount"] = pair.second->accessCount;
        memObj["tags"] = pair.second->tags;
        memObj["isPinned"] = pair.second->isPinned;
        memObj["scopeId"] = pair.second->scopeId.empty() ? "global" : pair.second->scopeId;
        memObj["generation"] = pair.second->generation;
        memObj["supersedesId"] = pair.second->supersedesId;
        memObj["tombstoned"] = pair.second->tombstoned;
        
        auto t = std::chrono::system_clock::to_time_t(pair.second->timestamp);
        std::stringstream ss;
        ss << std::put_time(std::gmtime(&t), "%Y-%m-%dT%H:%M:%SZ");
        memObj["timestamp"] = ss.str();

        memories.push_back(memObj);
    }

    return memories.dump();
}

bool AgenticMemorySystem::persistRamf(const std::filesystem::path& path) const
{
    const auto temporary = path.string() + ".tmp";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << "RAMF1\n" << exportMemories();
        out.flush();
        if (!out) return false;
    }
#ifdef _WIN32
    const std::wstring source = std::filesystem::path(temporary).wstring();
    const std::wstring target = path.wstring();
    if (!MoveFileExW(source.c_str(), target.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code ec;
        std::filesystem::remove(temporary, ec);
        return false;
    }
#else
    std::error_code ec;
    std::filesystem::rename(temporary, path, ec);
    if (ec) { std::filesystem::remove(temporary, ec); return false; }
#endif
    return true;
}

bool AgenticMemorySystem::restoreRamf(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string magic;
    std::getline(in, magic);
    if (magic != "RAMF1") return false;
    std::string payload((std::istreambuf_iterator<char>(in)), {});
    return !payload.empty() && importMemories(payload);
}

bool AgenticMemorySystem::persistRamfV3(const std::filesystem::path& path) const
{
    using namespace rawr::genesis::ramf_v3;
    const std::string payload = exportMemories();
    const auto sizeMax=std::numeric_limits<std::size_t>::max();
    auto checkedAdd=[&](std::size_t a,std::size_t b,std::size_t& out){ if(b>sizeMax-a)return false; out=a+b; return true; };
    auto checkedMul=[&](std::size_t a,std::size_t b,std::size_t& out){ if(a!=0 && b>sizeMax/a)return false; out=a*b; return true; };
    auto checkedAlign=[&](std::size_t value,std::size_t& out){ if(value>sizeMax-63u)return false; out=(value+63u)&~std::size_t(63u); return true; };
    auto idHash=[](const std::string& value) { std::uint64_t h=1469598103934665603ull; for(unsigned char c:value){h^=c;h*=1099511628211ull;} return h; };
    std::unordered_set<std::string> scopeNames;
    for (const auto& entry : m_memories) scopeNames.insert(entry.second->scopeId.empty()?"global":entry.second->scopeId);
    std::vector<const MemoryEntry*> tombstones;
    for (const auto& entry:m_memories) if (entry.second->tombstoned) tombstones.push_back(entry.second.get());
    if(scopeNames.size()>std::numeric_limits<std::uint32_t>::max() || m_memories.size()>std::numeric_limits<std::uint32_t>::max() || tombstones.size()>std::numeric_limits<std::uint32_t>::max()) return false;
    const std::size_t scopeOffset=640;
    std::size_t sectionBytes=0, nextOffset=0, generationOffset=0, tombstoneOffset=0, payloadRecordOffset=0, payloadOffset=0, total=0, imageSize=0;
    if(!checkedMul(scopeNames.size(),sizeof(ScopeRecord),sectionBytes) || !checkedAdd(scopeOffset,sectionBytes,nextOffset) || !checkedAlign(nextOffset,generationOffset)) return false;
    if(!checkedMul(m_memories.size(),sizeof(GenerationRecord),sectionBytes) || !checkedAdd(generationOffset,sectionBytes,nextOffset) || !checkedAlign(nextOffset,tombstoneOffset)) return false;
    if(!checkedMul(tombstones.size(),sizeof(TombstoneRecord),sectionBytes) || !checkedAdd(tombstoneOffset,sectionBytes,nextOffset) || !checkedAlign(nextOffset,payloadRecordOffset)) return false;
    if(!checkedAdd(payloadRecordOffset,sizeof(PayloadRecord),nextOffset) || !checkedAlign(nextOffset,payloadOffset) || !checkedAdd(payloadOffset,payload.size(),total) || !checkedAlign(total,imageSize)) return false;
    std::vector<std::byte> image(imageSize);
    auto* h = reinterpret_cast<Header*>(image.data());
    h->magic=magic; h->version=version; h->header_size=sizeof(Header);
    h->descriptor_size=sizeof(SectionDescriptor); h->section_count=default_section_count;
    h->directory_offset=directory_offset; h->total_file_size=image.size();
    h->first_payload_offset=first_payload_offset;
    auto* d=reinterpret_cast<SectionDescriptor*>(image.data()+directory_offset);
    for (std::uint32_t i=0;i<default_section_count;++i) {
        d[i].id=i+1; d[i].file_offset=640+i*64; d[i].byte_length=0;
    }
    d[6].file_offset=scopeOffset; d[6].byte_length=scopeNames.size()*sizeof(ScopeRecord);
    d[6].record_count=static_cast<std::uint32_t>(scopeNames.size()); d[6].record_stride=sizeof(ScopeRecord);
    auto* scopes=reinterpret_cast<ScopeRecord*>(image.data()+d[6].file_offset);
    std::size_t si=0; for(const auto& name:scopeNames){scopes[si].scope_id=idHash(name); scopes[si].project_id=0; ++si;}
    d[6].section_crc64=rawr::genesis::RamfCrc64Xz(image.data()+d[6].file_offset,d[6].byte_length);
    d[8].file_offset=generationOffset; d[8].byte_length=m_memories.size()*sizeof(GenerationRecord);
    d[8].record_count=static_cast<std::uint32_t>(m_memories.size()); d[8].record_stride=sizeof(GenerationRecord);
    auto* generations=reinterpret_cast<GenerationRecord*>(image.data()+d[8].file_offset);
    std::size_t gi=0;
    for(const auto& entry:m_memories){
        generations[gi].memory_id=idHash(entry.second->id);
        generations[gi].generation=entry.second->generation;
        generations[gi].previous_generation=entry.second->generation ? entry.second->generation-1 : 0;
        generations[gi].supersedes_memory_id=entry.second->supersedesId.empty()?0:idHash(entry.second->supersedesId);
        ++gi;
    }
    d[8].section_crc64=rawr::genesis::RamfCrc64Xz(image.data()+d[8].file_offset,d[8].byte_length);
    d[10].file_offset=tombstoneOffset; d[10].byte_length=tombstones.size()*sizeof(TombstoneRecord);
    d[10].record_count=static_cast<std::uint32_t>(tombstones.size()); d[10].record_stride=sizeof(TombstoneRecord);
    auto* tombs=reinterpret_cast<TombstoneRecord*>(image.data()+d[10].file_offset);
    for(std::size_t ti=0;ti<tombstones.size();++ti){
        tombs[ti].memory_id=idHash(tombstones[ti]->id); tombs[ti].scope_id=idHash(tombstones[ti]->scopeId.empty()?"global":tombstones[ti]->scopeId);
        tombs[ti].deleted_generation=tombstones[ti]->generation;
    }
    d[10].section_crc64=rawr::genesis::RamfCrc64Xz(image.data()+d[10].file_offset,d[10].byte_length);
    d[11].file_offset=payloadRecordOffset; d[11].byte_length=sizeof(PayloadRecord);
    d[11].record_count=1; d[11].record_stride=sizeof(PayloadRecord);
    auto* pr=reinterpret_cast<PayloadRecord*>(image.data()+payloadRecordOffset);
    pr->payload_id=1; pr->byte_offset=payloadOffset; pr->byte_length=payload.size();
    if (rawr::genesis::Genesis_RamfSha256Native(reinterpret_cast<const std::byte*>(payload.data()), payload.size(),
                                                 reinterpret_cast<std::byte*>(&pr->sha256_lo)) != 0) return false;
    d[11].section_crc64=rawr::genesis::RamfCrc64Xz(image.data()+d[11].file_offset,d[11].byte_length);
    std::memcpy(image.data()+payloadOffset,payload.data(),payload.size());
    rawr::genesis::Crc64StreamContext crc{}; std::array<std::byte,8> zero{};
    if (rawr::genesis::Genesis_RamfCrc64StreamInit(&crc) ||
        rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc,image.data(),36) ||
        rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc,zero.data(),8) ||
        rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc,image.data()+44,image.size()-44)) return false;
    h->file_crc64=rawr::genesis::Genesis_RamfCrc64StreamFinal(&crc);
    const auto temporary=path.string()+".tmp";
    { std::ofstream out(temporary,std::ios::binary|std::ios::trunc); if(!out)return false;
      constexpr std::size_t chunkSize=1u<<20;
      for(std::size_t offset=0; offset<image.size();){
          const auto remaining=image.size()-offset;
          const auto chunk=std::min(chunkSize,remaining);
          out.write(reinterpret_cast<const char*>(image.data()+offset),static_cast<std::streamsize>(chunk));
          if(!out)return false;
          offset+=chunk;
      }
      out.flush(); if(!out)return false; }
#ifdef _WIN32
    const auto source=std::filesystem::path(temporary).wstring();
    const auto target=path.wstring();
    if(!MoveFileExW(source.c_str(),target.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)) {
        std::error_code ec; std::filesystem::remove(temporary,ec); return false;
    }
    return true;
#else
    std::error_code ec; std::filesystem::rename(temporary,path,ec); return !ec;
#endif
}

bool AgenticMemorySystem::restoreRamfV3(const std::filesystem::path& path)
{
    std::ifstream in(path,std::ios::binary); if(!in)return false;
    std::error_code fileError; const auto fileSize=std::filesystem::file_size(path,fileError); const auto maxImageBytes=g_ramf_v3_max_image_bytes.load(std::memory_order_acquire);
    if(fileError || fileSize==0 || (maxImageBytes!=0 && fileSize>maxImageBytes))return false;
    const auto maxResidentBytes=g_ramf_v3_max_resident_bytes.load(std::memory_order_acquire);
#ifdef _WIN32
    if(maxResidentBytes!=0){ PROCESS_MEMORY_COUNTERS counters{}; if(!GetProcessMemoryInfo(GetCurrentProcess(),&counters,sizeof(counters))) return false; const auto workingSet=static_cast<std::size_t>(counters.WorkingSetSize); if(workingSet>maxResidentBytes || fileSize>maxResidentBytes-workingSet) return false; }
#else
    if(maxResidentBytes!=0) return false;
#endif
    std::vector<std::byte> image(fileSize); constexpr std::size_t chunkSize=1u<<20;
    for(std::size_t offset=0; offset<fileSize;){
        const auto chunk=std::min(chunkSize,fileSize-offset);
        in.read(reinterpret_cast<char*>(image.data()+offset),static_cast<std::streamsize>(chunk));
        if(!in || static_cast<std::size_t>(in.gcount())!=chunk)return false;
        offset+=chunk;
    }
    if(rawr::genesis::VerifyRamfV3(image.data(),image.size()) != rawr::genesis::RamfIntegrityStatus::ok)return false;
    const auto* d=reinterpret_cast<const rawr::genesis::ramf_v3::SectionDescriptor*>(image.data()+64);
    const auto* scopes=reinterpret_cast<const rawr::genesis::ramf_v3::ScopeRecord*>(image.data()+d[6].file_offset);
    std::unordered_set<std::uint64_t> scopeIds;
    for(std::uint32_t i=0;i<d[6].record_count;++i)
        if(scopes[i].scope_id==0 || !scopeIds.insert(scopes[i].scope_id).second) return false;
    const auto* generations=reinterpret_cast<const rawr::genesis::ramf_v3::GenerationRecord*>(image.data()+d[8].file_offset);
    std::unordered_set<std::uint64_t> generationIds;
    for(std::uint32_t i=0;i<d[8].record_count;++i){
        if(generations[i].generation==0 || !generationIds.insert(generations[i].memory_id).second) return false;
        if(generations[i].previous_generation + 1 != generations[i].generation) return false;
    }
    const auto* tombs=reinterpret_cast<const rawr::genesis::ramf_v3::TombstoneRecord*>(image.data()+d[10].file_offset);
    for(std::uint32_t i=0;i<d[10].record_count;++i)
        if(tombs[i].memory_id==0 || tombs[i].scope_id==0 || tombs[i].deleted_generation==0) return false;
    const auto* pr=reinterpret_cast<const rawr::genesis::ramf_v3::PayloadRecord*>(image.data()+d[11].file_offset);
    std::string payload(reinterpret_cast<const char*>(image.data()+pr->byte_offset),static_cast<std::size_t>(pr->byte_length));
    auto scopeHash=[](const std::string& value) { std::uint64_t h=1469598103934665603ull; for(unsigned char c:value){h^=c;h*=1099511628211ull;} return h; };
    const auto document=json::parse(payload,nullptr,false);
    if(document.is_discarded() || !document.is_array()) return false;
    auto memoryHash=[](const std::string& value) { std::uint64_t h=1469598103934665603ull; for(unsigned char c:value){h^=c;h*=1099511628211ull;} return h; };
    std::unordered_map<std::uint64_t,std::pair<std::uint64_t,bool>> memoryRefs;
    for(const auto& item:document){
        const auto scope=item.value("scopeId",std::string("global"));
        const auto id=item.value("id",std::string{});
        if(id.empty() || scopeIds.find(scopeHash(scope))==scopeIds.end()) return false;
        const auto key=memoryHash(id); if(!memoryRefs.emplace(key,std::make_pair(scopeHash(scope),item.value("tombstoned",false))).second) return false;
    }
    std::unordered_set<std::uint64_t> tombstoneIds;
    for(std::uint32_t i=0;i<d[10].record_count;++i){
        if(!tombstoneIds.insert(tombs[i].memory_id).second) return false;
        const auto it=memoryRefs.find(tombs[i].memory_id);
        if(it==memoryRefs.end() || !it->second.second || it->second.first!=tombs[i].scope_id) return false;
    }
    AgenticMemorySystem candidate; if(!candidate.importMemories(payload))return false;
    std::unordered_set<std::string> candidateScopes;
    for (const auto& item : candidate.m_memories) candidateScopes.insert(item.second->scopeId);
    for (const auto& scope : candidateScopes) if (!candidate.validateSourceGraph(scope)) return false;
    m_memories=std::move(candidate.m_memories); rebuildDerivedIndexes(); m_totalStored=candidate.m_totalStored;
    return true;
}

void AgenticMemorySystem::setRamfV3FailureAfter(int records)
{
    g_ramf_v3_failure_after.store(records, std::memory_order_release);
}

void AgenticMemorySystem::setRamfV3MaxImageBytes(std::size_t bytes)
{
    g_ramf_v3_max_image_bytes.store(bytes, std::memory_order_release);
}

void AgenticMemorySystem::setRamfV3MaxResidentBytes(std::size_t bytes)
{
    g_ramf_v3_max_resident_bytes.store(bytes, std::memory_order_release);
}

bool AgenticMemorySystem::readRamfV3Section(const std::filesystem::path& path, std::uint32_t sectionId, std::uint64_t offset, std::size_t length, std::vector<std::byte>& out)
{
    out.clear(); std::ifstream in(path, std::ios::binary); if(!in) return false;
    rawr::genesis::ramf_v3::Header h{}; in.read(reinterpret_cast<char*>(&h), sizeof(h));
    if(!in || h.magic!=rawr::genesis::ramf_v3::magic || h.version!=rawr::genesis::ramf_v3::version || h.header_size!=sizeof(h) || h.descriptor_size!=sizeof(rawr::genesis::ramf_v3::SectionDescriptor) || h.section_count==0 || h.section_count>1024) return false;
    const auto fileSize=std::filesystem::file_size(path); if(h.total_file_size!=fileSize || h.directory_offset>fileSize || h.section_count> (fileSize-h.directory_offset)/h.descriptor_size) return false;
    in.seekg(static_cast<std::streamoff>(h.directory_offset),std::ios::beg); std::vector<rawr::genesis::ramf_v3::SectionDescriptor> dirs(h.section_count); in.read(reinterpret_cast<char*>(dirs.data()),static_cast<std::streamsize>(dirs.size()*sizeof(dirs[0]))); if(!in) return false;
    const auto it=std::find_if(dirs.begin(),dirs.end(),[&](const auto& d){return d.id==sectionId;}); if(it==dirs.end() || offset>it->byte_length || length>it->byte_length-offset || it->file_offset>fileSize || it->byte_length>fileSize-it->file_offset) return false;
    out.resize(length); in.seekg(static_cast<std::streamoff>(it->file_offset+offset),std::ios::beg); if(length) in.read(reinterpret_cast<char*>(out.data()),static_cast<std::streamsize>(length)); return static_cast<bool>(in) || length==0;
}

bool AgenticMemorySystem::readRamfV3Page(const std::filesystem::path& path, std::uint32_t sectionId, std::uint64_t pageIndex, std::array<std::byte, 4096>& out, std::size_t& validBytes)
{
    validBytes=0; out.fill(std::byte{}); if(pageIndex>UINT64_MAX/4096) return false; const auto offset=pageIndex*std::uint64_t(4096);
    std::ifstream in(path,std::ios::binary); if(!in) return false; rawr::genesis::ramf_v3::Header h{}; in.read(reinterpret_cast<char*>(&h),sizeof(h)); if(!in || h.magic!=rawr::genesis::ramf_v3::magic || h.version!=rawr::genesis::ramf_v3::version || h.descriptor_size!=sizeof(rawr::genesis::ramf_v3::SectionDescriptor)) return false;
    const auto fileSize=std::filesystem::file_size(path); if(h.total_file_size!=fileSize || h.directory_offset>fileSize || h.section_count==0 || h.section_count>(fileSize-h.directory_offset)/h.descriptor_size) return false;
    in.seekg(static_cast<std::streamoff>(h.directory_offset),std::ios::beg); std::vector<rawr::genesis::ramf_v3::SectionDescriptor> dirs(h.section_count); in.read(reinterpret_cast<char*>(dirs.data()),static_cast<std::streamsize>(dirs.size()*sizeof(dirs[0]))); if(!in) return false;
    const auto it=std::find_if(dirs.begin(),dirs.end(),[&](const auto& d){return d.id==sectionId;}); if(it==dirs.end() || offset>=it->byte_length) return false; const auto remaining=it->byte_length-offset; const auto request=static_cast<std::size_t>(std::min<std::uint64_t>(remaining,4096));
    if(it->file_offset>fileSize || it->byte_length>fileSize-it->file_offset || offset>fileSize-it->file_offset) return false; in.seekg(static_cast<std::streamoff>(it->file_offset+offset),std::ios::beg); if(request) in.read(reinterpret_cast<char*>(out.data()),static_cast<std::streamsize>(request)); if(!in) return false; validBytes=request; return true;
}

bool AgenticMemorySystem::acquireRamfV3PageLease(const std::filesystem::path& path, std::uint32_t sectionId, std::uint64_t pageIndex, RamfPageLease& lease)
{
    lease = {};
    const auto key = ramfPageKey(path, sectionId, pageIndex);
    std::unique_lock lock(g_ramf_page_registry_mutex);
    if (const auto it = g_ramf_page_registry.find(key); it != g_ramf_page_registry.end()) {
        if (auto cached = it->second.lock()) {
            lease.bytes = cached;
            lock.unlock();
            std::array<std::byte, 4096> probe{}; std::size_t valid = 0;
            if (!readRamfV3Page(path, sectionId, pageIndex, probe, valid) || valid == 0) { lease = {}; return false; }
            if (std::equal(probe.begin(), probe.begin() + valid, lease.bytes->begin())) { lease.validBytes = valid; return true; }
            lease = {};
            cached.reset();
            lock.lock();
            if (const auto current = g_ramf_page_registry.find(key); current != g_ramf_page_registry.end() && current->second.expired()) g_ramf_page_registry.erase(current);
        } else g_ramf_page_registry.erase(it);
    }
    if (g_ramf_page_registry_budget != 0 && g_ramf_page_registry_bytes + 4096 > g_ramf_page_registry_budget) return false;
    auto mutableBytes = std::unique_ptr<std::array<std::byte, 4096>>(new std::array<std::byte, 4096>);
    std::size_t valid = 0;
    if (!readRamfV3Page(path, sectionId, pageIndex, *mutableBytes, valid) || valid == 0) return false;
    auto* raw = mutableBytes.release();
    const std::shared_ptr<const std::array<std::byte, 4096>> immutable(raw, [](const auto* p) {
        { std::lock_guard guard(g_ramf_page_registry_mutex); if (g_ramf_page_registry_bytes >= 4096) g_ramf_page_registry_bytes -= 4096; }
        delete p;
    });
    g_ramf_page_registry_bytes += 4096;
    g_ramf_page_registry[key] = immutable;
    lease.bytes = immutable;
    lease.validBytes = valid;
    return true;
}

void AgenticMemorySystem::setRamfV3PageCacheBudget(std::size_t bytes)
{
    std::lock_guard lock(g_ramf_page_registry_mutex);
    g_ramf_page_registry_budget = bytes;
}

std::size_t AgenticMemorySystem::ramfV3ResidentPageBytes()
{
    std::lock_guard lock(g_ramf_page_registry_mutex);
    return g_ramf_page_registry_bytes;
}

std::size_t AgenticMemorySystem::evictRamfV3UnleasedPages()
{
    std::lock_guard lock(g_ramf_page_registry_mutex);
    std::size_t evicted = 0;
    for (auto it = g_ramf_page_registry.begin(); it != g_ramf_page_registry.end();) {
        if (it->second.expired()) { it = g_ramf_page_registry.erase(it); ++evicted; }
        else ++it;
    }
    return evicted;
}

bool AgenticMemorySystem::beginRamfV3PageTransaction(const std::filesystem::path& path, std::uint32_t sectionId, std::uint64_t pageIndex, RamfPageTransaction& transaction)
{
    transaction = {};
    std::size_t valid = 0;
    if (!readRamfV3Page(path, sectionId, pageIndex, transaction.original, valid) || valid == 0) return false;
    transaction.path = path;
    transaction.tempPath = std::filesystem::path(path.string() + ".fg081." + generateUuid() + ".tmp");
    transaction.sectionId = sectionId;
    transaction.pageIndex = pageIndex;
    transaction.validBytes = valid;
    transaction.staged = transaction.original;
    transaction.active = true;
    return true;
}

bool AgenticMemorySystem::commitRamfV3PageTransaction(RamfPageTransaction& transaction)
{
    std::lock_guard commitLock(g_ramf_commit_mutex);
    RamfWriterLock writerLock(transaction.path);
    if (!writerLock) return false;
    if (!transaction.active || !transaction.dirty || transaction.validBytes == 0) return false;
    std::array<std::byte, 4096> current{}; std::size_t currentValid = 0;
    if (!readRamfV3Page(transaction.path, transaction.sectionId, transaction.pageIndex, current, currentValid) || currentValid != transaction.validBytes || current != transaction.original) return false;
    std::ifstream input(transaction.path, std::ios::binary | std::ios::ate); if (!input) return false;
    const auto end = input.tellg(); if (end <= 0) return false; const auto size = static_cast<std::size_t>(end); input.seekg(0, std::ios::beg);
    std::vector<std::byte> image(size); input.read(reinterpret_cast<char*>(image.data()), static_cast<std::streamsize>(size)); if (!input) return false;
    auto* header = reinterpret_cast<rawr::genesis::ramf_v3::Header*>(image.data());
    if (header->total_file_size != size || header->directory_offset > size || header->section_count == 0 || header->section_count > (size - header->directory_offset) / header->descriptor_size) return false;
    auto* dirs = reinterpret_cast<rawr::genesis::ramf_v3::SectionDescriptor*>(image.data() + header->directory_offset);
    rawr::genesis::ramf_v3::SectionDescriptor* target = nullptr;
    for (std::uint32_t i = 0; i < header->section_count; ++i) if (dirs[i].id == transaction.sectionId) { target = &dirs[i]; break; }
    if (!target || target->file_offset > size || target->byte_length > size - target->file_offset) return false;
    const auto offset = transaction.pageIndex * std::uint64_t(4096); if (offset >= target->byte_length || transaction.validBytes > target->byte_length - offset) return false;
    std::memcpy(image.data() + target->file_offset + offset, transaction.staged.data(), transaction.validBytes);
    target->section_crc64 = rawr::genesis::RamfCrc64Xz(image.data() + target->file_offset, static_cast<std::size_t>(target->byte_length));
    rawr::genesis::Crc64StreamContext crc{}; std::array<std::byte, 8> zero{};
    if (rawr::genesis::Genesis_RamfCrc64StreamInit(&crc) || rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc, image.data(), 36) || rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc, zero.data(), zero.size()) || rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc, image.data() + 44, image.size() - 44)) return false;
    header->file_crc64 = rawr::genesis::Genesis_RamfCrc64StreamFinal(&crc);
    const auto temp = transaction.tempPath.empty() ? std::filesystem::path(transaction.path.string() + ".fg081." + generateUuid() + ".tmp") : transaction.tempPath;
    const auto tempPath = std::filesystem::path(temp);
#ifdef _WIN32
    HANDLE candidate = CreateFileW(tempPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (candidate == INVALID_HANDLE_VALUE) return false;
    CloseHandle(candidate);
#else
    { std::error_code createEc; if (std::filesystem::exists(tempPath, createEc) || createEc) return false; }
#endif
    { std::ofstream output(tempPath, std::ios::binary | std::ios::trunc); if (!output) return false; output.write(reinterpret_cast<const char*>(image.data()), static_cast<std::streamsize>(image.size())); output.flush(); if (!output) return false; }
    input.close();
    if (g_ramf_v3_commit_failure.exchange(false, std::memory_order_acq_rel)) { std::error_code ec; std::filesystem::remove(temp, ec); return false; }
#ifdef _WIN32
    if (!MoveFileExW(std::filesystem::path(temp).c_str(), transaction.path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { std::error_code ec; std::filesystem::remove(temp, ec); return false; }
#else
    std::error_code ec; std::filesystem::rename(temp, transaction.path, ec); if (ec) { std::filesystem::remove(temp, ec); return false; }
#endif
    transaction.original = transaction.staged; transaction.dirty = false; transaction.committed = true; return true;
}

void AgenticMemorySystem::setRamfV3CommitFailureInjection(bool enabled)
{
    g_ramf_v3_commit_failure.store(enabled, std::memory_order_release);
}

bool AgenticMemorySystem::claimRamfV3RequestId(const std::filesystem::path& path, const std::string& requestId)
{
    if (requestId.empty() || !std::filesystem::exists(path)) return false;
    std::lock_guard localLock(g_ramf_replay_mutex);
    const auto lockPath = std::filesystem::path(path.string() + ".writer.lock");
#ifdef _WIN32
    HANDLE handle = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
#else
    std::ofstream lockFile(lockPath, std::ios::out | std::ios::app); if (!lockFile) return false;
#endif
    const auto ledger = std::filesystem::path(path.string() + ".fg083.replay");
    bool duplicate = false; std::string line;
    { std::ifstream input(ledger); while (std::getline(input, line)) if (line == requestId) { duplicate = true; break; } }
    if (!duplicate) { std::ofstream output(ledger, std::ios::out | std::ios::app); if (!output) {
#ifdef _WIN32
            CloseHandle(handle);
#endif
            return false;
        } output << requestId << '\n'; output.flush(); duplicate = !output.good(); }
#ifdef _WIN32
    CloseHandle(handle);
#endif
    return !duplicate;
}

bool AgenticMemorySystem::recoverRamfV3InterruptedCommit(const std::filesystem::path& path)
{
    RamfWriterLock writerLock(path);
    if (!writerLock) return false;
    std::error_code ec;
    if (ec || !std::filesystem::exists(path, ec) || ec) return false;
    std::array<std::byte, 4096> verified{}; std::size_t valid = 0;
    if (!readRamfV3Page(path, rawr::genesis::ramf_v3::generation, 0, verified, valid) || valid == 0) return false;
    std::ifstream input(path, std::ios::binary | std::ios::ate); if (!input) return false;
    const auto end = input.tellg(); if (end <= 0) return false; const auto size = static_cast<std::size_t>(end); input.seekg(0, std::ios::beg);
    std::vector<std::byte> image(size); input.read(reinterpret_cast<char*>(image.data()), static_cast<std::streamsize>(size)); if (!input || rawr::genesis::VerifyRamfV3(image.data(), image.size()) != rawr::genesis::RamfIntegrityStatus::ok) return false;
    bool removed = false;
    const auto directory = path.parent_path().empty() ? std::filesystem::current_path() : path.parent_path();
    const auto prefix = path.filename().string() + ".fg081.";
    for (const auto& entry : std::filesystem::directory_iterator(directory, ec)) {
        if (ec) return false;
        const auto name = entry.path().filename().string();
        if (name.rfind(prefix, 0) != 0 || entry.path().extension() != ".tmp") continue;
        removed = std::filesystem::remove(entry.path(), ec) || removed;
        if (ec) return false;
    }
    const auto legacyTemp = path.string() + ".fg075.tmp";
    if (std::filesystem::exists(legacyTemp, ec)) removed = std::filesystem::remove(legacyTemp, ec) || removed;
    if (ec) return false;
    return removed || std::filesystem::exists(path);
}

bool AgenticMemorySystem::importMemories(const std::string& jsonData)
{
    json doc = json::parse(jsonData, nullptr, false);
    if (doc.is_discarded() || !doc.is_array()) return false;

    std::unordered_set<std::string> ids;
    std::vector<std::pair<std::string,std::string>> supersessions;
    std::unordered_map<std::string,std::string> recordScopes;
    for (const auto& item : doc) {
        const auto requestedId = item.value("id", std::string{});
        if (!requestedId.empty() && !ids.insert(requestedId).second) return false;
        auto failure = g_ramf_v3_failure_after.load(std::memory_order_acquire);
        if (failure >= 0 && g_ramf_v3_failure_after.fetch_sub(1, std::memory_order_acq_rel) == 0) return false;
        const auto id = storeMemory(
            static_cast<MemoryType>(item.value("type", 0)),
            item.value("content", ""),
            item.value("metadata", json::object())
        );
        auto* restored = getMemory(id);
        if (!restored) return false;
        restored->id = item.value("id", restored->id);
        restored->relevanceScore = item.value("relevanceScore", restored->relevanceScore);
        restored->accessCount = item.value("accessCount", restored->accessCount);
        restored->tags = item.value("tags", restored->tags);
        restored->isPinned = item.value("isPinned", restored->isPinned);
        restored->scopeId = item.value("scopeId", std::string("global"));
        restored->generation = item.value("generation", std::uint64_t(1));
        restored->supersedesId = item.value("supersedesId", std::string{});
        restored->tombstoned = item.value("tombstoned", false);
        if (restored->scopeId.empty() || restored->generation == 0) return false;
        if (!restored->supersedesId.empty()) supersessions.emplace_back(restored->id, restored->supersedesId);
        recordScopes[restored->id]=restored->scopeId;
        const auto stamp = item.value("timestamp", std::string{});
        if (!stamp.empty()) {
            std::tm tm{}; std::istringstream ts(stamp);
            ts >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
            if (ts.fail()) return false;
#ifdef _WIN32
            const auto epoch = _mkgmtime(&tm);
#else
            const auto epoch = timegm(&tm);
#endif
            restored->timestamp = std::chrono::system_clock::from_time_t(epoch);
        }
        if (restored->id != id) {
            auto node = m_memories.extract(id);
            node.key() = restored->id;
            m_memories.insert(std::move(node));
        }
    }

    for (const auto& edge : supersessions) {
        if (ids.find(edge.second) == ids.end() || edge.first == edge.second || recordScopes[edge.first] != recordScopes[edge.second]) return false;
        auto it = edge.second;
        for (std::size_t hops = 0; hops <= supersessions.size(); ++hops) {
            if (it == edge.first) return false;
            auto next = std::find_if(supersessions.begin(), supersessions.end(), [&](const auto& candidate){ return candidate.first == it; });
            if (next == supersessions.end()) break;
            it = next->second;
        }
    }

    rebuildDerivedIndexes();

    return true;
}

std::string AgenticMemorySystem::exportExperiences() const
{
    json experiences = json::array();

    for (const auto& pair : m_experiences) {
        json expObj;
        expObj["id"] = pair.second->experienceId;
        expObj["task"] = pair.second->taskDescription;
        expObj["successful"] = pair.second->successful;
        
        auto t = std::chrono::system_clock::to_time_t(pair.second->timestamp);
        std::stringstream ss;
        ss << std::put_time(std::gmtime(&t), "%Y-%m-%dT%H:%M:%SZ");
        expObj["timestamp"] = ss.str();

        experiences.push_back(expObj);
    }

    return experiences.dump();
}

bool AgenticMemorySystem::importExperiences(const std::string& jsonData)
{
    json doc = json::parse(jsonData, nullptr, false);
    if (doc.is_discarded() || !doc.is_array()) return false;

    // Process experiences as needed
    return true;
}

// ===== CONFIGURATION =====

void AgenticMemorySystem::setRetentionPolicy(int maxMemories)
{
    m_maxMemories = maxMemories;
}

void AgenticMemorySystem::setDecayRate(float rate)
{
    m_decayRate = rate;
}

void AgenticMemorySystem::setAccessWeightFactor(float factor)
{
    m_accessWeightFactor = factor;
}

// ===== PRIVATE HELPERS =====

float AgenticMemorySystem::calculateSimilarity(const std::string& str1, const std::string& str2)
{
    // Simple word-based similarity
    auto words1 = splitWhitespace(str1);
    auto words2 = splitWhitespace(str2);

    int matches = 0;
    for (const auto& w1 : words1) {
        for (const auto& w2 : words2) {
            if (w1 == w2) { matches++; break; }
        }
    }

    int total = std::max(words1.size(), words2.size());
    return total > 0 ? (matches * 1.0f) / total : 0.0f;
}

void AgenticMemorySystem::updateMemoryDecay()
{
    for (auto& pair : m_memories) {
        float decayFactor = getMemoryDecayFactor(*pair.second);
        pair.second->relevanceScore *= decayFactor;
    }
}

float AgenticMemorySystem::calculateRelevanceScore(
    const MemoryEntry& entry,
    const std::string& context)
{
    float similarity = calculateSimilarity(entry.content, context);
    float recency = getMemoryDecayFactor(entry);
    float accessBoost = std::log(entry.accessCount + 1) * m_accessWeightFactor;

    return (similarity * 0.5f + recency * 0.3f + accessBoost * 0.2f);
}

std::string AgenticMemorySystem::hashContent(const std::string& content)
{
    return hashString(content);
}

void AgenticMemorySystem::extractPatterns()
{
    // Pattern extraction logic
}
