// ============================================================================
// src/repository/repository_index.cpp — CP023: Repository-Scale Context Intelligence
// ============================================================================
#include "repository/repository_index.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace rawrxd::repository {

// ============================================================================
// Constructor / Destructor
// ============================================================================

RepositoryIndex::RepositoryIndex() = default;

RepositoryIndex::~RepositoryIndex() = default;

// ============================================================================
// Initialization
// ============================================================================

bool RepositoryIndex::initialize(const std::string& repository_root) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_repository_root = repository_root;
    m_stats = IndexStats{};

    return true;
}

// ============================================================================
// Indexing
// ============================================================================

uint64_t RepositoryIndex::indexRepository() {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto start = std::chrono::steady_clock::now();

    m_file_summaries.clear();
    m_directory_summaries.clear();
    m_symbol_index.clear();
    m_dependencies.clear();
    m_content_hashes.clear();

    uint64_t file_count = 0;

    if (!m_repository_root.empty() &&
        std::filesystem::exists(m_repository_root)) {
        for (auto& entry : std::filesystem::recursive_directory_iterator(
                 m_repository_root,
                 std::filesystem::directory_options::skip_permission_denied)) {
            if (!entry.is_regular_file()) continue;
            if (!shouldIndexFile(entry.path().string())) continue;

            std::ifstream ifs(entry.path().string());
            if (!ifs) continue;

            std::string content((std::istreambuf_iterator<char>(ifs)),
                                std::istreambuf_iterator<char>());

            auto summary = summarizeFile(entry.path().string(), content);
            m_file_summaries[entry.path().string()] = summary;
            m_content_hashes[entry.path().string()] = summary.content_hash;

            file_count++;
        }
    }

    // Build directory summaries hierarchically
    for (const auto& [path, summary] : m_file_summaries) {
        updateDirectorySummary(path, summary);
    }

    auto end = std::chrono::steady_clock::now();
    m_stats.last_index_duration_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    m_stats.total_files = file_count;
    m_stats.total_symbols = 0;
    for (const auto& [_, s] : m_file_summaries) {
        m_stats.total_symbols += s.symbol_count;
    }
    m_stats.total_directories = m_directory_summaries.size();
    m_stats.total_dependencies = m_dependencies.size();

    return file_count;
}

uint64_t RepositoryIndex::incrementalUpdate() {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    uint64_t updated = 0;

    if (!m_repository_root.empty() &&
        std::filesystem::exists(m_repository_root)) {
        for (auto& entry : std::filesystem::recursive_directory_iterator(
                 m_repository_root,
                 std::filesystem::directory_options::skip_permission_denied)) {
            if (!entry.is_regular_file()) continue;
            if (!shouldIndexFile(entry.path().string())) continue;

            auto path = entry.path().string();
            auto current_hash = computeFileHash(path);

            auto it = m_content_hashes.find(path);
            if (it == m_content_hashes.end() || it->second != current_hash) {
                // File changed — re-index
                std::ifstream ifs(path);
                if (!ifs) continue;

                std::string content((std::istreambuf_iterator<char>(ifs)),
                                    std::istreambuf_iterator<char>());

                auto summary = summarizeFile(path, content);
                m_file_summaries[path] = summary;
                m_content_hashes[path] = summary.content_hash;

                updated++;

                // Invalidate dependents
                invalidateDependents(path);
            }
        }
    }

    m_stats.incremental_updates += updated;
    return updated;
}

// ============================================================================
// Queries
// ============================================================================

std::optional<FileSummary> RepositoryIndex::getFileSummary(
    const std::string& file_path) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_file_summaries.find(file_path);
    if (it != m_file_summaries.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::optional<DirectorySummary> RepositoryIndex::getDirectorySummary(
    const std::string& directory_path) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_directory_summaries.find(directory_path);
    if (it != m_directory_summaries.end()) {
        return it->second;
    }
    return std::nullopt;
}

// ============================================================================
// Dependencies
// ============================================================================

void RepositoryIndex::addDependency(const DependencyEdge& edge) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_dependencies.push_back(edge);
    m_stats.total_dependencies = m_dependencies.size();
}

std::vector<DependencyEdge> RepositoryIndex::getDependenciesForFile(
    const std::string& file_path) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<DependencyEdge> result;
    for (const auto& dep : m_dependencies) {
        if (dep.source_file == file_path || dep.target_file == file_path) {
            result.push_back(dep);
        }
    }
    return result;
}

// ============================================================================
// Retrieval
// ============================================================================

std::vector<RetrievalResult> RepositoryIndex::retrieveBySymbol(
    const std::string& symbol_name,
    size_t max_results) {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<RetrievalResult> results;

    auto it = m_symbol_index.find(symbol_name);
    if (it == m_symbol_index.end()) {
        return results;
    }

    for (const auto& ref : it->second) {
        if (results.size() >= max_results) break;

        RetrievalResult r;
        r.file_path = ref.file_path;
        r.relevance_score = ref.reference_strength;
        r.dependency_score = ref.reference_strength;
        r.provenance_score = 0.8;
        r.symbols.push_back(ref);
        results.push_back(r);
    }

    return results;
}

std::vector<RetrievalResult> RepositoryIndex::retrieveByQuery(
    const std::string& query,
    const std::vector<std::string>& /*scope_files*/,
    size_t max_results) {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<RetrievalResult> results;

    std::string lower_query = query;
    std::transform(lower_query.begin(), lower_query.end(), lower_query.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    for (const auto& [path, summary] : m_file_summaries) {
        if (results.size() >= max_results) break;

        double relevance = computeRelevance(lower_query, summary);
        if (relevance < kMinRelevanceThreshold) continue;

        RetrievalResult r;
        r.file_path = path;
        r.relevance_score = relevance;
        r.dependency_score = 0.5;
        r.provenance_score = 0.7;
        r.content_snippet = summary.language_id + " file with " +
                            std::to_string(summary.symbol_count) + " symbols";
        results.push_back(r);
    }

    // Sort by relevance descending
    std::sort(results.begin(), results.end(),
              [](const RetrievalResult& a, const RetrievalResult& b) {
                  return a.relevance_score > b.relevance_score;
              });

    return results;
}

std::vector<RetrievalResult> RepositoryIndex::retrieveWithinBudget(
    const std::string& query,
    double max_total_score,
    size_t max_results) {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto all_results = retrieveByQuery(query, {}, max_results * 2);

    std::vector<RetrievalResult> within_budget;
    double running_total = 0.0;

    for (const auto& r : all_results) {
        if (within_budget.size() >= max_results) break;
        if (running_total + r.relevance_score > max_total_score) break;

        running_total += r.relevance_score;
        within_budget.push_back(r);
    }

    return within_budget;
}

// ============================================================================
// Provenance
// ============================================================================

void RepositoryIndex::recordProvenance(const ProvenanceRecord& record) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_provenance[record.artifact_id] = record;
}

std::optional<ProvenanceRecord> RepositoryIndex::getProvenance(
    const std::string& artifact_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_provenance.find(artifact_id);
    if (it != m_provenance.end()) {
        return it->second;
    }
    return std::nullopt;
}

// ============================================================================
// Persistence
// ============================================================================

bool RepositoryIndex::persistIndex(const std::string& path) {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    // In production, this would serialize the index to disk
    // For now, write a simple text manifest
    std::ofstream ofs(path);
    if (!ofs) return false;

    ofs << "RepositoryIndex manifest\n";
    ofs << "Files: " << m_file_summaries.size() << "\n";
    ofs << "Directories: " << m_directory_summaries.size() << "\n";
    ofs << "Dependencies: " << m_dependencies.size() << "\n";
    ofs << "Provenance records: " << m_provenance.size() << "\n";

    for (const auto& [file_path, summary] : m_file_summaries) {
        ofs << "FILE " << file_path << " hash=" << summary.content_hash
            << " symbols=" << summary.symbol_count << "\n";
    }

    return true;
}

bool RepositoryIndex::restoreIndex(const std::string& /*path*/) {
    // In production, this would deserialize the index from disk
    // For now, return false (restoration requires re-indexing)
    return false;
}

// ============================================================================
// Statistics
// ============================================================================

IndexStats RepositoryIndex::getStats() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Genesis memory connection
// ============================================================================

void RepositoryIndex::setGenesisMemory(void* genesis_memory) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_genesis_memory = genesis_memory;
}

// ============================================================================
// Internal helpers
// ============================================================================

std::string RepositoryIndex::computeContentHash(
    const std::string& content) const {
    // Simple FNV-1a hash (placeholder — production would use SHA-256)
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char c : content) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }

    std::ostringstream oss;
    oss << std::hex << hash;
    return oss.str();
}

std::string RepositoryIndex::computeFileHash(
    const std::string& file_path) const {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs) return "";

    std::string content((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());
    return computeContentHash(content);
}

bool RepositoryIndex::shouldIndexFile(
    const std::string& file_path) const {
    // Index source code and text files, skip binaries and models
    std::string lower = file_path;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    static const std::vector<std::string> skip_extensions = {
        ".gguf", ".bin", ".exe", ".dll", ".obj", ".lib", ".pdb",
        ".ilk", ".exp", ".model", ".safetensors", ".pt", ".pth"
    };

    for (const auto& ext : skip_extensions) {
        if (lower.size() >= ext.size() &&
            lower.compare(lower.size() - ext.size(), ext.size(), ext) == 0) {
            return false;
        }
    }

    static const std::vector<std::string> index_extensions = {
        ".cpp", ".hpp", ".h", ".c", ".asm", ".inc", ".ps1", ".py",
        ".md", ".txt", ".json", ".ini", ".toml", ".yaml", ".yml"
    };

    for (const auto& ext : index_extensions) {
        if (lower.size() >= ext.size() &&
            lower.compare(lower.size() - ext.size(), ext.size(), ext) == 0) {
            return true;
        }
    }

    return false;
}

FileSummary RepositoryIndex::summarizeFile(
    const std::string& file_path,
    const std::string& content) {
    FileSummary summary;
    summary.file_path = file_path;
    summary.content_hash = computeContentHash(content);
    summary.size_bytes = static_cast<uint64_t>(content.size());
    summary.last_indexed = std::chrono::steady_clock::now();

    // Count lines
    uint32_t lines = 1;
    for (char c : content) {
        if (c == '\n') lines++;
    }
    summary.line_count = lines;

    // Extract symbols (simple heuristic)
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        // Look for function/class/struct declarations
        if (line.find("class ") != std::string::npos ||
            line.find("struct ") != std::string::npos ||
            line.find("func ") != std::string::npos ||
            line.find("PROC") != std::string::npos) {
            if (summary.symbols.size() < kMaxSummarySymbols) {
                // Extract the name (simple)
                size_t pos = line.find_first_of(" :(");
                if (pos != std::string::npos) {
                    std::string name = line.substr(0, pos);
                    // Trim
                    while (!name.empty() && std::isspace(name.back())) {
                        name.pop_back();
                    }
                    if (!name.empty()) {
                        summary.symbols.push_back(name);
                        summary.symbol_count++;
                    }
                }
            }
        }
    }

    // Determine language from extension
    std::string lower = file_path;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (lower.rfind(".asm") == lower.size() - 4 ||
        lower.rfind(".inc") == lower.size() - 4) {
        summary.language_id = "asm";
    } else if (lower.rfind(".cpp") == lower.size() - 4 ||
               lower.rfind(".hpp") == lower.size() - 5) {
        summary.language_id = "cpp";
    } else if (lower.rfind(".c") == lower.size() - 2) {
        summary.language_id = "c";
    } else if (lower.rfind(".ps1") == lower.size() - 4) {
        summary.language_id = "powershell";
    } else if (lower.rfind(".py") == lower.size() - 3) {
        summary.language_id = "python";
    } else {
        summary.language_id = "text";
    }

    summary.complexity_score =
        static_cast<double>(summary.line_count) / 100.0;

    return summary;
}

void RepositoryIndex::updateDirectorySummary(
    const std::string& file_path,
    const FileSummary& summary) {
    // Find the parent directory
    std::filesystem::path p(file_path);
    std::string dir_path = p.parent_path().string();

    auto& dir_summary = m_directory_summaries[dir_path];
    dir_summary.directory_path = dir_path;
    dir_summary.file_count++;
    dir_summary.last_indexed = summary.last_indexed;
    dir_summary.files[file_path] = summary;
    dir_summary.aggregate_complexity += summary.complexity_score;

    // Aggregate symbols
    for (const auto& sym : summary.symbols) {
        if (dir_summary.key_symbols.size() < kMaxSummarySymbols) {
            dir_summary.key_symbols.push_back(sym);
        }
    }
}

double RepositoryIndex::computeRelevance(
    const std::string& query,
    const FileSummary& summary) const {
    double score = 0.0;

    std::string lower_lang = summary.language_id;
    std::transform(lower_lang.begin(), lower_lang.end(), lower_lang.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    // Language match
    if (query.find(lower_lang) != std::string::npos) {
        score += 0.3;
    }

    // Symbol match
    for (const auto& sym : summary.symbols) {
        std::string lower_sym = sym;
        std::transform(lower_sym.begin(), lower_sym.end(), lower_sym.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        if (query.find(lower_sym) != std::string::npos) {
            score += 0.4;
        }
    }

    // File name match
    std::string file_name = std::filesystem::path(summary.file_path).filename().string();
    std::string lower_file = file_name;
    std::transform(lower_file.begin(), lower_file.end(), lower_file.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (query.find(lower_file) != std::string::npos) {
        score += 0.3;
    }

    return std::min(score, 1.0);
}

void RepositoryIndex::invalidateDependents(
    const std::string& changed_file) {
    // Invalidate summaries that depend on the changed file
    auto deps = getDependenciesForFile(changed_file);
    for (const auto& dep : deps) {
        // Mark dependent files for re-indexing
        // (full re-index would be triggered by incrementalUpdate)
    }
}

} // namespace rawrxd::repository
