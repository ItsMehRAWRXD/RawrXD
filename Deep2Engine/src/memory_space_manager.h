#pragma once

#include <string>
#include <map>
#include <variant>
#include <filesystem>
#include <mutex>
#include <nlohmann/json.hpp>

/**
 * @class MemorySpaceManager
 * @brief Singleton for persisting agent memory to disk (native C++20, no Qt deps)
 *
 * Stores key-value memory entries to a JSON file on disk for persistence
 * across sessions.
 */
class MemorySpaceManager {
public:
    using json = nlohmann::json;

    static MemorySpaceManager& instance();

    void clearAll();
    void deleteKey(const std::string& key);
    void setEnabled(bool enabled);
    void setLimitBytes(int64_t limitBytes);
    std::map<std::string, std::string> loadMemory();
    void persist(const std::map<std::string, std::string>& memory);

    bool isEnabled() const { return m_enabled; }
    int64_t limitBytes() const { return m_limitBytes; }

private:
    MemorySpaceManager();
    ~MemorySpaceManager() = default;

    std::string memoryFilePath() const;
    bool loadFromDisk(std::map<std::string, std::string>& out) const;
    bool saveToDisk(const std::map<std::string, std::string>& memory) const;

    bool m_enabled = true;
    int64_t m_limitBytes = 134217728; // 128 MB
    std::string m_memoryDir = "memory";
};
