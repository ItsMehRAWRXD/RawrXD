#include "memory_space_manager.h"
#include <fstream>
#include <iostream>

MemorySpaceManager& MemorySpaceManager::instance() {
    static MemorySpaceManager inst;
    return inst;
}

MemorySpaceManager::MemorySpaceManager() {
}

std::string MemorySpaceManager::memoryFilePath() const {
    std::filesystem::path dir(m_memoryDir);
    if (!std::filesystem::exists(dir)) {
        std::filesystem::create_directories(dir);
    }
    return (dir / "memory.json").string();
}

bool MemorySpaceManager::loadFromDisk(std::map<std::string, std::string>& out) const {
    std::ifstream file(memoryFilePath());
    if (!file.is_open()) {
        return false;
    }

    json obj;
    file >> obj;
    file.close();

    for (auto& [key, value] : obj.items()) {
        out[key] = value.get<std::string>();
    }
    return true;
}

bool MemorySpaceManager::saveToDisk(const std::map<std::string, std::string>& memory) const {
    std::ofstream file(memoryFilePath());
    if (!file.is_open()) {
        return false;
    }

    json obj;
    for (const auto& [key, value] : memory) {
        obj[key] = value;
    }

    file << obj.dump(2);
    file.close();
    return true;
}

std::map<std::string, std::string> MemorySpaceManager::loadMemory() {
    std::map<std::string, std::string> result;
    if (loadFromDisk(result)) {
        std::cerr << "[MemorySpaceManager] Loaded memory from disk" << std::endl;
    }
    return result;
}

void MemorySpaceManager::persist(const std::map<std::string, std::string>& memory) {
    if (saveToDisk(memory)) {
        std::cerr << "[MemorySpaceManager] Persisted memory to disk" << std::endl;
    } else {
        std::cerr << "[MemorySpaceManager] Failed to persist memory to disk" << std::endl;
    }
}

void MemorySpaceManager::clearAll() {
    std::error_code ec;
    std::filesystem::remove(memoryFilePath(), ec);
    std::cerr << "[MemorySpaceManager] Cleared all memory" << std::endl;
}

void MemorySpaceManager::deleteKey(const std::string& key) {
    auto mem = loadMemory();
    mem.erase(key);
    persist(mem);
    std::cerr << "[MemorySpaceManager] Deleted key: " << key << std::endl;
}

void MemorySpaceManager::setEnabled(bool enabled) {
    m_enabled = enabled;
}

void MemorySpaceManager::setLimitBytes(int64_t limitBytes) {
    m_limitBytes = limitBytes;
}
