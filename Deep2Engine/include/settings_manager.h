#pragma once

#include <string>
#include <map>
#include <memory>
#include <filesystem>
#include <mutex>
#include <nlohmann/json.hpp>

class SettingsManager {
public:
    using json = nlohmann::json;

    explicit SettingsManager(const std::string& settingsFile = "settings.json");
    ~SettingsManager();

    // Core settings management
    void setValue(const std::string& key, const std::string& value);
    std::string getValue(const std::string& key, const std::string& defaultValue = "") const;
    bool contains(const std::string& key) const;
    void remove(const std::string& key);
    void sync();

    // JSON-typed settings
    void setJsonValue(const std::string& key, const json& value);
    json getJsonValue(const std::string& key, const json& defaultValue = json()) const;

    // Agent-specific settings
    void setAgentSettings(const std::string& agentId, const json& settings);
    json getAgentSettings(const std::string& agentId) const;

    // Model settings
    void setModelSettings(const std::string& modelPath, const json& settings);
    json getModelSettings(const std::string& modelPath) const;

    // GPU backend settings
    void setGPUBackend(const std::string& backend, const json& config);
    json getGPUBackend(const std::string& backend) const;

    // Security settings
    void setSecuritySettings(const json& settings);
    json getSecuritySettings() const;

    // Export/Import
    json exportAllSettings() const;
    bool importSettings(const json& settings);

private:
    void load();
    void save();

    std::string m_settingsFile;
    json m_settings;
    mutable std::mutex m_mutex;
};
