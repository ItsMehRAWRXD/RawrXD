#include "settings_manager.h"
#include <fstream>
#include <iostream>

using json = SettingsManager::json;

SettingsManager::SettingsManager(const std::string& settingsFile)
    : m_settingsFile(settingsFile) {
    load();
}

SettingsManager::~SettingsManager() {
    save();
}

void SettingsManager::load() {
    std::ifstream file(m_settingsFile);
    if (file.is_open()) {
        file >> m_settings;
        file.close();
    }
}

void SettingsManager::save() {
    std::filesystem::create_directories(std::filesystem::path(m_settingsFile).parent_path());
    std::ofstream file(m_settingsFile);
    if (file.is_open()) {
        file << m_settings.dump(2);
        file.close();
    }
}

void SettingsManager::setValue(const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_settings[key] = value;
    save();
}

std::string SettingsManager::getValue(const std::string& key, const std::string& defaultValue) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_settings.contains(key)) {
        return m_settings[key].get<std::string>();
    }
    return defaultValue;
}

bool SettingsManager::contains(const std::string& key) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_settings.contains(key);
}

void SettingsManager::remove(const std::string& key) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_settings.erase(key);
    save();
}

void SettingsManager::sync() {
    save();
}

void SettingsManager::setJsonValue(const std::string& key, const json& value) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_settings[key] = value;
    save();
}

json SettingsManager::getJsonValue(const std::string& key, const json& defaultValue) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_settings.contains(key)) {
        return m_settings[key];
    }
    return defaultValue;
}

void SettingsManager::setAgentSettings(const std::string& agentId, const json& settings) {
    setJsonValue("agents/" + agentId, settings);
}

json SettingsManager::getAgentSettings(const std::string& agentId) const {
    return getJsonValue("agents/" + agentId);
}

void SettingsManager::setModelSettings(const std::string& modelPath, const json& settings) {
    setJsonValue("models/" + modelPath, settings);
}

json SettingsManager::getModelSettings(const std::string& modelPath) const {
    return getJsonValue("models/" + modelPath);
}

void SettingsManager::setGPUBackend(const std::string& backend, const json& config) {
    setJsonValue("gpu_backends/" + backend, config);
}

json SettingsManager::getGPUBackend(const std::string& backend) const {
    return getJsonValue("gpu_backends/" + backend);
}

void SettingsManager::setSecuritySettings(const json& settings) {
    setJsonValue("security", settings);
}

json SettingsManager::getSecuritySettings() const {
    return getJsonValue("security");
}

json SettingsManager::exportAllSettings() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_settings;
}

bool SettingsManager::importSettings(const json& settings) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_settings = settings;
    save();
    return true;
}
