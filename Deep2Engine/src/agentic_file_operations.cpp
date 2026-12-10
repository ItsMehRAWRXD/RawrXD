#include "agentic_file_operations.h"
#include <fstream>
#include <sstream>

// Simple in-memory edit journal for Keep/Undo support.

AgenticFileOperations::AgenticFileOperations() { }

AgenticFileOperations::~AgenticFileOperations() { }

bool AgenticFileOperations::applyEdit(const std::string& filePath,
                                       const std::string& oldText,
                                       const std::string& newText) {
    std::ifstream ifs(filePath);
    if (!ifs.is_open()) return false;
    std::stringstream ss;
    ss << ifs.rdbuf();
    std::string content = ss.str();
    ifs.close();

    if (content.find(oldText) == std::string::npos) return false;

    size_t pos = 0;
    while ((pos = content.find(oldText, pos)) != std::string::npos) {
        content.replace(pos, oldText.length(), newText);
        pos += newText.length();
    }

    std::ofstream ofs(filePath, std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs << content;
    ofs.close();

    // Record for undo
    PendingEdit edit;
    edit.filePath = filePath;
    edit.oldText = oldText;
    edit.newText = newText;
    journal_[filePath].push_back(edit);

    return true;
}

bool AgenticFileOperations::undoLastEdit(const std::string& filePath) {
    auto it = journal_.find(filePath);
    if (it == journal_.end() || it->second.empty()) return false;
    PendingEdit last = it->second.back();
    it->second.pop_back();
    if (it->second.empty()) journal_.erase(it);
    // Undo = re-apply with old/new swapped
    return applyEdit(last.filePath, last.newText, last.oldText);
}

bool AgenticFileOperations::commitEdits(const std::string& filePath) {
    journal_.erase(filePath);
    return true;
}

bool AgenticFileOperations::revertEdits(const std::string& filePath) {
    auto it = journal_.find(filePath);
    if (it == journal_.end()) return true;
    while (!it->second.empty()) {
        if (!undoLastEdit(filePath)) break;
    }
    return true;
}
