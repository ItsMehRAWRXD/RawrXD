#pragma once
// AgenticFileOperations - file operations with Keep/Undo support
// Provides safe file editing with rollback capability for autonomous agents.
// No Qt dependency.
#include <string>
#include <map>
#include <vector>

struct PendingEdit {
    std::string filePath;
    std::string oldText;
    std::string newText;
};

class AgenticFileOperations {
public:
    AgenticFileOperations();
    ~AgenticFileOperations();

    // Apply a text replacement to a file, recording it for possible undo.
    bool applyEdit(const std::string& filePath,
                   const std::string& oldText,
                   const std::string& newText);

    // Undo the most recent edit on a file.
    bool undoLastEdit(const std::string& filePath);

    // Commit (keep) all pending edits for a file.
    bool commitEdits(const std::string& filePath);

    // Revert all pending edits for a file.
    bool revertEdits(const std::string& filePath);

private:
    std::map<std::string, std::vector<PendingEdit>> journal_;
};
