#pragma once
// editor_buffer.h - Gap buffer text storage with line index.
//
// Provides efficient insert/erase at arbitrary positions and line-based
// access. Used by CodeEditor as its backing text store.
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

class BufferModel {
public:
    BufferModel();
    explicit BufferModel(std::string_view initial);

    // Logical size (gap excluded)
    size_t size() const;

    // Insert text at logical position
    void insert(size_t pos, std::string_view text);

    // Erase [pos, pos+len)
    void erase(size_t pos, size_t len);

    // Get text range [pos, pos+len)
    std::string getText(size_t pos, size_t len) const;

    // Full buffer snapshot
    std::string snapshot() const;

    // Replace entire contents
    void set(std::string_view text);

    // Get a single logical line (0-based, newline trimmed)
    std::string getLine(size_t line) const;

    // Number of logical lines
    size_t lineCount() const { return m_lineOffsets.size(); }

private:
    void ensureGapCapacity(size_t needed);
    void moveGap(size_t pos);
    size_t logicalToPhysical(size_t logical) const;
    void updateLineIndexOnInsert(size_t pos, std::string_view text);
    void updateLineIndexOnErase(size_t pos, size_t len);
    void rebuildLineIndex();

    std::vector<char> m_data;
    size_t m_gapStart = 0;
    size_t m_gapEnd = 0;
    std::vector<size_t> m_lineOffsets; // logical offset of each line start
};
