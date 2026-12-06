// ============================================================================
// Win32IDE_StringHeap.h — shared RAII ownership for UI string heaps.
// ----------------------------------------------------------------------------
// Win32 ListView/TreeView controls do not copy LVIF_TEXT / TVIF_TEXT strings;
// they retain the caller's pointer.  Each buffer is therefore individually
// heap-allocated (stable address for the control's lifetime) while the owning
// container may reallocate freely.  CharHeap owns the buffers via unique_ptr
// and releases them on clear()/destruction — no manual delete[] paths, no
// leaks on early return, no double-free on teardown.
// ============================================================================
#pragma once

#include <cstddef>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace rawrxd::ide {

class CharHeap {
public:
    // Copies s into a fresh stable char[] buffer owned by this heap.
    char* add(const std::string& s) {
        auto p = std::make_unique<char[]>(s.size() + 1);
        std::memcpy(p.get(), s.c_str(), s.size() + 1);
        char* raw = p.get();
        owned_.push_back(std::move(p));
        return raw;
    }

    // Releases every buffer owned by this heap.  The Win32 controls must no
    // longer reference these pointers after clear() (call after deleting or
    // replacing the owning items).
    void clear() { owned_.clear(); }

    std::size_t size() const { return owned_.size(); }

private:
    std::vector<std::unique_ptr<char[]>> owned_;
};

// Bundles the file+msg buffers for one problems ListView item so both are
// released together.  Heap-allocate the bundle (or hold it in a stable-address
// container) when its address is stored in the item's lParam.
struct ProblemStringBundle {
    std::unique_ptr<char[]> file;
    std::unique_ptr<char[]> msg;

    void assign(const std::string& f, const std::string& m) {
        file = std::make_unique<char[]>(f.size() + 1);
        std::memcpy(file.get(), f.c_str(), f.size() + 1);
        msg = std::make_unique<char[]>(m.size() + 1);
        std::memcpy(msg.get(), m.c_str(), m.size() + 1);
    }
};

}  // namespace rawrxd::ide