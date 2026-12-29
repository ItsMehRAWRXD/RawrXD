#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace RawrXD {
namespace UI {

class CallStackPanel {
public:
    virtual ~CallStackPanel() = default;
    virtual void ClearCallStack() {}
    virtual void SetCurrentFrame(std::size_t index) { m_current = index; }
    virtual void Invalidate() {}
    std::size_t currentFrame() const { return m_current; }

private:
    std::size_t m_current = 0;
};

} // namespace UI
} // namespace RawrXD