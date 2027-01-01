// Win32IDE_LayoutManifest.h - single layout description produced by Win32IDE::onSize.
// All rectangles are in main-window client coordinates.
#pragma once
#include <windows.h>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string>

namespace rawrxd::layout {

// Control IDs owned by the built IDE layout path.
enum ControlId : int {
    kToolbarId = 10940,
    kSidebarId = 10941,
    kBreadcrumbId = 10942,
    kChatHeaderId = 10943,
    kModelLabelId = 10944,
    kGhostLabelId = 10945,
    kMaxTokensCaptionId = 10946,
    kMaxTokensLabelId = 10947,
    kContextCaptionId = 10948,
    kContextLabelId = 10949,
    kReasoningLabelId = 10950,
    kPanelSplitId = 10951,
    kPanelKillId = 10952,
    kPanelMaximizeId = 10953,
    kPanelCloseId = 10954,
    kSubAgentSpawnId = 10955,
    kSearchResultsId = 10956,
    kSearchLabelId = 10957,
    kReplaceLabelId = 10958,
    kIncludeLabelId = 10959,
    kExcludeLabelId = 10960,
    kViewSummaryId = 10961,
    kViewListId = 10962,
    kViewAction1Id = 10963,
    kViewAction2Id = 10964,
    kViewProblemsId = 10965,
    kDiagId = 19877,
};

inline HMENU menuId(int id) { return reinterpret_cast<HMENU>(static_cast<UINT_PTR>(id)); }

inline HMENU nextControlId() {
    static int next = 6500;
    return menuId(next++);
}

struct LayoutBox {
    const char* name;
    HWND hwnd;
    RECT requested{};
    RECT assigned{};
    RECT parent{};
    int minWidth;
    int minHeight;
    bool visible;
};

struct LayoutManifest {
    RECT client{};
    LayoutBox boxes[128]{};
    size_t count = 0;
    bool collapsed = false;
    bool overlap = false;
    bool clipped = false;
};

// Apply-time data kept beside the manifest so LayoutBox keeps its documented shape.
struct LayoutExtra {
    int group = 0;        // sibling group; overlap is checked within a group
    int dropHeight = 0;   // combo boxes: total height including the dropped list
    int itemHeight = 0;
};

struct LayoutPlan {
    LayoutManifest manifest;
    LayoutExtra extra[128];
    std::string trace;
};

inline int width(const RECT& r) { return r.right - r.left; }
inline int height(const RECT& r) { return r.bottom - r.top; }
inline RECT rect(int x, int y, int w, int h) { return RECT{x, y, x + w, y + h}; }

inline bool empty(const RECT& r) {
    return r.right <= r.left || r.bottom <= r.top;
}

inline bool outside(const RECT& child, const RECT& parent) {
    return child.left < parent.left || child.top < parent.top ||
           child.right > parent.right || child.bottom > parent.bottom;
}

inline bool intersects(const RECT& a, const RECT& b) {
    RECT x{};
    return IntersectRect(&x, &a, &b) != FALSE;
}

inline bool is(const char* a, const char* b) { return a && b && std::strcmp(a, b) == 0; }

// Intentionally layered surfaces: the diff view covers the editor area.
inline bool allowedOverlap(const char* a, const char* b) {
    const char* other = is(a, "diff") ? b : (is(b, "diff") ? a : nullptr);
    return other && (is(other, "editor") || is(other, "gutter") || is(other, "minimap"));
}

inline void traceLayout(LayoutPlan& plan, const char* kind, const LayoutBox& box) {
    char line[200];
    std::snprintf(line, sizeof(line), "%s %s assigned=%ld,%ld,%ld,%ld\n", kind, box.name,
                  box.assigned.left, box.assigned.top, box.assigned.right, box.assigned.bottom);
    plan.trace += line;
}

inline void traceLayout(LayoutPlan& plan, const char* kind, const LayoutBox& a, const LayoutBox& b) {
    char line[200];
    std::snprintf(line, sizeof(line), "%s %s %s\n", kind, a.name, b.name);
    plan.trace += line;
}

inline void traceLayout(LayoutPlan& plan, const char* kind, const char* detail) {
    plan.trace += kind;
    plan.trace += ' ';
    plan.trace += detail;
    plan.trace += '\n';
}

inline int addBox(LayoutPlan& plan, const char* name, HWND hwnd, const RECT& parent, int group,
                  const RECT& assigned, bool visible, int minWidth = 1, int minHeight = 1,
                  const RECT* requested = nullptr) {
    LayoutManifest& m = plan.manifest;
    if (m.count >= 128) {
        m.collapsed = true;
        traceLayout(plan, "COLLAPSED", "manifest_capacity");
        return -1;
    }
    const int index = static_cast<int>(m.count++);
    LayoutBox& box = m.boxes[index];
    box.name = name;
    box.hwnd = hwnd;
    box.requested = requested ? *requested : assigned;
    box.assigned = assigned;
    box.parent = parent;
    box.minWidth = minWidth;
    box.minHeight = minHeight;
    box.visible = visible;
    plan.extra[index] = LayoutExtra{};
    plan.extra[index].group = group;
    return index;
}

inline void validate(LayoutPlan& plan) {
    LayoutManifest& m = plan.manifest;
    for (size_t i = 0; i < m.count; ++i) {
        const LayoutBox& box = m.boxes[i];
        if (!box.visible) continue;
        if (empty(box.assigned) || height(box.assigned) < box.minHeight ||
            width(box.assigned) < box.minWidth) {
            m.collapsed = true;
            traceLayout(plan, "COLLAPSED", box);
        }
        if (outside(box.assigned, box.parent)) {
            m.clipped = true;
            traceLayout(plan, "CLIPPED", box);
        }
        const LayoutExtra& x = plan.extra[i];
        if (x.itemHeight > 0 && x.dropHeight - height(box.assigned) < x.itemHeight * 2) {
            m.collapsed = true;
            traceLayout(plan, "COLLAPSED", "dropdown_height");
        }
    }
    for (size_t i = 0; i < m.count; ++i)
        for (size_t j = i + 1; j < m.count; ++j)
            if (m.boxes[i].visible && m.boxes[j].visible &&
                plan.extra[i].group == plan.extra[j].group &&
                intersects(m.boxes[i].assigned, m.boxes[j].assigned) &&
                !allowedOverlap(m.boxes[i].name, m.boxes[j].name)) {
                m.overlap = true;
                traceLayout(plan, "OVERLAP", m.boxes[i], m.boxes[j]);
            }
}

inline std::string describe(const LayoutPlan& plan) {
    const LayoutManifest& m = plan.manifest;
    std::string out;
    char line[220];
    std::snprintf(line, sizeof(line), "LAYOUT client=%dx%d\n", width(m.client), height(m.client));
    out += line;
    for (size_t i = 0; i < m.count; ++i) {
        const LayoutBox& b = m.boxes[i];
        std::snprintf(line, sizeof(line), "BOX %s assigned=%ld,%ld,%ld,%ld visible=%d\n", b.name,
                      b.assigned.left, b.assigned.top, b.assigned.right, b.assigned.bottom,
                      b.visible ? 1 : 0);
        out += line;
    }
    out += plan.trace;
    std::snprintf(line, sizeof(line), "LAYOUT_STATUS collapsed=%d overlap=%d clipped=%d\n",
                  m.collapsed ? 1 : 0, m.overlap ? 1 : 0, m.clipped ? 1 : 0);
    out += line;
    return out;
}

inline int clampInt(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }
inline int maxInt(int a, int b) { return a > b ? a : b; }
inline int minInt(int a, int b) { return a < b ? a : b; }

// Outer pane geometry. Pure arithmetic so it can be exercised without windows.
struct PaneInput {
    int width = 0;
    int height = 0;
    int dpi = 96;
    bool toolbar = true;
    int statusHeight = 0;
    bool activity = true;
    bool sidebar = true;
    int sidebarWidth = 260;
    bool chat = true;
    int chatWidth = 360;
    bool dock = false;
    int dockHeight = 250;
    bool dockMaximized = false;
    bool minimap = false;
    int minimapWidth = 80;
};

struct Panes {
    RECT toolbar{}, status{}, content{}, activity{}, sidebar{}, chat{};
    RECT tabs{}, breadcrumb{}, gutter{}, editor{}, minimap{}, splitter{}, dock{};
    bool sidebarVisible = false, chatVisible = false, dockVisible = false, minimapVisible = false;
};

inline int scale(int v, int dpi) { return MulDiv(v, dpi > 0 ? dpi : 96, 96); }

inline Panes computePanes(const PaneInput& in) {
    Panes p;
    auto s = [&](int v) { return scale(v, in.dpi); };
    const int toolbarH = in.toolbar ? s(40) : 0;
    p.toolbar = rect(0, 0, in.width, toolbarH);
    p.status = rect(0, in.height - in.statusHeight, in.width, in.statusHeight);
    const int top = toolbarH;
    const int bottom = in.height - in.statusHeight;
    const int contentH = bottom - top;
    p.content = rect(0, top, in.width, contentH);

    const int activityW = in.activity ? s(48) : 0;
    p.activity = rect(0, top, activityW, contentH);

    const int minEditorW = s(280);
    const int minSidebarW = s(180);
    const int minChatW = s(300);
    int remaining = in.width - activityW - minEditorW;

    int chatW = 0;
    if (in.chat) {
        const int reserve = in.sidebar ? minSidebarW : 0;
        chatW = minInt(maxInt(in.chatWidth, minChatW), remaining - reserve);
        p.chatVisible = chatW >= minChatW;
        if (!p.chatVisible) chatW = 0;
        remaining -= chatW;
    }
    int sidebarW = 0;
    if (in.sidebar) {
        sidebarW = minInt(maxInt(in.sidebarWidth, minSidebarW), remaining);
        p.sidebarVisible = sidebarW >= minSidebarW;
        if (!p.sidebarVisible) sidebarW = 0;
    }
    p.sidebar = rect(activityW, top, sidebarW, contentH);
    p.chat = rect(in.width - chatW, top, chatW, contentH);

    const int left = activityW + sidebarW;
    const int colW = in.width - left - chatW;
    const int tabH = s(26);
    const int crumbH = s(22);
    const int splitH = s(4);
    const int minEditorH = s(120);
    const int minDockH = s(140);

    int dockH = 0;
    if (in.dock) {
        const int budget = contentH - tabH - crumbH - minEditorH - splitH;
        if (budget >= minDockH) {
            // Keep at least half of the column for the editor unless maximized.
            const int cap = maxInt(minDockH, minInt(budget, contentH / 2));
            dockH = in.dockMaximized ? budget : clampInt(in.dockHeight, minDockH, cap);
            p.dockVisible = true;
        }
    }
    const int workBottom = p.dockVisible ? bottom - dockH - splitH : bottom;
    p.tabs = rect(left, top, colW, tabH);
    p.breadcrumb = rect(left, top + tabH, colW, crumbH);
    const int editTop = top + tabH + crumbH;
    const int editH = workBottom - editTop;
    const int gutterW = s(48);
    int miniW = 0;
    if (in.minimap && colW - gutterW - in.minimapWidth >= s(240)) {
        miniW = in.minimapWidth;
        p.minimapVisible = true;
    }
    p.gutter = rect(left, editTop, gutterW, editH);
    p.editor = rect(left + gutterW, editTop, colW - gutterW - miniW, editH);
    p.minimap = rect(left + colW - miniW, editTop, miniW, editH);
    p.splitter = rect(left, workBottom, colW, p.dockVisible ? splitH : 0);
    p.dock = rect(left, bottom - dockH, colW, dockH);
    return p;
}

// Chat pane flow, relative to the chat client area.
struct ChatFlow {
    int headerH = 0;
    int rowH = 0;
    int gap = 0;
    bool showTitle = false;
    bool showToggles = true;
    int stepsH = 0;
    int stepsY = 0;
    int transcriptY = 0;
    int transcriptH = 0;
    int inputY = 0;
    int inputH = 0;
    int buttonsY = 0;
    int buttonsH = 0;
    int formY = 0;
    int sourceY = 0;
    int sourceH = 0;
};

inline ChatFlow computeChat(int h, int dpi, bool hasSteps, bool hasSource = false) {
    ChatFlow c;
    auto s = [&](int v) { return scale(v, dpi); };
    c.gap = s(4);
    c.headerH = s(24);
    c.rowH = s(26);
    c.buttonsH = s(28);
    const int pad = s(6);
    const int minTranscript = s(80);
    // tabs + actions, model, ghost, tokens/context, reasoning, backend, toggles
    auto formHeight = [&](bool title, bool toggles) {
        int y = pad + (c.headerH + c.gap) * 2;
        if (title) y += s(20) + c.gap;
        y += (c.rowH + c.gap) * 5;
        if (toggles) y += s(20) + c.gap;
        return y;
    };
    c.inputH = clampInt(h / 10, s(44), s(90));
    c.sourceH = hasSource ? (c.rowH * 3 + c.gap * 3) : 0;
    const int fixedBottom = c.inputH + c.buttonsH + c.gap * 2 + pad + c.sourceH;
    c.showTitle = h - formHeight(true, true) - fixedBottom >= s(240);
    c.showToggles = h - formHeight(false, true) - fixedBottom >= minTranscript;
    c.formY = pad;
    int y = formHeight(c.showTitle, c.showToggles);
    if (hasSteps && h - y - fixedBottom >= s(300)) {
        c.stepsH = s(72);
        c.stepsY = y;
        y += c.stepsH + c.gap;
    }
    c.buttonsY = h - pad - c.buttonsH;
    c.inputY = c.buttonsY - c.gap - c.inputH;
    c.sourceY = hasSource ? (c.inputY - c.sourceH) : c.inputY;
    c.transcriptY = y;
    c.transcriptH = (hasSource ? c.sourceY : c.inputY) - c.gap - y;
    return c;
}

}  // namespace rawrxd::layout
