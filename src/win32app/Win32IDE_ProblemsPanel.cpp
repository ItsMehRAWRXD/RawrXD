// Win32IDE_ProblemsPanel.cpp — sole owner of addProblem/clearProblems (Batch17).
// Product path: m_problems + IDC_PANEL_PROBLEMS_LIST (1312) for goToProblem/1399.
#include "Win32IDE.h"
#include "Win32IDE_StringHeap.h"
#include <commctrl.h>
#include <windowsx.h>
#include <memory>
#include <string>
#include <vector>

#pragma comment(lib, "comctl32.lib")

#define TIMER_PROBLEMS_AUTO_REFRESH  9050
#define PROBLEMS_REFRESH_INTERVAL_MS 2000
#ifndef IDC_PANEL_PROBLEMS_LIST
#define IDC_PANEL_PROBLEMS_LIST 1312
#endif

namespace {
// RAII bundles (stable heap addresses stored in lParam) + line-string heap.
static std::vector<std::unique_ptr<rawrxd::ide::ProblemStringBundle>> g_problemHeapObjects;
static rawrxd::ide::CharHeap g_problemStringHeap;

static void freeProblemHeaps() {
    g_problemHeapObjects.clear();
    g_problemStringHeap.clear();
}
} // namespace

void Win32IDE::createProblemsPanel() {
    if (m_hwndProblemsPanel) return;
    m_hwndProblemsPanel = CreateWindowExW(0, WC_LISTVIEWW, L"Problems",
        WS_CHILD | LVS_REPORT | LVS_SINGLESEL | WS_VSCROLL,
        0, 0, 400, 200, m_hwndMain, nullptr, m_hInstance, nullptr);
    if (!m_hwndProblemsPanel) return;
    ListView_SetExtendedListViewStyle(m_hwndProblemsPanel,
        LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    LVCOLUMNW col = {};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.pszText = (LPWSTR)L"Severity"; col.cx = 80;
    SendMessageW(m_hwndProblemsPanel, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    col.pszText = (LPWSTR)L"Message"; col.cx = 240;
    SendMessageW(m_hwndProblemsPanel, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);
    col.pszText = (LPWSTR)L"File"; col.cx = 200;
    SendMessageW(m_hwndProblemsPanel, LVM_INSERTCOLUMNW, 2, (LPARAM)&col);
    col.pszText = (LPWSTR)L"Line"; col.cx = 50;
    SendMessageW(m_hwndProblemsPanel, LVM_INSERTCOLUMNW, 3, (LPARAM)&col);
    SetTimer(m_hwndProblemsPanel, TIMER_PROBLEMS_AUTO_REFRESH,
             PROBLEMS_REFRESH_INTERVAL_MS, nullptr);
    ShowWindow(m_hwndProblemsPanel, SW_HIDE);
}

void Win32IDE::addProblem(const std::string& file, int line, int col,
                          const std::string& msg, int severity) {
    ProblemItem problem;
    problem.file = file;
    problem.line = line;
    problem.column = col > 0 ? col : 1;
    problem.message = msg;
    problem.severity = severity;
    m_problems.push_back(problem);
    if (severity == 0) m_errorCount++;
    else if (severity == 1) m_warningCount++;

    if (!m_hwndProblemsListView || !IsWindow(m_hwndProblemsListView)) {
        updatePanelContent();
        updateEnhancedStatusBar();
        return;
    }

    LVITEMA lvi = {};
    lvi.mask = LVIF_TEXT | LVIF_PARAM;
    lvi.iItem = static_cast<int>(m_problems.size() - 1);
    const char* severityStr =
        (severity == 0) ? "Error" : (severity == 1) ? "Warning" : "Info";
    lvi.pszText = const_cast<char*>(severityStr);
    auto heap = std::make_unique<rawrxd::ide::ProblemStringBundle>();
    heap->assign(file, msg);
    g_problemHeapObjects.push_back(std::move(heap));
    const rawrxd::ide::ProblemStringBundle* bundle = g_problemHeapObjects.back().get();
    lvi.lParam = reinterpret_cast<LPARAM>(bundle);
    // ANSI insert: m_hwndProblemsListView is WC_LISTVIEWA and lvi is LVITEMA.
    // ListView_InsertItem maps to the W variant under UNICODE and would read the
    // narrow pszText as UTF-16, producing CJK mojibake in the Problems list.
    SendMessageA(m_hwndProblemsListView, LVM_INSERTITEMA, 0, reinterpret_cast<LPARAM>(&lvi));

    LVITEMA set = {};
    set.iSubItem = 1; set.pszText = bundle->msg.get();
    SendMessageA(m_hwndProblemsListView, LVM_SETITEMTEXTA, lvi.iItem, (LPARAM)&set);
    set.iSubItem = 2; set.pszText = bundle->file.get();
    SendMessageA(m_hwndProblemsListView, LVM_SETITEMTEXTA, lvi.iItem, (LPARAM)&set);
    char lineBuf[32];
    _snprintf_s(lineBuf, sizeof(lineBuf), _TRUNCATE, "%d", line);
    char* lineHeap = g_problemStringHeap.add(std::string(lineBuf));
    set.iSubItem = 3; set.pszText = lineHeap;
    SendMessageA(m_hwndProblemsListView, LVM_SETITEMTEXTA, lvi.iItem, (LPARAM)&set);

    switchPanelTab(PanelTab::Problems);
    updatePanelContent();
    updateEnhancedStatusBar();
}

void Win32IDE::addProblem(const std::string& file, int line,
                          const std::string& message, OutputSeverity severity) {
    int sev = 2;
    if (severity == OutputSeverity::Error) sev = 0;
    else if (severity == OutputSeverity::Warning) sev = 1;
    addProblem(file, line, 1, message, sev);
}

void Win32IDE::clearProblems() {
    freeProblemHeaps();
    m_problems.clear();
    m_errorCount = 0;
    m_warningCount = 0;
    for (auto& pane : m_terminalPanes) pane.diagCarry.clear();
    if (m_hwndProblemsListView && IsWindow(m_hwndProblemsListView))
        ListView_DeleteAllItems(m_hwndProblemsListView);
    if (m_hwndProblemsPanel && IsWindow(m_hwndProblemsPanel))
        ListView_DeleteAllItems(m_hwndProblemsPanel);
    updatePanelContent();
    updateEnhancedStatusBar();
}
