// Windows smoke test for the native OmniGenesis panel: drives the real Win32
// controls (edit, buttons, list box, tab control, hotkey sink, canvas) through
// window messages and checks the engine, callbacks and rendered output.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "OmniGenesisEngine.hpp"
#include "OmniGenesisLoop.hpp"
#include "OmniGenesisPanel.hpp"
#include "OmniGenesisPanelHost.h"

#include <windows.h>
#include <commctrl.h>

#include <cstdio>
#include <string>
#include <vector>

using namespace OmniGenesis;

static int g_failures = 0;
#define CHECK(cond, ...)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            ++g_failures;                                                  \
            std::printf("FAIL %s:%d: %s :: ", __FILE__, __LINE__, #cond);  \
            std::printf(__VA_ARGS__);                                      \
            std::printf("\n");                                             \
        }                                                                  \
    } while (0)

static void Pump(int ms) {
    const DWORD end = GetTickCount() + static_cast<DWORD>(ms);
    do {
        MSG m;
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        Sleep(5);
    } while (GetTickCount() < end);
}

static std::vector<HWND> Children(HWND parent, const wchar_t* cls) {
    std::vector<HWND> out;
    for (HWND h = FindWindowExW(parent, nullptr, cls, nullptr); h; h = FindWindowExW(parent, h, cls, nullptr))
        out.push_back(h);
    return out;
}

static HWND ButtonByText(HWND page, const wchar_t* text) {
    for (HWND h : Children(page, L"BUTTON")) {
        wchar_t t[128] = {};
        GetWindowTextW(h, t, 128);
        if (std::wstring(t) == text) return h;
    }
    return nullptr;
}

static bool LabelExists(HWND page, const wchar_t* prefix, std::wstring* out = nullptr) {
    for (HWND h : Children(page, L"Static")) {
        wchar_t t[256] = {};
        GetWindowTextW(h, t, 256);
        if (std::wstring(t).rfind(prefix, 0) == 0 && IsWindowVisible(h)) {
            if (out) *out = t;
            return true;
        }
    }
    return false;
}

static void Click(HWND button) {
    SendMessageW(button, BM_CLICK, 0, 0);
    Pump(30);
}

int main() {
    std::string selectedViaCallback;
    OmniGenesisPanel::SetStructureSelectedCallback([&](const std::string& id) { selectedViaCallback = id; });

    // Open through the same entry point the IDE View menu uses.
    const int shown = RawrXD_OmniGenesisPanel_Toggle(nullptr);
    Pump(100);
    CHECK(shown == 1, "toggle returned %d", shown);
    HWND frame = FindWindowW(L"RawrXD_OmniGenesisPanel", L"Omni Genesis Panel");
    CHECK(frame && IsWindowVisible(frame), "panel frame not visible");
    CHECK(OmniGenesisLoop::IsRunning(), "host did not start the loop");
    RECT wr{};
    GetWindowRect(frame, &wr);
    CHECK(wr.right - wr.left == 600 && wr.bottom - wr.top == 500, "initial size %ldx%ld", wr.right - wr.left,
          wr.bottom - wr.top);

    // Entity pages are tagged with their kind (0..4) in GWLP_USERDATA, the metrics page with -1.
    const std::vector<HWND> found = Children(frame, L"RawrXD_OmniGenesisPage");
    std::vector<HWND> pages(6, nullptr);
    for (HWND h : found) {
        const LONG_PTR tag = GetWindowLongPtrW(h, GWLP_USERDATA);
        if (tag >= 0 && tag < 5) pages[static_cast<size_t>(tag)] = h;
        else if (tag == -1) pages[5] = h;
    }
    CHECK(found.size() == 6, "expected 5 entity pages + metrics page, got %zu", found.size());
    for (size_t i = 0; i < pages.size(); ++i) CHECK(pages[i] != nullptr, "page %zu missing", i);
    HWND tab = FindWindowExW(frame, nullptr, WC_TABCONTROLW, nullptr);
    CHECK(tab && SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 7, "tab count");
    if (found.size() != 6 || !tab || !pages[0] || !pages[1] || !pages[5]) {
        std::printf("omni_genesis_panel_smoke_test: FAIL (%d failures)\n", g_failures);
        return 1;
    }
    HWND structPage = pages[0];

    // InputText + Create Structure
    HWND edit = FindWindowExW(structPage, nullptr, L"Edit", nullptr);
    CHECK(edit != nullptr, "structure name edit");
    SetWindowTextW(edit, L"orb\u00E9");  // EN_CHANGE copies UTF-8 into s_newStructureName
    Pump(20);
    Click(ButtonByText(structPage, L"Create Structure"));
    auto all = OmniGenesisEngine::GetAllOmniGenesisStructures();
    CHECK(all.size() == 1 && all[0].name == "orb\xC3\xA9", "created %zu structures", all.size());
    wchar_t editText[64] = {};
    GetWindowTextW(edit, editText, 64);
    CHECK(editText[0] == 0, "edit not cleared after create");
    Click(ButtonByText(structPage, L"Create Structure"));  // empty name: no-op like strlen()==0
    CHECK(OmniGenesisEngine::GetAllOmniGenesisStructures().size() == 1, "empty name created a structure");

    // Selectable -> list box selection + callback
    HWND list = FindWindowExW(structPage, nullptr, L"ListBox", nullptr);
    CHECK(list && SendMessageW(list, LB_GETCOUNT, 0, 0) == 1, "list count");
    SendMessageW(list, LB_SETCURSEL, 0, 0);
    SendMessageW(structPage, WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(list), LBN_SELCHANGE), reinterpret_cast<LPARAM>(list));
    Pump(30);
    const std::string id = all.empty() ? std::string() : all[0].omniId;
    CHECK(selectedViaCallback == id, "selection callback got '%s'", selectedViaCallback.c_str());
    std::wstring label;
    CHECK(LabelExists(structPage, L"Structure: orb", &label), "detail name label");
    CHECK(LabelExists(structPage, L"Omniscience: 0.00"), "omniscience label before action");

    // Button actions + ProgressBar
    Click(ButtonByText(structPage, L"Expand Omniscience"));
    Click(ButtonByText(structPage, L"Expand Omniscience"));
    auto s = OmniGenesisEngine::GetOmniGenesisStructure(id);
    CHECK(s && s->omniscience > 0.19f && s->omniscience < 0.21f, "omniscience %f", static_cast<double>(s ? s->omniscience : -1.f));
    CHECK(LabelExists(structPage, L"Omniscience: 0.20"), "omniscience label after action");
    const std::vector<HWND> bars = Children(structPage, PROGRESS_CLASSW);
    CHECK(!bars.empty() && SendMessageW(bars[0], PBM_GETPOS, 0, 0) == 200, "progress pos %ld",
          bars.empty() ? -1L : static_cast<long>(SendMessageW(bars[0], PBM_GETPOS, 0, 0)));

    // Genesis tab: Declare Born hides itself and labels the list item
    SendMessageW(tab, TCM_SETCURSEL, 1, 0);
    NMHDR nm{tab, static_cast<UINT_PTR>(GetDlgCtrlID(tab)), static_cast<UINT>(TCN_SELCHANGE)};
    SendMessageW(frame, WM_NOTIFY, 0, reinterpret_cast<LPARAM>(&nm));
    Pump(30);
    CHECK(OmniGenesisPanel::GetActiveTab() == OmniGenesisPanelTab::GenesisOmni, "active tab after TCN_SELCHANGE");
    const std::string g = OmniGenesisEngine::CreateGenesisOmni("spark");
    OmniGenesisPanel::RefreshGenesisOmnis();
    HWND genPage = pages[1];
    HWND genList = FindWindowExW(genPage, nullptr, L"ListBox", nullptr);
    OmniGenesisPanel::Render();
    Pump(30);
    SendMessageW(genList, LB_SETCURSEL, 0, 0);
    SendMessageW(genPage, WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(genList), LBN_SELCHANGE), reinterpret_cast<LPARAM>(genList));
    Pump(30);
    HWND declare = ButtonByText(genPage, L"Declare Born");
    CHECK(declare && IsWindowVisible(declare), "Declare Born visible before declaring");
    Click(declare);
    CHECK(!IsWindowVisible(declare), "Declare Born still visible after declaring");
    wchar_t item[64] = {};
    SendMessageW(genList, LB_GETTEXT, 0, reinterpret_cast<LPARAM>(item));
    CHECK(std::wstring(item) == L"spark [Born]", "genesis list label '%ls'", item);
    CHECK(LabelExists(genPage, L"Status: Born"), "status label");

    // Metrics tab
    OmniGenesisPanel::SetActiveTab(OmniGenesisPanelTab::Metrics);
    OmniGenesisPanel::RefreshData();
    OmniGenesisPanel::Render();
    Pump(1300);  // let the loop complete a metrics window
    CHECK(LabelExists(pages[5], L"Omni Structures: 1"), "metrics count label");
    CHECK(LabelExists(pages[5], L"Born: 1"), "born label");
    std::wstring tps;
    CHECK(LabelExists(pages[5], L"TPS: ", &tps), "TPS label");
    std::printf("  metrics tab: %ls\n", tps.c_str());

    // Visualization canvas pixels
    OmniGenesisPanel::SetActiveTab(OmniGenesisPanelTab::Visualization);
    HWND viz = FindWindowExW(frame, nullptr, L"RawrXD_OmniGenesisViz", nullptr);
    CHECK(viz && IsWindowVisible(viz), "visualization canvas");
    if (viz) {
        RECT rc{};
        GetClientRect(viz, &rc);
        HDC screen = GetDC(nullptr);
        HDC mem = CreateCompatibleDC(screen);
        HBITMAP bmp = CreateCompatibleBitmap(screen, rc.right, rc.bottom);
        HGDIOBJ old = SelectObject(mem, bmp);
        SendMessageW(viz, WM_PRINTCLIENT, reinterpret_cast<WPARAM>(mem), PRF_CLIENT);
        const COLORREF center = GetPixel(mem, rc.right / 2, rc.bottom / 2);
        const COLORREF corner = GetPixel(mem, 2, 2);
        std::printf("  canvas %ldx%ld center=(%d,%d,%d) corner=(%d,%d,%d)\n", rc.right, rc.bottom, GetRValue(center),
                    GetGValue(center), GetBValue(center), GetRValue(corner), GetGValue(corner), GetBValue(corner));
        CHECK(GetRValue(center) > 200 && GetGValue(center) > 200, "center core not drawn");
        CHECK(GetRValue(corner) == 10 && GetGValue(corner) == 10 && GetBValue(corner) == 25, "background colour");
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(nullptr, screen);
    }

    // Hotkey: WM_HOTKEY to the registered sink toggles visibility.
    HWND sink = FindWindowExW(HWND_MESSAGE, nullptr, L"RawrXD_OmniGenesisHotkeySink", nullptr);
    CHECK(sink != nullptr, "hotkey sink missing (RegisterHotKey failed?)");
    if (sink) {
        PostMessageW(sink, WM_HOTKEY, 0xA0C1, 0);
        Pump(50);
        CHECK(!IsWindowVisible(frame) && !OmniGenesisPanel::IsVisible(), "hotkey did not hide the panel");
        PostMessageW(sink, WM_HOTKEY, 0xA0C1, 0);
        Pump(50);
        CHECK(IsWindowVisible(frame) && OmniGenesisPanel::IsVisible(), "hotkey did not show the panel");
    }

    // Close button -> hidden, Render(&open) reports closed, View-menu toggle reopens.
    SendMessageW(frame, WM_CLOSE, 0, 0);
    bool open = true;
    OmniGenesisPanel::Render(&open);
    CHECK(!open && !IsWindowVisible(frame), "close button did not clear p_open");
    CHECK(RawrXD_OmniGenesisPanel_Toggle(nullptr) == 1 && IsWindowVisible(frame), "toggle after close");
    CHECK(RawrXD_OmniGenesisPanel_Toggle(nullptr) == 0 && !IsWindowVisible(frame), "toggle hide");

    // Delete from the structure tab clears the selection.
    OmniGenesisPanel::SetActiveTab(OmniGenesisPanelTab::OmniStructure);
    RawrXD_OmniGenesisPanel_Toggle(nullptr);
    Pump(30);
    Click(ButtonByText(structPage, L"Delete Structure"));
    CHECK(OmniGenesisEngine::GetAllOmniGenesisStructures().empty(), "delete");
    CHECK(SendMessageW(list, LB_GETCOUNT, 0, 0) == 0, "list not refreshed after delete");
    CHECK(LabelExists(structPage, L"Select a structure to view details"), "prompt after delete");

    RawrXD_OmniGenesisPanel_Shutdown();
    Pump(30);
    CHECK(!IsWindow(frame), "frame survived shutdown");
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "loop still running after shutdown");

    std::printf("omni_genesis_panel_smoke_test: %s (%d failures)\n", g_failures ? "FAIL" : "PASS", g_failures);
    return g_failures ? 1 : 0;
}
