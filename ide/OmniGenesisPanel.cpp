// OmniGenesisPanel.cpp - native Win32 presentation of the OmniGenesis panel.
//
// The original presentation was Dear ImGui (173 ImGui:: calls), but imgui.h was
// never part of this repository. This file keeps the panel's public API, state,
// cached data, selection callbacks and engine actions, and draws them with the
// controls RawrXD's other src/win32app panels use (WC_TABCONTROL, LISTBOX, EDIT,
// BUTTON, STATIC, PROGRESS_CLASS) plus a GDI/DIB visualization canvas.
//
// ImGui -> native mapping (behaviour preserved):
//   Begin/End/SetNextWindowSize(600x500)   owned top-level tool window, 600x500
//   BeginTabBar/BeginTabItem/EndTab*       WC_TABCONTROL with the same 7 tabs
//   Columns(2)/NextColumn/Columns(1)       left list column / right detail column
//   Text                                   STATIC labels, same format strings
//   Separator                              SS_ETCHEDHORZ static
//   InputText(char[256])                   EDIT (255 UTF-8 bytes into the same buffer)
//   Button                                 BUTTON, same captions and engine actions
//   ProgressBar(fraction)                  PROGRESS_CLASS (0..1000, clamped like ImGui)
//   Selectable                             LISTBOX; every click (re-click too) selects
//                                          and fires the selection callback
//   SameLine                               action button shares the metric's row
//   GetWindowDrawList/AddCircle*           software-composited DIB (alpha "over")
//   Per-frame redraw                       250 ms UI timer + loop-driven refresh
#ifndef NOMINMAX
#define NOMINMAX  // MSVC <windows.h> min/max macros would break std::min/std::max below
#endif
#include "OmniGenesisPanel.hpp"
#include "OmniGenesisEngine.hpp"
#include "OmniGenesisLoop.hpp"
#include "OmniGenesisPanelHost.h"

#ifndef _WIN32
#error "OmniGenesisPanel.cpp is the native Win32 presentation layer; build it only on Windows."
#endif

#include <windows.h>
#include <commctrl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "comctl32.lib")
#endif

#ifndef MOD_NOREPEAT
#define MOD_NOREPEAT 0x4000
#endif

namespace OmniGenesis {

// Static member definitions
bool OmniGenesisPanel::s_initialized = false;
bool OmniGenesisPanel::s_visible = true;
OmniGenesisPanelTab OmniGenesisPanel::s_activeTab = OmniGenesisPanelTab::OmniStructure;
int OmniGenesisPanel::s_dockingLocation = 1; // Right side by default

std::string OmniGenesisPanel::s_selectedOmniId;
std::string OmniGenesisPanel::s_selectedGenesisId;
std::string OmniGenesisPanel::s_selectedCreationId;
std::string OmniGenesisPanel::s_selectedOriginId;
std::string OmniGenesisPanel::s_selectedSourceId;

OmniGenesisPanel::StructureSelectedCallback OmniGenesisPanel::s_structureCallback;
OmniGenesisPanel::GenesisSelectedCallback OmniGenesisPanel::s_genesisCallback;
OmniGenesisPanel::CreationSelectedCallback OmniGenesisPanel::s_creationCallback;
OmniGenesisPanel::OriginSelectedCallback OmniGenesisPanel::s_originCallback;
OmniGenesisPanel::SourceSelectedCallback OmniGenesisPanel::s_sourceCallback;

nlohmann::json OmniGenesisPanel::s_cachedMetrics;
std::vector<nlohmann::json> OmniGenesisPanel::s_cachedStructures;
std::vector<nlohmann::json> OmniGenesisPanel::s_cachedGenesisOmnis;
std::vector<nlohmann::json> OmniGenesisPanel::s_cachedCreationOmnis;
std::vector<nlohmann::json> OmniGenesisPanel::s_cachedOriginOmnis;
std::vector<nlohmann::json> OmniGenesisPanel::s_cachedSourceOmnis;
std::chrono::steady_clock::time_point OmniGenesisPanel::s_lastRefresh;

char OmniGenesisPanel::s_newStructureName[256] = {};
char OmniGenesisPanel::s_newGenesisName[256] = {};
char OmniGenesisPanel::s_newCreationName[256] = {};
char OmniGenesisPanel::s_newOriginName[256] = {};
char OmniGenesisPanel::s_newSourceName[256] = {};

namespace {

// Guards the cached data, s_initialized and s_lastRefresh: the loop's update
// callback refreshes the caches on the loop thread while the UI reads them.
std::mutex g_cacheMutex;

constexpr UINT WM_APP_OG_REFRESHED = WM_APP + 0x4F1;   // caches refreshed on the loop thread
constexpr UINT WM_APP_OG_SYNCVIS   = WM_APP + 0x4F2;   // apply s_visible from another thread
constexpr UINT WM_APP_OG_DESTROY   = WM_APP + 0x4F3;   // Shutdown() from another thread
constexpr UINT_PTR kUiTimerId      = 0x4F1;
constexpr UINT kUiTimerMs          = 250;
constexpr int kHotkeyId            = 0xA0C1;            // VoiceChat uses 0xA001..0xA003
constexpr float kActionAmount      = 0.1f;

enum EntityKind { kStructure = 0, kGenesis, kCreation, kOrigin, kSource, kEntityCount };
constexpr int kMaxMetricRows = 5;
constexpr int kTabCount = 7;

struct MetricRow {
    const char* label;   // "Omniscience" -> "Omniscience: %.2f"
    const char* button;  // nullptr when the original drew no button for the row
};

struct EntitySpec {
    const char* tabTitle;
    const char* listHeader;
    const char* inputLabel;
    const char* createCaption;
    const char* selectPrompt;
    const char* detailPrefix;
    const char* idKey;
    const char* flagKey;      // nullptr when the entity has no state flag
    const char* flagSuffix;   // list label suffix when the flag is set
    const char* statusOn;     // "Status: %s" text when flag set / unset
    const char* statusOff;
    const char* declareCaption;
    const char* deleteCaption;
    int metricCount;
    MetricRow metrics[kMaxMetricRows];
};

const EntitySpec kSpecs[kEntityCount] = {
    {"Omni Structure", "Omni Structures", "New Structure Name", "Create Structure",
     "Select a structure to view details", "Structure", "omniId", nullptr, nullptr, nullptr, nullptr,
     nullptr, "Delete Structure", 5,
     {{"Omniscience", "Expand Omniscience"}, {"Genesis", "Catalyze Genesis"}, {"Creation", "Manifest Creation"},
      {"Origin", "Establish Origin"}, {"Source", "Tap Source"}}},
    {"Genesis Omni", "Genesis Omnis", "New Genesis Name", "Create Genesis",
     "Select a genesis to view details", "Genesis", "genesisId", "isBorn", " [Born]", "Born", "Emerging",
     "Declare Born", "Delete Genesis", 3,
     {{"Genesis", nullptr}, {"Birth", "Nurture Birth"}, {"Emergence", "Foster Emergence"}, {}, {}}},
    {"Creation Omni", "Creation Omnis", "New Creation Name", "Create Creation",
     "Select a creation to view details", "Creation", "creationId", nullptr, nullptr, nullptr, nullptr,
     nullptr, "Delete Creation", 3,
     {{"Creation", nullptr}, {"Manifestation", "Enable Manifestation"}, {"Formation", "Guide Formation"}, {}, {}}},
    {"Origin Omni", "Origin Omnis", "New Origin Name", "Create Origin",
     "Select an origin to view details", "Origin", "originId", "isOriginated", " [Originated]", "Originated",
     "Beginning", "Declare Originated", "Delete Origin", 3,
     {{"Origin", nullptr}, {"Beginning", "Mark Beginning"}, {"Inception", "Commence Inception"}, {}, {}}},
    {"Source Omni", "Source Omnis", "New Source Name", "Create Source",
     "Select a source to view details", "Source", "sourceId", nullptr, nullptr, nullptr, nullptr,
     nullptr, "Delete Source", 3,
     {{"Source", nullptr}, {"Fountain", "Channel Fountain"}, {"Wellspring", "Access Wellspring"}, {}, {}}},
};

const char* const kTabTitles[kTabCount] = {"Omni Structure", "Genesis Omni", "Creation Omni", "Origin Omni",
                                           "Source Omni", "Metrics", "Visualization"};

// Control ids inside an entity page: 1000 + kind*100 + slot.
enum Slot { kSlotEdit = 1, kSlotCreate = 2, kSlotList = 3, kSlotMetricButton = 10, kSlotDeclare = 20, kSlotDelete = 21 };
int ControlId(int kind, int slot) { return 1000 + kind * 100 + slot; }

std::wstring Widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

std::string Narrow(const std::wstring& w) {
    if (w.empty()) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

std::string Format(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return buf;
}

void SetText(HWND h, const std::string& utf8) {
    if (!h) return;
    const std::wstring w = Widen(utf8);
    wchar_t cur[512] = {};
    GetWindowTextW(h, cur, 512);
    if (w != cur) SetWindowTextW(h, w.c_str());  // avoid flicker on unchanged text
}

void Show(HWND h, bool show) {
    if (h) ShowWindow(h, show ? SW_SHOWNA : SW_HIDE);
}

// Copies at most 255 UTF-8 bytes (ImGui InputText buffer semantics), never
// splitting a multi-byte sequence.
void CopyToNameBuffer(char (&dst)[256], const std::string& utf8) {
    size_t n = std::min<size_t>(utf8.size(), sizeof(dst) - 1);
    while (n > 0 && n < utf8.size() && (static_cast<unsigned char>(utf8[n]) & 0xC0) == 0x80) --n;
    std::memset(dst, 0, sizeof(dst));
    std::memcpy(dst, utf8.data(), n);
}

struct EntityPage {
    HWND page = nullptr;
    HWND header = nullptr, sepTop = nullptr, inputLabel = nullptr, edit = nullptr, create = nullptr, sepMid = nullptr,
         list = nullptr;
    HWND prompt = nullptr, name = nullptr, id = nullptr, status = nullptr, sepDetail = nullptr;
    HWND metricLabel[kMaxMetricRows] = {}, bar[kMaxMetricRows] = {}, button[kMaxMetricRows] = {};
    HWND declare = nullptr, del = nullptr;
    std::vector<std::string> listIds;
    std::vector<std::wstring> listLabels;
    int preClickSel = -1;
};

struct MetricsPage {
    HWND page = nullptr;
    HWND title = nullptr, sep1 = nullptr, empty = nullptr;
    HWND left[5] = {}, right[5] = {};
    HWND sep2 = nullptr, born = nullptr, originated = nullptr, sep3 = nullptr, loopTitle = nullptr, tps = nullptr,
         ticks = nullptr;
};

struct NativeUi {
    HWND owner = nullptr;
    HWND frame = nullptr;
    HWND tab = nullptr;
    EntityPage ent[kEntityCount];
    MetricsPage met;
    HWND viz = nullptr;
    HWND hotkeySink = nullptr;
    bool hotkeyRegistered = false;
    bool userClosed = false;
    DWORD uiThread = 0;
    HFONT font = nullptr;
};

NativeUi g_ui;
std::atomic<HWND> g_frameForPost{nullptr};  // read by the loop thread

const wchar_t kFrameClass[] = L"RawrXD_OmniGenesisPanel";
const wchar_t kPageClass[] = L"RawrXD_OmniGenesisPage";
const wchar_t kVizClass[] = L"RawrXD_OmniGenesisViz";
const wchar_t kHotkeyClass[] = L"RawrXD_OmniGenesisHotkeySink";

bool OnUiThread() { return g_ui.uiThread == 0 || g_ui.uiThread == GetCurrentThreadId(); }

// ---------------------------------------------------------------------------
// Visualization canvas: premultiplied-free BGRA DIB with "over" compositing,
// equivalent to ImDrawList::AddRectFilled/AddCircleFilled/AddCircle.
// ---------------------------------------------------------------------------
struct Rgba { int r, g, b, a; };

struct Canvas {
    int w = 0, h = 0;
    uint32_t* px = nullptr;

    void Blend(int x, int y, const Rgba& c, float coverage) {
        if (x < 0 || y < 0 || x >= w || y >= h || coverage <= 0.0f) return;
        const float a = std::min(1.0f, coverage) * (static_cast<float>(c.a) / 255.0f);
        uint32_t& d = px[static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x)];
        const float db = static_cast<float>(d & 0xFF), dg = static_cast<float>((d >> 8) & 0xFF),
                    dr = static_cast<float>((d >> 16) & 0xFF);
        const auto mix = [a](float src, float dst) { return static_cast<uint32_t>(src * a + dst * (1.0f - a) + 0.5f); };
        d = 0xFF000000u | (mix(static_cast<float>(c.r), dr) << 16) | (mix(static_cast<float>(c.g), dg) << 8) |
            mix(static_cast<float>(c.b), db);
    }

    void FillRect(const Rgba& c) {
        for (int y = 0; y < h; ++y)
            for (int x = 0; x < w; ++x) Blend(x, y, c, 1.0f);
    }

    // Anti-aliased disc (coverage from signed distance), like AddCircleFilled.
    void FillCircle(float cx, float cy, float r, const Rgba& c) {
        const int x0 = std::max(0, static_cast<int>(std::floor(cx - r - 1))), x1 = std::min(w - 1, static_cast<int>(std::ceil(cx + r + 1)));
        const int y0 = std::max(0, static_cast<int>(std::floor(cy - r - 1))), y1 = std::min(h - 1, static_cast<int>(std::ceil(cy + r + 1)));
        for (int y = y0; y <= y1; ++y)
            for (int x = x0; x <= x1; ++x) {
                const float d = std::hypot(x + 0.5f - cx, y + 0.5f - cy);
                Blend(x, y, c, std::clamp(r - d + 0.5f, 0.0f, 1.0f));
            }
    }

    // Anti-aliased ring of the given thickness, like AddCircle(..., thickness).
    void StrokeCircle(float cx, float cy, float r, float thickness, const Rgba& c) {
        const float half = thickness * 0.5f, reach = r + half + 1;
        const int x0 = std::max(0, static_cast<int>(std::floor(cx - reach))), x1 = std::min(w - 1, static_cast<int>(std::ceil(cx + reach)));
        const int y0 = std::max(0, static_cast<int>(std::floor(cy - reach))), y1 = std::min(h - 1, static_cast<int>(std::ceil(cy + reach)));
        for (int y = y0; y <= y1; ++y)
            for (int x = x0; x <= x1; ++x) {
                const float d = std::hypot(x + 0.5f - cx, y + 0.5f - cy);
                Blend(x, y, c, std::clamp(half - std::fabs(d - r) + 0.5f, 0.0f, 1.0f));
            }
    }
};

} // namespace

// ---------------------------------------------------------------------------
// Native presentation (friend of OmniGenesisPanel)
// ---------------------------------------------------------------------------
struct OmniGenesisPanelNative {
    using P = OmniGenesisPanel;

    static std::string& Selected(int k) {
        switch (k) {
        case kStructure: return P::s_selectedOmniId;
        case kGenesis: return P::s_selectedGenesisId;
        case kCreation: return P::s_selectedCreationId;
        case kOrigin: return P::s_selectedOriginId;
        default: return P::s_selectedSourceId;
        }
    }

    static char (&NameBuffer(int k))[256] {
        switch (k) {
        case kStructure: return P::s_newStructureName;
        case kGenesis: return P::s_newGenesisName;
        case kCreation: return P::s_newCreationName;
        case kOrigin: return P::s_newOriginName;
        default: return P::s_newSourceName;
        }
    }

    static void FireSelected(int k, const std::string& id) {
        switch (k) {
        case kStructure: if (P::s_structureCallback) P::s_structureCallback(id); break;
        case kGenesis: if (P::s_genesisCallback) P::s_genesisCallback(id); break;
        case kCreation: if (P::s_creationCallback) P::s_creationCallback(id); break;
        case kOrigin: if (P::s_originCallback) P::s_originCallback(id); break;
        default: if (P::s_sourceCallback) P::s_sourceCallback(id); break;
        }
    }

    static std::vector<nlohmann::json> CacheSnapshot(int k) {
        std::lock_guard<std::mutex> lk(g_cacheMutex);
        switch (k) {
        case kStructure: return P::s_cachedStructures;
        case kGenesis: return P::s_cachedGenesisOmnis;
        case kCreation: return P::s_cachedCreationOmnis;
        case kOrigin: return P::s_cachedOriginOmnis;
        default: return P::s_cachedSourceOmnis;
        }
    }

    static void RefreshKind(int k) {
        switch (k) {
        case kStructure: P::RefreshStructures(); break;
        case kGenesis: P::RefreshGenesisOmnis(); break;
        case kCreation: P::RefreshCreationOmnis(); break;
        case kOrigin: P::RefreshOriginOmnis(); break;
        default: P::RefreshSourceOmnis(); break;
        }
    }

    // ---- engine bindings (same calls and amounts as the ImGui buttons) ----
    struct DetailView {
        bool found = false;
        std::string name, id;
        bool flag = false;
        float values[kMaxMetricRows] = {};
    };

    static DetailView LoadDetail(int k, const std::string& id) {
        DetailView v;
        switch (k) {
        case kStructure:
            if (auto s = OmniGenesisEngine::GetOmniGenesisStructure(id)) {
                v = {true, s->name, s->omniId, false, {s->omniscience, s->genesis, s->creation, s->origin, s->source}};
            }
            break;
        case kGenesis:
            if (auto g = OmniGenesisEngine::GetGenesisOmni(id)) {
                v = {true, g->name, g->genesisId, g->isBorn, {g->genesis, g->birth, g->emergence, 0, 0}};
            }
            break;
        case kCreation:
            if (auto c = OmniGenesisEngine::GetCreationOmni(id)) {
                v = {true, c->name, c->creationId, false, {c->creation, c->manifestation, c->formation, 0, 0}};
            }
            break;
        case kOrigin:
            if (auto o = OmniGenesisEngine::GetOriginOmni(id)) {
                v = {true, o->name, o->originId, o->isOriginated, {o->origin, o->beginning, o->inception, 0, 0}};
            }
            break;
        default:
            if (auto s = OmniGenesisEngine::GetSourceOmni(id)) {
                v = {true, s->name, s->sourceId, false, {s->source, s->fountain, s->wellspring, 0, 0}};
            }
            break;
        }
        return v;
    }

    static void RunMetricAction(int k, const std::string& id, int row) {
        switch (k) {
        case kStructure:
            switch (row) {
            case 0: OmniGenesisEngine::ExpandOmniscience(id, kActionAmount); break;
            case 1: OmniGenesisEngine::CatalyzeGenesis(id, kActionAmount); break;
            case 2: OmniGenesisEngine::ManifestCreation(id, kActionAmount); break;
            case 3: OmniGenesisEngine::EstablishOrigin(id, kActionAmount); break;
            case 4: OmniGenesisEngine::TapSource(id, kActionAmount); break;
            }
            break;
        case kGenesis:
            if (row == 1) OmniGenesisEngine::NurtureBirth(id, kActionAmount);
            if (row == 2) OmniGenesisEngine::FosterEmergence(id, kActionAmount);
            break;
        case kCreation:
            if (row == 1) OmniGenesisEngine::EnableManifestation(id, kActionAmount);
            if (row == 2) OmniGenesisEngine::GuideFormation(id, kActionAmount);
            break;
        case kOrigin:
            if (row == 1) OmniGenesisEngine::MarkBeginning(id, kActionAmount);
            if (row == 2) OmniGenesisEngine::CommenceInception(id, kActionAmount);
            break;
        default:
            if (row == 1) OmniGenesisEngine::ChannelFountain(id, kActionAmount);
            if (row == 2) OmniGenesisEngine::AccessWellspring(id, kActionAmount);
            break;
        }
    }

    static void RunDeclare(int k, const std::string& id) {
        if (k == kGenesis) OmniGenesisEngine::DeclareBorn(id);
        if (k == kOrigin) OmniGenesisEngine::DeclareOriginated(id);
        RefreshKind(k);
    }

    static void RunDelete(int k, const std::string& id) {
        switch (k) {
        case kStructure: OmniGenesisEngine::DestroyOmniGenesisStructure(id); break;
        case kGenesis: OmniGenesisEngine::DestroyGenesisOmni(id); break;
        case kCreation: OmniGenesisEngine::DestroyCreationOmni(id); break;
        case kOrigin: OmniGenesisEngine::DestroyOriginOmni(id); break;
        default: OmniGenesisEngine::DestroySourceOmni(id); break;
        }
        Selected(k).clear();
        RefreshKind(k);
    }

    static void RunCreate(int k) {
        char (&buf)[256] = NameBuffer(k);
        if (std::strlen(buf) == 0) return;
        const std::string name(buf);
        switch (k) {
        case kStructure: OmniGenesisEngine::CreateOmniGenesisStructure(name); break;
        case kGenesis: OmniGenesisEngine::CreateGenesisOmni(name); break;
        case kCreation: OmniGenesisEngine::CreateCreationOmni(name); break;
        case kOrigin: OmniGenesisEngine::CreateOriginOmni(name); break;
        default: OmniGenesisEngine::CreateSourceOmni(name); break;
        }
        std::memset(buf, 0, sizeof(buf));
        if (g_ui.ent[k].edit) SetWindowTextW(g_ui.ent[k].edit, L"");
        RefreshKind(k);
    }

    // ---- window construction ----
    static HWND MakeChild(HWND parent, const wchar_t* cls, const char* text, DWORD style, int id = 0, DWORD ex = 0) {
        HWND h = CreateWindowExW(ex, cls, Widen(text ? text : "").c_str(), WS_CHILD | WS_VISIBLE | style, 0, 0, 10, 10,
                                 parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr),
                                 nullptr);
        if (h && g_ui.font) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(g_ui.font), FALSE);
        return h;
    }
    static HWND Label(HWND parent, const char* text) { return MakeChild(parent, L"STATIC", text, SS_LEFT | SS_NOPREFIX); }
    static HWND Separator(HWND parent) { return MakeChild(parent, L"STATIC", "", SS_ETCHEDHORZ); }
    static HWND Bar(HWND parent) {
        HWND h = MakeChild(parent, PROGRESS_CLASSW, "", 0);
        SendMessageW(h, PBM_SETRANGE32, 0, 1000);
        return h;
    }

    static bool RegisterClasses() {
        HINSTANCE hi = GetModuleHandleW(nullptr);
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.hInstance = hi;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        const struct { const wchar_t* name; WNDPROC proc; int brush; } classes[] = {
            {kFrameClass, &FrameProc, COLOR_BTNFACE + 1},
            {kPageClass, &PageProc, COLOR_BTNFACE + 1},
            {kVizClass, &VizProc, 0},
        };
        for (const auto& c : classes) {
            WNDCLASSEXW existing{};
            existing.cbSize = sizeof(existing);
            if (GetClassInfoExW(hi, c.name, &existing)) continue;
            wc.lpszClassName = c.name;
            wc.lpfnWndProc = c.proc;
            wc.hbrBackground = c.brush ? reinterpret_cast<HBRUSH>(static_cast<INT_PTR>(c.brush)) : nullptr;
            if (!RegisterClassExW(&wc)) return false;
        }
        return true;
    }

    static void BuildEntityPage(int k) {
        const EntitySpec& sp = kSpecs[k];
        EntityPage& e = g_ui.ent[k];
        e.page = CreateWindowExW(WS_EX_CONTROLPARENT, kPageClass, L"", WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 0,
                                 0, 10, 10, g_ui.frame, nullptr, GetModuleHandleW(nullptr), nullptr);
        SetWindowLongPtrW(e.page, GWLP_USERDATA, static_cast<LONG_PTR>(k));
        e.header = Label(e.page, sp.listHeader);
        e.sepTop = Separator(e.page);
        e.inputLabel = Label(e.page, sp.inputLabel);
        e.edit = MakeChild(e.page, L"EDIT", "", WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, ControlId(k, kSlotEdit));
        SendMessageW(e.edit, EM_LIMITTEXT, 255, 0);
        e.create = MakeChild(e.page, L"BUTTON", sp.createCaption, WS_TABSTOP | BS_PUSHBUTTON, ControlId(k, kSlotCreate));
        e.sepMid = Separator(e.page);
        e.list = MakeChild(e.page, L"LISTBOX", "", WS_TABSTOP | WS_VSCROLL | WS_BORDER | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
                           ControlId(k, kSlotList));
        SetWindowSubclass(e.list, &ListSubclass, static_cast<UINT_PTR>(k), 0);
        e.prompt = Label(e.page, sp.selectPrompt);
        e.name = Label(e.page, "");
        e.id = Label(e.page, "");
        e.status = Label(e.page, "");
        e.sepDetail = Separator(e.page);
        for (int r = 0; r < sp.metricCount; ++r) {
            e.metricLabel[r] = Label(e.page, "");
            e.bar[r] = Bar(e.page);
            if (sp.metrics[r].button)
                e.button[r] = MakeChild(e.page, L"BUTTON", sp.metrics[r].button, WS_TABSTOP | BS_PUSHBUTTON,
                                        ControlId(k, kSlotMetricButton + r));
        }
        if (sp.declareCaption)
            e.declare = MakeChild(e.page, L"BUTTON", sp.declareCaption, WS_TABSTOP | BS_PUSHBUTTON, ControlId(k, kSlotDeclare));
        e.del = MakeChild(e.page, L"BUTTON", sp.deleteCaption, WS_TABSTOP | BS_PUSHBUTTON, ControlId(k, kSlotDelete));
    }

    static void BuildMetricsPage() {
        MetricsPage& m = g_ui.met;
        m.page = CreateWindowExW(WS_EX_CONTROLPARENT, kPageClass, L"", WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 0, 0,
                                 10, 10, g_ui.frame, nullptr, GetModuleHandleW(nullptr), nullptr);
        SetWindowLongPtrW(m.page, GWLP_USERDATA, static_cast<LONG_PTR>(-1));
        m.title = Label(m.page, "Omni Genesis Metrics");
        m.sep1 = Separator(m.page);
        m.empty = Label(m.page, "No metrics available");
        for (int i = 0; i < 5; ++i) {
            m.left[i] = Label(m.page, "");
            m.right[i] = Label(m.page, "");
        }
        m.sep2 = Separator(m.page);
        m.born = Label(m.page, "");
        m.originated = Label(m.page, "");
        m.sep3 = Separator(m.page);
        m.loopTitle = Label(m.page, "Loop Metrics");
        m.tps = Label(m.page, "");
        m.ticks = Label(m.page, "");
    }

    static bool EnsureWindow() {
        if (g_ui.frame && IsWindow(g_ui.frame)) return true;
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_TAB_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&icc);
        if (!RegisterClasses()) return false;
        g_ui.uiThread = GetCurrentThreadId();
        g_ui.font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        // ImGui: SetNextWindowSize(ImVec2(600, 500), ImGuiCond_FirstUseEver)
        g_ui.frame = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_CONTROLPARENT, kFrameClass, L"Omni Genesis Panel",
                                     WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, 600, 500,
                                     g_ui.owner, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (!g_ui.frame) return false;
        g_ui.tab = MakeChild(g_ui.frame, WC_TABCONTROLW, "", WS_CLIPSIBLINGS | WS_TABSTOP);
        for (int i = 0; i < kTabCount; ++i) {
            std::wstring t = Widen(kTabTitles[i]);
            TCITEMW item{};
            item.mask = TCIF_TEXT;
            item.pszText = &t[0];
            SendMessageW(g_ui.tab, TCM_INSERTITEMW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&item));
        }
        for (int k = 0; k < kEntityCount; ++k) BuildEntityPage(k);
        BuildMetricsPage();
        g_ui.viz = CreateWindowExW(0, kVizClass, L"", WS_CHILD | WS_CLIPSIBLINGS, 0, 0, 10, 10, g_ui.frame, nullptr,
                                   GetModuleHandleW(nullptr), nullptr);
        g_frameForPost.store(g_ui.frame);
        SetTimer(g_ui.frame, kUiTimerId, kUiTimerMs, nullptr);
        SelectTab(static_cast<int>(P::s_activeTab));
        Layout();
        return true;
    }

    static HWND PageForTab(int t) {
        if (t >= 0 && t < kEntityCount) return g_ui.ent[t].page;
        if (t == 5) return g_ui.met.page;
        return g_ui.viz;
    }

    static void SelectTab(int t) {
        t = std::clamp(t, 0, kTabCount - 1);
        P::s_activeTab = static_cast<OmniGenesisPanelTab>(t);
        if (!g_ui.tab) return;
        if (SendMessageW(g_ui.tab, TCM_GETCURSEL, 0, 0) != t) SendMessageW(g_ui.tab, TCM_SETCURSEL, static_cast<WPARAM>(t), 0);
        for (int i = 0; i < kTabCount; ++i) {
            HWND pg = PageForTab(i);
            if (!pg) continue;
            if (i == t) {
                SetWindowPos(pg, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
            } else {
                ShowWindow(pg, SW_HIDE);
            }
        }
        SyncActive();
    }

    // ---- layout ----
    static void Place(HWND h, int x, int y, int w, int hgt) {
        if (h) MoveWindow(h, x, y, std::max(0, w), std::max(0, hgt), TRUE);
    }

    static void Layout() {
        if (!g_ui.frame) return;
        RECT rc{};
        GetClientRect(g_ui.frame, &rc);
        InflateRect(&rc, -4, -4);
        Place(g_ui.tab, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top);
        RECT disp = rc;
        SendMessageW(g_ui.tab, TCM_ADJUSTRECT, FALSE, reinterpret_cast<LPARAM>(&disp));
        const int px = disp.left, py = disp.top, pw = disp.right - disp.left, ph = disp.bottom - disp.top;
        for (int k = 0; k < kEntityCount; ++k) {
            Place(g_ui.ent[k].page, px, py, pw, ph);
            LayoutEntity(k, pw, ph);
        }
        Place(g_ui.met.page, px, py, pw, ph);
        LayoutMetrics(pw);
        Place(g_ui.viz, px, py, pw, ph);
    }

    static void LayoutEntity(int k, int w, int h) {
        const EntitySpec& sp = kSpecs[k];
        EntityPage& e = g_ui.ent[k];
        const int col = w / 2, lw = col - 16;
        int y = 8;
        Place(e.header, 8, y, lw, 18); y += 22;
        Place(e.sepTop, 8, y, lw, 2); y += 8;
        Place(e.inputLabel, 8, y, lw, 18); y += 20;
        Place(e.edit, 8, y, lw, 22); y += 28;
        Place(e.create, 8, y, 140, 24); y += 32;
        Place(e.sepMid, 8, y, lw, 2); y += 8;
        Place(e.list, 8, y, lw, h - y - 8);

        const int x1 = col + 8, rw = w - col - 16, btnW = 140;
        y = 8;
        Place(e.prompt, x1, y, rw, 18);
        Place(e.name, x1, y, rw, 18); y += 20;
        Place(e.id, x1, y, rw, 18); y += 20;
        if (sp.flagKey) { Place(e.status, x1, y, rw, 18); y += 20; }
        Place(e.sepDetail, x1, y + 2, rw, 2); y += 10;
        for (int r = 0; r < sp.metricCount; ++r) {
            // ImGui: Text + ProgressBar, with the action button on the same row (SameLine).
            Place(e.metricLabel[r], x1, y + 3, rw - (e.button[r] ? btnW + 6 : 0), 18);
            Place(e.button[r], x1 + rw - btnW, y, btnW, 24);
            Place(e.bar[r], x1, y + 26, rw, 12);
            y += 44;
        }
        if (e.declare) { Place(e.declare, x1, y, btnW, 24); y += 30; }
        Place(e.del, x1, y, 120, 24);  // ImGui: Button("Delete ...", ImVec2(120, 0))
    }

    static void LayoutMetrics(int w) {
        MetricsPage& m = g_ui.met;
        const int col = w / 2, lw = col - 16;
        int y = 8;
        Place(m.title, 8, y, w - 16, 18); y += 22;
        Place(m.sep1, 8, y, w - 16, 2); y += 8;
        Place(m.empty, 8, y, w - 16, 18);
        for (int i = 0; i < 5; ++i) {
            Place(m.left[i], 8, y + i * 20, lw, 18);
            Place(m.right[i], col + 8, y + i * 20, lw, 18);
        }
        y += 5 * 20 + 6;
        Place(m.sep2, 8, y, w - 16, 2); y += 8;
        Place(m.born, 8, y, w - 16, 18); y += 20;
        Place(m.originated, 8, y, w - 16, 18); y += 24;
        Place(m.sep3, 8, y, w - 16, 2); y += 8;
        Place(m.loopTitle, 8, y, w - 16, 18); y += 20;
        Place(m.tps, 8, y, w - 16, 18); y += 20;
        Place(m.ticks, 8, y, w - 16, 18);
    }

    // ---- data -> controls ----
    static void SyncList(int k) {
        const EntitySpec& sp = kSpecs[k];
        EntityPage& e = g_ui.ent[k];
        if (!e.list) return;
        std::vector<std::string> ids;
        std::vector<std::wstring> labels;
        for (const auto& item : CacheSnapshot(k)) {
            ids.push_back(item.value(sp.idKey, ""));
            std::string label = item.value("name", "");
            if (sp.flagKey && item.value(sp.flagKey, false)) label += sp.flagSuffix;
            labels.push_back(Widen(label));
        }
        if (labels != e.listLabels || ids != e.listIds) {
            SendMessageW(e.list, WM_SETREDRAW, FALSE, 0);
            SendMessageW(e.list, LB_RESETCONTENT, 0, 0);
            for (const auto& l : labels) SendMessageW(e.list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(l.c_str()));
            SendMessageW(e.list, WM_SETREDRAW, TRUE, 0);
            InvalidateRect(e.list, nullptr, TRUE);
            e.listIds = std::move(ids);
            e.listLabels = std::move(labels);
        }
        // ImGui: Selectable(label, isSelected) highlights the selected id.
        const auto it = std::find(e.listIds.begin(), e.listIds.end(), Selected(k));
        const int sel = (Selected(k).empty() || it == e.listIds.end()) ? -1 : static_cast<int>(it - e.listIds.begin());
        if (SendMessageW(e.list, LB_GETCURSEL, 0, 0) != sel) SendMessageW(e.list, LB_SETCURSEL, static_cast<WPARAM>(sel), 0);
    }

    static void SyncDetails(int k) {
        const EntitySpec& sp = kSpecs[k];
        EntityPage& e = g_ui.ent[k];
        const std::string sel = Selected(k);
        const bool hasSel = !sel.empty();
        const DetailView v = hasSel ? LoadDetail(k, sel) : DetailView{};
        // ImGui: prompt only when nothing is selected; Render*Details returns early
        // (blank column) when the selected id no longer exists.
        Show(e.prompt, !hasSel);
        const bool show = hasSel && v.found;
        Show(e.name, show);
        Show(e.id, show);
        Show(e.status, show && sp.flagKey);
        Show(e.sepDetail, show);
        for (int r = 0; r < sp.metricCount; ++r) {
            Show(e.metricLabel[r], show);
            Show(e.bar[r], show);
            Show(e.button[r], show);
        }
        Show(e.declare, show && !v.flag);  // ImGui: if (!isBorn && Button("Declare Born"))
        Show(e.del, show);
        if (!show) return;
        SetText(e.name, Format("%s: %s", sp.detailPrefix, v.name.c_str()));
        SetText(e.id, Format("ID: %s", v.id.c_str()));
        if (sp.flagKey) SetText(e.status, Format("Status: %s", v.flag ? sp.statusOn : sp.statusOff));
        for (int r = 0; r < sp.metricCount; ++r) {
            SetText(e.metricLabel[r], Format("%s: %.2f", sp.metrics[r].label, static_cast<double>(v.values[r])));
            const int pos = static_cast<int>(std::lround(std::clamp(v.values[r], 0.0f, 1.0f) * 1000.0f));
            if (SendMessageW(e.bar[r], PBM_GETPOS, 0, 0) != pos) SendMessageW(e.bar[r], PBM_SETPOS, static_cast<WPARAM>(pos), 0);
        }
    }

    static void SyncMetrics() {
        MetricsPage& m = g_ui.met;
        nlohmann::json metrics;
        {
            std::lock_guard<std::mutex> lk(g_cacheMutex);
            metrics = P::s_cachedMetrics;
        }
        const bool have = !metrics.empty();
        Show(m.empty, !have);
        for (int i = 0; i < 5; ++i) {
            Show(m.left[i], have);
            Show(m.right[i], have);
        }
        for (HWND h : {m.sep2, m.born, m.originated, m.sep3, m.loopTitle, m.tps, m.ticks}) Show(h, have);
        if (!have) return;  // ImGui: "No metrics available"; return;
        const char* counts[5][2] = {{"Omni Structures", "omniStructureCount"}, {"Genesis Omnis", "genesisOmniCount"},
                                    {"Creation Omnis", "creationOmniCount"}, {"Origin Omnis", "originOmniCount"},
                                    {"Source Omnis", "sourceOmniCount"}};
        const char* totals[5][2] = {{"Total Omniscience", "totalOmniscience"}, {"Total Genesis", "totalGenesis"},
                                    {"Total Creation", "totalCreation"}, {"Total Origin", "totalOrigin"},
                                    {"Total Source", "totalSource"}};
        for (int i = 0; i < 5; ++i) {
            SetText(m.left[i], Format("%s: %d", counts[i][0], metrics.value(counts[i][1], 0)));
            SetText(m.right[i], Format("%s: %.2f", totals[i][0], static_cast<double>(metrics.value(totals[i][1], 0.0f))));
        }
        SetText(m.born, Format("Born: %d", metrics.value("bornCount", 0)));
        SetText(m.originated, Format("Originated: %d", metrics.value("originatedCount", 0)));
        SetText(m.tps, Format("TPS: %.1f", static_cast<double>(OmniGenesisLoop::GetCurrentTPS())));
        SetText(m.ticks, Format("Tick Count: %lld", static_cast<long long>(OmniGenesisLoop::GetTickCount())));
    }

    static void SyncActive() {
        const int t = static_cast<int>(P::s_activeTab);
        if (t < kEntityCount) {
            SyncList(t);
            SyncDetails(t);
        } else if (t == 5) {
            SyncMetrics();
        } else if (g_ui.viz) {
            InvalidateRect(g_ui.viz, nullptr, FALSE);
        }
    }

    // ---- input ----
    static void OnPageCommand(int k, int id, int code) {
        if (k < 0 || k >= kEntityCount) return;
        EntityPage& e = g_ui.ent[k];
        const int slot = id - ControlId(k, 0);
        const std::string sel = Selected(k);
        if (slot == kSlotEdit && code == EN_CHANGE) {
            const int len = GetWindowTextLengthW(e.edit);
            std::wstring w(static_cast<size_t>(len) + 1, L'\0');
            GetWindowTextW(e.edit, &w[0], len + 1);
            w.resize(static_cast<size_t>(len));
            CopyToNameBuffer(NameBuffer(k), Narrow(w));
            return;
        }
        if (code != BN_CLICKED && slot != kSlotList) return;
        if (slot == kSlotCreate) {
            RunCreate(k);
        } else if (slot == kSlotList && code == LBN_SELCHANGE) {
            SelectListIndex(k, static_cast<int>(SendMessageW(e.list, LB_GETCURSEL, 0, 0)));
            return;
        } else if (slot >= kSlotMetricButton && slot < kSlotMetricButton + kMaxMetricRows && !sel.empty()) {
            RunMetricAction(k, sel, slot - kSlotMetricButton);
        } else if (slot == kSlotDeclare && !sel.empty()) {
            RunDeclare(k, sel);
        } else if (slot == kSlotDelete && !sel.empty()) {
            RunDelete(k, sel);
        }
        SyncList(k);
        SyncDetails(k);
    }

    static void SelectListIndex(int k, int index) {
        EntityPage& e = g_ui.ent[k];
        if (index < 0 || index >= static_cast<int>(e.listIds.size())) return;
        // ImGui Selectable: assign selection and fire the callback on every click.
        Selected(k) = e.listIds[static_cast<size_t>(index)];
        FireSelected(k, Selected(k));
        SyncDetails(k);
    }

    static LRESULT CALLBACK ListSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR kind, DWORD_PTR) {
        EntityPage& e = g_ui.ent[kind];
        if (msg == WM_LBUTTONDOWN) {
            e.preClickSel = static_cast<int>(SendMessageW(h, LB_GETCURSEL, 0, 0));
        } else if (msg == WM_LBUTTONUP) {
            const LRESULT hit = SendMessageW(h, LB_ITEMFROMPOINT, 0, lp);
            const int item = LOWORD(hit);
            // LBN_SELCHANGE covers changes; a click on the already selected item
            // is still an ImGui Selectable activation.
            if (HIWORD(hit) == 0 && item == e.preClickSel) SelectListIndex(static_cast<int>(kind), item);
            e.preClickSel = -1;
        } else if (msg == WM_NCDESTROY) {
            RemoveWindowSubclass(h, &ListSubclass, kind);
        }
        return DefSubclassProc(h, msg, wp, lp);
    }

    // ---- window procedures ----
    static LRESULT CALLBACK PageProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_COMMAND) {
            OnPageCommand(static_cast<int>(GetWindowLongPtrW(h, GWLP_USERDATA)), LOWORD(wp), HIWORD(wp));
            return 0;
        }
        return DefWindowProcW(h, msg, wp, lp);
    }

    static void ResetUiHandles() {
        const HWND owner = g_ui.owner;
        const HWND sink = g_ui.hotkeySink;
        const bool hk = g_ui.hotkeyRegistered;
        g_ui = NativeUi{};
        g_ui.owner = owner;
        g_ui.hotkeySink = sink;
        g_ui.hotkeyRegistered = hk;
        g_frameForPost.store(nullptr);
    }

    static LRESULT CALLBACK FrameProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
        switch (msg) {
        case WM_SIZE:
            Layout();
            return 0;
        case WM_GETMINMAXINFO: {
            auto* mm = reinterpret_cast<MINMAXINFO*>(lp);
            mm->ptMinTrackSize.x = 520;
            mm->ptMinTrackSize.y = 460;
            return 0;
        }
        case WM_NOTIFY: {
            const auto* nm = reinterpret_cast<const NMHDR*>(lp);
            if (nm->hwndFrom == g_ui.tab && nm->code == TCN_SELCHANGE)
                SelectTab(static_cast<int>(SendMessageW(g_ui.tab, TCM_GETCURSEL, 0, 0)));
            return 0;
        }
        case WM_TIMER:
            if (wp == kUiTimerId) SyncActive();  // live detail values / loop metrics, like a per-frame redraw
            return 0;
        case WM_APP_OG_REFRESHED:
            for (int k = 0; k < kEntityCount; ++k) SyncList(k);
            SyncActive();
            return 0;
        case WM_APP_OG_SYNCVIS:
            OmniGenesisPanel::Render();
            return 0;
        case WM_APP_OG_DESTROY:
            DestroyWindow(h);
            return 0;
        case WM_CLOSE:
            // ImGui: the window's close button clears *p_open.
            ShowWindow(h, SW_HIDE);
            P::s_visible = false;
            g_ui.userClosed = true;
            return 0;
        case WM_DESTROY:
            KillTimer(h, kUiTimerId);
            return 0;
        case WM_NCDESTROY:
            ResetUiHandles();
            break;
        }
        return DefWindowProcW(h, msg, wp, lp);
    }

    static void PaintVisualization(HDC dc, int w, int h) {
        BITMAPINFO bi{};
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;  // top-down
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (!mem || !bmp || !bits) {
            if (bmp) DeleteObject(bmp);
            if (mem) DeleteDC(mem);
            return;
        }
        HGDIOBJ old = SelectObject(mem, bmp);
        Canvas cv{w, h, static_cast<uint32_t*>(bits)};
        cv.FillRect({10, 10, 25, 255});

        const std::vector<nlohmann::json> structures = CacheSnapshot(kStructure);
        const float cx = w * 0.5f, cy = h * 0.5f;
        int idx = 0;
        for (const auto& s : structures) {
            const float omniscience = s.value("omniscience", 0.0f), genesis = s.value("genesis", 0.0f),
                        creation = s.value("creation", 0.0f), origin = s.value("origin", 0.0f),
                        source = s.value("source", 0.0f);
            const float angle = (idx * 2.0f * 3.14159f) / std::max(1, static_cast<int>(structures.size()));
            const float radius = 80.0f + omniscience * 60.0f;
            const float x = cx + std::cos(angle) * radius, y = cy + std::sin(angle) * radius;
            const float orb = 12.0f + genesis * 18.0f;
            for (int i = 4; i >= 0; i--) {  // glow
                cv.FillCircle(x, y, orb + i * 6, {100 + static_cast<int>(creation * 155), 200 + static_cast<int>(origin * 55),
                                                  255, 60 - i * 10});
            }
            cv.FillCircle(x, y, orb, {200 + static_cast<int>(source * 55), 220, 255, 255});  // core orb
            if (genesis > 0.3f) {  // genesis sparks
                const float sa = angle + (idx % 2 == 0 ? 0.3f : -0.3f);
                cv.FillCircle(x + std::cos(sa) * (orb + 10), y + std::sin(sa) * (orb + 10), 4.0f, {255, 255, 150, 200});
            }
            idx++;
        }
        cv.FillCircle(cx, cy, 30.0f, {255, 255, 255, 220});         // center omni core
        cv.StrokeCircle(cx, cy, 30.0f, 4.0f, {100, 200, 255, 255});  // AddCircle(..., 32, 4.0f)

        GdiFlush();
        SetBkMode(mem, TRANSPARENT);
        SetTextColor(mem, RGB(255, 255, 255));
        HGDIOBJ oldFont = SelectObject(mem, g_ui.font ? g_ui.font : GetStockObject(DEFAULT_GUI_FONT));
        const wchar_t* legend1 = L"Visualization: Omni Genesis";
        const wchar_t* legend2 = L"Orbs: Omni Structures | Sparks: Genesis Energy | Center: Omni Core";
        TextOutW(mem, 8, h - 60, legend1, static_cast<int>(wcslen(legend1)));  // ImGui: SetCursorPosY(h - 60)
        TextOutW(mem, 8, h - 42, legend2, static_cast<int>(wcslen(legend2)));
        SelectObject(mem, oldFont);
        BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
    }

    static LRESULT CALLBACK VizProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_ERASEBKGND) return 1;
        if (msg == WM_PAINT) {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(h, &ps);
            RECT rc{};
            GetClientRect(h, &rc);
            if (rc.right > 0 && rc.bottom > 0) PaintVisualization(dc, rc.right, rc.bottom);
            EndPaint(h, &ps);
            return 0;
        }
        if (msg == WM_PRINTCLIENT) {  // render into a caller DC (used by the smoke test / PrintWindow)
            RECT rc{};
            GetClientRect(h, &rc);
            if (rc.right > 0 && rc.bottom > 0) PaintVisualization(reinterpret_cast<HDC>(wp), rc.right, rc.bottom);
            return 0;
        }
        if (msg == WM_SIZE) InvalidateRect(h, nullptr, FALSE);
        return DefWindowProcW(h, msg, wp, lp);
    }

    static LRESULT CALLBACK HotkeyProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_HOTKEY && static_cast<int>(wp) == kHotkeyId) {
            OmniGenesisPanel::HandleHotkey();
            return 0;
        }
        return DefWindowProcW(h, msg, wp, lp);
    }

    static void ApplyVisibility() {
        if (OnUiThread()) {
            OmniGenesisPanel::Render();
        } else if (HWND f = g_frameForPost.load()) {
            PostMessageW(f, WM_APP_OG_SYNCVIS, 0, 0);
        }
    }
};

// ---------------------------------------------------------------------------
// Public API (unchanged signatures)
// ---------------------------------------------------------------------------
void OmniGenesisPanel::Init() {
    {
        std::lock_guard<std::mutex> lk(g_cacheMutex);
        if (s_initialized) return;
    }

    // Register with loop for automatic refresh (once per second). Runs on the
    // loop thread: refresh the caches there, then let the UI thread redraw.
    OmniGenesisLoop::RegisterUpdateCallback([](float) {
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> lk(g_cacheMutex);
            if (!s_initialized || now - s_lastRefresh <= std::chrono::seconds(1)) return;
            s_lastRefresh = now;
        }
        RefreshData();
        if (HWND f = g_frameForPost.load()) PostMessageW(f, WM_APP_OG_REFRESHED, 0, 0);
    });

    {
        std::lock_guard<std::mutex> lk(g_cacheMutex);
        s_initialized = true;
    }
    RefreshData();
}

void OmniGenesisPanel::Shutdown() {
    {
        std::lock_guard<std::mutex> lk(g_cacheMutex);
        if (!s_initialized) return;
        s_initialized = false;
    }
    if (g_ui.frame) {
        if (OnUiThread()) DestroyWindow(g_ui.frame);
        else PostMessageW(g_ui.frame, WM_APP_OG_DESTROY, 0, 0);
    }
}

bool OmniGenesisPanel::IsInitialized() {
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    return s_initialized;
}

void OmniGenesisPanel::Render() {
    // Retained mode: Render() applies s_visible (also hiding the window), where
    // the ImGui version simply skipped drawing when hidden.
    bool open = s_visible;
    Render(&open);
    s_visible = open;
}

void OmniGenesisPanel::Render(bool* p_open) {
    if (!p_open) return;
    if (g_ui.userClosed) {  // closed with the window's close button since the last Render
        g_ui.userClosed = false;
        *p_open = false;
    }
    if (!*p_open) {
        if (g_ui.frame) ShowWindow(g_ui.frame, SW_HIDE);
        return;
    }
    if (!OmniGenesisPanelNative::EnsureWindow()) return;
    if (!IsWindowVisible(g_ui.frame)) ShowWindow(g_ui.frame, SW_SHOWNORMAL);
    for (int k = 0; k < kEntityCount; ++k) OmniGenesisPanelNative::SyncList(k);
    OmniGenesisPanelNative::SyncActive();
}

void OmniGenesisPanel::Show() {
    s_visible = true;
    g_ui.userClosed = false;  // an explicit Show supersedes an earlier close-button press
    OmniGenesisPanelNative::ApplyVisibility();
}

void OmniGenesisPanel::Hide() {
    s_visible = false;
    OmniGenesisPanelNative::ApplyVisibility();
}

void OmniGenesisPanel::ToggleVisibility() {
    s_visible = !s_visible;
    if (s_visible) g_ui.userClosed = false;
    OmniGenesisPanelNative::ApplyVisibility();
}

bool OmniGenesisPanel::IsVisible() {
    return s_visible;
}

void OmniGenesisPanel::SetActiveTab(OmniGenesisPanelTab tab) {
    s_activeTab = tab;
    if (g_ui.tab && OnUiThread()) OmniGenesisPanelNative::SelectTab(static_cast<int>(tab));
}

OmniGenesisPanelTab OmniGenesisPanel::GetActiveTab() {
    return s_activeTab;
}

void OmniGenesisPanel::SetStructureSelectedCallback(const StructureSelectedCallback& callback) {
    s_structureCallback = callback;
}

void OmniGenesisPanel::SetGenesisSelectedCallback(const GenesisSelectedCallback& callback) {
    s_genesisCallback = callback;
}

void OmniGenesisPanel::SetCreationSelectedCallback(const CreationSelectedCallback& callback) {
    s_creationCallback = callback;
}

void OmniGenesisPanel::SetOriginSelectedCallback(const OriginSelectedCallback& callback) {
    s_originCallback = callback;
}

void OmniGenesisPanel::SetSourceSelectedCallback(const SourceSelectedCallback& callback) {
    s_sourceCallback = callback;
}

void OmniGenesisPanel::RefreshData() {
    RefreshStructures();
    RefreshGenesisOmnis();
    RefreshCreationOmnis();
    RefreshOriginOmnis();
    RefreshSourceOmnis();
    nlohmann::json metrics = OmniGenesisEngine::GetOmniGenesisMetrics();
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    s_cachedMetrics = std::move(metrics);
}

template <typename T>
static std::vector<nlohmann::json> ToJsonList(const std::vector<T>& items) {
    std::vector<nlohmann::json> out;
    out.reserve(items.size());
    for (const auto& item : items) out.push_back(item.ToJson());
    return out;
}

void OmniGenesisPanel::RefreshStructures() {
    auto fresh = ToJsonList(OmniGenesisEngine::GetAllOmniGenesisStructures());
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    s_cachedStructures = std::move(fresh);
}

void OmniGenesisPanel::RefreshGenesisOmnis() {
    auto fresh = ToJsonList(OmniGenesisEngine::GetAllGenesisOmnis());
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    s_cachedGenesisOmnis = std::move(fresh);
}

void OmniGenesisPanel::RefreshCreationOmnis() {
    auto fresh = ToJsonList(OmniGenesisEngine::GetAllCreationOmnis());
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    s_cachedCreationOmnis = std::move(fresh);
}

void OmniGenesisPanel::RefreshOriginOmnis() {
    auto fresh = ToJsonList(OmniGenesisEngine::GetAllOriginOmnis());
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    s_cachedOriginOmnis = std::move(fresh);
}

void OmniGenesisPanel::RefreshSourceOmnis() {
    auto fresh = ToJsonList(OmniGenesisEngine::GetAllSourceOmnis());
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    s_cachedSourceOmnis = std::move(fresh);
}

nlohmann::json OmniGenesisPanel::GetCurrentMetrics() {
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    return s_cachedMetrics;
}

std::vector<nlohmann::json> OmniGenesisPanel::GetCurrentStructures() {
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    return s_cachedStructures;
}

std::vector<nlohmann::json> OmniGenesisPanel::GetCurrentGenesisOmnis() {
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    return s_cachedGenesisOmnis;
}

std::vector<nlohmann::json> OmniGenesisPanel::GetCurrentCreationOmnis() {
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    return s_cachedCreationOmnis;
}

std::vector<nlohmann::json> OmniGenesisPanel::GetCurrentOriginOmnis() {
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    return s_cachedOriginOmnis;
}

std::vector<nlohmann::json> OmniGenesisPanel::GetCurrentSourceOmnis() {
    std::lock_guard<std::mutex> lk(g_cacheMutex);
    return s_cachedSourceOmnis;
}

// Ctrl+Alt+Shift+O toggles the panel. RegisterHotKey is application-scope in
// the same way as the IDE's voice hotkeys (Win32IDE_VoiceChat.cpp); WM_HOTKEY
// is delivered to a message-only window on the registering (UI) thread.
void OmniGenesisPanel::RegisterHotkey() {
    if (g_ui.hotkeyRegistered) return;
    HINSTANCE hi = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    if (!GetClassInfoExW(hi, kHotkeyClass, &wc)) {
        wc = WNDCLASSEXW{};
        wc.cbSize = sizeof(wc);
        wc.hInstance = hi;
        wc.lpfnWndProc = &OmniGenesisPanelNative::HotkeyProc;
        wc.lpszClassName = kHotkeyClass;
        if (!RegisterClassExW(&wc)) {
            OutputDebugStringA("[OmniGenesisPanel] hotkey sink class registration failed\n");
            return;
        }
    }
    if (!g_ui.hotkeySink)
        g_ui.hotkeySink = CreateWindowExW(0, kHotkeyClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, hi, nullptr);
    if (!g_ui.hotkeySink) {
        OutputDebugStringA("[OmniGenesisPanel] hotkey sink window creation failed\n");
        return;
    }
    if (RegisterHotKey(g_ui.hotkeySink, kHotkeyId, MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT, 'O')) {
        g_ui.hotkeyRegistered = true;
        if (!g_ui.uiThread) g_ui.uiThread = GetCurrentThreadId();
        OutputDebugStringA("[OmniGenesisPanel] hotkey registered: Ctrl+Alt+Shift+O\n");
    } else {
        char msg[128];
        std::snprintf(msg, sizeof(msg), "[OmniGenesisPanel] RegisterHotKey(Ctrl+Alt+Shift+O) failed: %lu\n",
                      static_cast<unsigned long>(GetLastError()));
        OutputDebugStringA(msg);
        DestroyWindow(g_ui.hotkeySink);
        g_ui.hotkeySink = nullptr;
    }
}

void OmniGenesisPanel::UnregisterHotkey() {
    if (g_ui.hotkeySink) {
        if (g_ui.hotkeyRegistered) UnregisterHotKey(g_ui.hotkeySink, kHotkeyId);
        DestroyWindow(g_ui.hotkeySink);
    }
    g_ui.hotkeySink = nullptr;
    g_ui.hotkeyRegistered = false;
}

void OmniGenesisPanel::HandleHotkey() {
    ToggleVisibility();
}

void OmniGenesisPanel::SetDockingLocation(int location) {
    s_dockingLocation = location;
}

int OmniGenesisPanel::GetDockingLocation() {
    return s_dockingLocation;
}

// Tab renderers: in retained mode these bring the tab's controls up to date.
void OmniGenesisPanel::RenderOmniStructureTab() { RenderStructureList(); if (!s_selectedOmniId.empty()) RenderStructureDetails(s_selectedOmniId); else OmniGenesisPanelNative::SyncDetails(kStructure); }
void OmniGenesisPanel::RenderGenesisOmniTab() { RenderGenesisList(); if (!s_selectedGenesisId.empty()) RenderGenesisDetails(s_selectedGenesisId); else OmniGenesisPanelNative::SyncDetails(kGenesis); }
void OmniGenesisPanel::RenderCreationOmniTab() { RenderCreationList(); if (!s_selectedCreationId.empty()) RenderCreationDetails(s_selectedCreationId); else OmniGenesisPanelNative::SyncDetails(kCreation); }
void OmniGenesisPanel::RenderOriginOmniTab() { RenderOriginList(); if (!s_selectedOriginId.empty()) RenderOriginDetails(s_selectedOriginId); else OmniGenesisPanelNative::SyncDetails(kOrigin); }
void OmniGenesisPanel::RenderSourceOmniTab() { RenderSourceList(); if (!s_selectedSourceId.empty()) RenderSourceDetails(s_selectedSourceId); else OmniGenesisPanelNative::SyncDetails(kSource); }
void OmniGenesisPanel::RenderMetricsTab() { RenderMetricsDashboard(); }
void OmniGenesisPanel::RenderVisualizationTab() { RenderOmniVisualization(); }

void OmniGenesisPanel::RenderStructureList() { OmniGenesisPanelNative::SyncList(kStructure); }
void OmniGenesisPanel::RenderGenesisList() { OmniGenesisPanelNative::SyncList(kGenesis); }
void OmniGenesisPanel::RenderCreationList() { OmniGenesisPanelNative::SyncList(kCreation); }
void OmniGenesisPanel::RenderOriginList() { OmniGenesisPanelNative::SyncList(kOrigin); }
void OmniGenesisPanel::RenderSourceList() { OmniGenesisPanelNative::SyncList(kSource); }

// The detail renderers show the given id (normally the current selection).
static void SyncDetailsFor(int kind, std::string& selected, const std::string& id) {
    if (selected != id) selected = id;
    OmniGenesisPanelNative::SyncDetails(kind);
}
void OmniGenesisPanel::RenderStructureDetails(const std::string& omniId) { SyncDetailsFor(kStructure, s_selectedOmniId, omniId); }
void OmniGenesisPanel::RenderGenesisDetails(const std::string& genesisId) { SyncDetailsFor(kGenesis, s_selectedGenesisId, genesisId); }
void OmniGenesisPanel::RenderCreationDetails(const std::string& creationId) { SyncDetailsFor(kCreation, s_selectedCreationId, creationId); }
void OmniGenesisPanel::RenderOriginDetails(const std::string& originId) { SyncDetailsFor(kOrigin, s_selectedOriginId, originId); }
void OmniGenesisPanel::RenderSourceDetails(const std::string& sourceId) { SyncDetailsFor(kSource, s_selectedSourceId, sourceId); }

void OmniGenesisPanel::RenderMetricsDashboard() { OmniGenesisPanelNative::SyncMetrics(); }
void OmniGenesisPanel::RenderOmniVisualization() {
    if (g_ui.viz) InvalidateRect(g_ui.viz, nullptr, FALSE);
}

} // namespace OmniGenesis

// ---------------------------------------------------------------------------
// IDE host entry points (OmniGenesisPanelHost.h)
// ---------------------------------------------------------------------------
namespace {
bool g_hostBootstrapped = false;

void OmniGenesisHostAtExit() { RawrXD_OmniGenesisPanel_Shutdown(); }
} // namespace

extern "C" int RawrXD_OmniGenesisPanel_Toggle(HWND ownerHwnd) {
    using namespace OmniGenesis;
    if (!g_hostBootstrapped) {
        OmniGenesisEngine::Init();
        OmniGenesisLoop::Init();
        if (OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped) OmniGenesisLoop::Start();
        OmniGenesisPanel::Init();
        OmniGenesisPanel::RegisterHotkey();
        std::atexit(&OmniGenesisHostAtExit);  // joins the loop thread before static destruction
        g_hostBootstrapped = true;
    }
    g_ui.owner = ownerHwnd;
    if (g_ui.frame) SetWindowLongPtrW(g_ui.frame, GWLP_HWNDPARENT, reinterpret_cast<LONG_PTR>(ownerHwnd));
    const bool visible = g_ui.frame && IsWindowVisible(g_ui.frame);
    if (visible) OmniGenesisPanel::Hide();
    else OmniGenesisPanel::Show();
    if (g_ui.frame && IsWindowVisible(g_ui.frame)) return 1;
    return OmniGenesisPanel::IsVisible() ? -1 : 0;
}

extern "C" void RawrXD_OmniGenesisPanel_Shutdown(void) {
    using namespace OmniGenesis;
    if (!g_hostBootstrapped) return;
    g_hostBootstrapped = false;
    OmniGenesisPanel::UnregisterHotkey();
    OmniGenesisPanel::Shutdown();
    OmniGenesisLoop::Shutdown();
}
