/**
 * @file MultiFileSearchWidget.cpp
 * @brief Native Win32 multi-file search widget implementation for RawrXD IDE.
 */

#include "IMultiFileSearchWidget.h"
#include <windows.h>
#include <commctrl.h>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <queue>
#include <functional>
#include <filesystem>
#include <regex>
#include <fstream>
#include <memory>

#pragma comment(lib, "comctl32.lib")

namespace RawrXD {

struct MultiFileSearchWidget : public IMultiFileSearchWidget {
    HWND hwnd = nullptr;
    HWND parentHwnd = nullptr;
    HWND searchInput = nullptr;
    HWND fileFilterInput = nullptr;
    HWND caseSensitiveCheck = nullptr;
    HWND regexCheck = nullptr;
    HWND wholeWordCheck = nullptr;
    HWND searchButton = nullptr;
    HWND resultsTree = nullptr;
    HWND statusLabel = nullptr;

    std::string projectRoot;
    std::string searchQueryText;
    std::string fileFilterText = "*.cpp,*.h,*.hpp,*.c,*.cc,*.cppm,*.ixx,*.asm,*.rc,*.txt,*.md,*.json,*.hpp,*.inl";
    bool caseSensitive = false;
    bool useRegex = false;
    bool wholeWord = false;
    std::atomic<bool> isSearchingFlag{false};
    std::atomic<bool> cancelledFlag{false};
    std::thread searchThread;
    std::mutex resultsMutex;
    std::vector<MultiFileSearchResult> pendingResults;
    int totalResultCount = 0;

    std::function<void(const std::string&, int, int)> resultCallback;
    std::function<void(int, int)> progressCallback;
    std::function<void(int)> completedCallback;

    // Child window IDs
    enum { ID_SEARCH_INPUT = 1000, ID_FILE_FILTER = 1001, ID_CASE_CHECK = 1002,
           ID_REGEX_CHECK = 1003, ID_WORD_CHECK = 1004, ID_SEARCH_BTN = 1005,
           ID_RESULTS_TREE = 1006, ID_STATUS_LABEL = 1007 };

    ~MultiFileSearchWidget() {
        cancelSearch();
        if (searchThread.joinable()) {
            searchThread.join();
        }
    }

    void setProjectRoot(const std::string& path) override {
        projectRoot = path;
    }

    std::string projectRoot() const override {
        return projectRoot;
    }

    void setSearchQuery(const std::string& query) override {
        searchQueryText = query;
        if (searchInput) {
            SetWindowTextA(searchInput, query.c_str());
        }
    }

    std::string searchQuery() const override {
        return searchQueryText;
    }

    bool isSearching() const override {
        return isSearchingFlag.load();
    }

    void startSearch() override {
        if (isSearchingFlag.load()) {
            cancelSearch();
        }
        if (projectRoot.empty()) return;
        if (searchQueryText.empty()) return;

        cancelledFlag.store(false);
        isSearchingFlag.store(true);
        totalResultCount = 0;
        {
            std::lock_guard<std::mutex> lock(resultsMutex);
            pendingResults.clear();
        }
        if (resultsTree) {
            TreeView_DeleteAllItems(resultsTree);
        }
        if (statusLabel) {
            SetWindowTextA(statusLabel, "Searching...");
        }
        if (searchButton) {
            SetWindowTextA(searchButton, "Cancel");
        }

        searchThread = std::thread(&MultiFileSearchWidget::performSearch, this);
    }

    void cancelSearch() override {
        if (isSearchingFlag.load()) {
            cancelledFlag.store(true);
            if (searchThread.joinable()) {
                searchThread.join();
            }
            isSearchingFlag.store(false);
            if (searchButton) {
                SetWindowTextA(searchButton, "Search");
            }
            if (statusLabel) {
                char buf[256];
                sprintf_s(buf, "Cancelled. %d matches found.", totalResultCount);
                SetWindowTextA(statusLabel, buf);
            }
        }
    }

    void clearResults() override {
        cancelSearch();
        {
            std::lock_guard<std::mutex> lock(resultsMutex);
            pendingResults.clear();
        }
        totalResultCount = 0;
        if (resultsTree) {
            TreeView_DeleteAllItems(resultsTree);
        }
        if (statusLabel) {
            SetWindowTextA(statusLabel, "Ready");
        }
    }

    void focusSearchInput() override {
        if (searchInput) {
            SetFocus(searchInput);
            SendMessageA(searchInput, EM_SETSEL, 0, -1);
        }
    }

    void setResultCallback(std::function<void(const std::string&, int, int)> callback) override {
        resultCallback = std::move(callback);
    }

    void setProgressCallback(std::function<void(int, int)> callback) override {
        progressCallback = std::move(callback);
    }

    void setCompletedCallback(std::function<void(int)> callback) override {
        completedCallback = std::move(callback);
    }

    HWND getWindowHandle() const override {
        return hwnd;
    }

    bool create(HWND parent, int x, int y, int width, int height) override {
        parentHwnd = parent;
        
        INITCOMMONCONTROLSEX icex;
        icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
        icex.dwICC = ICC_TREEVIEW_CLASSES | ICC_STANDARD_CLASSES;
        InitCommonControlsEx(&icex);

        hwnd = CreateWindowExA(
            WS_EX_CONTROLPARENT,
            WC_STATIC, "",
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN,
            x, y, width, height,
            parent, nullptr, GetModuleHandle(nullptr), this
        );

        if (!hwnd) return false;

        CreateChildControls(hwnd);
        return true;
    }

    void show(bool show) override {
        if (hwnd) {
            ShowWindow(hwnd, show ? SW_SHOW : SW_HIDE);
        }
    }

private:
    void CreateChildControls(HWND parent) {
        HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        int y = 5;
        int ctrlHeight = 24;
        int margin = 5;
        int labelWidth = 60;
        int inputWidth = 300;

        // Search input label + field
        HWND label = CreateWindowA("STATIC", "Search:", WS_CHILD | WS_VISIBLE,
            margin, y, labelWidth, ctrlHeight, parent, nullptr, GetModuleHandle(nullptr), nullptr);
        SendMessage(label, WM_SETFONT, (WPARAM)font, TRUE);

        searchInput = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            margin + labelWidth + 5, y, inputWidth, ctrlHeight,
            parent, (HMENU)ID_SEARCH_INPUT, GetModuleHandle(nullptr), nullptr);
        SendMessage(searchInput, WM_SETFONT, (WPARAM)font, TRUE);
        SetWindowTextA(searchInput, searchQueryText.c_str());

        // File filter input
        y += ctrlHeight + 5;
        label = CreateWindowA("STATIC", "Files:", WS_CHILD | WS_VISIBLE,
            margin, y, labelWidth, ctrlHeight, parent, nullptr, GetModuleHandle(nullptr), nullptr);
        SendMessage(label, WM_SETFONT, (WPARAM)font, TRUE);

        fileFilterInput = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            margin + labelWidth + 5, y, inputWidth, ctrlHeight,
            parent, (HMENU)ID_FILE_FILTER, GetModuleHandle(nullptr), nullptr);
        SendMessage(fileFilterInput, WM_SETFONT, (WPARAM)font, TRUE);
        SetWindowTextA(fileFilterInput, fileFilterText.c_str());

        // Checkboxes
        y += ctrlHeight + 5;
        caseSensitiveCheck = CreateWindowA("BUTTON", "Case sensitive",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            margin, y, 120, ctrlHeight, parent, (HMENU)ID_CASE_CHECK, GetModuleHandle(nullptr), nullptr);
        SendMessage(caseSensitiveCheck, WM_SETFONT, (WPARAM)font, TRUE);

        regexCheck = CreateWindowA("BUTTON", "Regex",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            margin + 130, y, 80, ctrlHeight, parent, (HMENU)ID_REGEX_CHECK, GetModuleHandle(nullptr), nullptr);
        SendMessage(regexCheck, WM_SETFONT, (WPARAM)font, TRUE);

        wholeWordCheck = CreateWindowA("BUTTON", "Whole word",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            margin + 220, y, 100, ctrlHeight, parent, (HMENU)ID_WORD_CHECK, GetModuleHandle(nullptr), nullptr);
        SendMessage(wholeWordCheck, WM_SETFONT, (WPARAM)font, TRUE);

        // Search button
        y += ctrlHeight + 5;
        searchButton = CreateWindowA("BUTTON", "Search",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            margin, y, 100, ctrlHeight, parent, (HMENU)ID_SEARCH_BTN, GetModuleHandle(nullptr), nullptr);
        SendMessage(searchButton, WM_SETFONT, (WPARAM)font, TRUE);

        // Status label
        statusLabel = CreateWindowA("STATIC", "Ready",
            WS_CHILD | WS_VISIBLE,
            margin + 110, y, 250, ctrlHeight, parent, (HMENU)ID_STATUS_LABEL, GetModuleHandle(nullptr), nullptr);
        SendMessage(statusLabel, WM_SETFONT, (WPARAM)font, TRUE);

        // Results tree view
        y += ctrlHeight + 5;
        int treeHeight = height - y - 10;
        resultsTree = CreateWindowExA(WS_EX_CLIENTEDGE, WC_TREEVIEW, "",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | TVS_HASBUTTONS | TVS_HASLINES | 
            TVS_LINESATROOT | TVS_SHOWSELALWAYS | TVS_FULLROWSELECT,
            margin, y, width - 2 * margin, treeHeight,
            parent, (HMENU)ID_RESULTS_TREE, GetModuleHandle(nullptr), nullptr);
        SendMessage(resultsTree, WM_SETFONT, (WPARAM)font, TRUE);

        SetWindowSubclass(parent, SubclassProc, 0, (DWORD_PTR)this);
    }

    static LRESULT CALLBACK SubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR refData) {
        auto* self = reinterpret_cast<MultiFileSearchWidget*>(refData);
        switch (msg) {
            case WM_COMMAND:
                return self->OnCommand(LOWORD(wParam), HIWORD(wParam), (HWND)lParam);
            case WM_NOTIFY:
                return self->OnNotify((NMHDR*)lParam);
        }
        return DefSubclassProc(hwnd, msg, wParam, lParam);
    }

    LRESULT OnCommand(WORD id, WORD code, HWND ctrl) {
        switch (id) {
            case ID_SEARCH_BTN:
                if (code == BN_CLICKED) {
                    if (isSearchingFlag.load()) {
                        cancelSearch();
                    } else {
                        // Read current values from controls
                        char buf[1024];
                        GetWindowTextA(searchInput, buf, sizeof(buf));
                        searchQueryText = buf;
                        GetWindowTextA(fileFilterInput, buf, sizeof(buf));
                        fileFilterText = buf;
                        caseSensitive = (SendMessage(caseSensitiveCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
                        useRegex = (SendMessage(regexCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
                        wholeWord = (SendMessage(wholeWordCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
                        startSearch();
                    }
                }
                break;
            case ID_SEARCH_INPUT:
                if (code == EN_CHANGE) {
                    char buf[1024];
                    GetWindowTextA(searchInput, buf, sizeof(buf));
                    searchQueryText = buf;
                }
                break;
            case ID_FILE_FILTER:
                if (code == EN_CHANGE) {
                    char buf[1024];
                    GetWindowTextA(fileFilterInput, buf, sizeof(buf));
                    fileFilterText = buf;
                }
                break;
            case ID_CASE_CHECK:
            case ID_REGEX_CHECK:
            case ID_WORD_CHECK:
                if (code == BN_CLICKED) {
                    caseSensitive = (SendMessage(caseSensitiveCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    useRegex = (SendMessage(regexCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    wholeWord = (SendMessage(wholeWordCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
                }
                break;
        }
        return 0;
    }

    LRESULT OnNotify(NMHDR* nmhdr) {
        if (nmhdr->hwndFrom == resultsTree && nmhdr->code == NM_DBLCLK) {
            TVITEM tvi{};
            tvi.mask = TVIF_PARAM | TVIF_HANDLE;
            tvi.hItem = TreeView_GetSelection(resultsTree);
            if (tvi.hItem && TreeView_GetItem(resultsTree, &tvi)) {
                if (tvi.lParam && resultCallback) {
                    auto* result = reinterpret_cast<MultiFileSearchResult*>(tvi.lParam);
                    resultCallback(result->filePath, result->lineNumber, result->columnNumber);
                }
            }
        }
        return 0;
    }

    void performSearch() {
        std::string query = searchQueryText;
        std::string root = projectRoot;
        std::string filter = fileFilterText;
        bool regex = useRegex;
        bool sensitive = caseSensitive;
        bool word = wholeWord;

        std::vector<std::string> filters;
        size_t start = 0;
        while (start < filter.size()) {
            size_t end = filter.find(',', start);
            if (end == std::string::npos) end = filter.size();
            std::string f = filter.substr(start, end - start);
            // trim
            while (!f.empty() && isspace(f.front())) f.erase(f.begin());
            while (!f.empty() && isspace(f.back())) f.pop_back();
            if (!f.empty()) filters.push_back(f);
            start = end + 1;
        }

        std::regex pattern;
        if (regex) {
            try {
                pattern = std::regex(query, sensitive ? std::regex::ECMAScript : 
                    std::regex::ECMAScript | std::regex::icase);
            } catch (...) {
                // Invalid regex, fallback to literal
                regex = false;
            }
        }

        std::vector<std::regex> gitignorePatterns;
        loadGitignorePatterns(root, gitignorePatterns);

        int filesSearched = 0;
        
        std::function<void(const std::filesystem::path&)> searchDir = [&](const std::filesystem::path& dir) {
            if (cancelledFlag.load()) return;
            try {
                for (auto& entry : std::filesystem::directory_iterator(dir)) {
                    if (cancelledFlag.load()) break;
                    if (entry.is_directory()) {
                        std::string relPath = std::filesystem::relative(entry.path(), root).string();
                        if (!isIgnored(relPath, gitignorePatterns)) {
                            searchDir(entry.path());
                        }
                    } else if (entry.is_regular_file()) {
                        if (cancelledFlag.load()) break;
                        filesSearched++;
                        std::string relPath = std::filesystem::relative(entry.path(), root).string();
                        if (matchesFilter(entry.path().filename().string(), filters) &&
                            !isIgnored(relPath, gitignorePatterns)) {
                            searchFile(entry.path(), query, regex, sensitive, word);
                        }
                        if (progressCallback && filesSearched % 10 == 0) {
                            progressCallback(filesSearched, totalResultCount);
                        }
                    }
                }
            } catch (...) {}
        };

        searchDir(root);

        // Final UI update
        if (progressCallback) {
            progressCallback(filesSearched, totalResultCount);
        }

        isSearchingFlag.store(false);
        if (completedCallback) {
            completedCallback(totalResultCount);
        }
    }

    bool matchesFilter(const std::string& filename, const std::vector<std::string>& filters) {
        if (filters.empty()) return true;
        for (const auto& f : filters) {
            if (matchGlob(filename, f)) return true;
        }
        return false;
    }

    bool matchGlob(const std::string& str, const std::string& pattern) {
        std::string regexStr;
        regexStr.reserve(pattern.size() * 2);
        regexStr += "^";
        for (char c : pattern) {
            if (c == '*') regexStr += ".*";
            else if (c == '?') regexStr += ".";
            else if (c == '.') regexStr += "\\.";
            else if (c == '\\') regexStr += "\\\\";
            else regexStr += c;
        }
        regexStr += "$";
        try {
            std::regex re(regexStr, std::regex::ECMAScript | std::regex::icase);
            return std::regex_match(str, re);
        } catch (...) {
            return false;
        }
    }

    void loadGitignorePatterns(const std::string& root, std::vector<std::regex>& patterns) {
        patterns.clear();
        std::filesystem::path gitignorePath = root + "/.gitignore";
        if (!std::filesystem::exists(gitignorePath)) return;
        std::ifstream file(gitignorePath);
        std::string line;
        while (std::getline(file, line)) {
            // trim
            while (!line.empty() && isspace(line.front())) line.erase(line.begin());
            while (!line.empty() && isspace(line.back())) line.pop_back();
            if (line.empty() || line[0] == '#') continue;
            // Simple conversion to regex
            std::string regexStr;
            regexStr += "^";
            for (char c : line) {
                if (c == '*') regexStr += ".*";
                else if (c == '?') regexStr += ".";
                else if (c == '.') regexStr += "\\.";
                else if (c == '/') regexStr += "(/|\\\\)";
                else if (c == '\\') regexStr += "\\\\";
                else regexStr += c;
            }
            regexStr += "$";
            try {
                patterns.emplace_back(regexStr, std::regex::ECMAScript);
            } catch (...) {}
        }
    }

    bool isIgnored(const std::string& relPath, const std::vector<std::regex>& patterns) {
        for (const auto& re : patterns) {
            if (std::regex_match(relPath, re)) return true;
        }
        return false;
    }

    void searchFile(const std::filesystem::path& filepath, const std::string& query,
                    bool regex, bool sensitive, bool word) {
        std::ifstream file(filepath, std::ios::binary);
        if (!file) return;

        std::string line;
        int lineNum = 0;
        while (std::getline(file, line)) {
            if (cancelledFlag.load()) break;
            lineNum++;
            if (line.empty()) continue;

            // Handle CRLF
            if (!line.empty() && line.back() == '\r') line.pop_back();

            bool matched = false;
            size_t matchPos = std::string::npos;
            std::string matchText;

            if (regex) {
                try {
                    std::regex re(query, sensitive ? std::regex::ECMAScript : 
                        std::regex::ECMAScript | std::regex::icase);
                    std::smatch match;
                    if (std::regex_search(line, match, re)) {
                        matched = true;
                        matchPos = match.position();
                        matchText = match.str();
                    }
                } catch (...) {}
            } else {
                std::string haystack = line;
                std::string needle = query;
                if (!sensitive) {
                    std::transform(haystack.begin(), haystack.end(), haystack.begin(), ::tolower);
                    std::transform(needle.begin(), needle.end(), needle.begin(), ::tolower);
                }
                size_t pos = 0;
                while ((pos = haystack.find(needle, pos)) != std::string::npos) {
                    if (word) {
                        bool wordStart = (pos == 0 || !isalnum(haystack[pos - 1]));
                        bool wordEnd = (pos + needle.size() >= haystack.size() || 
                                       !isalnum(haystack[pos + needle.size()]));
                        if (wordStart && wordEnd) {
                            matched = true;
                            matchPos = pos;
                            matchText = line.substr(pos, needle.size());
                            break;
                        }
                    } else {
                        matched = true;
                        matchPos = pos;
                        matchText = line.substr(pos, needle.size());
                        break;
                    }
                    pos++;
                }
            }

            if (matched) {
                MultiFileSearchResult result;
                result.filePath = filepath.string();
                result.relativePath = std::filesystem::relative(filepath, projectRoot).string();
                result.lineNumber = lineNum;
                result.columnNumber = static_cast<int>(matchPos) + 1;
                result.lineText = line;
                result.matchText = matchText;

                {
                    std::lock_guard<std::mutex> lock(resultsMutex);
                    pendingResults.push_back(result);
                }
                totalResultCount++;
            }
        }
    }

    void addResultToTree(const MultiFileSearchResult& result) {
        if (!resultsTree) return;

        // Find or create file group
        HTREEITEM fileItem = nullptr;
        HTREEITEM child = TreeView_GetChild(resultsTree, TVI_ROOT);
        while (child) {
            TVITEM tvi{};
            tvi.mask = TVIF_TEXT | TVIF_PARAM;
            tvi.hItem = child;
            char buf[1024];
            tvi.pszText = buf;
            tvi.cchTextMax = sizeof(buf);
            if (TreeView_GetItem(resultsTree, &tvi) && tvi.pszText == result.relativePath) {
                fileItem = child;
                break;
            }
            child = TreeView_GetNextSibling(resultsTree, child);
        }

        if (!fileItem) {
            TVINSERTSTRUCT tvis{};
            tvis.hParent = TVI_ROOT;
            tvis.hInsertAfter = TVI_LAST;
            tvis.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_STATE;
            tvis.item.pszText = const_cast<char*>(result.relativePath.c_str());
            tvis.item.lParam = 0;
            tvis.item.state = TVIS_EXPANDED;
            tvis.item.stateMask = TVIS_EXPANDED;
            fileItem = TreeView_InsertItem(resultsTree, &tvis);
        }

        // Add match item under file
        TVINSERTSTRUCT tvis{};
        tvis.hParent = fileItem;
        tvis.hInsertAfter = TVI_LAST;
        tvis.item.mask = TVIF_TEXT | TVIF_PARAM;
        char lineBuf[1024];
        sprintf_s(lineBuf, "Line %d: %s", result.lineNumber, result.lineText.c_str());
        tvis.item.pszText = lineBuf;
        
        // Store result pointer in lParam
        {
            std::lock_guard<std::mutex> lock(resultsMutex);
            // Find the result we just added
            for (auto& r : pendingResults) {
                if (r.filePath == result.filePath && r.lineNumber == result.lineNumber) {
                    tvis.item.lParam = reinterpret_cast<LPARAM>(&r);
                    break;
                }
            }
        }
        TreeView_InsertItem(resultsTree, &tvis);
    }
};

IMultiFileSearchWidget* CreateMultiFileSearchWidget() {
    return new MultiFileSearchWidget();
}

} // namespace RawrXD