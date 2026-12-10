/**
 * @file IMultiFileSearchWidget.h
 * @brief Native Win32 multi-file search widget interface for RawrXD IDE.
 *
 * Provides a complete implementation of project-wide text search without Qt:
 * - Asynchronous file traversal and search (thread pool)
 * - .gitignore-aware file filtering
 * - Regex and literal text search modes
 * - Case-sensitive/insensitive matching
 * - Real-time result streaming with thread-safe collection
 * - Cancellable long-running searches
 * - Interactive tree view with file grouping (Win32 TreeView)
 */

#pragma once

#include <string>
#include <vector>
#include <functional>

namespace RawrXD {

struct MultiFileSearchResult {
    std::string filePath;
    std::string relativePath;
    int lineNumber = 0;
    int columnNumber = 0;
    std::string lineText;
    std::string matchText;
};

class IMultiFileSearchWidget {
public:
    virtual ~IMultiFileSearchWidget() = default;

    /**
     * @brief Sets the root directory for project-wide searches.
     * @param path Absolute path to the project root directory
     */
    virtual void setProjectRoot(const std::string& path) = 0;

    /**
     * @brief Gets the currently configured project root.
     * @return Absolute path to the project root, or empty if not set
     */
    virtual std::string projectRoot() const = 0;

    /**
     * @brief Programmatically sets the search query.
     * @param query The search text or regex pattern
     */
    virtual void setSearchQuery(const std::string& query) = 0;

    /**
     * @brief Gets the current search query text.
     * @return Current contents of the search input field
     */
    virtual std::string searchQuery() const = 0;

    /**
     * @brief Checks if a search is currently in progress.
     * @return true if an asynchronous search is running
     */
    virtual bool isSearching() const = 0;

    /**
     * @brief Initiates an asynchronous search operation.
     * Cancels any existing search, clears previous results, and starts
     * a new background search using the current query and options.
     */
    virtual void startSearch() = 0;

    /**
     * @brief Cancels any currently running search operation.
     * Sets the cancellation flag and waits for background threads to stop.
     * Partial results collected before cancellation remain in the tree view.
     */
    virtual void cancelSearch() = 0;

    /**
     * @brief Clears all results and resets the search state.
     * Cancels any running search and removes all items from the tree view.
     * Does not clear the search query input field.
     */
    virtual void clearResults() = 0;

    /**
     * @brief Sets focus to the search input field.
     */
    virtual void focusSearchInput() = 0;

    /**
     * @brief Sets callback for result navigation.
     * @param callback Called when user selects a result (double-click/Enter)
     *                 Parameters: filePath, lineNumber, columnNumber
     */
    virtual void setResultCallback(std::function<void(const std::string&, int, int)> callback) = 0;

    /**
     * @brief Sets callback for search progress updates.
     * @param callback Called periodically during search
     *                 Parameters: filesSearched, matchesFound
     */
    virtual void setProgressCallback(std::function<void(int, int)> callback) = 0;

    /**
     * @brief Sets callback for search completion.
     * @param callback Called when search finishes (success or cancelled)
     *                 Parameter: totalResults
     */
    virtual void setCompletedCallback(std::function<void(int)> callback) = 0;

    /**
     * @brief Gets the underlying window handle for embedding.
     * @return HWND of the search widget
     */
    virtual HWND getWindowHandle() const = 0;

    /**
     * @brief Creates the widget window as a child of parent.
     * @param parent Parent window handle
     * @param x X position
     * @param y Y position
     * @param width Width
     * @param height Height
     * @return true on success
     */
    virtual bool create(HWND parent, int x, int y, int width, int height) = 0;

    /**
     * @brief Shows or hides the widget.
     * @param show true to show, false to hide
     */
    virtual void show(bool show) = 0;
};

/**
 * @brief Factory function to create the native multi-file search widget.
 * @return Pointer to the created widget (caller owns and must delete)
 */
IMultiFileSearchWidget* CreateMultiFileSearchWidget();

} // namespace RawrXD