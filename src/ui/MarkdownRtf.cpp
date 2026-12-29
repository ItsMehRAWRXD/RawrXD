#include "MarkdownRtf.h"

#include <vector>

namespace RawrXD {
namespace Ui {
namespace {

std::wstring EscapeRtf(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        switch (c) {
            case L'\\': out += L"\\\\"; break;
            case L'{':  out += L"\\{";  break;
            case L'}':  out += L"\\}";  break;
            default:    out += c;       break;
        }
    }
    return out;
}

// Render inline markdown (code / bold / italic / links) within a single line.
std::wstring RenderInline(const std::wstring& line) {
    std::wstring out;
    size_t i = 0;
    const size_t n = line.size();
    while (i < n) {
        // Inline code `...`
        if (line[i] == L'`') {
            const size_t j = line.find(L'`', i + 1);
            if (j != std::wstring::npos) {
                out += L"{\\f1 ";
                out += EscapeRtf(line.substr(i + 1, j - i - 1));
                out += L"}";
                i = j + 1;
                continue;
            }
        }
        // Bold **...** or __...__
        if ((line[i] == L'*' && i + 1 < n && line[i + 1] == L'*') ||
            (line[i] == L'_' && i + 1 < n && line[i + 1] == L'_')) {
            const wchar_t m = line[i];
            const std::wstring tok(2, m);
            const size_t j = line.find(tok, i + 2);
            if (j != std::wstring::npos) {
                out += L"{\\b ";
                out += RenderInline(line.substr(i + 2, j - i - 2));
                out += L"}";
                i = j + 2;
                continue;
            }
        }
        // Italic *...* or _..._
        if (line[i] == L'*' || line[i] == L'_') {
            const wchar_t m = line[i];
            const size_t j = line.find(m, i + 1);
            if (j != std::wstring::npos && j > i + 1) {
                out += L"{\\i ";
                out += RenderInline(line.substr(i + 1, j - i - 1));
                out += L"}";
                i = j + 1;
                continue;
            }
        }
        // Link [text](url)
        if (line[i] == L'[') {
            const size_t rb = line.find(L']', i + 1);
            if (rb != std::wstring::npos && rb + 1 < n && line[rb + 1] == L'(') {
                const size_t lp = line.find(L')', rb + 2);
                if (lp != std::wstring::npos) {
                    out += RenderInline(line.substr(i + 1, rb - i - 1));
                    out += L" {\\ul ";
                    out += EscapeRtf(line.substr(rb + 2, lp - rb - 2));
                    out += L"}";
                    i = lp + 1;
                    continue;
                }
            }
        }
        out += line[i];
        ++i;
    }
    return out;
}

bool IsTableSeparator(const std::wstring& line) {
    if (line.find(L'|') == std::wstring::npos) return false;
    bool sawDash = false;
    for (wchar_t c : line) {
        if (c == L'-') { sawDash = true; continue; }
        if (c == L'|' || c == L':' || c == L' ' || c == L'\t') continue;
        return false;
    }
    return sawDash;
}

std::vector<std::wstring> SplitCells(const std::wstring& line) {
    std::vector<std::wstring> cells;
    std::wstring cur;
    for (wchar_t c : line) {
        if (c == L'|') { cells.push_back(cur); cur.clear(); }
        else cur += c;
    }
    cells.push_back(cur);
    if (!cells.empty() &&
        cells.front().find_first_not_of(L" \t") == std::wstring::npos)
        cells.erase(cells.begin());
    if (!cells.empty() &&
        cells.back().find_first_not_of(L" \t") == std::wstring::npos)
        cells.pop_back();
    return cells;
}

}  // namespace

std::wstring MarkdownToRtf(const std::wstring& md) {
    std::wstring out;
    std::vector<std::wstring> lines;
    std::wstring cur;
    for (wchar_t c : md) {
        if (c == L'\n') { lines.push_back(cur); cur.clear(); }
        else if (c != L'\r') { cur += c; }
    }
    lines.push_back(cur);

    bool inFence = false;
    for (size_t idx = 0; idx < lines.size(); ++idx) {
        const std::wstring& line = lines[idx];

        if (inFence) {
            if (line.rfind(L"```", 0) == 0) { inFence = false; out += L"\\par "; }
            else { out += L"{\\f1 "; out += EscapeRtf(line); out += L"}\\par "; }
            continue;
        }
        if (line.rfind(L"```", 0) == 0) { inFence = true; out += L"\\par "; continue; }

        if (line.find_first_not_of(L" \t") == std::wstring::npos) { out += L"\\par "; continue; }

        // Heading
        size_t h = 0;
        while (h < line.size() && line[h] == L'#') ++h;
        if (h >= 1 && h <= 6 && h < line.size() && line[h] == L' ') {
            int fs = 32 - (static_cast<int>(h) - 1) * 4;
            if (fs < 20) fs = 20;
            out += L"{\\b\\fs" + std::to_wstring(fs) + L" ";
            out += RenderInline(line.substr(h + 1));
            out += L"}\\par ";
            continue;
        }

        // Table (header line + separator line)
        if (line.find(L'|') != std::wstring::npos && idx + 1 < lines.size() &&
            IsTableSeparator(lines[idx + 1])) {
            const auto hdr = SplitCells(line);
            int cellw = 6000 / (hdr.empty() ? 1 : static_cast<int>(hdr.size()));
            out += L"\\trowd\\trgaph108\\trleft0";
            for (size_t c = 0; c < hdr.size(); ++c)
                out += L"\\cellx" + std::to_wstring((c + 1) * cellw);
            out += L" ";
            for (const auto& c : hdr) { out += L"{\\b "; out += RenderInline(c); out += L"}\\cell "; }
            out += L"\\row ";
            idx += 2;  // skip header + separator
            while (idx < lines.size() && lines[idx].find(L'|') != std::wstring::npos &&
                   lines[idx].find_first_not_of(L" \t") != std::wstring::npos) {
                const auto row = SplitCells(lines[idx]);
                out += L"\\trowd\\trgaph108\\trleft0";
                for (size_t c = 0; c < row.size(); ++c)
                    out += L"\\cellx" + std::to_wstring((c + 1) * cellw);
                out += L" ";
                for (const auto& c : row) { out += RenderInline(c); out += L"\\cell "; }
                out += L"\\row ";
                ++idx;
            }
            --idx;  // for-loop increments again
            continue;
        }

        // Blockquote
        if (line.rfind(L">", 0) == 0) {
            size_t q = 0;
            while (q < line.size() && (line[q] == L'>' || line[q] == L' ' || line[q] == L'\t')) ++q;
            out += L"\\li360\\i ";
            out += RenderInline(line.substr(q));
            out += L"\\par ";
            continue;
        }

        // Unordered list
        if (line.size() >= 2 && (line[0] == L'-' || line[0] == L'*' || line[0] == L'+') &&
            line[1] == L' ') {
            out += L"\\bullet\\tab ";
            out += RenderInline(line.substr(2));
            out += L"\\par ";
            continue;
        }

        // Ordered list
        size_t p = 0;
        while (p < line.size() && line[p] >= L'0' && line[p] <= L'9') ++p;
        if (p > 0 && p < line.size() && (line[p] == L'.' || line[p] == L')') &&
            p + 1 < line.size() && line[p + 1] == L' ') {
            out += line.substr(0, p + 1);
            out += L"\\tab ";
            out += RenderInline(line.substr(p + 2));
            out += L"\\par ";
            continue;
        }

        // Paragraph
        out += RenderInline(line);
        out += L"\\par ";
    }
    if (inFence) out += L"\\par ";
    return out;
}

}  // namespace Ui
}  // namespace RawrXD