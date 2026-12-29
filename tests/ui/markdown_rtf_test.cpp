#include "ui/MarkdownRtf.h"

#include <iostream>
#include <string>

int main() {
    const std::wstring md = L"# Title\n\n**bold** and *italic* and `code`\n\n- item\n";
    const std::wstring rtf = RawrXD::Ui::MarkdownToRtf(md);
    if (rtf.empty()) { std::cerr << "FAIL: empty rtf\n"; return 1; }
    if (rtf.find(L"\\b") == std::wstring::npos) { std::cerr << "FAIL: bold\n"; return 1; }
    if (rtf.find(L"\\i") == std::wstring::npos) { std::cerr << "FAIL: italic\n"; return 1; }
    std::cout << "MARKDOWN_RTF=PASS bytes=" << rtf.size() << "\n";
    return 0;
}