#pragma once
// Single authoritative Markdown -> RTF renderer for the native IDE chat
// surfaces (no Qt, no external dependencies). The caller owns the surrounding
// {\rtf ...} document, the font table and the colour table; this function
// returns only the formatted run fragment for one message body.
//
// Supported: ATX headings (#..######), **bold** / __bold__, *italic* / _italic_,
// `inline code`, fenced ``` code blocks, unordered (-,*,+) and ordered (N.)
// lists, blockquotes (>), pipe tables, and [text](url) hyperlinks.
// Non-ASCII is preserved literally (the caller renders with codepage 1200).
#ifndef RAWRXD_UI_MARKDOWN_RTF_H
#define RAWRXD_UI_MARKDOWN_RTF_H

#include <string>

namespace RawrXD {
namespace Ui {

std::wstring MarkdownToRtf(const std::wstring& markdown);

}  // namespace Ui
}  // namespace RawrXD

#endif