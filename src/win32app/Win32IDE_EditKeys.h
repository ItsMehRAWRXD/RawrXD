#pragma once
// Code editing keys for the RichEdit editor: indentation, line comments,
// moving, duplicating and deleting lines, and plain-text paste.
#include <windows.h>
#include <string>

namespace rawrxd::editkeys {

// currentFile selects the comment syntax and must outlive the editor window.
void install(HWND editor, const std::string* currentFile);

// Called from the message loop. Returns true when the message was consumed.
bool preTranslate(HWND editor, const MSG& msg);

bool isCommand(int commandId);
void run(HWND editor, int commandId);
void pastePlain(HWND editor);

} // namespace rawrxd::editkeys
