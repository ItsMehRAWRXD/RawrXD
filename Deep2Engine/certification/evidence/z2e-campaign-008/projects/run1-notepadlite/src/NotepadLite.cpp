#include <windows.h>
#include "NotepadLite.h"

void HandleWindowMessages() {
    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
}
