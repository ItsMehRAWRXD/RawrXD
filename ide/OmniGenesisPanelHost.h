// OmniGenesisPanelHost.h - IDE host entry points for the native OmniGenesis panel.
// Used by src/win32app (View > Omni Genesis Panel). Windows only.
#pragma once

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

// Lazily initialises the OmniGenesis engine, loop (started on first use) and
// panel (plus its Ctrl+Alt+Shift+O hotkey), then toggles panel visibility.
// The panel window is owned by `ownerHwnd`. Returns 1 when the panel is now
// visible, 0 when hidden, -1 when the panel window could not be created.
int RawrXD_OmniGenesisPanel_Toggle(HWND ownerHwnd);

// Tears down the panel window and hotkey and stops the OmniGenesis loop.
// Safe to call when the panel was never opened. Also runs at process exit.
void RawrXD_OmniGenesisPanel_Shutdown(void);

#ifdef __cplusplus
}
#endif
