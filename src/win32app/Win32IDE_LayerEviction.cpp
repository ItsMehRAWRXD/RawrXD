// Win32IDE_LayerEviction.cpp — Layer Eviction (Batch 5 M04)
// Dynamic layer offload when VRAM is tight
#include "Win32IDE.h"
#include <windows.h>
#include <string>

// Residency is managed by the active engine (Fabric leases for Deep2); the IDE
// does not evict layers itself, so the reported count stays at zero.
void Win32IDE::evictLayers(int count) {
    appendToOutput("[LayerEviction] Eviction request (" + std::to_string(count) +
                       ") not applied: manual layer eviction is unsupported in the IDE.\n",
                   "Output", OutputSeverity::Warning);
}

int Win32IDE::getEvictedLayers() const {
    return 0;
}
