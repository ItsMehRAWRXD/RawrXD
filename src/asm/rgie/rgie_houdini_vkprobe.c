/* rgie_houdini_vkprobe.c - diagnostic: why does RGIEHoudiniInit return 0?  Reports (read-only) what the module's
 * audit sees: vulkan-1.dll load, first bytes of vkCreateBuffer / vkQueueSubmit, PEB BeingDebugged / NtGlobalFlag. */
#include <windows.h>
#include <stdio.h>
int main(void) {
    HMODULE v = LoadLibraryA("vulkan-1.dll"); printf("LoadLibrary(vulkan-1.dll) -> %p err=%lu\n", (void*)v, GetLastError());
    unsigned char* peb = (unsigned char*)__readgsqword(0x60);
    printf("PEB.BeingDebugged=%u NtGlobalFlag&0x70=0x%X\n", peb[2], *(unsigned*)(peb + 0xBC) & 0x70);
    if (!v) return 1;
    const char* names[] = { "vkCreateBuffer", "vkQueueSubmit", "vkMapMemory" };
    for (int i = 0; i < 3; i++) { unsigned char* p = (unsigned char*)GetProcAddress(v, names[i]);
        printf("%s -> %p first bytes:", names[i], (void*)p); if (p) for (int k = 0; k < 8; k++) printf(" %02X", p[k]); printf("\n"); }
    return 0;
}
