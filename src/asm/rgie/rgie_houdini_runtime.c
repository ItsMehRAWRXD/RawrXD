/* rgie_houdini_runtime.c - runtime check of the REAL rgie_houdini_streamer exports (Windows only).
 * Loads the DLL linked from rgie_houdini_streamer.obj (no /FORCE), creates a 1 MiB shard file in the
 * staging folder (never a model file), and calls every export, printing the real return values.
 * It asserts only what the module's own header contract promises; it does not fake streaming:
 *   Init -> 1, RegisterShardA -> shard index (>= 0), Stream -> 1 on success, Drain -> 1.
 * Exit: 0 only if every export returned its documented success value; 1 otherwise; crash code on AV. */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include "rgie_crashdiag.h"
typedef int (*pInit)(void);
typedef int (*pReg)(const char*);
typedef int (*pStream)(uint32_t gpu, uint32_t shard, uint64_t off, uint64_t cb, uint64_t dst);
typedef int (*pDrain)(uint32_t gpu);
int main(int argc, char** argv) {
    const char* dll = argc > 1 ? argv[1] : "rgie_houdini_linkcheck.dll";
    const char* shard = argc > 2 ? argv[2] : "houdini_test_shard.bin";
    rgie_crashdiag_install("HOUDINI-RUNTIME");
    int bad = 0;
    FILE* f = fopen(shard, "wb"); if (!f) { puts("cannot create shard file"); return 2; }
    for (int i = 0; i < 1024 * 1024; i++) fputc((i * 131 + 7) & 0xFF, f); fclose(f);
    HMODULE h = LoadLibraryA(dll); printf("LoadLibrary(%s) -> %p (GetLastError %lu)\n", dll, (void*)h, GetLastError()); fflush(stdout);
    if (!h) return 2;
    pInit init = (pInit)GetProcAddress(h, "RGIEHoudiniInit"); pReg reg = (pReg)GetProcAddress(h, "RGIEHoudiniRegisterShardA");
    pStream st = (pStream)GetProcAddress(h, "RGIEHoudiniStreamDiskSliceToVram"); pDrain dr = (pDrain)GetProcAddress(h, "RGIEHoudiniDrainAndPurgeAll");
    printf("exports: init=%p reg=%p stream=%p drain=%p\n", (void*)init, (void*)reg, (void*)st, (void*)dr); fflush(stdout);
    if (!init || !reg || !st || !dr) return 2;
    int r = init();  printf("RGIEHoudiniInit() -> %d (documented success 1)\n", r); fflush(stdout); if (r != 1) bad++;
    r = reg(shard);  printf("RGIEHoudiniRegisterShardA(\"%s\") -> %d (shard index >= 0)\n", shard, r); fflush(stdout); if (r < 0) bad++;
    r = reg("does_not_exist_shard.bin"); printf("RGIEHoudiniRegisterShardA(missing file) -> %d (expect -1)\n", r); fflush(stdout); if (r != -1) bad++;
    r = st(0, 0, 0, 4096, 0); printf("RGIEHoudiniStreamDiskSliceToVram(gpu0, shard0, off0, 4096, dst0) -> %d (documented success 1)\n", r); fflush(stdout);
    if (r != 1) { bad++; puts("  NOT STREAMED: the module never sets g_ActiveGpuCount (no Vulkan instance/device/queue creation in the module), so gpu index 0 is rejected"); }
    r = st(0, 7, 0, 4096, 0); printf("Stream(bad shard 7) -> %d (expect 0)\n", r); if (r != 0) bad++;
    r = st(0, 0, 0, 0, 0);    printf("Stream(cb 0) -> %d (expect 0)\n", r); if (r != 0) bad++;
    r = dr(0); printf("RGIEHoudiniDrainAndPurgeAll(0) -> %d (documented success 1)\n", r); fflush(stdout); if (r != 1) bad++;
    printf("HOUDINI_RUNTIME_RESULT bad=%d\n", bad);
    return bad ? 1 : 0;
}
