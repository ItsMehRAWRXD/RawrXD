#!/bin/bash
# natobj2.sh <N|L> <src> : mingw-w64 analysis compile with the target's real definitions
# N = RawrXD-Win32IDE-Native own sources (target_compile_definitions of the Native target, MBCS)
# L = linked library sources (deep2_engine_lib / agentic_backend / gpu_compute ... definitions)
cd /tmp/mw
W=/workspace/rawrxd-consol/wt286
m=$1; f=$2; o=/tmp/nat/$(echo $f | tr / _).o
COMMON="-DWIN32 -D_WINDOWS -DNOMINMAX -D_WIN32_WINNT=0x0A00 -D_CRT_SECURE_NO_WARNINGS"
if [ "$m" = N ]; then
  DEFS="$COMMON -DWIN32_LEAN_AND_MEAN -D_WINSOCKAPI_ -D_MBCS -DRAWRXD_LSP_EMBEDDED=1 -DHAVE_GGML=1 -DHAVE_DEEP2_ENGINE=1 -DRAWRXD_HAS_AGENT_SESSION=1 -DRAWRXD_HAS_COMPUTER_USE=1"
else
  DEFS="$COMMON -DDEEP2_SHADER_DIR=\"src/deep2/shaders\" -DRAWRXD_HAVE_ZLIB=1"
fi
EXTRA=""
case "$f" in *Win32IDE_CallStackSymbols.cpp) EXTRA="-DMGW_NEED_INTRIN";; esac
x86_64-w64-mingw32-g++-posix -std=c++20 -c -O0 -w -fpermissive $DEFS $EXTRA \
  -I/tmp/gen -Isrc -Isrc/deep2 -Isrc/deep2/modelgenie -Isrc/deep2/perf_fix -Isrc/deep2/watchdog -Isrc/production -Isrc/snap -Isrc/utils -Isrc/win32app \
 -I$W/tools/agent_esp/rawrxd_agent_esp -I$W/tools/deep2_snap/deep2_snap -I$W/tools/snap_process_guard -I3rdparty/ggml/include -Isrc/win32app/rawrxd/ide -Isrc/computer_use -Isrc/test_explorer -Isrc/testing -Iinclude -I. -Itools \
 -Wa,-mbig-obj -mavx2 -mfma -mf16c -include /tmp/mgw_shim.h -idirafter /tmp/mgwcase -idirafter /tmp/mgwinc "$f" -o "$o" > "${o%.o}.log" 2>&1
echo "$? $m $f"
