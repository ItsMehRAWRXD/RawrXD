#!/bin/bash
cd /tmp/nat && x86_64-w64-mingw32-g++-posix -o /tmp/native_ide.exe *.o /tmp/natggml/*.o -mwindows -static-libgcc -static-libstdc++ -lcomctl32 -lcomdlg32 -lwinhttp -lws2_32 -lshell32 -luser32 -lgdi32 -ldbghelp -lole32 -loleaut32 -luuid -ladvapi32 -ld3d11 -ldxgi -ld3dcompiler -ld2d1 -ldwrite -ldcomp -ldwmapi -lshlwapi -lwininet -lpsapi -lversion -lcrypt32 -lbcrypt -lncrypt -luxtheme -lgdiplus -lwinmm -lsecur32 -liphlpapi -lnetapi32 -lmsimg32 -lsetupapi -luserenv -lwintrust -lshcore -lsapi -ldxguid > /tmp/native_link.log 2>&1; echo link=$?
S='s/std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >/std::string/g'
grep -oE "undefined reference to \`[^']+'" /tmp/native_link.log | sort -u | sed "s/undefined reference to \`//; s/'$//" | sed "$S" > /tmp/undef.txt
grep -oE "multiple definition of \`[^']+'" /tmp/native_link.log | sort -u | sed "s/multiple definition of \`//; s/'$//" | sed "$S" > /tmp/multi.txt
echo undef=$(wc -l < /tmp/undef.txt) multi=$(wc -l < /tmp/multi.txt)
