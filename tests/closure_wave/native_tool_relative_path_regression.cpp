#include "agentic/NativeToolProtocol.h"
#include <cstdio>
#include <string>
#include <vector>
using rawrxd::agentic::ParseNativeToolCommand;
int main() {
    int failures=0;
    const auto check=[&](bool ok,const char* label) {
        if (!ok) { std::fprintf(stderr,"FAIL %s\n",label); ++failures; }
    };
    auto cmd=ParseNativeToolCommand("TOOL read docs/guide.md");
    check(cmd.valid && cmd.tool=="readFile" && cmd.path=="docs/guide.md",
          "normal relative read remains valid");
    cmd=ParseNativeToolCommand("TOOL write src/new.txt @@hello\nworld@@");
    check(cmd.valid && cmd.tool=="writeFile" && cmd.path=="src/new.txt" &&
          cmd.content=="hello\nworld","normal multiline relative write");
    cmd=ParseNativeToolCommand("TOOL write src/new.txt @@first@@middle@@");
    check(cmd.valid && cmd.content=="first@@middle","interior delimiters retained in payload");
    check(ParseNativeToolCommand("TOOL finish").valid,"finish stays valid");
    check(ParseNativeToolCommand("TOOL build").tool=="runInTerminal","bounded build stays valid");
    check(ParseNativeToolCommand("TOOL test").tool=="runInTerminal","bounded test stays valid");
    check(ParseNativeToolCommand("TOOL read docs/file.txt<|im_end|>").valid,
          "trailing model marker does not break bounded read");
    const std::vector<std::string> forbidden={
        "../secret", "docs/../secret","docs/./file","./file",
        "/tmp/file","\\\\server\\share\\file","\\rooted",
        "C:\\Windows\\file","C:relative.txt","dir//file","dir\\\\file",
        "dir/", "dir\\","name:alternate","file?.txt","name.",
        "a\tfile","a\nfile"
    };
    for (const auto& path:forbidden) {
        const auto read=ParseNativeToolCommand("TOOL read "+path);
        check(!read.valid,"invalid path rejected for read");
        const auto write=ParseNativeToolCommand("TOOL write "+path+" @@body@@");
        check(!write.valid,"invalid path rejected for write");
    }
    check(!ParseNativeToolCommand("TOOL write file.txt prose @@body@@").valid,
          "unlabeled prose between path and payload rejected");
    check(!ParseNativeToolCommand("TOOL write file.txt  @@body@@").valid,
          "double spacer before payload rejected");
    check(!ParseNativeToolCommand("TOOL write file.txt @@body@@ chatter").valid,
          "trailing prose rejected");
    check(!ParseNativeToolCommand("TOOL write file.txt @@@@").valid,
          "empty write cannot silently truncate an existing file");
    check(!ParseNativeToolCommand("TOOL read file.txt EXTRA").valid,
          "read rejects second argument");
    check(!ParseNativeToolCommand("TOOL shell rm").valid,
          "unsupported arbitrary command fails closed");
    std::printf("NATIVE_TOOL_RELATIVE_PATH_FAILURES=%d\n",failures);
    return failures?1:0;
}
