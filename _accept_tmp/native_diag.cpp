#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
extern "C" int64_t __fastcall RawrNativeAssembleSourceBuffer(const char*, size_t, uint8_t*, size_t);
struct Diag { uint32_t stage,reject,line,length; uint64_t source, cursor,end,start,line_end,out,off,cap,imm; uint32_t reg, enc; };
extern "C" Diag g_AsmDiag;
static int run(const char *label, const char *s, size_t len, size_t cap = 64) {
    std::vector<uint8_t> b(cap + 16, 0xCC);
    auto n=RawrNativeAssembleSourceBuffer(s,len,b.data(),cap);
    printf("%s RET=%lld REJECT=%u LEN=%u OFF=%llu ENC=%d CANARY=%02X\n",label,(long long)n,g_AsmDiag.reject,g_AsmDiag.length,(unsigned long long)g_AsmDiag.off,(int)g_AsmDiag.enc,b[cap]);
    return (int)n;
}
int main(int argc, char **argv) {
    const char * full = "sub rsp, 28h\nadd rsp, 28h\nmov rax, 7\nret";
    size_t flen = strlen(full);
    if (argc == 1) return run("ST01",full,flen) == 19 ? 0 : 1;
    int n = 0;
    if (!strcmp(argv[1],"ret")) n=run("pred-ret","ret",3);
    else if (!strcmp(argv[1],"sub")) n=run("pred-sub","sub rsp, 28h",12);
    else if (!strcmp(argv[1],"add")) n=run("pred-add","add rsp, 28h",12);
    else if (!strcmp(argv[1],"mov")) n=run("pred-mov","mov rax, 7",10);
    else if (!strcmp(argv[1],"invalid")) n=run("pred-invalid","invalid",7);
    else if (!strcmp(argv[1],"cap")) n=run("pred-cap","ret",3,0);
    else if (!strcmp(argv[1],"all")) { run("ret","ret",3); run("sub","sub rsp, 28h",12); run("add","add rsp, 28h",12); run("mov","mov rax, 7",10); run("invalid","invalid",7); run("cap","ret",3,0); }
    auto m=run("full",full,flen);
    return m == 19 ? 0 : 1;
}
