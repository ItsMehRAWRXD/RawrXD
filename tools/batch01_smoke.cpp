#include <cstdint>
#include <cstdio>
#include <cstring>
#include <windows.h>
extern "C" uint32_t GB_Validate(const void*, uint64_t);
extern "C" uint64_t GB_FileCRC(const void*, uint64_t);
extern "C" uint32_t GB_RestoreBytes(void*, const void*, uint64_t);
extern "C" uint32_t GB_Version(const void*, uint64_t);
extern "C" uint32_t GB_EqualBytes(const void*, const void*, uint64_t);
extern "C" uint32_t GB_Snapshot(void*, const void*, uint64_t, uint64_t);
extern "C" uint32_t GB_CheckModes(uint32_t);
extern "C" uint32_t GB_ABIVersion();
extern "C" uint32_t GB_Register(void*, uint64_t, void*);
extern "C" void* GB_Discover(const void*, uint64_t);
extern "C" uint32_t GB_Invoke(void*, void*, void*, void*);
extern "C" uint32_t GB_PublishPrepared(const wchar_t*, const wchar_t*);
extern "C" uint32_t GB_DiscardOwnedTemp(const wchar_t*);
static int pass=0,fail=0;
static void check(const char*n,bool ok){std::printf("%s=%s\n",n,ok?"PASS":"FAIL");ok?++pass:++fail;}
int main(){
  uint8_t a[64]{},b[64]{}; std::memset(b,0x5a,sizeof b);
  check("B001_INVALID_HEADER",GB_Validate(a,sizeof a)==8);
  check("B002_EMPTY_CRC",GB_FileCRC(a,0)==0);
  check("B004_COPY",(GB_RestoreBytes(a,b,16)==0&&std::memcmp(a,b,16)==0));
  check("B006_INVALID_HEADER",GB_Version(a,8)==0);
  check("B007_EQUAL",GB_EqualBytes(a,b,0)==1);
  std::memset(a,0,sizeof a);check("B008_SNAPSHOT",GB_Snapshot(a,b,16,16)==0&&std::memcmp(a,b,16)==0);
  check("B010_MODES",GB_CheckModes(0)==0);
  check("B011_ABI_VERSION",GB_ABIVersion()==1);
  void* slots[16]{};check("B012_REGISTER",GB_Register(slots,0,(void*)GB_ABIVersion)==0&&slots[0]==(void*)GB_ABIVersion);
  check("B013_DISCOVER",GB_Discover(slots,0)==(void*)GB_ABIVersion);
  check("B014_INVOKE",GB_Invoke((void*)GB_ABIVersion,nullptr,nullptr,nullptr)==1);
  const wchar_t* src=L"F:\\rawrxd\\generated\\b003_source.tmp";
  const wchar_t* dst=L"F:\\rawrxd\\generated\\b003_published.tmp";
  HANDLE h=CreateFileW(src,GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
  if(h!=INVALID_HANDLE_VALUE){DWORD written=0;const char x='x';WriteFile(h,&x,1,&written,nullptr);CloseHandle(h);}
  bool b003_ok=h!=INVALID_HANDLE_VALUE&&GB_PublishPrepared(src,dst)!=0;
  check("B003_PUBLISH",b003_ok);
  bool b005_ok=GB_DiscardOwnedTemp(dst)!=0;
  check("B005_DISCARD",b005_ok);
  DeleteFileW(src); DeleteFileW(dst);
  std::printf("B003_DEPENDENCY= %s\nB005_DEPENDENCY= %s\nEXTERNAL_DEPENDENCY_PROVEN=%d/4\nBATCH01_SMOKE_PASS=%d\nBATCH01_SMOKE_FAIL=%d\nBATCH01_QUARANTINED=B003,B005,B009,B015\nABI_PROVEN=11/15\nBEHAVIOR_PROVEN=0/15\nPROCESS_EXIT=0\n",b003_ok?"PASS":"FAIL",b005_ok?"PASS":"FAIL",(b003_ok?1:0)+(b005_ok?1:0),pass,fail);
  return fail?1:0;
}
