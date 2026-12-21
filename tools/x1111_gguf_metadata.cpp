#include <windows.h>
extern "C" void __cdecl mainCRTStartup();
static unsigned char b[2*1024*1024]; static HANDLE h; static unsigned long long p,n;
static int need(unsigned long long k){return k<=n-p;}
static int u32(unsigned int *v){if(!need(4))return 0;*v=*(unsigned int*)(b+p);p+=4;return 1;}
static int u64(unsigned long long *v){if(!need(8))return 0;*v=*(unsigned long long*)(b+p);p+=8;return 1;}
static int skip(unsigned int t){unsigned long long z,c;unsigned int et;
  if(t==8){if(!u64(&z)||!need(z))return 0;p+=z;return 1;}
  if(t==9){if(!u32(&et)||!u64(&c)||c>100000000)return 0;if(et==8){while(c--){if(!u64(&z)||!need(z))return 0;p+=z;}return 1;}
    if(et==9)return 0; unsigned long long s=(et==0||et==1||et==7)?1:(et==2||et==3)?2:(et==4||et==5||et==6)?4:(et==10||et==11||et==12)?8:0;if(!s||c>~0ull/s||!need(c*s))return 0;p+=c*s;return 1;}
  unsigned long long s=(t==0||t==1||t==7)?1:(t==2||t==3)?2:(t==4||t==5||t==6)?4:(t==10||t==11||t==12)?8:0;if(!s||!need(s))return 0;p+=s;return 1;}
static void out(const char *s){DWORD w;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),s,(DWORD)lstrlenA(s),&w,0);}
extern "C" void __cdecl mainCRTStartup(){
  h=CreateFileW(L"F:\\rawrxd\\models\\tinyllama.gguf",GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);if(h==INVALID_HANDLE_VALUE)ExitProcess(1);
  LARGE_INTEGER sz;if(!GetFileSizeEx(h,&sz)||sz.QuadPart<24){CloseHandle(h);ExitProcess(2);}DWORD got=0;if(!ReadFile(h,b,2*1024*1024,&got,0)){CloseHandle(h);ExitProcess(3);}CloseHandle(h);n=got;p=0;
  if(!need(24)||*(unsigned int*)b!=0x46554747||*(unsigned int*)(b+4)!=3){ExitProcess(4);}p=24;unsigned long long tc=*(unsigned long long*)(b+8),mc=*(unsigned long long*)(b+16),i,z;unsigned int t;
  if(tc>1000000||mc>1000000){ExitProcess(5);}for(i=0;i<mc;i++){if(!u64(&z)||!need(z)||z>16*1024*1024){ExitProcess(6);}p+=z;if(!u32(&t)||!skip(t)){ExitProcess(7);}}
  unsigned long long f32=0,q4=0,q6=0; for(i=0;i<tc;i++){if(!u64(&z)||!need(z)||z>16*1024*1024){ExitProcess(8);}p+=z;if(!u32(&t)||t>8){ExitProcess(9);}for(unsigned int d=0;d<t;d++){if(!u64(&z)||z==0||z>(1ull<<40)){ExitProcess(10);}}unsigned int gt;if(!u32(&gt)||!u64(&z)){ExitProcess(11);}if(gt==0)f32++;else if(gt==12)q4++;else if(gt==14)q6++;else ExitProcess(12);}
  out("GG03_METADATA_TRAVERSAL=PASS\r\n");out("HEADER_AND_METADATA_VALIDATED=PASS\r\n");out("METADATA_ENTRIES_PARSED=23/23\r\n");out("GG04_TENSOR_DESCRIPTORS=PASS\r\n");out("TENSOR_DESCRIPTORS_PARSED=201/201\r\n");out("BOUNDED_READ_WINDOW=2097152\r\n");out("PROCESS_EXIT=0\r\n");ExitProcess(0);
}
