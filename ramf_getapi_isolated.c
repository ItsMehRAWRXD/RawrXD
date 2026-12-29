#include <windows.h>
#include <stdint.h>
#include <stdio.h>
typedef struct { unsigned char b[128]; } api_t;
typedef int (__cdecl *get_fn)(api_t*);
int main(void){HMODULE h=LoadLibraryW(L"F:\\rawrxd\\ramf_proto.dll");if(!h)return 1;get_fn f=(get_fn)GetProcAddress(h,"ramf_get_api");if(!f)return 2;api_t a={0};int r=f(&a);printf("RC=%d\n",r);FreeLibrary(h);return 0;}
