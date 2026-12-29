#ifndef SHIM_STRING_H
#define SHIM_STRING_H

size_t __cdecl strlen(const char* s);
void* __cdecl memcpy(void* dst, const void* src, size_t n);
int __cdecl memcmp(const void* s1, const void* s2, size_t n);
void* __cdecl memset(void* s, int c, size_t n);
char* __cdecl strchr(const char* s, int c);

#endif // SHIM_STRING_H