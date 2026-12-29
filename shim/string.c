#ifndef SHIM_STRING_C
#define SHIM_STRING_C

#include "string.h"
#include "stdlib.h"
#include <stdint.h>

size_t __cdecl strlen(const char* s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

void* __cdecl memcpy(void* dst, const void* src, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (n--) *d++ = *s++;
    return dst;
}

int __cdecl memcmp(const void* s1, const void* s2, size_t n) {
    const unsigned char* a = (const unsigned char*)s1;
    const unsigned char* b = (const unsigned char*)s2;
    while (n--) {
        if (*a != *b) return (*a < *b) ? -1 : 1;
        a++; b++;
    }
    return 0;
}

void* __cdecl memset(void* s, int c, size_t n) {
    unsigned char* p = (unsigned char*)s;
    unsigned char v = (unsigned char)c;
    while (n--) *p++ = v;
    return s;
}

char* __cdecl strchr(const char* s, int c) {
    while (*s) {
        if (*s == (char)c) return (char*)s;
        s++;
    }
    return NULL;
}

#endif // SHIM_STRING_C