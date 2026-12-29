#ifndef SHIM_STDIO_H
#define SHIM_STDIO_H

#include <stdarg.h>

typedef void* HANDLE;
typedef unsigned long DWORD;
typedef unsigned long long ULONG_PTR;
typedef unsigned long long SIZE_T;
typedef void* LPVOID;
typedef void* PVOID;
typedef __int64 LONGLONG;
typedef long long intptr_t;

#define INVALID_HANDLE_VALUE ((HANDLE)(long long)-1)
#define EOF (-1)

typedef struct __CRT_FILE {
    HANDLE h;
    __int64 pos;
    int eof;
    int err;
} FILE;

FILE* fopen(const char* filename, const char* mode);
int fclose(FILE* stream);
size_t fread(void* ptr, size_t size, size_t nmemb, FILE* stream);
int fgetc(FILE* stream);
int fseek(FILE* stream, long offset, int origin);
__int64 _fseeki64(FILE* stream, __int64 offset, int origin);
__int64 _ftelli64(FILE* stream);
int _fileno(FILE* stream);
intptr_t _get_osfhandle(int fd);
int feof(FILE* stream);
int ferror(FILE* stream);
int fprintf(FILE* stream, const char* format, ...);
int fflush(FILE* stream);
int snprintf(char* str, size_t size, const char* format, ...);
int fputc(int c, FILE* stream);
int printf(const char* format, ...);
int vfprintf(FILE* stream, const char* format, va_list args);

extern FILE* stdin;
extern FILE* stdout;
extern FILE* stderr;

extern int errno;

#endif // SHIM_STDIO_H