#ifndef SHIM_STDIO_C
#define SHIM_STDIO_C

#include "stdio.h"
#include "string.h"
#include <stdarg.h>
#include <stdint.h>

/* Inline Windows API declarations to avoid locked windows.h shim */
typedef void* HANDLE;
typedef unsigned long DWORD;
typedef void* LPVOID;
typedef DWORD* LPDWORD;

#define INVALID_HANDLE_VALUE ((HANDLE)(long long)-1)
#define GENERIC_READ 0x80000000
#define GENERIC_WRITE 0x40000000
#define FILE_SHARE_READ 0x00000001
#define FILE_SHARE_WRITE 0x00000002
#define OPEN_EXISTING 3
#define CREATE_ALWAYS 2
#define OPEN_ALWAYS 4
#define FILE_ATTRIBUTE_NORMAL 0x00000080
#define FILE_BEGIN 0
#define FILE_CURRENT 1
#define FILE_END 2
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#define STD_INPUT_HANDLE ((DWORD)(long long)-10)
#define STD_OUTPUT_HANDLE ((DWORD)(long long)-11)
#define STD_ERROR_HANDLE ((DWORD)(long long)-12)
#define ERROR_HANDLE_EOF 36
#define EINVAL 22
#ifndef __intptr_t
#define __intptr_t __INT64
#endif

typedef struct _LARGE_INTEGER {
    union {
        struct { DWORD LowPart; DWORD HighPart; };
        struct { DWORD LowPart; DWORD HighPart; } u;
        LONGLONG QuadPart;
    };
} LARGE_INTEGER;

extern HANDLE __stdimp__CreateFileA(
    const char*, DWORD, DWORD, void*, DWORD, DWORD, void*);
extern int __stdimp__CloseHandle(HANDLE);
extern int __stdimp__ReadFile(HANDLE, void*, DWORD, DWORD*, void*);
extern int __stdimp__WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
extern int __stdimp__FlushFileBuffers(HANDLE);
extern int __stdimp__SetFilePointerEx(HANDLE, LARGE_INTEGER, DWORD*, DWORD);
extern unsigned long __stdimp__GetFileSize(HANDLE, unsigned long*);
extern HANDLE __stdimp__GetStdHandle(DWORD);
extern void* __stdimp__GetProcessHeap(void);
extern void* __stdimp__HeapAlloc(void*, unsigned long, unsigned long);
extern unsigned long __stdimp__GetLastError(void);

#define CreateFileA(f, a, s, p, c, attr, sec) __stdimp__CreateFileA(f, a, s, p, c, attr, sec)
#define CloseHandle(h) __stdimp__CloseHandle(h)
#define ReadFile(h, b, n, o, ov) __stdimp__ReadFile(h, b, n, o, ov)
#define WriteFile(h, b, n, o, ov) __stdimp__WriteFile(h, b, n, o, ov)
#define FlushFileBuffers(h) __stdimp__FlushFileBuffers(h)
#define SetFilePointerEx(h, o, p, m) __stdimp__SetFilePointerEx(h, o, p, m)
#define GetFileSize(h, s) __stdimp__GetFileSize(h, s)
#define GetStdHandle(t) __stdimp__GetStdHandle(t)
#define GetProcessHeap() __stdimp__GetProcessHeap()
#define HeapAlloc(h, s, n) __stdimp__HeapAlloc(h, s, n)
#define GetLastError() __stdimp__GetLastError()

#ifndef EOF
#define EOF (-1)
#endif

#ifndef NULL
#define NULL ((void*)0)
#endif

extern int errno;

static FILE* __stdio_file_table[64] = { NULL };

static HANDLE __stdio_get_handle(FILE* f) {
    if (!f) return INVALID_HANDLE_VALUE;
    return f->h;
}

FILE* __cdecl fopen(const char* filename, const char* mode) {
    if (!filename || !mode) return NULL;

    DWORD access = 0;
    DWORD create = 0;
    int write = 0;
    int append = 0;

    if (strchr(mode, 'r')) {
        access = GENERIC_READ;
        create = OPEN_EXISTING;
    } else if (strchr(mode, 'w')) {
        access = GENERIC_WRITE;
        create = CREATE_ALWAYS;
        write = 1;
    } else if (strchr(mode, 'a')) {
        access = GENERIC_WRITE;
        create = OPEN_ALWAYS;
        write = 1;
        append = 1;
    } else if (strchr(mode, '+')) {
        access = GENERIC_READ | GENERIC_WRITE;
        create = OPEN_ALWAYS;
        write = 1;
    }

    HANDLE h = CreateFileA(filename, access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, create, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        errno = GetLastError();
        return NULL;
    }

    FILE* f = (FILE*)__stdio_file_table[0];
    for (int i = 0; i < 64; i++) {
        if (!__stdio_file_table[i]) {
            f = (FILE*)HeapAlloc(GetProcessHeap(), 0, sizeof(FILE));
            __stdio_file_table[i] = f;
            break;
        }
    }
    if (!f) { CloseHandle(h); errno = GetLastError(); return NULL; }

    f->h = h;
    f->pos = 0;
    f->eof = 0;
    f->err = 0;

    if (append) {
        f->pos = (LONGLONG)GetFileSize(h, NULL);
        if (f->pos == (LONGLONG)-1) { CloseHandle(h); errno = GetLastError(); return NULL; }
    }

    return f;
}

int __cdecl fclose(FILE* stream) {
    if (!stream) return EOF;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return EOF; }
    if (!CloseHandle(h)) { errno = GetLastError(); return EOF; }
    stream->h = NULL;
    return 0;
}

size_t __cdecl fread(void* ptr, size_t size, size_t nmemb, FILE* stream) {
    if (!stream || !ptr || size == 0 || nmemb == 0) return 0;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return 0; }

    size_t total = size * nmemb;
    unsigned char* buf = (unsigned char*)ptr;
    size_t read_total = 0;

    while (read_total < total) {
        DWORD read = 0;
        if (!ReadFile(h, buf + read_total, (DWORD)(total - read_total), &read, NULL)) {
            if (GetLastError() != ERROR_HANDLE_EOF) {
                errno = GetLastError();
                stream->err = 1;
                break;
            }
            break;
        }
        read_total += read;
        if (read == 0) break;
    }

    stream->pos += (LONGLONG)read_total;
    if (read_total < total) {
        stream->eof = 1;
    }
    return read_total / size;
}

int __cdecl fgetc(FILE* stream) {
    if (!stream) return EOF;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return EOF; }

    unsigned char buf[1];
    DWORD read = 0;
    if (!ReadFile(h, buf, 1, &read, NULL)) {
        if (GetLastError() == ERROR_HANDLE_EOF) {
            stream->eof = 1;
            return EOF;
            }
        errno = GetLastError();
        stream->err = 1;
        return EOF;
    }
    if (read == 0) {
        stream->eof = 1;
        return EOF;
    }
    stream->pos++;
    return (int)buf[0];
}

int __cdecl fseek(FILE* stream, long offset, int origin) {
    if (!stream) return -1;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return -1; }

    LARGE_INTEGER li;
    li.QuadPart = 0;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
        errno = GetLastError();
        return -1;
    }

    switch (origin) {
        case SEEK_SET: li.QuadPart = offset; break;
        case SEEK_CUR: li.QuadPart = stream->pos + offset; break;
        case SEEK_END: {
            LARGE_INTEGER sz;
            if (!GetFileSizeEx(h, &sz)) { errno = GetLastError(); return -1; }
            li.QuadPart = sz.QuadPart + offset;
            break;
        }
        default: errno = EINVAL; return -1;
    }

    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
        errno = GetLastError();
        return -1;
    }
    stream->pos = li.QuadPart;
    stream->eof = 0;
    return 0;
}

__int64 __cdecl _fseeki64(FILE* stream, __int64 offset, int origin) {
    if (!stream) return -1;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return -1; }

    LARGE_INTEGER li;
    li.QuadPart = 0;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
        errno = GetLastError();
        return -1;
    }

    switch (origin) {
        case SEEK_SET: li.QuadPart = offset; break;
        case SEEK_CUR: li.QuadPart = stream->pos + offset; break;
        case SEEK_END: {
            LARGE_INTEGER sz;
            if (!GetFileSizeEx(h, &sz)) { errno = GetLastError(); return -1; }
            li.QuadPart = sz.QuadPart + offset;
            break;
        }
        default: errno = EINVAL; return -1;
    }

    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
        errno = GetLastError();
        return -1;
    }
    stream->pos = li.QuadPart;
    stream->eof = 0;
    return stream->pos;
}

__int64 __cdecl _ftelli64(FILE* stream) {
    if (!stream) return -1;
    return stream->pos;
}

int __cdecl _fileno(FILE* stream) {
    if (!stream) return -1;
    return (int)((LONGLONG)(long long)stream->h);
}

intptr_t __cdecl _get_osfhandle(int fd) {
    return (intptr_t)__stdio_file_table[fd]->h;
}

int __cdecl feof(FILE* stream) {
    if (!stream) return 0;
    return stream->eof;
}

int __cdecl ferror(FILE* stream) {
    if (!stream) return 0;
    return stream->err;
}

int __cdecl fprintf(FILE* stream, const char* format, ...) {
    if (!stream || !format) return EOF;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return EOF; }

    char buf[4096];
    va_list args;
    va_start(args, format);
    int n = vsprintf(buf, format, args);
    va_end(args);
    if (n < 0) return EOF;

    DWORD written = 0;
    if (!WriteFile(h, buf, (DWORD)n, &written, NULL)) {
        errno = GetLastError();
        stream->err = 1;
        return EOF;
    }
    stream->pos += (LONGLONG)n;
    return n;
}

int __cdecl fputc(int c, FILE* stream) {
    if (!stream) return EOF;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return EOF; }

    unsigned char buf[1] = {(unsigned char)c};
    DWORD written = 0;
    if (!WriteFile(h, buf, 1, &written, NULL)) {
        errno = GetLastError();
        stream->err = 1;
        return EOF;
    }
    stream->pos++;
    return (int)c;
}

int __cdecl printf(const char* format, ...) {
    va_list args;
    va_start(args, format);
    int result = vfprintf(stdout, format, args);
    va_end(args);
    return result;
}

int __cdecl vfprintf(FILE* stream, const char* format, va_list args) {
    if (!stream || !format) return EOF;
    char buf[1024];
    int len = vsnprintf(buf, sizeof(buf), format, args);
    if (len < 0) return EOF;
    return fputs(buf, stream);
}

int __cdecl fflush(FILE* stream) {
    if (!stream) return EOF;
    HANDLE h = __stdio_get_handle(stream);
    if (h == INVALID_HANDLE_VALUE) { errno = GetLastError(); return EOF; }
    if (!FlushFileBuffers(h)) { errno = GetLastError(); return EOF; }
    return 0;
}

int __cdecl snprintf(char* str, size_t size, const char* format, ...) {
    if (!str || size == 0) return -1;
    va_list args;
    va_start(args, format);
    int n = vsprintf(str, size, format, args);
    va_end(args);
    return n;
}

int __cdecl vsprintf(char* str, size_t size, const char* format, va_list args) {
    if (!str || size == 0) return -1;
    // Simple implementation: use a temporary buffer and vsnprintf-like logic
    char buf[4096];
    va_list args_copy;
    va_copy(args_copy, args);
    int n = vsnprintf(buf, sizeof(buf), format, args_copy);
    va_end(args_copy);
    if (n < 0) return -1;
    if ((size_t)n >= size) n = (int)(size - 1);
    memcpy(str, buf, (size_t)n);
    str[n] = '\0';
    return n;
}

// Minimal vsnprintf implementation
int __cdecl vsnprintf(char* str, size_t size, const char* format, va_list args) {
    if (!str || size == 0) return -1;
    // Simple format specifier handling: %s, %d, %ld, %lld, %x, %p, %c, %f
    size_t pos = 0;
    va_list args_copy;
    va_copy(args_copy, args);
    while (pos < size - 1) {
        char c = format[pos];
        if (c == '\0') break;
        if (c == '%') {
            pos++;
            if (pos >= (size_t)-1) break;
            char fmt = format[pos];
            if (fmt == '\0') break;
            if (fmt == 's') {
                char* s = va_arg(args_copy, char*);
                if (s) {
                    size_t len = strlen(s);
                    if (pos + len < size - 1) {
                        memcpy(str + pos, s, len);
                        pos += len;
                    } else {
                        break;
                    }
                }
            } else if (fmt == 'd' || fmt == 'i') {
                int v = va_arg(args_copy, int);
                char tmp[32];
                int n = _itoa(v, tmp, 10);
                if (pos + n < size - 1) {
                    memcpy(str + pos, tmp, n);
                    pos += n;
                } else {
                    break;
                }
            } else if (fmt == 'ld' || fmt == 'lld') {
                long long v = va_arg(args_copy, long long);
                char tmp[64];
                int n = _i64toa(v, tmp, 10);
                if (pos + n < size - 1) {
                    memcpy(str + pos, tmp, n);
                    pos += n;
                } else {
                    break;
                }
            } else if (fmt == 'x' || fmt == 'X') {
                unsigned int v = va_arg(args_copy, unsigned int);
                char tmp[32];
                int n;
                for (n = 0; v > 0 && n < 31; n++) {
                    int d = v % 16;
                    tmp[n] = (d < 10) ? ('0' + d) : ('A' + d - 10);
                    v /= 16;
                }
                if (n == 0) tmp[n++] = '0';
                // reverse
                for (int i = 0; i < n / 2; i++) {
                    char t = tmp[i];
                    tmp[i] = tmp[n - 1 - i];
                    tmp[n - 1 - i] = t;
                }
                if (pos + n < size - 1) {
                    memcpy(str + pos, tmp, n);
                    pos += n;
                } else {
                    break;
                }
            } else if (fmt == 'p') {
                void* p = va_arg(args_copy, void*);
                char tmp[32];
                int n = _i64toa((long long)(unsigned long long)p, tmp, 16);
                tmp[0] = '0'; tmp[1] = 'x';
                if (pos + n + 2 < size - 1) {
                    memcpy(str + pos, tmp, n);
                    pos += n;
                } else {
                    break;
                }
            } else if (fmt == 'c') {
                char c = (char)va_arg(args_copy, int);
                if (pos < size - 1) {
                    str[pos] = c;
                    pos++;
                } else {
                    break;
                }
            } else if (fmt == 'f') {
                double v = va_arg(args_copy, double);
                char tmp[64];
                            // Simple float formatting: convert to string manually
                            int int_part = (int)v;
                            double frac_part = v - int_part;
                            char tmp_int[32];
                            int n = _itoa(int_part, tmp_int, 10);
                            tmp[n] = '.';
                            tmp[n + 1] = '\0';
                            for (int i = 0; i < 6; i++) {
                                frac_part *= 10;
                                int d = (int)frac_part;
                                tmp[n + 2 + i] = '0' + d;
                                frac_part -= d;
                            }
                            tmp[n + 8] = '\0';
                            n = strlen(tmp);
                if (pos + n < size - 1) {
                    memcpy(str + pos, tmp, n);
                    pos += n;
                } else {
                    break;
                }
            } else {
                // Unknown specifier, output % and the char
                if (pos < size - 1) {
                    str[pos] = '%';
                    pos++;
                }
            }
        } else {
            if (pos < size - 1) {
                str[pos] = c;
                pos++;
            } else {
                break;
            }
        }
        pos++;
    }
    if (pos < size) str[pos] = '\0';
    va_end(args_copy);
    return (int)pos;
}

static FILE __stdin_file;
static FILE __stdout_file;
static FILE __stderr_file;
static int __stdio_init = 0;

void __stdio_init_stdio(void) {
    if (__stdio_init) return;
    HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);
    if (h_in == INVALID_HANDLE_VALUE) h_in = CreateFileA("NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h_out == INVALID_HANDLE_VALUE) h_out = CreateFileA("NUL", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h_err == INVALID_HANDLE_VALUE) h_err = CreateFileA("NUL", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    __stdin_file.h = h_in; __stdin_file.pos = 0; __stdin_file.eof = 0; __stdin_file.err = 0;
    __stdout_file.h = h_out; __stdout_file.pos = 0; __stdout_file.eof = 0; __stdout_file.err = 0;
    __stderr_file.h = h_err; __stderr_file.pos = 0; __stderr_file.eof = 0; __stderr_file.err = 0;
    stdin = &__stdin_file;
    stdout = &__stdout_file;
    stderr = &__stderr_file;
    __stdio_init = 1;
}

#endif // SHIM_STDIO_C