/* Kernel32 runtime helpers for isolated Genesis Live links. No CRT. */
#include "gv3.h"

#pragma function(memset)
#pragma function(memcpy)
#pragma function(memmove)

void *memset(void *d, int c, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--)
        *dd++ = *ss++;
    return d;
}

/* Isolated media.obj also contains image interpret; Live uses WAV only. */
int gv3_vision_objects_rgb(const u8 *rgb, u32 w, u32 h, u32 *objects)
{
    (void)rgb;
    (void)w;
    (void)h;
    if (objects)
        *objects = 0;
    return 0;
}

void *memmove(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    if (dd == ss || !n)
        return d;
    if (dd < ss) {
        while (n--)
            *dd++ = *ss++;
    } else {
        dd += n;
        ss += n;
        while (n--)
            *--dd = *--ss;
    }
    return d;
}
