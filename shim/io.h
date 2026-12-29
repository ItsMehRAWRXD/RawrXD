#ifndef SHIM_IO_H
#define SHIM_IO_H

#include "stdio.h"

int __cdecl _fileno(FILE* stream);
intptr_t __cdecl _get_osfhandle(int fd);

#endif // SHIM_IO_H