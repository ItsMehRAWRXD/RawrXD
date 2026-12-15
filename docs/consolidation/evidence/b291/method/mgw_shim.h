// analysis-only shim for mingw-w64 (NOT part of the repo): emulate MSVC-isms
#pragma once
#ifdef __cplusplus
#include <thread>
#include <vector>
#include <atomic>
#include <cmath>
#include <cfloat>
#include <cstdlib>
#endif
#if !defined(_MSC_VER) && defined(MGW_NEED_INTRIN)
#include <intrin.h>
#endif
#define _ReturnAddress() __builtin_return_address(0)
#define __try try
#define __except(...) catch(...)
#define GetExceptionInformation() ((EXCEPTION_POINTERS*)nullptr)
#define GetExceptionCode() 0UL
#define __finally catch(...){}
#ifdef __cplusplus
#include <stdlib.h>
inline int setenv(const char* n, const char* v, int) { return _putenv_s(n, v); }
#endif
