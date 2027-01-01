/* Additive HexMag 300 Mind/CMake surface. Kernel32 only, no CRT.
   300 registered experts are not 300 processes and not 300 functional
   experts. The existing 3-role HexMag path remains separately callable. */
#ifndef GV3_HEXMAG300_H
#define GV3_HEXMAG300_H
#include "gv3.h"

int gv3_hexmag300_ensure(void);
int gv3_hexmag300_status(char *out, u32 cap);
int gv3_hexmag300_run(const char *req, char *out, u32 cap);
u32 gv3_hexmag300_registered(void);
u32 gv3_hexmag300_bound(void);
u32 gv3_hexmag300_unbound(void);

#endif
