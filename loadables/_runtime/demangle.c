/* SPDX-License-Identifier: MIT */
/* A separate archive member: addr2line, c++filt, nm, objdump and readelf decode names with it. */
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#define BOS_DEMANGLE_HERE
#include "demangle.h"
#endif
