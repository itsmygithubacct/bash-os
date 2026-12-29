/* SPDX-License-Identifier: MIT */
/* A separate archive member, pulled in by either numfmt entry point.
   Leave the scanner, quoting and stdin helpers in runtime.c. */
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#define BOS_NUMFMT_HERE
#include "numfmt-core.h"
#endif
