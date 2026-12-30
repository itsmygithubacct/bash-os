/* SPDX-License-Identifier: MIT */
/* A separate archive member: the tools that write to filesystems ask it before they do. */
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#define BOS_EXT_MOUNTED_HERE
#include "ext-mounted.h"
#endif
