/* SPDX-License-Identifier: MIT */
/* A separate archive member: csplit and nl look for a pattern in a line with it. */
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#define BOS_REGEX_LINE_HERE
#include "regex-line.h"
#endif
