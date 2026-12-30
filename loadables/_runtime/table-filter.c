/* SPDX-License-Identifier: MIT */
/* A separate archive member: the option -Q of findmnt, lsblk, lsfd and lsns. */
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#define BOS_TABLE_FILTER_HERE
#include "table-filter.h"
#endif
