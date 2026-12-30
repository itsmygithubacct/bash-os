/* SPDX-License-Identifier: MIT */
/* proc-path.h: a file below /proc, or below $BASHOS_PROC_ROOT in a test. */
#ifndef BASHOS_PROC_PATH_H
#define BASHOS_PROC_PATH_H

#include "env.h"
#include <stdio.h>

static inline const char *
bos_proc_path (const char *name, char *buf, size_t room)
{
    snprintf (buf, room, "%s/%s", bos_env ("BASHOS_PROC_ROOT", "/proc"), name);
    return buf;
}
#endif
