/* SPDX-License-Identifier: MIT */
/* One copy of the record reader and printer for dig, host and nslookup.
   Keep it separate so a shell without these commands can leave it out. */
#define BASHOS_RUNTIME_HERE
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#include "dns-records.h"
#endif
