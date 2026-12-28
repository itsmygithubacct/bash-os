/* SPDX-License-Identifier: MIT */
/* The one compiled copy of dpkg-db.h; see runtime.h. It is an object of its
   own, so that a shell without such commands is linked without it. */
#define BASHOS_RUNTIME_HERE
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#include "dpkg-db.h"
#endif
