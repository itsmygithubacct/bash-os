/* SPDX-License-Identifier: MIT */
/* The code that most commands share is compiled once for the shell: build.sh
   sets BASHOS_RUNTIME, and a file of _runtime/ has the only copy. A module, or a
   test that compiles a single file, does without it and gets its own copy. So
   does a command that defines BOS_OWN_COPY before its first include, because it
   changes what the shared code keeps for it. */
#ifndef BASHOS_RUNTIME_H
#define BASHOS_RUNTIME_H
#ifdef BOS_OWN_COPY
#undef BASHOS_RUNTIME
#endif
#ifdef BASHOS_RUNTIME
#define BOS_SHARED
#ifdef BASHOS_RUNTIME_HERE
#define BOS_STATE
#define BOS_BODIES
#else
#define BOS_STATE extern
#endif
#else
#define BOS_SHARED __attribute__ ((unused)) static
#define BOS_STATE __attribute__ ((unused)) static
#define BOS_BODIES
#endif
#endif
