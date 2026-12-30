/* SPDX-License-Identifier: MIT */
/* regcomp and regexec: glibc's, and elsewhere the same code out of GNU sed.
   musl's find nothing in a line with an invalid character. */
#ifndef BASHOS_REGEX_ANY_H
#define BASHOS_REGEX_ANY_H
#if defined (__GLIBC__) && !defined (BASHOS_REGEX_OURS)      /* for a test of the other branch */
#include <regex.h>
#else
#include "sed-regex.h"
#endif
#endif
