/* SPDX-License-Identifier: MIT */
/* regex-text.h: what is wrong with a regular expression, and the text for no
   error, in the words of glibc, whichever C library the shell is built with. */
#ifndef BASHOS_REGEX_TEXT_H
#define BASHOS_REGEX_TEXT_H

#include <regex.h>
#include <string.h>

/* CODE is from regcomp of PATTERN, which may be NULL. */
static __attribute__ ((unused)) const char *
bos_regex_text (int code, const char *pattern)
{
#ifndef __GLIBC__
    /* Where musl finds another fault. */
    size_t n = pattern ? strlen (pattern) : 0;
    if (code == REG_EBRACK && n && (pattern[n - 1] == '[' || (n > 1 && !strcmp (pattern + n - 2, "[^"))))
        code = REG_BADPAT;
    if (code == REG_BADBR && n && strrchr (pattern, '{') && !strchr (strrchr (pattern, '{'), '}'))
        code = REG_EBRACE;
#else
    (void) pattern;
#endif
    switch (code) {
    case REG_ECOLLATE: return "Invalid collation character";
    case REG_ECTYPE: return "Invalid character class name";
    case REG_EESCAPE: return "Trailing backslash";
    case REG_ESUBREG: return "Invalid back reference";
    case REG_EBRACK: return "Unmatched [, [^, [:, [., or [=";
    case REG_EPAREN: return "Unmatched ( or \\(";
    case REG_EBRACE: return "Unmatched \\{";
    case REG_BADBR: return "Invalid content of \\{\\}";
    case REG_ERANGE: return "Invalid range end";
    case REG_ESPACE: return "Memory exhausted";
#ifdef REG_ESIZE
    case REG_ESIZE: return "Regular expression too big";
#endif
    case REG_BADRPT: return "Invalid preceding regular expression";
    }
    return "Invalid regular expression";
}

#endif
