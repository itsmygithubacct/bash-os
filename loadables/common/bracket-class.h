/* SPDX-License-Identifier: MIT */
/* Detect a character class written without its outer brackets
   ("[:space:]" for "[[:space:]]").

   GNU grep and sed reject a bracket expression whose content starts and
   ends with ':' and holds something else, with no range and no [:class:],
   [=equiv=] or [.coll.] inside it: "character class syntax is [[:space:]],
   not [:space:]".  "[:a]", "[:]", "[::]", "[a:b:]" and "[:a-z:]" stay
   ordinary bracket expressions.  A backslash escapes the next character
   outside brackets and is literal inside them (POSIX BRE and ERE).  An
   unterminated bracket is left for the regex compiler to report. */
#ifndef BASHOS_BRACKET_CLASS_H
#define BASHOS_BRACKET_CLASS_H

#include <stddef.h>

#define BRACKET_CLASS_MSG "character class syntax is [[:space:]], not [:space:]"

/* Nonzero when PAT[0..LEN) holds a bare [:name:] bracket expression. */
static inline int
bracket_class_confusing (const char *pat, size_t len)
{
    size_t i = 0;
    while (i < len)
    {
        char c = pat[i++];
        if (c == '\\') { if (i < len) i++; continue; }
        if (c != '[') continue;
        if (i < len && pat[i] == '^') i++;
        if (i >= len) return 0;
        int state = pat[i] == ':';   /* 1 first ':', 2 last ':', 4 other, 8 class or range */
        int first = 1;
        for (;;)
        {
            if (i >= len) return 0;
            c = pat[i++];
            if (c == ']' && !first) break;
            first = 0;
            state &= ~2;
            if (c == '[' && i < len && (pat[i] == ':' || pat[i] == '=' || pat[i] == '.'))
            {
                char d = pat[i++];
                while (i + 1 < len && !(pat[i] == d && pat[i + 1] == ']')) i++;
                if (i + 1 >= len) return 0;
                i += 2;
                state |= 8;
                continue;
            }
            if (i + 1 < len && pat[i] == '-' && pat[i + 1] != ']')
            {
                i++;                          /* the range end */
                if (pat[i] == '[' && i + 1 < len && (pat[i + 1] == '.' || pat[i + 1] == '='))
                {
                    char d = pat[i + 1];
                    i += 2;
                    while (i + 1 < len && !(pat[i] == d && pat[i + 1] == ']')) i++;
                    if (i + 1 >= len) return 0;
                    i += 2;
                }
                else i++;
                state |= 8;
                continue;
            }
            state |= c == ':' ? 2 : 4;
        }
        if (state == 7) return 1;
    }
    return 0;
}

#endif
