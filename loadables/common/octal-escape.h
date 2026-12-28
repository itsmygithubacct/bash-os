/* SPDX-License-Identifier: MIT */
/* octal-escape.h: \NNN in the kernel's tables of mounts and swap areas and in
   fstab. */
#ifndef BASHOS_OCTAL_ESCAPE_H
#define BASHOS_OCTAL_ESCAPE_H

#include <stddef.h>
#include <stdint.h>

/* Copy FROM to TO, which has ROOM bytes, at least one, and may be FROM itself.
   Every \NNN becomes the byte it stands for; anything else stays, also an
   escape that is cut off. The first digit goes up to MOST: the kernel writes '3'
   at most, and with '7' only the low eight bits of \400 and above are kept. */
static void
octal_unescape (const char *from, char *to, size_t room, char most)
{
    for (; *from && room > 1; room--)
        if (from[0] == '\\' && from[1] >= '0' && from[1] <= most && from[2] >= '0' && from[2] <= '7'
            && from[3] >= '0' && from[3] <= '7') {
            *to++ = (char) ((from[1] - '0') * 64 + (from[2] - '0') * 8 + (from[3] - '0'));
            from += 4;
        } else
            *to++ = *from++;
    *to = '\0';
}

#endif
