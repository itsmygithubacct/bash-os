/* SPDX-License-Identifier: MIT */
/* The lists of types that mount -t, findmnt -t and fstrim -t take. Written from mount(8) and fstrim(8). */
#ifndef BASHOS_FSTYPE_LIST_H
#define BASHOS_FSTYPE_LIST_H
#include <stdbool.h>
#include <string.h>
#include <strings.h>

static inline bool fstype_is(const char *type, const char *name, size_t length)
{
    return strlen(type) == length && !strncasecmp(type, name, length);
}

/* "ext4,xfs": these. "noext4,xfs": all but these. "ext4,noxfs": not xfs. The first name that fits decides,
 * and one with no fits as it is written too. Upper case is the same as lower case. */
static inline bool fstype_in_list(const char *type, const char *list)
{
    bool others = !strncmp(list, "no", 2);
    if (others)
        list += 2;
    for (;; list++) {
        size_t length = strcspn(list, ",");
        if (fstype_is(type, list, length))
            return !others;
        if (length >= 2 && !strncmp(list, "no", 2) && fstype_is(type, list + 2, length - 2))
            return false;
        list += length;
        if (!*list)
            return others;
    }
}
#endif
