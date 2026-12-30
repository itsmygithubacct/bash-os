/* SPDX-License-Identifier: MIT */
/* label-parts.h: change parts of an SELinux label, for chcon and runcon. */
#ifndef BASHOS_LABEL_PARTS_H
#define BASHOS_LABEL_PARTS_H

#include <stdlib.h>
#include <string.h>

/* user, role, type and range; NULL stays as it is. */
struct bos_label_parts { const char *part[4]; };

/* A label is user:role:type or user:role:type:range, and the range may have
   colons itself. Returns LABEL with the parts of P, to be freed, or NULL. An
   empty range behind the type counts as a range if EMPTY_RANGE. */
static inline char *
bos_label_change (const char *label, const struct bos_label_parts *p, int empty_range)
{
    const char *field[4];
    size_t len[4], total = 0;
    int n = 3;
    for (int i = 0; i < 4; i++) {
        size_t k = i == 3 ? strlen (label) : strcspn (label, ":");
        int colon = label[k] == ':';
        field[i] = label; len[i] = k;
        label += k + (size_t) colon;
        if (i == 2 && colon && (*label || empty_range)) n = 4;
        if (p->part[i]) { field[i] = p->part[i]; len[i] = strlen (field[i]); if (i == 3) n = 4; }
    }
    for (int i = 0; i < n; i++) total += len[i] + 1;
    char *out = malloc (total), *to = out;
    for (int i = 0; out && i < n; i++) {
        memcpy (to, field[i], len[i]);
        to += len[i];
        *to++ = i + 1 < n ? ':' : '\0';
    }
    return out;
}
#endif
