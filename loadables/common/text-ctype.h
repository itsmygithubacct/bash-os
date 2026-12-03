/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_TEXT_CTYPE_H
#define BASHOS_TEXT_CTYPE_H

#include <locale.h>

static inline void
bos_restore_text_ctype (void *previous)
{
    locale_t temporary = uselocale ((locale_t) previous);
    freelocale (temporary);
}

/* musl selects UTF-8 for an empty environment. The text utilities use
   POSIX byte semantics there. mawk also uses bytes in explicit locales.
   Register restoration before running code that may unwind on SIGINT. */
static inline int
bos_run_text_command (int (*run) (WORD_LIST *), WORD_LIST *list, int bytes)
{
#ifndef __GLIBC__
    bytes |= !*get_locale_var ("LC_CTYPE");
#endif
    if (!bytes || MB_CUR_MAX == 1) return run (list);
    locale_t copy = duplocale (uselocale ((locale_t) 0));
    locale_t loc = copy ? newlocale (LC_CTYPE_MASK, "C", copy) : (locale_t) 0;
    if (!loc) {
        if (copy) freelocale (copy);
        builtin_error ("cannot select byte-oriented locale");
        return 1;
    }
    begin_unwind_frame ("text-command-ctype");
    add_unwind_protect (bos_restore_text_ctype, uselocale (loc));
    int rc = run (list);
    run_unwind_frame ("text-command-ctype");
    return rc;
}
#endif
