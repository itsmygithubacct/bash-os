/* bashlink.c — POSIX link(1) as a bash builtin.
 *
 * Phase S of bash-os POSIX gap-fillers. Strict POSIX hardlink — no
 * GNU-style -f / -s / -v / -L flags. Just `link TARGET LINK_NAME`.
 *
 *   bashlink TARGET LINK_NAME
 *       link(2) syscall. Errors mirror GNU's `link:` prefix on
 *       stderr with strerror(errno) text.
 *
 * Symbolic link creation and unlink/rm operations live elsewhere
 * (bash builtin `ln` for symlinks, bash builtin `rm` / `unlink` for
 * deletion). bashlink is the POSIX `link` utility specifically —
 * it only does hardlink.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "bos-gnu-help.h"

int
link_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    int c;

    bos_getopt_init (&g, "link", "", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case BOS_OPT_HELP:
            bos_getopt_free (&g);
            if (!bos_gnu_help ("link")) builtin_usage ();
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION:
            bos_getopt_free (&g);
            puts ("link 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        default:
            bos_getopt_free (&g);
            return EXECUTION_FAILURE;
        }
    /* GNU link's operand diagnostics. */
    if (g.noperands != 2) {
        if (g.noperands == 0)
            builtin_error ("missing operand");
        else if (g.noperands == 1)
            builtin_error ("missing operand after %s", bos_q (g.operands[0]));
        else
            builtin_error ("extra operand %s", bos_q (g.operands[2]));
        bos_try_help ("link");
        bos_getopt_free (&g);
        return EXECUTION_FAILURE;
    }
    const char *target = g.operands[0], *linkname = g.operands[1];
    bos_getopt_free (&g);
    if (link (target, linkname) < 0) {
        int link_errno = errno;
        fprintf (stderr, "link: cannot create link %s to %s: %s\n",
                 bos_qaf (linkname), bos_qaf (target), strerror (link_errno));
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

char *link_doc[] = {
    "POSIX link — create a hard link.",
    "",
    "    bashlink TARGET LINK_NAME",
    "    bashlink --help | --version",
    "        Make LINK_NAME a hard link to TARGET. Both must reside",
    "        on the same filesystem; cannot link directories.",
    "",
    "Errors mirror GNU's diagnostic style. Returns 0 on success,",
    "non-zero on failure.",
    (char *)NULL
};

struct builtin bashlink_struct = {
    "bashlink",
    link_builtin,
    BUILTIN_ENABLED,
    link_doc,
    "bashlink TARGET LINK_NAME",
    0
};
