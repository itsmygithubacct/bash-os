/* SPDX-License-Identifier: MIT */
/* lastb.c: failed logins, from the utmp(5) records in /var/log/btmp, as a bash
 * builtin. Debian 13 has no lastb; the layout is that of its last. Written for
 * bash-os from last(1) and utmp(5).
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include "loadables.h"
#include "bos-gnu-help.h"
#include "login-list.h"

int
lastb_builtin (WORD_LIST *list)
{
    const char *path = NULL, *file;
    struct ll l;
    bos_getopt g;
    int rc;

    if (!ll_options (&l, &g, "lastb", list, &path, &rc)) {
        file = path ? path : "/var/log/btmp";
        l.name = path ? path : "btmp";
        int fd = open (file, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
        if (fd < 0)
            builtin_error ("cannot open %s: %s", file, strerror (errno));
        else {
            ll_begin (&l);
            if (ll_records (&l, fd, 1) < 0)
                builtin_error ("%s: %s", file, strerror (errno));
            else {
                ll_finish (&l);
                rc = EXECUTION_SUCCESS;
            }
            close (fd);
        }
    }
    bos_getopt_free (&g);
    QUIT;
    return sh_chkwrite (rc);
}

char *lastb_doc[] = {
    "Show failed logins, the newest first.",
    "",
    "With USER or TTY only their entries. Each has the user name that was given,",
    "the terminal or service, the host and the time.",
    "",
    "Options:",
    "  -n, --limit N, -N        no more than N entries",
    "  -s, --since TIME         from TIME on",
    "  -t, --until TIME         until TIME",
    "  -p, --present TIME       at TIME",
    "  -a, --hostlast           the host at the end of the line",
    "  -R, --nohostname         without the host",
    "  -R cannot be combined with -a, -d or -i. Use only one of -d and -i.",
    "  -w, --fullnames          do not cut off users and hosts",
    "  -d, --dns                names instead of addresses",
    "  -i, --ip                 addresses instead of names",
    "  -F, --fulltimes          whole dates and times",
    "      --time-format FORMAT notime, short, full or iso",
    "  -j, --json               write JSON",
    "  -f, --file FILE          read FILE instead of /var/log/btmp",
    "      --help               show this help",
    "      --version            show the version",
    "",
    "TIME is as for last.",
    (char *) NULL
};

struct builtin lastb_struct = {
    "lastb",
    lastb_builtin,
    BUILTIN_ENABLED,
    lastb_doc,
    "lastb [OPTION]... [USER|TTY]...",
    0
};
