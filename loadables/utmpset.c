/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "bos-utmp.h"
#include "runit.h"

static _Noreturn void
account_error (const char *what, const char *file)
{
    fprintf (stderr, "utmpset: fatal: unable to %s %s: %s\n", what, file, svr_why (errno));
    _exit (111);
}

static void
utmpset_main (int argc, char **argv)
{
    struct ru_options o = {argv + 1, "utmpset [-w] line", "6ced914b40d54fdfee353c5b5fdaf297031295e9", 1};
    int history = 0;
    while (ru_next (&o, "w")) history = 1;
    const char *line = *o.args, *ut = "/var/run/utmp", *wt = "/var/log/wtmp";
    if (!line) ru_usage (o.usage, 1);
    int fd = open (ut, O_RDWR);
    if (fd < 0) account_error ("open", ut);
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    if (fcntl (fd, F_SETLKW, &lock)) account_error ("lock", ut);
    struct utmp r;
    off_t pos = 0;
    for (;;) {
        ssize_t n = pread (fd, &r, sizeof r, pos);
        if (n < 0) account_error ("read", ut);
        if (n != sizeof r) {
            fprintf (stderr, "utmpset: warning: unable to logout line %s in utmp: no such entry\n", line);
            _exit (111);
        }
        if (r.ut_user[0] && !strncmp (r.ut_line, line, sizeof r.ut_line)) break;
        pos += sizeof r;
    }
    memset (r.ut_user, 0, sizeof r.ut_user);
    memset (r.ut_host, 0, sizeof r.ut_host);
    r.ut_type = DEAD_PROCESS;
    r.ut_tv.tv_sec = time (NULL);
    if (pwrite (fd, &r, sizeof r, pos) != sizeof r) account_error ("write", ut);
    close (fd);
    if (history) {
        struct utmp end = { .ut_type = DEAD_PROCESS };
        memcpy (end.ut_line, r.ut_line, sizeof r.ut_line);
        end.ut_tv.tv_sec = r.ut_tv.tv_sec;
        fd = open (wt, O_WRONLY | O_APPEND);
        if (fd < 0) account_error ("open", wt);
        if (write (fd, &end, sizeof end) != sizeof end) account_error ("write", wt);
        close (fd);
    }
}
RU_COMMAND (utmpset, "[-w] LINE", "Mark LINE logged out in utmp. With -w also append a logout to wtmp.");
