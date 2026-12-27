/* SPDX-License-Identifier: MIT */
#ifndef BOS_CRON_ACCESS_H
#define BOS_CRON_ACCESS_H
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* allow takes precedence over deny. A missing pair has different defaults
   for Debian cron (open) and at (root only). */
static int
cron_access (const char *tool, const char *user, int missing_ok)
{
    if (!user || !*user) return 0;
    if (getuid () == 0) return 1;
    const char *dir = getuid () == geteuid () && getgid () == getegid ()
                      ? getenv ("BASHCRON_ETC_DIR") : NULL;
    if (!dir || !*dir) dir = "/etc";
    for (int allow = 1; allow >= 0; allow--) {
        char path[PATH_MAX];
        if (snprintf (path, sizeof path, "%s/%s.%s", dir, tool,
                      allow ? "allow" : "deny") >= (int) sizeof path) return 0;
        FILE *fp = fopen (path, "r");
        if (!fp) {
            if (errno == ENOENT) continue;
            return 0;
        }
        char *line = NULL;
        size_t cap = 0;
        int match = 0;
        while (getline (&line, &cap, fp) >= 0) {
            char *start = line, *end = line + strlen (line);
            while (start < end && isspace ((unsigned char) *start)) start++;
            while (end > start && isspace ((unsigned char) end[-1])) end--;
            *end = '\0';
            if (!strcmp (start, user)) { match = 1; break; }
        }
        int ok = !ferror (fp) && (allow ? match : !match);
        free (line);
        fclose (fp);
        return ok;
    }
    return missing_ok;
}

/* The caller's account, or NULL after the message of at and its other names. */
static __attribute__ ((unused)) struct passwd *
cron_at_caller (const char *me)
{
    errno = 0;
    struct passwd *caller = getpwuid (getuid ());
    if (!caller)
        fprintf (stderr, "Cannot access user database: %s\n", errno && errno != ENOENT ? strerror (errno) : "Success");
    else if (!cron_access ("at", caller->pw_name, 0)) {
        fprintf (stderr, "You do not have permission to use %s.\n", me);
        caller = NULL;
    }
    return caller;
}
#endif
