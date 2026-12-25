/* SPDX-License-Identifier: MIT */
/* getpcaps: show the capabilities of processes. Written for bash-os from the
   manual page and the observed behaviour of libcap 2.75. */
#include <config.h>
#include "loadables.h"
#include <sys/syscall.h>
#include <unistd.h>
#include "cap-text.h"

static void
gp_usage (void)
{
    fputs ("usage: getpcaps [opts] <pid> [<pid> ...]\n\n"
           "  Shows the capabilities of processes, as cap_from_text(3) has them.\n\n"
           "     --help, -h or --usage  show this\n"
           "     --verbose              Capabilities for 'PID': CAPS\n"
           "     --ugly or --legacy     the same on standard error, as older versions wrote it\n"
           "     --iab                  also the inheritable, ambient and bounding sets\n"
           "     --license              tell the licence\n", stderr);
}

static uint64_t
gp_status (long pid, const char *key)
{
    char path[64], line[256];
    uint64_t value = 0;
    snprintf (path, sizeof path, pid ? "/proc/%ld/status" : "/proc/self/status", pid);
    FILE *in = fopen (path, "r");
    while (in && fgets (line, sizeof line, in))
        if (!strncmp (line, key, strlen (key))) value = strtoull (line + strlen (key), NULL, 16);
    if (in) fclose (in);
    return value;
}

int
getpcaps_builtin (WORD_LIST *list)
{
    int verbose = 0, legacy = 0, iab = 0, status = EXECUTION_SUCCESS;
    if (!list) {
        gp_usage ();
        return EXECUTION_FAILURE;
    }
    for (WORD_LIST *w = list; w; w = w->next) {
        const char *word = w->word->word;
        QUIT;
        if (!strcmp (word, "--help") || !strcmp (word, "--usage") || !strcmp (word, "-h")) {
            gp_usage ();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (word, "--license")) {
            puts ("getpcaps: part of bash-os, MIT licence");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strcmp (word, "--verbose")) { verbose = 1; continue; }
        if (!strcmp (word, "--ugly") || !strcmp (word, "--legacy")) { legacy = 1; continue; }
        if (!strcmp (word, "--iab")) { iab = 1; continue; }
        char *end;
        errno = 0;
        long pid = strtol (word, &end, 10);
        if (errno || end == word || *end || pid < 0 || pid > INT32_MAX) {
            fflush (stdout);
            fprintf (stderr, "Cannot parse pid %s: (%s)\n", word, strerror (errno ? errno : *end || end == word ? EINVAL : EOVERFLOW));
            return EXECUTION_FAILURE;
        }
        struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, (int) pid };
        struct __user_cap_data_struct data[2];
        if (syscall (SYS_capget, &head, data) < 0) {
            int why = errno;
            fflush (stdout);
            fprintf (stderr, "Failed to get cap's for process %ld: (%s)\n", pid, strerror (why));
            status = EXECUTION_FAILURE;
            continue;
        }
        cap_state c = { { 0 }, 0 };
        for (int i = 0; i < 2; i++) {
            c.set[CAP_E] |= (uint64_t) data[i].effective << 32 * i;
            c.set[CAP_I] |= (uint64_t) data[i].inheritable << 32 * i;
            c.set[CAP_P] |= (uint64_t) data[i].permitted << 32 * i;
        }
        char *text = cap_to_words (&c);
        if (iab) {
            uint64_t inh = gp_status (pid, "CapInh:"), amb = gp_status (pid, "CapAmb:"), bound = gp_status (pid, "CapBnd:");
            int some = 0;
            printf ("%ld: ", pid);
            if (strcmp (text, "=")) printf ("\"%s\" ", text);
            putchar ('[');
            for (int cap = 0; cap < cap_count (); cap++) {
                int i = inh >> cap & 1, a = amb >> cap & 1, no = !(bound >> cap & 1);
                if (i || a || no)
                    printf ("%s%s%s%s", some++ ? "," : "", no ? "!" : "", a ? "^" : i && no ? "%" : "", cap_name (cap));
            }
            puts ("]");
        } else if (legacy) {
            fflush (stdout);
            fprintf (stderr, "Capabilities for `%ld': %s\n", pid, text);
        } else printf (verbose ? "Capabilities for '%ld': %s\n" : "%ld: %s\n", pid, text);
        free (text);
    }
    return sh_chkwrite (status);
}

char *getpcaps_doc[] = {
    "Show the capabilities of processes.",
    "",
    "  --verbose          Capabilities for 'PID': CAPS",
    "  --legacy, --ugly   the same on standard error, as older versions wrote it",
    "  --iab              also the inheritable (%), ambient (^) and forbidden (!) ones",
    "",
    "An option holds for the PIDs after it.",
    "",
    "Exit status: 0, or 1 for a process that is not there or wrong use.",
    (char *) NULL
};

struct builtin getpcaps_struct = {
    "getpcaps", getpcaps_builtin, BUILTIN_ENABLED, getpcaps_doc, "getpcaps [--verbose|--legacy|--iab] PID...", 0
};
