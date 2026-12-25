/* SPDX-License-Identifier: MIT */
/* setcap: give files capabilities. Written for bash-os from the manual page
   and the observed behaviour of libcap 2.75. */
#include <config.h>
#include "loadables.h"
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "cap-text.h"

static int
sc_usage (int status)
{
    fputs ("usage: setcap [--license] [-f] [-h] [-n <rootid>] [-q] [-v] (-r|-|<caps>) <filename>"
           " [ ... (-r|-|<capsN>) <filenameN> ]\n\n"
           " <caps>       capabilities as cap_from_text(3) has them, such as cap_net_raw=ep\n"
           " -            read them from standard input, up to an empty line\n"
           " -r           take the capabilities of the file away\n"
           " -f           go on when they are not valid\n"
           " -n <rootid>  they hold where this user is root\n"
           " -q           say less\n"
           " -v           change nothing: see whether the file has just these\n"
           " -h           show this\n"
           " The files are regular files, not links to them.\n", stderr);
    return status;
}

/* Can this process give capabilities to files, once it asks for it? */
static int
sc_allowed (void)
{
    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2];
    uint32_t bit = 1u << (CAP_SETFCAP & 31);
    if (syscall (SYS_capget, &head, data) < 0) return 0;
    if (data[CAP_SETFCAP >> 5].effective & bit) return 1;
    errno = EPERM;
    return 0;
}

/* The lines of standard input up to an empty one. */
static char *
sc_input (int quiet)
{
    char *text = NULL, c;
    size_t n = 0, size = 0, start = 0;
    if (!quiet) {
        fputs ("Please enter caps for file [empty line to end]:\n", stderr);
        fflush (stderr);
    }
    for (;;) {
        ssize_t got = read (STDIN_FILENO, &c, 1);
        if (got < 0 && errno == EINTR) { QUIT; continue; }
        if (got <= 0 || (c == '\n' && n == start)) break;
        if (n + 2 > size) text = xrealloc (text, size = size ? 2 * size : 256);
        text[n++] = c;
        if (c == '\n') start = n;
    }
    if (!text) text = xmalloc (1);
    text[n] = 0;
    return text;
}

int
setcap_builtin (WORD_LIST *list)
{
    int quiet = 0, check = 0, force = 0, status = EXECUTION_SUCCESS;
    uint32_t owner = 0;
    if (!list) return sc_usage (EXECUTION_FAILURE);
    for (WORD_LIST *w = list; w; w = w->next) {
        const char *word = w->word->word;
        char *typed = NULL;
        cap_state want, have;
        int drop = 0;
        QUIT;
        if (!strcmp (word, "-q")) { quiet = 1; continue; }
        if (!strcmp (word, "-v")) { check = 1; continue; }
        if (!strcmp (word, "-f")) { force = 1; continue; }
        if (!strcmp (word, "-h")) return sc_usage (EXECUTION_SUCCESS);
        if (!strcmp (word, "--license")) {
            puts ("setcap: part of bash-os, MIT licence");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strcmp (word, "-n")) {
            char *end;
            if (!(w = w->next)) {
                fputs ("usage: .. -n <rootid> .. - rootid!=0 file caps\n", stderr);
                return EXECUTION_FAILURE;
            }
            errno = 0;
            unsigned long n = strtoul (w->word->word, &end, 10);
            if (errno || *end || !n || n >= UINT32_MAX || !isdigit ((unsigned char) *w->word->word)) {
                fprintf (stderr, "bad ns rootid: want positive integer, got \"%s\"\n", w->word->word);
                return EXECUTION_FAILURE;
            }
            owner = n;
            continue;
        }
        if (!strcmp (word, "-r")) {
            drop = 1;
            memset (&want, 0, sizeof want);
        } else {
            if (!strcmp (word, "-")) word = typed = sc_input (quiet);
            else if (!word[strspn (word, " \t\n")]) {
                fputs ("empty space is an invalid capability, did you mean -r?\n", stderr);
                return EXECUTION_FAILURE;
            }
            int good = *word && cap_from_words (word, &want);
            if (!good) {
                fputs ("fatal error: Invalid argument\n", stderr);
                sc_usage (0);
                printf ("argument: %s\n", word);
            }
            free (typed);
            if (!good) {
                sh_chkwrite (0);
                return EXECUTION_FAILURE;
            }
        }
        want.owner = owner;
        if (!(w = w->next)) return sc_usage (EXECUTION_FAILURE);
        const char *path = w->word->word;
        if (check) {
            cap_get_path (path, &have);         /* what cannot be read has none */
            int p = have.set[CAP_P] != want.set[CAP_P], i = have.set[CAP_I] != want.set[CAP_I],
                e = have.set[CAP_E] != want.set[CAP_E], o = have.owner != want.owner;
            if (p || i || e || o) {
                if (!quiet) {
                    if (o) printf ("nsowner[got=%u, want=%u],", have.owner, want.owner);
                    printf ("%s differs in [%s%s%s]\n", path, p ? "p" : "", i ? "i" : "", e ? "e" : "");
                }
                status = EXECUTION_FAILURE;
                break;
            }
            if (!quiet) printf ("%s: OK\n", path);
            continue;
        }
        if (!sc_allowed ()) {
            fprintf (stderr, "unable to set CAP_SETFCAP effective capability: %s\n", strerror (errno));
            return EXECUTION_FAILURE;
        }
        /* A file has one mark for all its effective capabilities. */
        if (want.set[CAP_E] && want.set[CAP_E] != (want.set[CAP_P] | want.set[CAP_I])) {
            fputs ("Error: under Linux, effective file capabilities must either be empty, or\n"
                   "       exactly match the union of selected permitted and inheritable bits.\n", stderr);
            if (!force) return EXECUTION_FAILURE;
        }
        struct stat st;
        if (lstat (path, &st) < 0) {
            fprintf (stderr, "Failed to set capabilities on file '%s': %s\n", path, strerror (errno));
            return EXECUTION_FAILURE;
        }
        if (!S_ISREG (st.st_mode)) {
            fprintf (stderr, "Invalid file '%s' for capability operation\n", path);
            return EXECUTION_FAILURE;
        }
        if ((drop ? removexattr (path, "security.capability") : cap_set_path (path, &want)) < 0) {
            if (drop && errno == ENODATA) fprintf (stderr, "File '%s' has no capability to remove\n", path);
            else fprintf (stderr, "Failed to set capabilities on file '%s': %s\n", path, strerror (errno));
            return EXECUTION_FAILURE;
        }
    }
    return sh_chkwrite (status);
}

char *setcap_doc[] = {
    "Give files capabilities, or take them away.",
    "",
    "CAPS is as cap_from_text(3) has it: names with commas between them, then",
    "= + or - and letters of the sets: e, i and p. For CAPS, -r takes all away",
    "and - reads them from standard input, up to an empty line.",
    "",
    "  -f     go on when CAPS is not valid for files",
    "  -n ID  they hold where this user is root",
    "  -q     say less",
    "  -v     change nothing: see whether FILE has just these",
    "",
    "Exit status: 0; 1 for an error, or with -v when the file has others.",
    (char *) NULL
};

struct builtin setcap_struct = {
    "setcap", setcap_builtin, BUILTIN_ENABLED, setcap_doc, "setcap [-fqv] [-n ID] CAPS FILE [CAPS FILE]...", 0
};
