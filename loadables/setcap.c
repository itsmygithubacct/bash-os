/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* setcap: verification, input limit, file checks and help adapted from libcap 2.75
   progs/setcap.c, libcap/cap_file.c.

Copyright (c) 1997,2007-8,2020,21 Andrew G. Morgan <morgan@kernel.org>
Copyright (c) 1997,2007,2016 Andrew G Morgan <morgan@kernel.org>

Redistribution and use in source and binary forms of libcap, with
or without modification, are permitted provided that the following
conditions are met:

1. Redistributions of source code must retain any existing copyright
   notice, and this entire permission notice in its entirety,
   including the disclaimer of warranties.

2. Redistributions in binary form must reproduce all prior and current
   copyright notices, this list of conditions, and the following
   disclaimer in the documentation and/or other materials provided
   with the distribution.

3. The name of any author may not be used to endorse or promote
   products derived from this software without their specific prior
   written permission.

THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
*/
#include <config.h>
#include "loadables.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "cap-text.h"
#include "run-apart.h"

static int
sc_usage (int status)
{
    fputs ("usage: setcap [--license] [-f] [-h] [-n <rootid>] [-q] [-v]"
           " (-r|-|<caps>) <filename> [ ... (-r|-|<capsN>) <filenameN> ]\n"
           "\n"
           " Note <filename> must be a regular (non-symlink) file.\n"
           " -r          remove capability from file\n"
           " -           read capability text from stdin\n"
           " <capsN>     cap_from_text(3) formatted file capability\n"
           " [ Note: capsh --suggest=\"something...\" might help you pick. ]"
           "\n"
           " --license   display the license info\n"
           " -f          force setting even when the capability is invalid\n"
           " -h          this message and exit status 0\n"
           " -n <rootid> write a user namespace (!= 0) limited capability\n"
           " -q          quietly\n"
           " -v          validate supplied capability matches file\n", stderr);
    return status;
}

/* Stop at the blank line without reading the next command's input.
   Never apply a partial capability list. */
enum { SC_LIMIT = 2048 };

static int
sc_input (int quiet, char *text)
{
    size_t n = 0, start = 0;
    if (!quiet) {
        fputs ("Please enter caps for file [empty line to end]:\n", stderr);
        fflush (stderr);
    }
    for (;;) {
        char c;
        ssize_t got = bos_read (STDIN_FILENO, &c, 1);
        if (got < 0 && errno == EINTR && !bos_stopped ()) continue;
        QUIT;
        if (got < 0 || bos_stopped ()) {
            fputs ("\n[Error - aborting]\n", stderr);
            return -1;
        }
        if (!got || (c == '\n' && n == start)) break;
        if (n == SC_LIMIT || !c) {
            fputs ("Invalid or overlong capability input\n", stderr);
            return -1;
        }
        text[n++] = c;
        if (c == '\n') start = n;
    }
    text[n] = 0;
    return n;
}

/* Reject special files before opening. Recheck the open file so that
   a replacement between lstat and open cannot redirect the operation.
   A file that may not be read can still be given capabilities: it is then
   held without access and named through /proc. */
static int
sc_write (const char *path, const cap_state *want)
{
    struct stat before, after;
    if (lstat (path, &before) < 0) return -1;
    if (!S_ISREG (before.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    char held[48] = "";
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    if (fd < 0 && errno == EACCES && (fd = open (path, O_PATH | O_CLOEXEC | O_NOFOLLOW)) >= 0)
        snprintf (held, sizeof held, "/proc/self/fd/%d", fd);
    if (fd < 0) return -1;
    int result = fstat (fd, &after);
    if (!result) {
        if (!S_ISREG (after.st_mode) || before.st_dev != after.st_dev || before.st_ino != after.st_ino) {
            errno = EINVAL;
            result = -1;
        } else if (want) result = cap_set (fd, held, want);
        else result = *held ? removexattr (held, "security.capability") : fremovexattr (fd, "security.capability");
    }
    int error = errno;
    close (fd);
    errno = error;
    return result;
}

static int
sc_run (WORD_LIST *list, int denied)
{
    int quiet = 0, check = 0, force = 0, status = EXECUTION_SUCCESS;
    uint32_t owner = 0;
    int count = cap_count ();
    if (!list) return sc_usage (EXECUTION_FAILURE);
    for (WORD_LIST *w = list; w; w = w->next) {
        const char *word = w->word->word;
        char typed[SC_LIMIT + 1];
        cap_state want, have;
        int drop = 0;
        QUIT;
        if (!strcmp (word, "-q")) { quiet = 1; continue; }
        if (!strcmp (word, "-v")) { check = 1; continue; }
        if (!strcmp (word, "-f")) { force = 1; continue; }
        if (!strcmp (word, "-h")) return sc_usage (EXECUTION_SUCCESS);
        if (!strcmp (word, "--license")) {
            puts ("setcap: part of bash-os, MIT licence, with parts from libcap under BSD-3-Clause");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strcmp (word, "-n")) {
            char *end;
            if (!(w = w->next)) {
                fputs ("usage: .. -n <rootid> .. - rootid!=0 file caps\n", stderr);
                return EXECUTION_FAILURE;
            }
            errno = 0;
            const char *id = w->word->word;
            id += strspn (id, " \t\n\r\f\v");
            if (*id == '+') id++;
            unsigned long n = strtoul (w->word->word, &end, 0);
            if (errno || *end || !n || n >= UINT32_MAX || !isdigit ((unsigned char) *id) || !strncasecmp (id, "0b", 2)) {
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
            if (!strcmp (word, "-")) {
                int n = sc_input (quiet, typed);
                if (n < 0) return EXECUTION_FAILURE;
                if (!n) return sc_usage (EXECUTION_FAILURE);
                word = typed;
            }
            if (!word[strspn (word, " \t\n\r\f\v")]) {
                fputs ("empty space is an invalid capability, did you mean -r?\n", stderr);
                return EXECUTION_FAILURE;
            }
            if (!cap_from_words (word, &want, count)) {
                printf ("argument: %s\n", word);
                fputs ("fatal error: Invalid argument\n", stderr);
                return sc_usage (EXECUTION_FAILURE);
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
        if (denied) {
            fprintf (stderr, "unable to set CAP_SETFCAP effective capability: %s\n", strerror (denied));
            return EXECUTION_FAILURE;
        }
        /* A file has one mark for all its effective capabilities. */
        uint64_t combined = want.set[CAP_P] | want.set[CAP_I];
        if (want.set[CAP_E] && want.set[CAP_E] != combined) {
            fputs ("Error: under Linux, effective file capabilities must either be empty, or\n"
                   "       exactly match the union of selected permitted and inheritable bits.\n", stderr);
            if (!force) return EXECUTION_FAILURE;
        }
        if (want.set[CAP_E] && (combined & ~want.set[CAP_E])) {
            fprintf (stderr, "Invalid file '%s' for capability operation\n", path);
            return EXECUTION_FAILURE;
        }
        if (sc_write (path, drop ? NULL : &want) < 0) {
            if (errno == EINVAL) fprintf (stderr, "Invalid file '%s' for capability operation\n", path);
            else if (drop && errno == ENODATA) {
                fprintf (stderr, "File '%s' has no capability to remove\n", path);
                if (force) continue;
            } else fprintf (stderr, "Failed to set capabilities on file '%s': %s\n", path, strerror (errno));
            return EXECUTION_FAILURE;
        }
    }
    return status;
}

/* Raise a permitted but ineffective CAP_SETFCAP only in a disposable child. */
static void
sc_child (int argc, char **argv)
{
    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2];
    (void) argc;
    bos_pipe_as_given ();
    int denied = 0;
    if (syscall (SYS_capget, &head, data) < 0) denied = errno;
    else {
        data[CAP_SETFCAP >> 5].effective |= 1u << (CAP_SETFCAP & 31);
        if (syscall (SYS_capset, &head, data) < 0) denied = errno;
    }
    WORD_LIST *words = strvec_to_word_list (argv + 1, 1, 0);
    int result = sc_run (words, denied);
    dispose_words (words);
    if (fflush (stdout) || ferror (stdout)) result = EXECUTION_FAILURE;
    _exit (result);
}

int
setcap_builtin (WORD_LIST *list)
{
    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2];
    uint32_t bit = 1u << (CAP_SETFCAP & 31);
    int status;
    if (syscall (SYS_capget, &head, data) < 0) status = sc_run (list, errno);
    else if (data[CAP_SETFCAP >> 5].effective & bit) status = sc_run (list, 0);
    else if (data[CAP_SETFCAP >> 5].permitted & bit) status = bos_run_apart (list, sc_child);
    else status = sc_run (list, EPERM);
    QUIT;
    return sh_chkwrite (status);
}

char *setcap_doc[] = {
    "Give files capabilities, or take them away.",
    "",
    "CAPS is as cap_from_text(3) has it: names with commas between them, then",
    "= + or - and letters of the sets: e, i and p. For CAPS, -r takes all away",
    "and - reads up to 2048 bytes from standard input, ending at a blank line.",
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
