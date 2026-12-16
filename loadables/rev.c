/* bashrev.c — POSIX rev(1).
 *
 *   bashrev [OPTION] [FILE...]
 *
 * Reverse the characters within each line (multibyte characters stay whole
 * in a UTF-8 locale). As util-linux rev, stop at a byte that is not part of
 * a character. Reads stdin if no FILE.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <wchar.h>
#include <sys/stat.h>

#include "loadables.h"
#include "shim-prog-name.h"
#include "closed-stdout.h"
#include "mb-valid.h"

static int br_sep = '\n';
static int br_closed;          /* stdout is not open */
/* Output that does not go to a terminal is held back, across the operands,
   so messages about files come before it, as with rev's own buffer: 4 KiB
   when there are more files, else more at once. */
static unsigned char output[65536];
static size_t used, held;

/* Send what is held back. Returns the status. */
static int
br_finish (void)
{
    int failed = used && fwrite (output, 1, used, stdout) != used;
    used = 0;
    if (failed || ferror (stdout) || fflush (stdout) == EOF) {
        if (!br_closed) {
            builtin_error ("write error: %s", strerror (errno ? errno : EIO));
            return EXECUTION_FAILURE;
        }
        __fpurge (stdout);
        clearerr (stdout);
    }
    return EXECUTION_SUCCESS;
}

static int
br_process (FILE *f)
{
    char *line = NULL, *rev = NULL;
    size_t cap = 0, rev_cap = 0;
    int multibyte = MB_CUR_MAX > 1;
    ssize_t n;
    int out_failed = 0, invalid = 0;
    struct stat st;
    int batch = !isatty (fileno (stdout)) &&
                fstat (fileno (f), &st) == 0 && S_ISREG (st.st_mode);
    /* An input that may wait must not hold back what is done. */
    if (!batch && used && br_finish () != EXECUTION_SUCCESS)
        return EXECUTION_FAILURE;
    clearerr (f);
    while ((n = getdelim (&line, &cap, br_sep, f)) != -1) {
        size_t l = (size_t) n;
        int trail_nl = (l > 0 && line[l - 1] == br_sep);
        if (trail_nl) l--;
        int partial;
        size_t valid = bos_mb_valid (line, l, &partial);
        if (valid < l) {
            if (!partial || trail_nl) {
                invalid = 1;
                break;
            }
            /* The end of the input cut this character off. */
            l = valid;
            n = (ssize_t) l;
        }
        /* Reverse the existing line storage, then emit all of its bytes in
           one call. The newline and embedded NUL bytes retain their places
           in the record format without per-byte stdio locking. */
        int ascii = 1;
        if (multibyte)
            for (size_t i = 0; i < l; i++)
                if ((unsigned char) line[i] >= 0x80) { ascii = 0; break; }
        if (ascii) {
            for (size_t i = 0; i < l / 2; i++) {
                char c = line[i];
                line[i] = line[l - i - 1];
                line[l - i - 1] = c;
            }
        } else {
            /* Copy each character, whole, to its mirrored place. */
            if (l > rev_cap) {
                char *nr = realloc (rev, l);
                if (!nr) { out_failed = 1; errno = ENOMEM; break; }
                rev = nr;
                rev_cap = l;
            }
            mbstate_t st;
            memset (&st, 0, sizeof st);
            for (size_t i = 0; i < l; ) {
                size_t k = mbrlen (line + i, l - i, &st);
                if (k == 0 || k == (size_t) -1 || k == (size_t) -2) {
                    k = 1;
                    memset (&st, 0, sizeof st);
                }
                memcpy (rev + (l - i - k), line + i, k);
                i += k;
            }
            memcpy (line, rev, l);
        }
        /* Bash keeps stdout line buffered. Coalesce regular-file records
           without changing that persistent setting; live inputs keep their
           original per-line delivery and output-failure detection. */
        size_t len = (size_t) n;
        if (batch && len <= held) {
            if (len > held - used) {
                if (fwrite (output, 1, used, stdout) != used) {
                    out_failed = 1;
                    break;
                }
                used = 0;
            }
            memcpy (output + used, line, len);
            used += len;
        } else {
            if (used && fwrite (output, 1, used, stdout) != used) {
                out_failed = 1;
                break;
            }
            used = 0;
            if (fwrite (line, 1, len, stdout) != len) out_failed = 1;
        }
        if (out_failed || ferror (stdout)) {
            out_failed = 1;
            break;
        }
    }
    int read_errno = out_failed ? 0 : invalid ? EILSEQ
                     : ferror (f) ? (errno ? errno : EIO) : 0;
    free (line);
    free (rev);
    if (out_failed || ferror (stdout) || (!used && fflush (stdout) == EOF)) {
        used = 0;
        return br_finish ();
    }
    /* A read error (a directory operand gives EISDIR) is fatal, in
       util-linux rev's words; later operands are not read (round 79,
       a3-003). */
    if (read_errno) {
        builtin_error ("fgetwc() failed: %s", strerror (read_errno));
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

static void
br_help (void)
{
    puts ("Usage: rev [OPTION] [FILE...]");
    puts ("Reverse the characters within each line (whole multibyte characters in");
    puts ("a UTF-8 locale). Reads stdin if no FILE.");
    puts ("");
    puts ("  -h, --help     show this help");
    puts ("  -0, --zero     records end with NUL, not newline");
    puts ("  -V, --version  show version");
}

static int
br_main (WORD_LIST *list)
{
    br_sep = '\n';
    if (!list) return br_process (stdin);
    int options_done = 0, operands = 0;
    for (WORD_LIST *p = list; p; p = p->next) {
        const char *w = p->word->word;
        if (!options_done && !strcmp (w, "--")) {
            options_done = 1;
            continue;
        }
        if (options_done) {
            operands++;
            continue;
        }
        if (!strcmp (w, "-h") || !strcmp (w, "--help")) {
            br_help ();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "-V") || !strcmp (w, "--version")) {
            puts ("rev 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "-0") || !strcmp (w, "--zero")) {
            br_sep = '\0';
            continue;
        }
        if (w[0] == '-' && w[1] != '\0' && strcmp (w, "-")) {
            bos_shim_bad_option (w, w[1], "rev");
            return EXECUTION_FAILURE;
        }
        operands++;
    }
    if (!operands) return br_process (stdin);
    int rc = EXECUTION_SUCCESS;
    options_done = 0;
    for (WORD_LIST *p = list; p; p = p->next) {
        if (!options_done && !strcmp (p->word->word, "--")) {
            options_done = 1;
            continue;
        }
        if (!options_done && (!strcmp (p->word->word, "-0")
                              || !strcmp (p->word->word, "--zero")))
            continue;
        FILE *f = fopen (p->word->word, "r");
        if (!f) {
            builtin_error ("cannot open %s: %s", p->word->word, strerror (errno));
            rc = EXECUTION_FAILURE;
            continue;
        }
        int prc = br_process (f);
        fclose (f);
        if (prc != EXECUTION_SUCCESS) {
            rc = prc;
            break;
        }
    }
    return rc;
}

int
rev_builtin (WORD_LIST *list)
{
    br_closed = bos_hold_stdout ();
    size_t words = 0;
    for (WORD_LIST *p = list; p; p = p->next) words++;
    held = words > 1 ? 4096 : sizeof output;
    used = 0;
    int rc = br_main (list);
    if (br_finish () != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
    bos_release_stdout (br_closed);
    return rc;
}

char *rev_doc[] = {
    "Reverse the characters within each line (util-linux rev; multibyte-aware).",
    "",
    "    rev [OPTION] [FILE...]",
    "",
    "Reads stdin when no FILE is given; `-` is a file name. A byte that is not",
    "part of a character is an error and ends the output.",
    "",
    "Options:",
    "    -h, --help     show this help",
    "    -0, --zero     records end with NUL, not newline",
    "    -V, --version  show version",
    (char *)NULL
};

struct builtin bashrev_struct = {
    "bashrev",
    rev_builtin,
    BUILTIN_ENABLED,
    rev_doc,
    "rev [OPTION] [FILE...]",
    0
};
