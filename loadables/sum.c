/* SPDX-License-Identifier: MIT */
/* sum.c — GNU sum(1). BSD checksum and 1K blocks by default; -s / --sysv
 * is the System V checksum and 512-byte blocks. The arithmetic and the
 * line layout are cksum's bsd and sysv modes.
 *
 *   sum [-rs] [--sysv] [FILE...]
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "loadables.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "argv-permute.h"

int bck_sum_compute (int fd, int sysv, uint32_t *value, uint64_t *bytes);
void bck_sum_print (int sysv, uint32_t value, uint64_t bytes, const char *name);

/* Move options ahead of operands without splitting a short cluster, so
 * "-s-" stays one word and is reported as an invalid '-'. A lone "-" is
 * an operand (standard input). POSIXLY_CORRECT stops at the first operand. */
static WORD_LIST *
sum_permute (WORD_LIST *list)
{
    SHELL_VAR *pc = find_variable ("POSIXLY_CORRECT");
    int moving = !(pc && exported_p (pc));
    int ended = 0;
    WORD_LIST *opt_head = NULL, **opt_tail = &opt_head;
    WORD_LIST *arg_head = NULL, **arg_tail = &arg_head;

    for (; list; list = list->next) {
        const char *w = list->word->word;
        int option = !ended && w[0] == '-' && w[1] != '\0';
        if (!option && !ended && !moving)
            ended = 1;
        if (option && !ended) {
            bos_permute_add (&opt_tail, w);
            if (w[1] == '-' && w[2] == '\0')
                ended = 1;
        } else
            bos_permute_add (&arg_tail, w);
    }
    *opt_tail = arg_head;
    return opt_head ? opt_head : arg_head;
}

static int
sum_no_arg (const char *word)
{
    const char *eq = strchr (word, '=');
    builtin_error ("option '%.*s' doesn't allow an argument",
                   eq ? (int) (eq - word) : (int) strlen (word), word);
    bos_shim_try_help ("sum");
    return EXECUTION_FAILURE;
}

static int
sum_file (int sysv, const char *path)
{
    int stdin_operand = strcmp (path, "-") == 0;
    int fd = stdin_operand ? STDIN_FILENO : open (path, O_RDONLY);
    if (fd < 0) {
        builtin_error ("%s: %s", path, strerror (errno));
        return -1;
    }
    if (!stdin_operand) {
        struct stat st;
        if (fstat (fd, &st) == 0 && S_ISDIR (st.st_mode)) {
            builtin_error ("%s: %s", path, strerror (EISDIR));
            close (fd);
            return -1;
        }
    }
    uint32_t value;
    uint64_t bytes;
    if (bck_sum_compute (fd, sysv, &value, &bytes) < 0) {
        builtin_error ("%s: %s", path, strerror (errno));
        if (!stdin_operand)
            close (fd);
        return -1;
    }
    if (!stdin_operand)
        close (fd);
    bck_sum_print (sysv, value, bytes, path);
    return 0;
}

static int
sum_main (WORD_LIST *list)
{
    int sysv = 0;

    if (list && list->word && strcmp (list->word->word, "--help") == 0
        && bos_gnu_help ("sum"))
        return EXECUTION_SUCCESS;
    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) {
            list = list->next;
            break;
        }
        if (!strcmp (w, "--help")) {
            if (bos_gnu_help ("sum"))
                return EXECUTION_SUCCESS;
            builtin_usage ();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--version")) {
            puts ("sum 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--sysv")) {
            sysv = 1;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--", 2)) {
            if (!strncmp (w, "--sysv=", 7) || !strncmp (w, "--help=", 7)
                || !strncmp (w, "--version=", 10))
                return sum_no_arg (w);
            bos_shim_bad_option (w, 0, "sum");
            return EXECUTION_FAILURE;
        }
        for (const char *c = w + 1; *c; c++) {
            if (*c == 'r')
                sysv = 0;
            else if (*c == 's')
                sysv = 1;
            else {
                bos_shim_bad_option (w, (unsigned char) *c, "sum");
                return EXECUTION_FAILURE;
            }
        }
        list = list->next;
    }
    if (!list) {
        uint32_t value;
        uint64_t bytes;
        if (bck_sum_compute (STDIN_FILENO, sysv, &value, &bytes) < 0) {
            builtin_error ("%s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        bck_sum_print (sysv, value, bytes, NULL);
        return EXECUTION_SUCCESS;
    }
    int rc = EXECUTION_SUCCESS;
    for (; list; list = list->next)
        if (sum_file (sysv, list->word->word) < 0)
            rc = EXECUTION_FAILURE;
    return rc;
}

int
sum_builtin (WORD_LIST *list)
{
    WORD_LIST *args = sum_permute (list);
    int rc = sum_main (args);
    dispose_words (args);
    if (fflush (stdout) != 0 || ferror (stdout)) {
        builtin_error ("write error");
        clearerr (stdout);
        rc = EXECUTION_FAILURE;
    }
    return rc;
}

char *sum_doc[] = {
    "BSD checksum and block count, or System V with -s, as GNU sum.",
    "",
    "    sum [-rs] [--sysv] [FILE...]",
    "    With no FILE, or when FILE is -, read standard input.",
    "    -r           BSD sum, 1K blocks (the default)",
    "    -s, --sysv   System V sum, 512-byte blocks",
    "    The last of -r and -s wins. Each FILE is named on its line;",
    "    standard input with no FILE omits the name.",
    (char *) NULL
};

struct builtin sum_struct = {
    "sum",
    sum_builtin,
    BUILTIN_ENABLED,
    sum_doc,
    "sum [-rs] [--sysv] [FILE...]",
    0
};
