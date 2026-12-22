/* SPDX-License-Identifier: MIT */
/* zstdgrep searches zstd files with grep. Its rules, from the behaviour of
   Debian's zstdgrep: options end at the pattern or after -e PATTERN, and
   any status of grep but 0 makes the result 1. */
#include <config.h>
#include "loadables.h"
#include "unpack-run.h"

int
zstdgrep_builtin (WORD_LIST *list)
{
    struct bos_args args = { 0 };
    const char *pattern = NULL;
    int from_file = 0, no_filename = 0, hyphen = 0, rc = 0;

    while (list && list->word->word[0] == '-') {
        const char *w = list->word->word;
        list = list->next;
        if (!strcmp (w, "--"))
            break;
        if (!w[1])
            hyphen = 1;
        else if (!strcmp (w, "-h"))
            no_filename = 1;
        else if (!w[2] && strchr ("ABCDXdefm", w[1])) {
            if (!list) {
                builtin_error ("missing argument for %s flag", w);
                rc = 1;
                goto out;
            }
            if (w[1] == 'e') {
                pattern = list->word->word;
                list = list->next;
                break;
            }
            from_file |= w[1] == 'f';
            bos_args_add (&args, w);
            bos_args_add (&args, list->word->word);
            list = list->next;
        } else
            bos_args_add (&args, w);
    }
    if (!pattern && !from_file) {
        if (list) {
            pattern = list->word->word;
            list = list->next;
        } else if (hyphen)
            pattern = "-";
        else {
            builtin_error ("missing pattern");
            rc = 1;
            goto out;
        }
    }
    int several = list && list->next, stream = !list;
    for (; (list || stream) && !interrupt_state; list = list ? list->next : NULL) {
        struct bos_args unpack = { 0 }, grep = { 0 };
        const char *file = stream ? "-" : list->word->word;
        bos_args_add (&unpack, "zstdcat");
        if (!stream)
            bos_args_add (&unpack, "--");
        bos_args_add (&unpack, file);
        bos_args_add (&grep, "grep");
        if (several && !no_filename)
            bos_args_add (&grep, "-H");
        if (!stream) {
            bos_args_add (&grep, "--label");
            bos_args_add (&grep, file);
        }
        bos_args_copy (&grep, &args);
        bos_args_add (&grep, "--");
        /* With only -f and no named input, Debian passes an empty
           operand as well as stdin to grep. Keep grep's status. */
        if (pattern || stream)
            bos_args_add (&grep, pattern ? pattern : "");
        bos_args_add (&grep, "-");
        struct bos_unpack u = { .first = unpack.v, .tool = grep.v, .out_fd = -1 };
        int one = bos_unpack_run (&u);
        /* One search on standard input keeps the status of grep. */
        if (one)
            rc = stream ? one : 1;
        free (unpack.v);
        free (grep.v);
        stream = 0;
        if (one >= 128)
            break;
    }
out:
    free (args.v);
    return rc;
}

char *zstdgrep_doc[] = {
    "Search zstd, gzip, xz, lzma and lz4 streams with grep.",
    "",
    "Each FILE is decompressed and searched; a file that is not compressed is",
    "searched as it is. With no FILE, search stdin. A dash names a file. With",
    "several files each line starts with the name of its file, unless -h is",
    "given. The other options are those of grep and come before the pattern.",
    "",
    "A --label=NAME option overrides the default file labels.",
    "Exit status: 0 when every file has a match, else 1. With no file",
    "operands the exit status is that of grep.",
    (char *) NULL
};

struct builtin zstdgrep_struct = {
    "zstdgrep", zstdgrep_builtin, BUILTIN_ENABLED, zstdgrep_doc,
    "zstdgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
