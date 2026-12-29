/* SPDX-License-Identifier: MIT */
/* bzgrep searches bzip2 files with grep; bzegrep and bzfgrep use this too.
   Its own rules, from the behaviour of Debian's bzgrep: options come before
   the first file, FILE.bz2 stands in for a missing FILE, the name goes in
   front of every output line, and the status is the highest one. */
#include <config.h>
#include "loadables.h"
#include <sys/stat.h>
#include "unpack-run.h"

static int
bg_prefix (const char *word, const char *prefix)
{
    return !strncmp (word, prefix, strlen (prefix));
}

static int
bg_regular (const char *file)
{
    struct stat st;
    return stat (file, &st) == 0 && S_ISREG (st.st_mode);
}

/* With context, even separators and nonmatching lines get a colon.
   Keep memory bounded when grep produces a line with no newline. */
static int
bg_copy (FILE *in, const char *file, int replace)
{
    char buf[16384];
    int first = 1;
    size_t n;
    while (!bos_stopped () && (n = fread (buf, 1, sizeof buf, in))) {
        const char *end = buf + n, *text = buf;
        while (text < end) {
            const char *nl = memchr (text, '\n', end - text);
            const char *next = nl ? nl + 1 : end;
            /* A read can split grep's standard-input prefix. Refill from
               the start of this line so its colon is in the same chunk. */
            if (first && replace && !nl && text != buf && n == sizeof buf) {
                if (fseeko (in, text - end, SEEK_CUR))
                    return 2;
                break;
            }
            if (first) {
                const char *colon = replace ? memchr (text, ':', next - text) : NULL;
                if (!replace || colon)
                    printf ("%s:", file);
                if (colon)
                    text = colon + 1;
            }
            size_t len = (size_t) (next - text);
            if (fwrite (text, 1, len, stdout) != len)
                return 2;
            first = nl != NULL;
            text = next;
        }
    }
    return fflush (stdout) || ferror (in) ? 2 : 0;
}

int
bashos_bzgrep_run (WORD_LIST *list, int matcher)
{
    struct bos_args args = { 0 };
    const char *pattern = NULL;
    char matcher_flag[3] = { '-', (char) matcher, 0 };
    int list_names = 0, list_others = 0, no_filename = 0, with_filename = 0, ended = 0, rc = 0, from_option = 0;

    bos_args_add (&args, "grep");
    if (matcher)
        bos_args_add (&args, matcher_flag);
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (ended || w[0] != '-' || !w[1]) {
            if (pattern || from_option)
                break;
            pattern = w;
            continue;
        }
        if (!strcmp (w, "--")) {
            ended = 1;
            continue;
        }
        if (w[1] == '-') {
            if (bg_prefix (w, "--d") || bg_prefix (w, "--rec"))
                goto refuse;
            list_names |= bg_prefix (w, "--files-with-");
            list_others |= bg_prefix (w, "--files-witho");
            no_filename |= bg_prefix (w, "--no-f");
            with_filename |= bg_prefix (w, "--wi");
        } else {
            /* The text attached to -e or -f is not a cluster. */
            size_t n = strcspn (w, "ef");
            if (strcspn (w, "dr") < n)
                goto refuse;
            with_filename |= strcspn (w, "H") < n;
            no_filename |= strcspn (w, "h") < n;
            list_others |= strcspn (w, "L") < n;
            list_names |= strcspn (w, "l") < n;
            from_option |= w[n] != 0;
        }
        bos_args_add (&args, w);
        if (w[1] && !w[2] && strchr ("efABCdm", w[1])) {
            /* With -e, bzgrep searches as egrep does. */
            if (w[1] == 'e' && !matcher)
            {
                args.v[args.n - 1] = (char *) "-E";
                bos_args_add (&args, w);
            }
            if (!list->next) {
                builtin_error ("%s: option requires an argument", w);
                free (args.v);
                return 2;
            }
            list = list->next;
            bos_args_add (&args, list->word->word);
        } else if (w[1] == '-' && (bg_prefix (w, "--reg") || !strcmp (w, "--file") || bg_prefix (w, "--file="))) {
            from_option = 1;
            if (!strchr (w, '=') && list->next) {
                list = list->next;
                bos_args_add (&args, list->word->word);
            }
        }
        continue;
    refuse:
        builtin_error ("%s: option not supported", w);
        free (args.v);
        return 2;
    }
    if (!pattern && !from_option) {
        printf ("grep through bzip2 files\nusage: %s [grep_options] pattern [files]\n", this_command_name);
        free (args.v);
        return 2;
    }
    if (pattern) {
        bos_args_add (&args, "-e");
        bos_args_add (&args, pattern);
    }

    int several = list && list->next, streams = !list;
    for (; (list || streams) && !bos_stopped (); list = list ? list->next : NULL) {
        const char *file = streams ? NULL : list->word->word;
        char *longer = NULL;
        int name_lines = !streams && (with_filename || (several && !no_filename));
        struct bos_args unpack = { 0 }, grep = { 0 };
        if (file && !bg_regular (file)) {
            longer = xmalloc (strlen (file) + 5);
            sprintf (longer, "%s.bz2", file);
            if (bg_regular (longer))
                file = longer;
        }
        bos_args_add (&unpack, "bzip2");
        bos_args_add (&unpack, "-cdfq");
        if (file) {
            bos_args_add (&unpack, "--");
            bos_args_add (&unpack, file);
        }
        bos_args_copy (&grep, &args);
        if (!streams && (list_names || list_others)) {
            bos_args_add (&grep, "-q");
            name_lines = 0;
        }
        struct bos_unpack u = { .first = unpack.v, .tool = grep.v, .out_fd = -1 };
        /* The run returns when grep has finished, so output that still needs
           the names goes through an unnamed file. */
        FILE *spool = NULL;
        if (name_lines) {
            spool = tmpfile ();
            if (!spool) {
                builtin_error ("cannot create a temporary file: %s", strerror (errno));
                rc = 2;
            } else
                u.out_fd = fileno (spool);
        }
        if (!name_lines || spool) {
            int one = bos_unpack_run (&u);
            if (spool) {
                rewind (spool);
                if (bg_copy (spool, file, with_filename))
                    one = 2;
            }
            if (!streams && one == (list_names ? 0 : list_others ? 1 : -1)) {
                puts (file);
                one = 0;
            }
            if (one > rc)
                rc = one;
        }
        if (spool)
            fclose (spool);
        free (longer);
        free (unpack.v);
        free (grep.v);
        streams = 0;
        if (rc >= 128)
            break;
    }
    free (args.v);
    QUIT;
    if (fflush (stdout) && rc < 2)
        rc = 2;
    return rc;
}

int
bzgrep_builtin (WORD_LIST *list)
{
    return bashos_bzgrep_run (list, 0);
}

char *bzgrep_doc[] = {
    "Search the text of bzip2 files with grep.",
    "",
    "Each FILE is decompressed and searched; a file that is not compressed is",
    "searched as it is, and FILE.bz2 is used when there is no FILE. With no",
    "FILE, search standard input. With several files each line starts with the",
    "name of its file. The options are those of grep, before the first FILE,",
    "without -d and -r.",
    "",
    "Exit status: 0 for a match, 1 for none, 2 after an error. With several",
    "files it is the highest of these.",
    (char *) NULL
};

struct builtin bzgrep_struct = {
    "bzgrep", bzgrep_builtin, BUILTIN_ENABLED, bzgrep_doc,
    "bzgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
