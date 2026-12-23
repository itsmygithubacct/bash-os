/* SPDX-License-Identifier: MIT */
/* zgrep searches compressed files with grep. xzgrep, and the lz and
   E and F names of both, share this file: they differ in how the
   decompressor is chosen and in a few option rules. */
#include <config.h>
#include "loadables.h"
#include "utility-signal.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include "unpack-run.h"

extern char *dist_version;

static int
zg_prefix (const char *word, const char *prefix)
{
    return !strncmp (word, prefix, strlen (prefix));
}

/* WORD is NAME or an abbreviation of it with at least LEAST characters. */
static int
zg_short_for (const char *word, const char *name, size_t least)
{
    size_t n = strlen (word);
    return n >= least && n <= strlen (name) && !strncmp (word, name, n);
}

static void
zg_help (const char *self, int xz)
{
    printf ("Usage: %s [OPTION]... [-e] PATTERN [FILE]...\n"
            "Search the text of compressed FILEs, or of standard input, with grep.\n"
            "%s"
            "Files that are not compressed are searched as they are.\n\n"
            "The options are those of grep, apart from -d, -r, -R, -z, -Z and the long\n"
            "options for directories, which are refused.\n\n"
            "The exit status is 0 for a match, 1 for none and 2 after an error.\n",
            self,
            xz ? "The name of a file selects xz, gzip, bzip2, lzop, zstd or lz4.\n" : "");
}

/* Add the bytes of NAME (- is standard input) to FD. */
static int
zg_spool (int fd, const char *name)
{
    int in = strcmp (name, "-") ? open (name, O_RDONLY | O_CLOEXEC) : STDIN_FILENO;
    char buf[8192];
    ssize_t n = -1;
    if (in >= 0)
        while ((n = read (in, buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR && !bos_program_is_dead () && !interrupt_state))
            for (ssize_t at = 0, w; at < n; at += w)
                if ((w = write (fd, buf + at, (size_t) (n - at))) < 0) {
                    n = -1;
                    goto done;
                }
done:
    if (n < 0)
        builtin_error ("%s: %s", name, strerror (errno));
    if (in > 0)
        close (in);
    return n < 0 ? -1 : 0;
}

static int
zg_run (WORD_LIST *list, int xz, int matcher)
{
    static const char with_name[] = "--with-filename";
    const char *self = this_command_name;
    struct bos_args args = { 0 }, files = { 0 };
    char **made = NULL;         /* words allocated here */
    int nmade = 0, have_pattern = 0, with_filename = 0, no_filename = 0, list_names = 0, list_others = 0;
    int spool = -1, posix = getenv ("POSIXLY_CORRECT") != NULL, rc = 2;
    char spool_name[40];
    const char *rest = NULL;    /* what is left of a split cluster */
    char letters[2][3] = { "-E", "-F" };

    if (matcher)
        bos_args_add (&args, letters[matcher == 'F']);
    while (rest || list) {
        const char *option = rest ? rest : list->word->word, *value = NULL;
        size_t n = strlen (option);
        int joined = 0;
        if (rest)
            rest = NULL;
        else
            list = list->next;
        if (!strcmp (option, "--"))
            break;
        if (option[0] != '-' || !option[1]) {
            bos_args_add (&files, option);
            if (posix)
                break;
            continue;
        }
        if (option[1] != '-') {
            /* A letter without an argument, with any digits after it, is
               taken off the front of a cluster. */
            size_t head = 2 + strspn (option + 2, "0123456789");
            if (option[head] && !strchr (xz ? "ABCDefmX-" : "ABCDXdefm-", option[1])) {
                char *one = xmalloc (head + 1), *more = xmalloc (n - head + 2);
                memcpy (one, option, head);
                one[head] = 0;
                more[0] = '-';
                strcpy (more + 1, option + head);
                made = xrealloc (made, (size_t) (nmade + 2) * sizeof *made);
                made[nmade++] = one;
                made[nmade++] = more;
                option = one;
                rest = more;
            } else if (!option[2] && strchr (xz ? "ABCDefmX" : "ABCDXdefm", option[1]))
                joined = -1;
        } else if (zg_prefix (option, "--binary-") || zg_prefix (option, "--reg")
                   || ((zg_prefix (option, "--la") || zg_prefix (option, "--ma"))))
            joined = strchr (option, '=') ? 0 : -1;
        else if (!strcmp (option, "--file"))
            joined = -1;
        if (joined < 0) {
            if (rest) {
                value = rest;
                rest = NULL;
            } else if (list) {
                value = list->word->word;
                list = list->next;
            } else {
                builtin_error ("%s option requires an argument", option);
                goto out;
            }
        }

        if ((option[1] != '-' && !option[2] && strchr ("drRzZ", option[1])) || zg_prefix (option, "--di")
            || zg_prefix (option, "--exc") || zg_prefix (option, "--inc") || zg_prefix (option, "--rec")
            || zg_prefix (option, "--nu")) {
            builtin_error ("%s: %s not supported", option, xz ? "Option" : "option");
            goto out;
        }
        if (zg_short_for (option, "--help", 3)) {
            zg_help (self, xz);
            rc = 0;
            goto out;
        }
        if (!strcmp (option, "-V") || zg_short_for (option, "--version", 3)) {
            printf ("%s (bash-os) %s\n", self, dist_version ? dist_version : "");
            rc = 0;
            goto out;
        }
        if (!strcmp (option, "-H") || zg_short_for (option, with_name, 4)) {
            with_filename = 1;
            continue;
        }
        if (!strcmp (option, "-l") || zg_prefix (option, "--files-with-")) {
            list_names = 1;
            continue;
        }
        if (!strcmp (option, "-L") || zg_prefix (option, "--files-witho")) {
            list_others = 1;
            continue;
        }
        if (!strcmp (option, "-h") || zg_prefix (option, "--no-f"))
            no_filename = 1;
        if (zg_prefix (option, "-e") || zg_prefix (option, "--reg"))
            have_pattern = 1;
        if (zg_prefix (option, "-f") || !strcmp (option, "--file") || zg_prefix (option, "--file=")) {
            /* grep reads the text from its standard input and may run once
               for each file, so patterns from a stream are kept. */
            const char *name = value ? value : option + (option[1] == 'f' ? 2 : 7);
            struct stat st;
            have_pattern = 1;
            if (!strcmp (name, "-") || stat (name, &st) < 0 || !S_ISREG (st.st_mode)) {
                int fresh = spool < 0;
                if (fresh && (spool = memfd_create ("patterns", MFD_CLOEXEC)) < 0) {
                    builtin_error ("%s: %s", name, strerror (errno));
                    goto out;
                }
                if (zg_spool (spool, name) < 0)
                    goto out;
                if (!fresh)
                    continue;
                /* The parent's descriptor: a child's copy may be closed. */
                snprintf (spool_name, sizeof spool_name, "/proc/%ld/fd/%d", (long) getpid (), spool);
                option = "-f";
                value = spool_name;
            }
        }
        bos_args_add (&args, option);
        if (value)
            bos_args_add (&args, value);
    }
    for (; list; list = list->next)
        bos_args_add (&files, list->word->word);

    int at = 0;
    if (!have_pattern) {
        if (!files.n) {
            builtin_error ("%s pattern; try '%s --help' for help", xz ? "Missing" : "missing", self);
            goto out;
        }
        bos_args_add (&args, "-e");
        bos_args_add (&args, files.v[at++]);
    }
    if (at == files.n)
        bos_args_add (&files, "-");
    else if (files.n - at > 1 && !no_filename)
        with_filename = 1;

    rc = 1;
    for (; at < files.n && !interrupt_state; at++) {
        const char *file = files.v[at], *program = xz ? bos_unpack_program (file) : "gzip";
        struct bos_args grep = { 0 }, unpack = { 0 };
        if (!program)
            program = "xz";
        bos_args_add (&unpack, program);
        bos_args_add (&unpack, !strcmp (program, "xz") ? "-cdfqQ" : !xz || !strcmp (program, "zstd") ? "-cdfq" : "-cdf");
        bos_args_add (&unpack, "--");
        bos_args_add (&unpack, file);

        bos_args_add (&grep, "grep");
        if (with_filename && !xz)
            bos_args_add (&grep, "-H");
        bos_args_copy (&grep, &args);
        if (with_filename && xz)
            bos_args_add (&grep, "-H");
        if (strcmp (file, "-") && (!xz || with_filename)) {
            bos_args_add (&grep, "--label");
            bos_args_add (&grep, file);
        }
        if (list_names || list_others)
            bos_args_add (&grep, "-q");
        struct bos_unpack u = { .first = unpack.v, .tool = grep.v, .out_fd = -1 };
        int one = bos_unpack_run (&u), packed = u.first_status;
        free (grep.v);
        free (unpack.v);
        if (one == (list_names ? 0 : list_others ? 1 : -1) && (puts (file) < 0 || fflush (stdout)))
            one = 2;
        /* grep may stop reading early. For gzip 2 is only a warning. */
        if (packed == 128 + SIGPIPE || (packed == 2 && !strcmp (program, "gzip")))
            packed = 0;
        if (packed >= 128 && packed > one)
            one = packed;
        else if (packed && one < 2)
            one = 2;
        /* A match outranks no match, and an error outranks both. */
        if (one > 1 ? one > rc : one == 0 && rc == 1)
            rc = one;
        if (rc >= 126)
            break;
    }
out:
    if (spool >= 0)
        close (spool);
    for (int i = 0; i < nmade; i++)
        free (made[i]);
    free (made);
    free (args.v);
    free (files.v);
    return rc;
}

/* XZ selects the rules of xzgrep. MATCHER is 0, 'E' or 'F'. zegrep and
   zfgrep run zgrep, which is the name in their messages. */
int
bashos_zgrep_run (WORD_LIST *list, int xz, int matcher)
{
    char *name = this_command_name;
    if (!xz)
        this_command_name = (char *) "zgrep";
    int rc = zg_run (list, xz, matcher);
    this_command_name = name;
    return rc;
}

int
zgrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 0, 0);
}

char *zgrep_doc[] = {
    "Search the text of gzip files with grep.",
    "",
    "Each FILE is decompressed and searched; a file that is not compressed is",
    "searched as it is. With no FILE, or for -, search standard input. With",
    "several files each line starts with the name of its file. The options are",
    "those of grep, apart from the ones for directories and for lines that end",
    "in a zero byte.",
    "",
    "Exit status: 0 for a match, 1 for none, 2 after an error.",
    (char *) NULL
};

struct builtin zgrep_struct = {
    "zgrep", zgrep_builtin, BUILTIN_ENABLED, zgrep_doc,
    "zgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
