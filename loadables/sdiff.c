/* SPDX-License-Identifier: MIT */
/* sdiff — show two files side by side, or merge them by hand.

   diff -y makes the side-by-side text. With -o, diff also tells where each
   run of common or changed lines begins (--sdiff-merge-assist), and sdiff
   asks what to do with each change. Written for bash-os from the diffutils
   manual and the observed behaviour of GNU sdiff. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "loadables.h"
#include "utility-signal.h"
#include "diff-child.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

struct sd_file { char *path; struct dc_text text; struct dc_line *lines; size_t n, at; };

struct sd_args { char **v; size_t n, cap; };

static int
sd_add (struct sd_args *a, const char *word)
{
    if (a->n + 1 >= a->cap) {
        size_t cap = a->cap ? a->cap * 2 : 32;
        char **g = realloc (a->v, cap * sizeof *g);
        if (!g) {
            builtin_error ("memory exhausted");
            return -1;
        }
        a->v = g;
        a->cap = cap;
    }
    a->v[a->n++] = (char *) word;
    a->v[a->n] = NULL;
    return 0;
}

static int
sd_write (FILE *out, const struct dc_line *l, size_t n)
{
    for (; n; l++, n--)
        fwrite (l->data, 1, l->len, out);
    return ferror (out) ? -1 : 0;
}

/* One byte of standard input: nothing after the answer is consumed, so an
   editor or the next command can read it. -1 at the end. */
static int
sd_getc (void)
{
    unsigned char c;
    for (;;) {
        ssize_t n = read (STDIN_FILENO, &c, 1);
        if (n == 1)
            return c;
        if (n < 0 && errno == EINTR && !bos_program_is_dead () && !interrupt_state)
            continue;
        return -1;
    }
}

/* Ask until there is an answer. Returns l, r, s, v or q, or the edit
   commands: E for both files left out, L, R, B or D. */
static int
sd_ask (void)
{
    for (;;) {
        int c, answer = 0;
        putchar ('%');
        fflush (stdout);
        do
            c = sd_getc ();
        while (c == ' ' || c == '\t');
        if (c < 0)
            return 'q';
        switch (c) {
        case 'l': case '1': answer = 'l'; break;
        case 'r': case '2': answer = 'r'; break;
        case 's': case 'v': case 'q': answer = c; break;
        case 'e':
            c = sd_getc ();
            answer = c == 'l' || c == '1' ? 'L' : c == 'r' || c == '2' ? 'R' : c == 'b' ? 'B' : c == 'd' ? 'D' : 0;
            if (!answer) {
                answer = 'E';
                goto rest;
            }
            break;
        }
        if (answer)
            c = sd_getc ();
rest:
        while (c == ' ' || c == '\t')
            c = sd_getc ();
        if (c == '\n' && answer)
            return answer;
        while (c >= 0 && c != '\n')
            c = sd_getc ();
        fputs ("l, 1\tkeep the lines on the left\n"
               "r, 2\tkeep the lines on the right\n"
               "el, e1\tedit the lines on the left and keep the result\n"
               "er, e2\tedit the lines on the right and keep the result\n"
               "eb\tedit the lines of both sides, left first\n"
               "ed\tas eb, with a line before each side that names it\n"
               "e\tkeep neither side and write other lines in the editor\n"
               "s\tstop showing lines that are the same\n"
               "v\tshow lines that are the same\n"
               "q\tstop here\n", stderr);
        if (c < 0)
            continue;
    }
}

/* "MARK FILE N,M" before the lines of one side. */
static void
sd_header (FILE *out, const char *mark, const struct sd_file *f, size_t n)
{
    if (n > 1)
        fprintf (out, "%s %s %zu,%zu\n", mark, f->path, f->at + 1, f->at + n);
    else
        fprintf (out, "%s %s %zu\n", mark, f->path, f->at + 1);
}

/* Let the user edit the chosen lines, and put the result in OUT. */
static int
sd_edit (int how, struct sd_file f[2], const size_t n[2], FILE *out)
{
    const char *dir = get_string_value ("TMPDIR"), *editor = get_string_value ("EDITOR");
    if (!dir || !*dir)
        dir = "/tmp";
    if (!editor)
        editor = "ed";
    size_t len = strlen (dir) + sizeof "/sdiffXXXXXX";
    char *name = malloc (len);
    if (!name) {
        builtin_error ("memory exhausted");
        return -1;
    }
    snprintf (name, len, "%s/sdiffXXXXXX", dir);
    int fd = mkstemp (name), rc = -1, err;
    FILE *tmp = fd < 0 ? NULL : fdopen (fd, "w");
    if (!tmp) {
        builtin_error ("mkstemp: %s", strerror (errno));
        if (fd >= 0) {
            close (fd);
            unlink (name);
        }
        free (name);
        return -1;
    }
    for (int s = 0; s < 2; s++)
        if (n[s] && (how == 'B' || how == 'D' || how == (s ? 'R' : 'L'))) {
            if (how == 'D')
                sd_header (tmp, s ? "+++" : "---", &f[s], n[s]);
            sd_write (tmp, f[s].lines + f[s].at, n[s]);
        }
    int bad = ferror (tmp);
    if (fclose (tmp) == EOF || bad)
        builtin_error ("%s: %s", name, strerror (errno ? errno : EIO));
    else {
        char *argv[] = { (char *) editor, name, NULL };
        if (!dc_failed (editor, dc_run (argv, -1, -1, &err), 0)) {
            struct dc_text t = { NULL, 0 };
            /* An editor may put a new file in its place. */
            fd = open (name, O_RDONLY | O_CLOEXEC);
            if (fd < 0 || dc_read_all (fd, &t) < 0)
                builtin_error ("%s: %s", name, strerror (errno));
            else {
                fwrite (t.data, 1, t.len, out);
                rc = 0;
            }
            if (fd >= 0)
                close (fd);
            free (t.data);
        }
    }
    unlink (name);
    free (name);
    return rc;
}

/* Follow SCRIPT, the output of diff --sdiff-merge-assist. With LEFT_COLUMN
   common lines are shown for the first file only. RC is the status of diff. */
static int
sd_merge (const struct dc_text *script, struct sd_file f[2], FILE *out, int silent, int left_column, int rc)
{
    size_t total, at = 0;
    struct dc_line *lines = dc_split (script, &total);
    if (!lines) {
        builtin_error ("memory exhausted");
        return 2;
    }
    while (at < total) {
        const struct dc_line *l = &lines[at++];
        size_t n[2];
        char kind, end;
        char head[80];
        /* A message. */
        if (l->data[0] == ' ') {
            fwrite (l->data + 1, 1, l->len - 1, stdout);
            continue;
        }
        snprintf (head, sizeof head, "%.*s", (int) (l->len < sizeof head ? l->len : sizeof head - 1), l->data);
        if (sscanf (head, "%c%zu,%zu%c", &kind, &n[0], &n[1], &end) != 4 || end != '\n' || (kind != 'i' && kind != 'c')
            || n[0] > f[0].n - f[0].at || n[1] > f[1].n - f[1].at) {
            builtin_error ("diff failed: %s", head);
            rc = 2;
            break;
        }
        /* The text runs up to the next command. Its lines cannot be told
           from commands by looks, but their number is known. */
        size_t rows = n[0] > n[1] || (left_column && kind == 'i') ? n[0] : n[1];
        for (; rows && at < total; rows--, at++)
            if (kind == 'c' || !silent)
                fwrite (lines[at].data, 1, lines[at].len, stdout);
        if (kind == 'i') {
            sd_write (out, f[0].lines + f[0].at, n[0]);
        } else {
            int c;
            while ((c = sd_ask ()) == 's' || c == 'v')
                silent = c == 's';
            if (c == 'q' || (c != 'l' && c != 'r' && sd_edit (c, f, n, out) < 0)) {
                rc = 2;
                break;
            }
            if (c == 'l' || c == 'r')
                sd_write (out, f[c == 'r'].lines + f[c == 'r'].at, n[c == 'r']);
        }
        f[0].at += n[0];
        f[1].at += n[1];
    }
    free (lines);
    return rc;
}

/* DIR/NAME for a directory and the last part of the other name. */
static char *
sd_in_dir (const char *dir, const char *other)
{
    const char *base = strrchr (other, '/');
    base = base ? base + 1 : other;
    size_t len = strlen (dir) + strlen (base) + 2;
    char *p = malloc (len);
    if (p)
        snprintf (p, len, "%s%s%s", dir, *dir && dir[strlen (dir) - 1] == '/' ? "" : "/", base);
    return p;
}

static int
sd_interactive (struct sd_args *args, const char *program, char **names, const char *output, int silent, int left_column)
{
    struct sd_file f[2] = { { 0 } };
    struct dc_text script = { NULL, 0 };
    struct stat st;
    int dir[2], rc = 2, fd = -1, err;
    FILE *out = NULL;

    if (!strcmp (names[0], "-") || !strcmp (names[1], "-")) {
        builtin_error ("cannot interactively merge standard input");
        return 2;
    }
    for (int s = 0; s < 2; s++)
        dir[s] = stat (names[s], &st) == 0 && S_ISDIR (st.st_mode);
    if (dir[0] && dir[1]) {
        builtin_error ("both files to be compared are directories");
        return 2;
    }
    for (int s = 0; s < 2; s++) {
        f[s].path = dir[s] ? sd_in_dir (names[s], names[!s]) : strdup (names[s]);
        if (!f[s].path) {
            builtin_error ("memory exhausted");
            goto done;
        }
        int in = open (f[s].path, O_RDONLY | O_CLOEXEC);
        if (in < 0 || dc_read_all (in, &f[s].text) < 0) {
            builtin_error ("%s: %s", f[s].path, strerror (errno));
            if (in >= 0)
                close (in);
            goto done;
        }
        close (in);
        if (!(f[s].lines = dc_split (&f[s].text, &f[s].n))) {
            builtin_error ("memory exhausted");
            goto done;
        }
    }
    if (sd_add (args, "--sdiff-merge-assist") < 0 || sd_add (args, "--") < 0 || sd_add (args, f[0].path) < 0
        || sd_add (args, f[1].path) < 0)
        goto done;
    if ((fd = dc_scratch ()) < 0) {
        builtin_error ("temporary file: %s", strerror (errno));
        goto done;
    }
    /* diff reads the files before OUTPUT is opened, which may be one of
       them. */
    int status = dc_run (args->v, -1, fd, &err);
    if (!(out = fopen (output, "w"))) {
        builtin_error ("%s: %s", output, strerror (errno));
        goto done;
    }
    if (dc_failed (program, status, 1))
        goto done;
    if (lseek (fd, 0, SEEK_SET) < 0 || dc_read_all (fd, &script) < 0) {
        builtin_error ("temporary file: %s", strerror (errno));
        goto done;
    }
    rc = sd_merge (&script, f, out, silent, left_column, status);
done:
    if (out) {
        int bad = ferror (out);
        errno = 0;
        if (fclose (out) == EOF || bad) {
            fflush (stdout);
            builtin_error ("%s: %s", output, strerror (errno ? errno : EIO));
            rc = 2;
        }
    }
    if (fd >= 0)
        close (fd);
    free (script.data);
    for (int s = 0; s < 2; s++) {
        free (f[s].path);
        free (f[s].lines);
        free (f[s].text.data);
    }
    return rc;
}

int
sdiff_builtin (WORD_LIST *list)
{
    enum { SD_PROGRAM = BOS_OPT_FIRST, SD_STRIP_CR, SD_TABSIZE };
    static const struct bos_longopt options[] = {
        { "diff-program", BOS_REQ_ARG, SD_PROGRAM }, { "expand-tabs", BOS_NO_ARG, 't' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP }, { "ignore-all-space", BOS_NO_ARG, 'W' },
        { "ignore-blank-lines", BOS_NO_ARG, 'B' }, { "ignore-case", BOS_NO_ARG, 'i' },
        { "ignore-matching-lines", BOS_REQ_ARG, 'I' }, { "ignore-space-change", BOS_NO_ARG, 'b' },
        { "ignore-tab-expansion", BOS_NO_ARG, 'E' }, { "ignore-trailing-space", BOS_NO_ARG, 'Z' },
        { "left-column", BOS_NO_ARG, 'l' }, { "minimal", BOS_NO_ARG, 'd' },
        { "output", BOS_REQ_ARG, 'o' }, { "speed-large-files", BOS_NO_ARG, 'H' },
        { "strip-trailing-cr", BOS_NO_ARG, SD_STRIP_CR }, { "suppress-common-lines", BOS_NO_ARG, 's' },
        { "tabsize", BOS_REQ_ARG, SD_TABSIZE }, { "text", BOS_NO_ARG, 'a' },
        { "version", BOS_NO_ARG, 'v' }, { "width", BOS_REQ_ARG, 'w' }, { NULL, 0, 0 }
    };
    /* What diff calls the options that sdiff has as well. */
    static const char *const same[][2] = {
        { "a", "-a" }, { "b", "-b" }, { "B", "-B" }, { "d", "-d" }, { "E", "-E" }, { "i", "-i" },
        { "l", "--left-column" }, { "t", "-t" }, { "W", "-w" }, { "Z", "-Z" }, { NULL, NULL }
    };
    const char *prog = bos_shim_prog_name ("sdiff"), *program = "diff", *output = NULL;
    struct sd_args args = { 0 };
    bos_getopt g;
    int c, rc = 2, silent = 0, left_column = 0, err;

    if (sd_add (&args, program) < 0)
        return 2;
    bos_getopt_init (&g, prog, "abBdEHiI:lo:stvw:WZ", options, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        int bad = 0;
        switch (c) {
        case 'a': case 'b': case 'B': case 'd': case 'E': case 'i': case 'l': case 't': case 'W': case 'Z':
            left_column |= c == 'l';
            for (int i = 0; same[i][0]; i++)
                if (same[i][0][0] == c)
                    bad = sd_add (&args, same[i][1]);
            break;
        case 'H': bad = sd_add (&args, "--speed-large-files"); break;
        case 'I': bad = sd_add (&args, "-I") < 0 || sd_add (&args, g.optarg) < 0; break;
        case 'w': bad = sd_add (&args, "-W") < 0 || sd_add (&args, g.optarg) < 0; break;
        case SD_TABSIZE: bad = sd_add (&args, "--tabsize") < 0 || sd_add (&args, g.optarg) < 0; break;
        case SD_STRIP_CR: bad = sd_add (&args, "--strip-trailing-cr"); break;
        case SD_PROGRAM: args.v[0] = (char *) (program = g.optarg); break;
        case 'o': output = g.optarg; break;
        case 's': silent = 1; break;
        case 'v':
            puts ("sdiff (bash-os)");
            rc = 0;
            goto done;
        case BOS_OPT_HELP:
            builtin_help ();
            rc = 0;
            goto done;
        default:
            goto hint;
        }
        if (bad)
            goto done;
    }
    if (g.noperands != 2) {
        if (g.noperands < 2)
            builtin_error ("missing operand after '%s'", g.noperands ? g.operands[0] : prog);
        else
            builtin_error ("extra operand '%s'", g.operands[2]);
        goto hint;
    }
    if (output) {
        rc = sd_interactive (&args, program, g.operands, output, silent, left_column);
        goto done;
    }
    if ((silent && sd_add (&args, "--suppress-common-lines") < 0) || sd_add (&args, "-y") < 0 || sd_add (&args, "--") < 0
        || sd_add (&args, g.operands[0]) < 0 || sd_add (&args, g.operands[1]) < 0)
        goto done;
    rc = dc_run (args.v, -1, -1, &err);
    if (rc == 126 || rc == 127) {
        builtin_error ("%s: %s", program, strerror (err ? err : ENOENT));
        rc = 2;
    } else if (rc < 0)
        rc = 2;
    goto done;
hint:
    fflush (stdout);
    builtin_error ("Try '%s --help' for more information.", prog);
done:
    free (args.v);
    bos_getopt_free (&g);
    errno = 0;
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("standard output: %s", strerror (errno ? errno : EIO));
        clearerr (stdout);
        rc = 2;
    }
    return rc;
}

char *sdiff_doc[] = {
    "Show two files side by side, or merge them.",
    "",
    "Between the columns, | marks a changed line, < a line that only FILE1 has",
    "and > one that only FILE2 has. With -o, sdiff stops at each change and asks",
    "which lines to write to the output file; an empty answer lists the commands.",
    "",
    "Options:",
    "  -o, --output=FILE            merge by hand and write the result to FILE",
    "  -s, --suppress-common-lines  leave out the lines that are the same",
    "  -l, --left-column            show lines that are the same only on the left",
    "  -w, --width=N                use at most N columns (130)",
    "  -t, --expand-tabs            write spaces in place of tabs",
    "  --tabsize=N                  the distance of the tab stops (8)",
    "  -i, --ignore-case            take upper and lower case as the same",
    "  -E, --ignore-tab-expansion   ignore how tabs are expanded",
    "  -Z, --ignore-trailing-space  ignore white space at the end of a line",
    "  -b, --ignore-space-change    ignore how much white space there is",
    "  -W, --ignore-all-space       ignore white space altogether",
    "  -B, --ignore-blank-lines     ignore blank lines that were added or removed",
    "  -I, --ignore-matching-lines=RE  ignore changes in which every line matches RE",
    "  --strip-trailing-cr          drop a carriage return at the end of each line",
    "  -a, --text                   compare files as text whatever they contain",
    "  -d, --minimal                look harder for a small set of changes",
    "  -H, --speed-large-files      accepted; it changes nothing",
    "  --diff-program=PROG          compare with PROG and not with diff",
    "  -v, --version                show the version",
    "",
    "A file named - is standard input. EDITOR names the editor for -o.",
    "",
    "Exit Status:",
    "0 when the files are the same, 1 when they differ, 2 for an error.",
    (char *) NULL
};

struct builtin sdiff_struct = {
    "sdiff", sdiff_builtin, BUILTIN_ENABLED, sdiff_doc,
    "sdiff [OPTION]... FILE1 FILE2", 0
};
