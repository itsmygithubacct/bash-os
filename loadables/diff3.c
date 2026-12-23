/* SPDX-License-Identifier: MIT */
/* diff3 — compare three files, or merge two changed copies of a file.

   diff compares two of the files with the third, the common one. The
   changes of both comparisons that touch in the common file form a block,
   and a block has a range of lines in each file. Written for bash-os from
   the diffutils manual, POSIX diff output and the observed behaviour of
   GNU diff3. */
#include <config.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include "loadables.h"
#include "utility-signal.h"
#include "diff-child.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

/* Lines LO to HI of a file, counted from 1; HI is LO - 1 for none. */
struct d3_range { long lo, hi; struct dc_line *lines; };

/* One change of a comparison: a file ([0]) against the common file ([1]). */
struct d3_change { struct d3_range side[2]; };

struct d3_changes {
    struct dc_text text;        /* what diff wrote; the lines point here */
    struct dc_line *lines;
    struct d3_change *v;
    size_t n;
};

/* Lines that differ. ODD is the file that differs from the other two, or
   -1 when all three do. */
struct d3_block { struct d3_range file[3]; int odd; };

struct d3_opts {
    int text, strip_cr, initial_tab, merge, finish;
    int script;                 /* 0, or the letter of -A -e -E -x -X -3 */
    const char *program;
    const char *name[3];        /* labels, or the file names */
    const char *file[3];
};

static long
d3_count (const struct d3_range *r)
{
    return r->hi - r->lo + 1;
}

/* "N" or "N,M" at *P, moving it on. An empty range is given by the line
   before it (EMPTY). */
static int
d3_parse_range (const char **p, const char *end, long *lo, long *hi)
{
    for (int i = 0; i < 2; i++) {
        long v = 0;
        const char *start = *p;
        while (*p < end && **p >= '0' && **p <= '9') {
            if (v > LONG_MAX / 100)
                return -1;
            v = v * 10 + (*(*p)++ - '0');
        }
        if (*p == start)
            return -1;
        *(i ? hi : lo) = v;
        if (i == 0) {
            *hi = v;
            if (*p == end || **p != ',')
                return 0;
            ++*p;
        }
    }
    return *hi < *lo ? -1 : 0;
}

/* The COUNT lines at *AT, each marked with MARK, without the mark. */
static int
d3_take_lines (struct d3_changes *c, size_t total, size_t *at, char mark, struct d3_range *r, const struct d3_opts *o)
{
    long count = d3_count (r);
    r->lines = c->lines + *at;
    if (count < 0 || (size_t) count > total - *at)
        return -1;
    for (long i = 0; i < count; i++) {
        struct dc_line *l = &c->lines[(*at)++];
        if (l->len < 2 || l->data[0] != mark || l->data[1] != ' ')
            return -1;
        l->data += 2;
        l->len -= 2;
    }
    if (*at < total && c->lines[*at].data[0] == '\\') {
        if (!count)
            return -1;
        ++*at;
        /* An ed script cannot leave out the last newline. */
        if (o->script && !o->merge) {
            fflush (stdout);
            builtin_error ("No newline at end of file");
        } else
            r->lines[count - 1].len--;
    }
    return 0;
}

/* Read the output of diff into C. */
static int
d3_parse (struct d3_changes *c, const struct d3_opts *o)
{
    size_t total, at = 0, cap = 0;
    if (!(c->lines = dc_split (&c->text, &total))) {
        builtin_error ("memory exhausted");
        return -1;
    }
    while (at < total) {
        const struct dc_line head = c->lines[at++];
        const char *p = head.data, *end = p + head.len;
        struct d3_change ch = { 0 };
        char op = 0;
        if (end[-1] == '\n')
            end--;
        if (d3_parse_range (&p, end, &ch.side[0].lo, &ch.side[0].hi) < 0 || p == end || !strchr ("acd", op = *p)
            || (p++, d3_parse_range (&p, end, &ch.side[1].lo, &ch.side[1].hi) < 0) || p != end)
            goto unknown;
        if (op == 'a')
            ch.side[0].lo++;
        if (op == 'd')
            ch.side[1].lo++;
        /* The unchanged lines before a change are as many in both files. */
        const struct d3_change *last = c->n ? &c->v[c->n - 1] : NULL;
        long before = ch.side[1].lo - (last ? last->side[1].hi : 0);
        if (before < 1 || ch.side[0].lo - (last ? last->side[0].hi : 0) != before)
            goto unknown;
        if (d3_take_lines (c, total, &at, '<', &ch.side[0], o) < 0)
            goto unknown;
        if (op == 'c' && (at == total || c->lines[at].len != 4 || memcmp (c->lines[at++].data, "---\n", 4)))
            goto unknown;
        if (d3_take_lines (c, total, &at, '>', &ch.side[1], o) < 0)
            goto unknown;
        if (c->n == cap) {
            cap = cap ? cap * 2 : 32;
            struct d3_change *g = realloc (c->v, cap * sizeof *g);
            if (!g) {
                builtin_error ("memory exhausted");
                return -1;
            }
            c->v = g;
        }
        c->v[c->n++] = ch;
        continue;
unknown:
        fflush (stdout);
        builtin_error ("diff failed: %.*s", (int) (head.len > 4096 ? 4096 : end - head.data), head.data);
        return -1;
    }
    return 0;
}

/* Compare FILE with COMMON. IN_FD, unless -1, holds standard input. */
static int
d3_compare (struct d3_changes *c, const struct d3_opts *o, const char *file, const char *common, int in_fd)
{
    char *argv[9];
    int n = 0, err, rc = -1, out = dc_scratch ();
    if (out < 0) {
        builtin_error ("temporary file: %s", strerror (errno));
        return -1;
    }
    argv[n++] = (char *) o->program;
    if (o->text)
        argv[n++] = "-a";
    if (o->strip_cr)
        argv[n++] = "--strip-trailing-cr";
    argv[n++] = "--horizon-lines=100";
    argv[n++] = "---no-directory";
    argv[n++] = "--";
    argv[n++] = (char *) file;
    argv[n++] = (char *) common;
    argv[n] = NULL;
    int status = dc_run (argv, in_fd, out, &err);
    if (!dc_failed (o->program, status, 1)) {
        if (lseek (out, 0, SEEK_SET) < 0 || dc_read_all (out, &c->text) < 0)
            builtin_error ("%s: %s", "diff", strerror (errno));
        else
            rc = d3_parse (c, o);
    }
    close (out);
    return rc;
}

static int
d3_same_lines (const struct d3_range *a, const struct d3_range *b)
{
    if (d3_count (a) != d3_count (b))
        return 0;
    for (long i = 0; i < d3_count (a); i++)
        if (a->lines[i].len != b->lines[i].len || memcmp (a->lines[i].data, b->lines[i].data, a->lines[i].len))
            return 0;
    return 1;
}

/* Join the changes of both comparisons into blocks. FILE[S] is the number
   of the file of comparison S, and COMMON that of the common file. The line
   tables are kept in *STORE. */
static struct d3_block *
d3_blocks (const struct d3_changes c[2], const int file[2], int common, size_t *count, struct dc_line **store)
{
    size_t next[2] = { 0, 0 }, n = 0, lines = 0, used = 0;
    long offset[2] = { 0, 0 };
    /* Each block has the changed lines, and the unchanged ones that the
       other file's change covers. */
    for (int s = 0; s < 2; s++)
        for (size_t i = 0; i < c[s].n; i++)
            lines += (size_t) (d3_count (&c[s].v[i].side[0]) + 3 * d3_count (&c[s].v[i].side[1]));
    struct d3_block *b = malloc ((c[0].n + c[1].n + 1) * sizeof *b);
    struct dc_line *table = *store = malloc ((lines + 1) * sizeof *table);
    if (!b || !table) {
        builtin_error ("memory exhausted");
        free (b);
        return NULL;
    }
    while (next[0] < c[0].n || next[1] < c[1].n) {
        size_t first[2] = { next[0], next[1] };
        long lo = LONG_MAX, hi;
        for (int s = 0; s < 2; s++)
            if (next[s] < c[s].n && c[s].v[next[s]].side[1].lo < lo)
                lo = c[s].v[next[s]].side[1].lo;
        hi = lo - 1;
        for (int s = 0, idle = 0; idle < 2; s = !s) {
            if (next[s] < c[s].n && c[s].v[next[s]].side[1].lo <= hi + 1) {
                if (c[s].v[next[s]].side[1].hi > hi)
                    hi = c[s].v[next[s]].side[1].hi;
                next[s]++;
                idle = 0;
            } else
                idle++;
        }
        struct d3_block *k = &b[n++];
        struct d3_range *r = &k->file[common];
        r->lo = lo;
        r->hi = hi;
        r->lines = table + used;
        used += (size_t) d3_count (r);
        for (int s = 0; s < 2; s++)
            for (size_t i = first[s]; i < next[s]; i++) {
                const struct d3_range *from = &c[s].v[i].side[1];
                if (d3_count (from))
                    memcpy (r->lines + (from->lo - lo), from->lines, (size_t) d3_count (from) * sizeof *table);
            }
        for (int s = 0; s < 2; s++) {
            struct d3_range *f = &k->file[file[s]];
            long at = lo;       /* in the common file */
            f->lo = lo + offset[s];
            f->lines = table + used;
            for (size_t i = first[s]; i < next[s]; i++) {
                const struct d3_change *ch = &c[s].v[i];
                for (; at < ch->side[1].lo; at++)
                    table[used++] = r->lines[at - lo];
                for (long j = 0; j < d3_count (&ch->side[0]); j++)
                    table[used++] = ch->side[0].lines[j];
                at = ch->side[1].hi + 1;
                offset[s] = ch->side[0].hi - ch->side[1].hi;
            }
            for (; at <= hi; at++)
                table[used++] = r->lines[at - lo];
            f->hi = hi + offset[s];
        }
        k->odd = first[1] == next[1] ? file[0] : first[0] == next[0] ? file[1]
            : d3_same_lines (&k->file[file[0]], &k->file[file[1]]) ? common : -1;
    }
    *count = n;
    return b;
}

static void
d3_put (const struct dc_line *l)
{
    fwrite (l->data, 1, l->len, stdout);
}

static void
d3_put_range (const struct d3_range *r)
{
    for (long i = 0; i < d3_count (r); i++)
        d3_put (&r->lines[i]);
}

/* The report for people. */
static void
d3_report (const struct d3_block *b, size_t n, const struct d3_opts *o)
{
    static const int orders[2][3] = { { 0, 1, 2 }, { 0, 2, 1 } };
    for (; n; b++, n--) {
        const int *order = orders[b->odd == 1];
        /* Of the two files that agree only the second shows its lines. */
        int quiet = b->odd < 0 ? -1 : b->odd == 0 ? 1 : 0;
        printf (b->odd < 0 ? "====\n" : "====%d\n", b->odd + 1);
        for (int i = 0; i < 3; i++) {
            const struct d3_range *r = &b->file[order[i]];
            long lines = d3_count (r);
            if (!lines)
                printf ("%d:%lda\n", order[i] + 1, r->hi);
            else if (lines == 1)
                printf ("%d:%ldc\n", order[i] + 1, r->lo);
            else
                printf ("%d:%ld,%ldc\n", order[i] + 1, r->lo, r->hi);
            if (order[i] == quiet)
                continue;
            for (long j = 0; j < lines; j++) {
                fputs (o->initial_tab ? "\t" : "  ", stdout);
                d3_put (&r->lines[j]);
                if (!r->lines[j].len || r->lines[j].data[r->lines[j].len - 1] != '\n')
                    fputs ("\n\\ No newline at end of file\n", stdout);
            }
        }
    }
}

/* What a merge does with a block. */
enum { D3_KEEP, D3_TAKE, D3_CONFLICT };

static int
d3_action (const struct d3_block *b, int script)
{
    switch (b->odd) {
    case 0: return D3_KEEP;
    case 1: return script == 'A' ? D3_CONFLICT : D3_KEEP;
    case 2: return script == 'x' || script == 'X' ? D3_KEEP : D3_TAKE;
    default: return script == 'A' || script == 'E' ? D3_CONFLICT : script == '3' ? D3_KEEP : D3_TAKE;
    }
}

/* Lines for the text that an ed command adds. A leading dot is doubled;
   returns whether there was one. */
static int
d3_ed_text (const struct d3_range *r)
{
    int dots = 0;
    for (long i = 0; i < d3_count (r); i++) {
        if (r->lines[i].data[0] == '.') {
            putchar ('.');
            dots = 1;
        }
        d3_put (&r->lines[i]);
    }
    return dots;
}

/* End the added text, and take the extra dot from COUNT lines at START. */
static void
d3_ed_end (int dots, long start, long count)
{
    puts (".");
    if (dots && count == 1)
        printf ("%lds/^\\.//\n", start);
    else if (dots)
        printf ("%ld,%lds/^\\.//\n", start, start + count - 1);
}

/* The ed script, from the last block to the first so that the line numbers
   stay right. Returns whether there are conflicts. */
static int
d3_ed_script (const struct d3_block *b, size_t n, const struct d3_opts *o)
{
    int conflicts = 0;
    while (n--) {
        const struct d3_range *mine = &b[n].file[0], *old = &b[n].file[1], *yours = &b[n].file[2];
        int dots = 0;
        switch (d3_action (&b[n], o->script)) {
        case D3_TAKE:
            if (d3_count (mine) > 1)
                printf ("%ld,", mine->lo);
            else if (!d3_count (mine) && !d3_count (yours))
                break;
            printf ("%ld%c\n", mine->hi, !d3_count (yours) ? 'd' : d3_count (mine) ? 'c' : 'a');
            if (d3_count (yours)) {
                dots = d3_ed_text (yours);
                d3_ed_end (dots, mine->lo, d3_count (yours));
            }
            break;
        case D3_CONFLICT:
            conflicts = 1;
            printf ("%lda\n", mine->hi);
            if (b[n].odd < 0) {
                if (o->script == 'A') {
                    printf ("||||||| %s\n", o->name[1]);
                    dots = d3_ed_text (old);
                }
                puts ("=======");
                dots |= d3_ed_text (yours);
            }
            printf (">>>>>>> %s\n", o->name[2]);
            d3_ed_end (dots, mine->hi + 2, d3_count (old) + d3_count (yours) + 1);
            printf ("%lda\n<<<<<<< %s\n", mine->lo - 1, o->name[b[n].odd < 0 ? 0 : 1]);
            dots = 0;
            if (b[n].odd >= 0) {
                dots = d3_ed_text (old);
                puts ("=======");
            }
            d3_ed_end (dots, mine->lo + 1, d3_count (old));
            break;
        }
    }
    if (o->finish)
        fputs ("w\nq\n", stdout);
    return conflicts;
}

/* The merged file: LINES of the first file with the changes of the third. */
static int
d3_merge (const struct d3_block *b, size_t n, const struct d3_opts *o, const struct dc_line *lines, size_t total)
{
    int conflicts = 0;
    size_t at = 0;
    for (; n; b++, n--) {
        const struct d3_range *mine = &b->file[0];
        int action = d3_action (b, o->script);
        if (action == D3_KEEP)
            continue;
        while (at < total && at + 1 < (size_t) mine->lo)
            d3_put (&lines[at++]);
        if (action == D3_CONFLICT) {
            conflicts = 1;
            if (b->odd < 0) {
                printf ("<<<<<<< %s\n", o->name[0]);
                d3_put_range (mine);
                if (o->script == 'A') {
                    printf ("||||||| %s\n", o->name[1]);
                    d3_put_range (&b->file[1]);
                }
            } else {
                printf ("<<<<<<< %s\n", o->name[1]);
                d3_put_range (&b->file[1]);
            }
            puts ("=======");
        }
        d3_put_range (&b->file[2]);
        if (action == D3_CONFLICT)
            printf (">>>>>>> %s\n", o->name[2]);
        at += (size_t) d3_count (mine);
    }
    while (at < total)
        d3_put (&lines[at++]);
    return conflicts;
}

static int
d3_run (const struct d3_opts *o)
{
    /* A merge looks for the changes from the second file; a report takes
       the third as the common one. Standard input can be read only once,
       so it is not the common file. */
    int common = o->script ? 1 : 2, rc = 2, in_fd = -1;
    if (!strcmp (o->file[common], "-"))
        common = 3 - common;
    const int file[2] = { 0, 3 - common };
    struct d3_changes c[2] = { 0 };
    struct dc_text mine = { NULL, 0 };
    struct dc_line *lines = NULL, *table = NULL;
    struct d3_block *b = NULL;
    size_t total = 0, n = 0;

    if (o->merge && !strcmp (o->file[0], "-")) {
        /* The merge needs the text again after diff has read it. */
        if (dc_read_all (STDIN_FILENO, &mine) < 0 || (in_fd = dc_scratch ()) < 0) {
            builtin_error ("-: %s", strerror (errno));
            goto done;
        }
        for (size_t at = 0; at < mine.len;) {
            ssize_t w = write (in_fd, mine.data + at, mine.len - at);
            if (w < 0 && (errno != EINTR || bos_program_is_dead ())) {
                builtin_error ("temporary file: %s", strerror (errno));
                goto done;
            }
            at += w > 0 ? (size_t) w : 0;
        }
        lseek (in_fd, 0, SEEK_SET);
    }
    if (d3_compare (&c[1], o, o->file[file[1]], o->file[common], in_fd) < 0)
        goto done;
    if (in_fd >= 0)
        lseek (in_fd, 0, SEEK_SET);
    if (d3_compare (&c[0], o, o->file[0], o->file[common], in_fd) < 0)
        goto done;
    if (!(b = d3_blocks (c, file, common, &n, &table)))
        goto done;
    if (o->merge) {
        if (in_fd < 0) {
            int fd = open (o->file[0], O_RDONLY | O_CLOEXEC);
            if (fd < 0 || dc_read_all (fd, &mine) < 0) {
                builtin_error ("%s: %s", o->file[0], strerror (errno));
                if (fd >= 0)
                    close (fd);
                goto done;
            }
            close (fd);
        }
        if (!(lines = dc_split (&mine, &total))) {
            builtin_error ("memory exhausted");
            goto done;
        }
        rc = d3_merge (b, n, o, lines, total);
    } else if (o->script)
        rc = d3_ed_script (b, n, o);
    else {
        d3_report (b, n, o);
        rc = 0;
    }
    errno = 0;
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("standard output: %s", strerror (errno ? errno : EIO));
        clearerr (stdout);
        rc = 2;
    }
done:
    if (in_fd >= 0)
        close (in_fd);
    for (int s = 0; s < 2; s++) {
        free (c[s].text.data);
        free (c[s].lines);
        free (c[s].v);
    }
    free (mine.data);
    free (lines);
    free (table);
    free (b);
    return rc;
}

int
diff3_builtin (WORD_LIST *list)
{
    enum { D3_PROGRAM = BOS_OPT_FIRST, D3_STRIP_CR };
    static const struct bos_longopt options[] = {
        { "diff-program", BOS_REQ_ARG, D3_PROGRAM }, { "easy-only", BOS_NO_ARG, '3' },
        { "ed", BOS_NO_ARG, 'e' }, { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "initial-tab", BOS_NO_ARG, 'T' }, { "label", BOS_REQ_ARG, 'L' },
        { "merge", BOS_NO_ARG, 'm' }, { "overlap-only", BOS_NO_ARG, 'x' },
        { "show-all", BOS_NO_ARG, 'A' }, { "show-overlap", BOS_NO_ARG, 'E' },
        { "strip-trailing-cr", BOS_NO_ARG, D3_STRIP_CR }, { "text", BOS_NO_ARG, 'a' },
        { "version", BOS_NO_ARG, 'v' }, { NULL, 0, 0 }
    };
    struct d3_opts o = { .program = "diff" };
    const char *prog = bos_shim_prog_name ("diff3");
    bos_getopt g;
    int c, rc = 2, labels = 0, mixed = 0;

    bos_getopt_init (&g, prog, "aeimvx3AEL:TX", options, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case 'a': o.text = 1; break;
        case 'i': o.finish = 1; break;
        case 'm': o.merge = 1; break;
        case 'T': o.initial_tab = 1; break;
        case D3_STRIP_CR: o.strip_cr = 1; break;
        case D3_PROGRAM: o.program = g.optarg; break;
        case 'L':
            if (labels == 3) {
                builtin_error ("too many file label options");
                goto hint;
            }
            o.name[labels++] = g.optarg;
            break;
        case 'A': case 'e': case 'E': case 'x': case 'X': case '3':
            mixed |= o.script && o.script != c;
            o.script = c;
            break;
        case 'v':
            puts ("diff3 (bash-os)");
            rc = 0;
            goto done;
        case BOS_OPT_HELP:
            builtin_help ();
            rc = 0;
            goto done;
        default:
            goto hint;
        }
    }
    if (o.merge && !o.script)
        o.script = 'A';
    if (mixed || (o.merge && o.finish) || (labels && o.script != 'A' && o.script != 'E')) {
        builtin_error ("incompatible options");
        goto hint;
    }
    if (g.noperands != 3) {
        if (g.noperands < 3)
            builtin_error ("missing operand after '%s'", g.noperands ? g.operands[g.noperands - 1] : prog);
        else
            builtin_error ("extra operand '%s'", g.operands[3]);
        goto hint;
    }
    for (int i = 0; i < 3; i++) {
        o.file[i] = g.operands[i];
        if (!o.name[i])
            o.name[i] = o.file[i];
    }
    rc = d3_run (&o);
    goto done;
hint:
    fflush (stdout);
    builtin_error ("Try '%s --help' for more information.", prog);
done:
    bos_getopt_free (&g);
    if (fflush (stdout) == EOF && !rc)
        rc = 2;
    return rc;
}

char *diff3_doc[] = {
    "Compare three files line by line, or merge two changed copies of a file.",
    "",
    "MINE and YOURS are copies of OLDER that were changed. Without an option the",
    "blocks that differ are listed: ====1, ====2 or ====3 names the file that",
    "differs from the other two, and ==== means that all three differ.",
    "",
    "Options:",
    "  -m, --merge          write MINE with the changes from OLDER to YOURS, and",
    "                       mark conflicts as -A does unless another option is given",
    "  -e, --ed             write an ed script that makes those changes in MINE",
    "  -E, --show-overlap   as -e, with markers around conflicting changes",
    "  -A, --show-all       as -E, and also show the lines of OLDER",
    "  -3, --easy-only      as -e, but only the changes without a conflict",
    "  -x, --overlap-only   as -e, but only the changes with a conflict",
    "  -X                   the same as -x",
    "  -i                   end the ed script with the commands w and q",
    "  -L, --label=NAME     a name for the markers in place of the file name; give it",
    "                       up to three times",
    "  -a, --text           compare files as text whatever they contain",
    "  -T, --initial-tab    start the lines of the list with a tab",
    "  --strip-trailing-cr  drop a carriage return at the end of each line",
    "  --diff-program=PROG  compare with PROG and not with diff",
    "  -v, --version        show the version",
    "",
    "A file named - is standard input.",
    "",
    "Exit Status:",
    "0, 1 when there are conflicts, 2 for an error.",
    (char *) NULL
};

struct builtin diff3_struct = {
    "diff3", diff3_builtin, BUILTIN_ENABLED, diff3_doc,
    "diff3 [OPTION]... MINE OLDER YOURS", 0
};
