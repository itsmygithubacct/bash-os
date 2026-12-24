/* SPDX-License-Identifier: MIT */
/* vi-ex.h: the ex editor behind `ex`, `view`, `vi -e` and `vi -c`.
 *
 * The buffer is an array of lines with a gap, so that :global with a
 * deletion or an insertion per line stays fast. Every change goes through
 * ve_replace(), which records what it took out; undo and redo swap that back.
 *
 * Behaviour (output, messages, statuses, the effect of 'compatible') follows
 * Debian 13's vim.tiny as observed. A command or option of vim that is not
 * supported here is reported on stderr, also in silent mode, and makes the
 * exit status 1; it is never skipped quietly.
 */
#ifndef BOS_VI_EX_H
#define BOS_VI_EX_H

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <glob.h>
#include <langinfo.h>
#include <limits.h>
#include <locale.h>
#include <poll.h>
#include <pwd.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "trap.h"
#include "child-wait.h"
#include "vi-options.h"
#include "vi-regex.h"

#define VE_OWNED 1u             /* the bytes were allocated for this line */
#define VE_MARKED 2u            /* selected by :global */
#define VE_LINE_MAX 0x7ffffff0u
#define VE_UNDO_BYTES ((size_t) 256 << 20)
#define VE_DEPTH_MAX 50         /* nested :source, @x and :global text */

typedef struct { char *s; uint32_t n, flags; } ve_line;

typedef struct { ve_line *v; size_t n, cap; } ve_lines;

/* One recorded change: at line AT, the lines that were there before (or, once
   undone, after) and how many lines stand there now. */
typedef struct { size_t at; ve_lines old; size_t now; } ve_change;

typedef struct {
    ve_change *v;
    size_t n, cap;
    size_t l, c;                /* the cursor before the step */
    size_t seq;                 /* its number for :undo */
    size_t state;               /* the buffer state before (after, if undone) */
    int empty;                  /* and whether it had no line */
    size_t bytes;
    time_t when;
} ve_step;

typedef struct { char *s; size_t n; int lines; int set; } ve_reg;
/* LINES is 1 for whole lines, and more than that for a block of so many
   columns, whose lines have a newline between them. */
#define VE_BLOCK(w) ((int) ((w) < 1 << 28 ? (w) : 1 << 28) + 2)
#define VE_IS_BLOCK(lines) ((lines) > 1)
#define VE_WIDTH(lines) ((size_t) (lines) - 2)

typedef struct { size_t l, c; } ve_pos;

typedef struct ve_src {
    enum { VE_NONE, VE_STDIN, VE_TEXT } kind;
    const char *s, *e;          /* VE_TEXT */
} ve_src;

/* What belongs to one file: its text, how it was, and its marks. */
#define VE_PART \
    ve_line *v; \
    size_t gap, gapn, cap, n; \
    char **blocks;              /* file contents that lines point into */ \
    size_t nblocks; \
    size_t state, saved; \
    int empty;                  /* the buffer has no line; v holds one empty */ \
    ve_step *step;              /* undo */ \
    size_t nstep, capstep, curstep, dropped, seq_last; \
    int open_step, undoing; \
    size_t undo_bytes; \
    char *path; \
    int notedited, isnew, latin1_file, seen_file; \
    ve_pos mark[256];

typedef struct { VE_PART } ve_part;

#define VE_LOCAL 6              /* options that belong to a file */

typedef struct {
    int listed, loaded, gone;
    size_t l, c;                /* where the cursor was */
    size_t left_l, left_c;      /* the same when it was left; 0: never */
    char *local[VE_LOCAL];
    ve_part part;               /* not of the file in use */
} ve_bufrec;

#define VE_TRAIL 100

typedef struct {
    size_t buf, l, c, arg;
    int tab, last;              /* its tab page; in use there */
    int kind;                   /* 's' or 'v' as they were split, 'x' both */
    unsigned id;                /* its own number, which it keeps */
    size_t trail[VE_TRAIL], ntrail;     /* the files that jumps started in */
} ve_win;

typedef struct {
    union {
        struct { VE_PART };
        ve_part part;
    };
    size_t l, c;                /* cursor; l counts from 1, 0 before the text */
    size_t next_state;
    /* files */
    ve_bufrec *buf;
    size_t nbuf, cur;
    long altb;                  /* the alternate file, or -1 */
    ve_win *win;
    size_t nwin, curw;
    long prevw;
    int tabs;
    unsigned winid;             /* the last number of a window */
    int win_after, win_tab, win_vert;   /* :belowright and the like, :tab */
    char **files;
    size_t nfiles, fileidx;
    int seen_last;
    int many;                   /* a file argument may stand for several */
    /* registers */
    ve_reg reg[256];
    char *last_ex, *last_shell, *last_insert;
    char last_at;
    /* patterns */
    char *pat_search, *pat_subst;
    int last_was_subst;
    int back;                   /* direction of the last search */
    char *sub;                  /* the last replacement, ~ expanded */
    size_t sub_n;
    int have_sub, s_found, s_all, s_ask, s_ic, s_err, s_print, s_nu, s_list, s_count;
    int find_ch, find_kind;     /* f F t T for ; and , */
    char *dot;                  /* the keys of the last change */
    size_t dot_n;
    int dot_visual;             /* it was done on a Visual area: v or V, */
    size_t dot_lines, dot_col;  /* so many lines, up to this column or so
                                   many characters */
    /* options that have an effect, indexes into opt */
    char **opt;
    int cp;
    /* state of the run */
    int utf8;
    int ex;                     /* ex mode (else vi without a screen) */
    int silent;                 /* -s: no messages */
    int quiet;                  /* inside :silent */
    int quiet_err;              /* inside :silent! */
    int err;                    /* a message was given: exit status 1 */
    int abort;                  /* 1: the command failed; 2: and nothing behind
                                   it on the line may run */
    int quit, status;
    int quitmore;
    int to_visual;              /* :visual */
    int global;                 /* inside :global */
    size_t low;                 /* no marked line before this one */
    int no_reprint, pressed_return;
    int nowrite, restricted, no_eol, bin;
    struct vm_map *maps;        /* :map and :abbreviate */
    size_t nmaps;
    size_t top, bot;            /* the lines a window would show */
    int bot_ok;
    ve_pos jump[100];           /* CTRL-O */
    size_t njump, atjump;
    size_t trail[VE_TRAIL], ntrail;     /* as in ve_win, for the one in use */
    int each;                   /* inside :bufdo and the like */
    int col_open;               /* output stands in the middle of a line */
    int depth;
    size_t tick;
    int cwd;                    /* the shell's directory, after :cd */
    const char *who;
    int recording, replaying;
    int beeped;                 /* a beep waits for the next output */
    long long last_beep;
    int typed;                  /* the keys come from a file or standard input */
    int unsup;                  /* something unsupported was asked for */
    int romode, nomsg;          /* -R; --ex: errors only */
    int screen;                 /* the text is on a terminal */
    int tostatus;               /* messages go to its last line */
    int raw_text;               /* :append reads: no joining of lines */
    ve_src in;                  /* standard input, or its rest */
    char ibuf[8192];
    size_t ipos, ilen;
    int ieof;
    int visual;                 /* 0, 'v' or 'V' in :normal */
    int vis_swap;               /* the last selection ended before its start */
    int last_visual;            /* for gv */
    ve_pos vis;
    long mapped;                /* mappings used in this run */
    size_t seen;                /* the cursor line of the last command */
    int stepped;                /* that was one line up or down */
    ve_pos before;              /* '' as it was before the last jump */
} ve_state;

static ve_state *ve;

typedef struct { char *s; size_t n, cap; } ve_buf;

static void
ve_buf_add (ve_buf *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        b->cap = (b->n + n + 1) * 2;
        b->s = xrealloc (b->s, b->cap);
    }
    if (n) memcpy (b->s + b->n, s, n);
    b->n += n;
    b->s[b->n] = '\0';
}

static int ve_do_lines (char *text, ve_src *src);
static void ve_note (const char *fmt, ...);
static int ve_normal (const char *keys, size_t n, int bang);
static char vi_status[512];      /* the last message, for the screen */
static unsigned long vi_told;    /* how many there were */
static void vs_column_told (char *out, size_t size);
static int vi_printed;           /* a command wrote lines of the text */
static long vi_sub_lines;        /* lines that the last :substitute changed */
static void vs_leave (void);
static void vs_enter (void);
static void vs_stop (void);
static int vs_input (void);
static int vs_confirm (size_t line, size_t col);
static void ve_trim (char *s);
static void vw_shift (size_t a, size_t gone, long d);
static const char *vb_alt (void);

/* ---- messages ----------------------------------------------------- */

static void
ve_newline_if_open (void)
{
    if (ve->col_open) { putchar ('\n'); ve->col_open = 0; }
}

static void
ve_verror (const char *fmt, va_list ap)
{
    char buf[1024];
    vsnprintf (buf, sizeof buf, fmt, ap);
    if (ve->quiet_err) return;
    ve->err = 1;
    if (!ve->abort) ve->abort = 1;
    ve->no_reprint = 1;
    vi_told++;
    snprintf (vi_status, sizeof vi_status, "%.500s", buf);
    if (ve->silent) ve->col_open = ve->beeped = 0;
    if (ve->silent || ve->tostatus) return;
    ve_newline_if_open ();
    fflush (stdout);
    fprintf (stderr, "%s: %s\n", ve->who, buf);
}

static int
ve_error (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    ve_verror (fmt, ap);
    va_end (ap);
    return -1;
}

/* Something vim has and this editor has not: said in every mode. */
static int
ve_unsupported (const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start (ap, fmt);
    vsnprintf (buf, sizeof buf, fmt, ap);
    va_end (ap);
    if (!ve->tostatus) {
        fflush (stdout);
        fprintf (stderr, "%s: not supported: %s\n", ve->who, buf);
    }
    ve->err = ve->unsup = 1;
    ve->abort = 2;
    vi_told++;
    snprintf (vi_status, sizeof vi_status, "Not supported: %.200s", buf);
    return -1;
}

static void
ve_message (const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start (ap, fmt);
    vsnprintf (buf, sizeof buf, fmt, ap);
    va_end (ap);
    vi_told++;
    snprintf (vi_status, sizeof vi_status, "%.500s", buf);
    if (ve->silent) ve->beeped = 0;
    if (ve->silent || ve->quiet || ve->nomsg || !ve->ex) return;
    ve_newline_if_open ();
    puts (buf);
}

/* Said on the screen only. */
static void
ve_note (const char *fmt, ...)
{
    va_list ap;
    if (!ve->screen) return;
    va_start (ap, fmt);
    vi_told++;
    vsnprintf (vi_status, sizeof vi_status, fmt, ap);
    va_end (ap);
}

/* The text has D lines more (or less) now. */
static void
ve_note_lines (long d)
{
    if (d > 2) ve_note ("%ld more lines", d);
    else if (d < -2) ve_note ("%ld fewer lines", -d);
}

static void
ve_beep (void)
{
    /* At most two a second. It goes out behind the next line that is printed. */
    struct timespec now;
    if (!ve->ex || ve->nomsg) return;
    clock_gettime (CLOCK_MONOTONIC, &now);
    long long ms = (long long) now.tv_sec * 1000 + now.tv_nsec / 1000000;
    if (ve->last_beep && ms - ve->last_beep <= 500) return;
    ve->last_beep = ms;
    ve->beeped = 1;
}

/* ---- options ------------------------------------------------------ */

#define VE_NOPT (sizeof vo_defs / sizeof vo_defs[0])

static int
ve_opt_index (const char *name, size_t n)
{
    for (size_t i = 0; i < VE_NOPT; i++)
        if ((strlen (vo_defs[i].name) == n && memcmp (vo_defs[i].name, name, n) == 0)
            || (strlen (vo_defs[i].abbr) == n && memcmp (vo_defs[i].abbr, name, n) == 0))
            return (int) i;
    return -1;
}

static const char *
ve_opt (const char *name)
{
    int i = ve_opt_index (name, strlen (name));
    return i < 0 ? "" : ve->opt[i];
}

static int ve_on (const char *name) { return strcmp (ve_opt (name), "1") == 0; }

static long ve_num (const char *name) { return strtol (ve_opt (name), NULL, 10); }

static void
ve_opt_put (const char *name, const char *value)
{
    int i = ve_opt_index (name, strlen (name));
    if (i < 0) return;
    char *old = ve->opt[i];
    ve->opt[i] = savestring (value);
    free (old);
}

static int ve_cpo (int c) { return strchr (ve_opt ("cpoptions"), c) != NULL; }

static void
ve_compatible (int on)
{
    ve->cp = on;
    for (size_t i = 0; i < VE_NOPT; i++)
        if (vo_defs[i].nocp) {
            char *old = ve->opt[i];
            ve->opt[i] = savestring (on ? vo_defs[i].cp : vo_defs[i].nocp);
            free (old);
        }
    if (on) {
        static const char *const back[] = {
            "backup", "cindent", "copyindent", "delcombine", "expandtab", "gdefault", "incsearch",
            "joinspaces", "preserveindent", "scrolljump", "scrolloff", "shiftround", "sidescrolloff",
            "smartcase", "smartindent", "smarttab", "softtabstop", "textwidth", "tildeop" };
        for (size_t i = 0; i < sizeof back / sizeof *back; i++)
            for (size_t j = 0; j < VE_NOPT; j++)
                if (!strcmp (vo_defs[j].name, back[i])) ve_opt_put (back[i], vo_defs[j].cp);
    }
    ve_opt_put ("compatible", on ? "1" : "0");
}

static long
ve_shiftwidth (void)
{
    long sw = ve_num ("shiftwidth");
    return sw > 0 ? sw : ve_num ("tabstop");
}

/* ---- lines -------------------------------------------------------- */

static inline ve_line *
ve_at (size_t l)
{
    size_t i = l - 1;
    return &ve->v[i < ve->gap ? i : i + ve->gapn];
}

static void
ve_gap_to (size_t i, size_t need)
{
    if (ve->gapn < need) {
        size_t cap = ve->n + need + ve->n / 2 + 64;
        ve_line *v = xmalloc (cap * sizeof *v);
        size_t tail = ve->n - ve->gap;
        if (ve->gap) memcpy (v, ve->v, ve->gap * sizeof *v);
        if (tail) memcpy (v + cap - tail, ve->v + ve->gap + ve->gapn, tail * sizeof *v);
        free (ve->v);
        ve->v = v;
        ve->cap = cap;
        ve->gapn = cap - ve->n;
    }
    if (i < ve->gap)
        memmove (ve->v + i + ve->gapn, ve->v + i, (ve->gap - i) * sizeof *ve->v);
    else if (i > ve->gap)
        memmove (ve->v + ve->gap, ve->v + ve->gap + ve->gapn,
                 (i - ve->gap) * sizeof *ve->v);
    ve->gap = i;
}

static void
ve_lines_add (ve_lines *a, ve_line l)
{
    if (a->n == a->cap) {
        a->cap = a->cap ? a->cap * 2 : 4;
        a->v = xrealloc (a->v, a->cap * sizeof *a->v);
    }
    a->v[a->n++] = l;
}

static ve_line
ve_mkline (const char *s, size_t n)
{
    ve_line l = { xmalloc (n + 1), (uint32_t) n, VE_OWNED };
    if (n) memcpy (l.s, s, n);
    l.s[n] = '\0';
    return l;
}

static void
ve_lines_addstr (ve_lines *a, const char *s, size_t n)
{
    ve_lines_add (a, ve_mkline (s, n));
}

static void
ve_lines_free (ve_lines *a)
{
    for (size_t i = 0; i < a->n; i++)
        if (a->v[i].flags & VE_OWNED) free (a->v[i].s);
    free (a->v);
    memset (a, 0, sizeof *a);
}

/* ---- undo --------------------------------------------------------- */

static void
ve_step_free (ve_step *s)
{
    ve->undo_bytes -= s->bytes;
    for (size_t i = 0; i < s->n; i++) ve_lines_free (&s->v[i].old);
    free (s->v);
}

/* The next change starts a new step for :undo. */
static void ve_sync (void) { ve->open_step = 0; }

static ve_step *
ve_open_step (void)
{
    if (ve->open_step) return &ve->step[ve->curstep - 1];
    while (ve->nstep > ve->curstep) ve_step_free (&ve->step[--ve->nstep]);
    long keep = ve_num ("undolevels");
    if (keep < 1) keep = 1;
    size_t drop = 0;
    while (ve->nstep - drop >= (size_t) keep
           || (ve->undo_bytes > VE_UNDO_BYTES && drop < ve->nstep))
        ve_step_free (&ve->step[drop++]);
    if (drop) {
        memmove (ve->step, ve->step + drop, (ve->nstep - drop) * sizeof *ve->step);
        ve->nstep -= drop;
        ve->curstep -= drop;
        ve->dropped += drop;
    }
    if (ve->nstep == ve->capstep) {
        ve->capstep = ve->capstep ? ve->capstep * 2 : 16;
        ve->step = xrealloc (ve->step, ve->capstep * sizeof *ve->step);
    }
    ve_step *s = &ve->step[ve->nstep++];
    memset (s, 0, sizeof *s);
    s->l = ve->l;
    s->c = ve->c;
    s->state = ve->state;
    s->seq = ++ve->seq_last;
    s->when = time (NULL);
    s->empty = ve->empty;
    ve->curstep = ve->nstep;
    ve->open_step = 1;
    ve->undoing = 0;
    return s;
}

/* Put NEW (its lines are taken over) in the place of the NDEL lines from
   line AT on, and give back what was there. */
static ve_lines
ve_swap (size_t at, size_t ndel, ve_lines *new)
{
    ve_lines old = { NULL, 0, 0 };
    ve_gap_to (at - 1, new->n > ndel ? new->n - ndel : 0);
    if (ndel) {
        old.v = xmalloc (ndel * sizeof *old.v);
        old.n = old.cap = ndel;
        memcpy (old.v, ve->v + ve->gap + ve->gapn, ndel * sizeof *old.v);
    }
    ve->gapn += ndel;
    ve->n -= ndel;
    if (new->n) memcpy (ve->v + ve->gap, new->v, new->n * sizeof *new->v);
    ve->gap += new->n;
    ve->gapn -= new->n;
    ve->n += new->n;
    free (new->v);
    memset (new, 0, sizeof *new);
    ve->tick++;
    if (at < ve->low) ve->low = at;
    return old;
}

static void
ve_replace (size_t at, size_t ndel, ve_lines *new)
{
    if (ndel == 0 && new->n == 0) return;
    ve_step *s = ve_open_step ();
    if (s->n == s->cap) {
        s->cap = s->cap ? s->cap * 2 : 4;
        s->v = xrealloc (s->v, s->cap * sizeof *s->v);
    }
    /* A changed line stays selected by :global. */
    if (ndel == new->n)
        for (size_t i = 0; i < ndel; i++)
            new->v[i].flags |= ve_at (at + i)->flags & VE_MARKED;
    size_t now = new->n, bytes = sizeof (ve_change);
    ve_lines old = ve_swap (at, ndel, new);
    for (size_t i = 0; i < old.n; i++) {
        bytes += sizeof (ve_line) + ((old.v[i].flags & VE_OWNED) ? old.v[i].n : 0);
        old.v[i].flags &= ~VE_MARKED;
    }
    ve_change ch = { at, old, now };
    s->v[s->n++] = ch;
    s->bytes += bytes;
    ve->undo_bytes += bytes;
    ve->state = ve->next_state++;
}

/* Lines were inserted (D > 0) or removed after line L. */
static void
ve_marks_shift (size_t l, long d)
{
    for (int i = 0; i < 256; i++)
        if (ve->mark[i].l > l) ve->mark[i].l = (size_t) ((long) ve->mark[i].l + d);
    if (d >= 0) vw_shift (l + 1, 0, d);
    else vw_shift ((size_t) ((long) l + d) + 1, (size_t) -d, d);
}

static void
ve_marks_deleted (size_t a, size_t b)
{
    vw_shift (a, b - a + 1, -(long) (b - a + 1));
    for (int i = 0; i < 256; i++) {
        if (ve->mark[i].l >= a && ve->mark[i].l <= b) {
            if (i == 1) ve->mark[i].l = a > 1 ? a - 1 : 1;      /* for gw */
            else if (i == '[' || i == ']' || i == '<' || i == '>') {
                ve->mark[i].l = a > ve->n && (i == '<' || i == '>') ? ve->n : a;
                if (i != '<' && i != '>') ve->mark[i].c = 0;
            } else ve->mark[i].l = 0;
        } else if (ve->mark[i].l > b)
            ve->mark[i].l -= b - a + 1;
    }
}

static void
ve_changed_range (size_t a, size_t b)
{
    ve->mark['['].l = a; ve->mark['['].c = 0;
    ve->mark[']'].l = b; ve->mark[']'].c = 0;
    ve->mark['.'].l = a > ve->n ? ve->n : a; ve->mark['.'].c = 0;
}

/* The lines A to B were changed by a command that keeps '[ and ']. */
static void
ve_changed_quietly (size_t a, size_t b)
{
    ve_pos x = ve->mark['['], y = ve->mark[']'];
    ve_changed_range (a, b);
    ve->mark['['] = x;
    ve->mark[']'] = y;
}

static int
ve_can_change (void)
{
    if (ve_on ("modifiable")) return 1;
    ve_error ("E21: Cannot make changes, 'modifiable' is off");
    if (!ve->quiet_err) ve->abort = 2;
    return 0;
}

/* Insert after line L (0: before the first). In an empty buffer the one
   empty line is replaced when TAKE is set. */
static void
ve_insert_lines (size_t l, ve_lines *new)
{
    size_t n = new->n;
    if (!n) return;
    ve_marks_shift (l, (long) n);
    ve_replace (l + 1, 0, new);
    ve->empty = 0;
}

static void
ve_delete_lines (size_t a, size_t b)
{
    ve_lines none = { NULL, 0, 0 };
    if (a == 1 && b == ve->n) {
        ve_lines_addstr (&none, "", 0);
        ve_replace (a, b - a + 1, &none);
        ve->empty = 1;
        ve_note ("--No lines in buffer--");
        for (int i = 0; i < 256; i++) ve->mark[i].l = 0;
        ve_at (1)->flags &= ~VE_MARKED;
    } else {
        ve_replace (a, b - a + 1, &none);
        ve_marks_deleted (a, b);
    }
}

static void
ve_set_line (size_t l, const char *s, size_t n)
{
    ve_lines new = { NULL, 0, 0 };
    ve_lines_addstr (&new, s, n);
    ve_replace (l, 1, &new);
    ve->empty = 0;
}

static size_t
ve_first_nonblank (size_t l)
{
    ve_line *p = ve_at (l);
    size_t c = 0;
    while (c < p->n && (p->s[c] == ' ' || p->s[c] == '\t')) c++;
    if (c == p->n && c) c--;
    return c;
}

static void
ve_goto (size_t l)
{
    if (l > ve->n) l = ve->n;
    if (l < 1) l = 1;
    ve->l = l;
    ve->c = ve_on ("startofline") ? ve_first_nonblank (l) : 0;
}

static void
ve_trail (size_t i)
{
    size_t max = sizeof ve->trail / sizeof *ve->trail;
    if (ve->each || (ve->ntrail && ve->trail[ve->ntrail - 1] == i)) return;
    if (ve->ntrail == max) { memmove (ve->trail, ve->trail + 1, (max - 1) * sizeof i); ve->ntrail--; }
    ve->trail[ve->ntrail++] = i;
}

/* The cursor is about to jump: remember where it was, for '' and CTRL-O.
   :global and :bufdo do that once. */
static void
ve_jump (void)
{
    size_t max = sizeof ve->jump / sizeof ve->jump[0];
    ve_pos at = { ve->l ? ve->l : 1, ve->c };
    if (ve->global || ve->each) return;
    ve_trail (ve->cur);
    ve->before = ve->mark['\''];
    ve->mark['\''] = at;
    if (ve->njump == max) { memmove (ve->jump, ve->jump + 1, (max - 1) * sizeof at); ve->njump--; }
    ve->jump[ve->njump++] = at;
    ve->atjump = ve->njump;
}

/* A jump that went nowhere does not count. */
static void
ve_jump_check (void)
{
    ve_pos *m = &ve->mark['\''];
    if (ve->before.l && (!m->l || (m->l == ve->l && m->c == ve->c))) *m = ve->before;
    ve->before.l = 0;
}

static void
ve_check_cursor (void)
{
    if (ve->l > ve->n) ve->l = ve->n;
    if (ve->l < 1) ve->l = 1;
    ve_line *p = ve_at (ve->l);
    if (ve->c >= p->n) ve->c = p->n ? p->n - 1 : 0;
    if (ve->utf8)
        while (ve->c && ((unsigned char) p->s[ve->c] & 0xc0) == 0x80) ve->c--;
}

/* Undo or redo one step: swap every change of it back. */
static int
ve_undo_step (int redo)
{
    if (redo ? ve->curstep == ve->nstep : ve->curstep == 0) {
        ve_beep ();
        ve_message (redo ? "Already at newest change" : "Already at oldest change");
        return 1;
    }
    ve_step *s = &ve->step[redo ? ve->curstep : ve->curstep - 1];
    size_t top = (size_t) -1, bottom = 0, had = ve->n;
    ve_jump ();
    size_t line = 0, gone = 0, came = 0;
    for (size_t k = 0; k < s->n; k++) {
        ve_change *c = &s->v[redo ? k : s->n - 1 - k];
        size_t put = c->old.n, take = c->now;
        /* The cursor goes to the saved line when that lies in or next to the
           change, else to the first line that differs. */
        if (c->at - 1 < top) {
            if (s->l + 1 >= c->at && s->l <= c->at + put) {
                line = s->l;
                top = line ? line - 1 : 0;
            } else {
                size_t i = 0;
                while (i < put && i < take) {
                    ve_line *x = &c->old.v[i], *y = ve_at (c->at + i);
                    if (x->n != y->n || memcmp (x->s, y->s, x->n)) break;
                    i++;
                }
                if (i < put || (top == (size_t) -1 && k + 1 == s->n)) {
                    top = c->at - 1 + (i < put ? i : 0);
                    line = top + 1;
                }
            }
        }
        ve_lines in = c->old;
        c->old = ve_swap (c->at, take, &in);
        c->now = put;
        if (take > put) {
            long d = (long) (take - put);
            for (int i = 0; i < 256; i++)
                if (ve->mark[i].l > c->at + take - 1) ve->mark[i].l -= (size_t) d;
            vw_shift (c->at + put, (size_t) d, -d);
        } else if (put > take)
            ve_marks_shift (c->at + take - 1, (long) (put - take));
        gone += take;
        came += put;
        if (c->at + put > bottom + 1) bottom = c->at + put - 1;
    }
    char when[40];
    long ago = (long) (time (NULL) - s->when);
    if (ago < 100) snprintf (when, sizeof when, "%ld second%s ago", ago, ago == 1 ? "" : "s");
    else {
        struct tm tm;
        localtime_r (&s->when, &tm);
        strftime (when, sizeof when, ago < 6 * 3600 ? "%H:%M:%S" : "%Y/%m/%d %H:%M:%S", &tm);
    }
    size_t many = came > gone ? came - gone : gone > came ? gone - came : came;
    ve_note ("%zu %s; %s #%zu  %s", many,
             came > gone ? many == 1 ? "more line" : "more lines" : gone > came ? many == 1 ? "line less" : "fewer lines"
             : many == 1 ? "change" : "changes", redo ? "after" : "before", s->seq, when);
    size_t was = s->state;
    int was_empty = s->empty;
    s->state = ve->state;
    s->empty = ve->empty;
    ve->state = was;
    ve->curstep += redo ? 1 : (size_t) -1;
    ve->open_step = 0;
    if (ve->n == 0) {
        ve_lines one = { NULL, 0, 0 };
        ve_lines_addstr (&one, "", 0);
        ve_lines none = ve_swap (1, 0, &one);
        ve_lines_free (&none);
    }
    ve->empty = ve->n == 1 && ve_at (1)->n == 0 && was_empty;
    if (!s->n) line = s->l;
    ve_goto (line ? line : 1);
    ve->c = 0;
    if (ve->l == s->l) ve->c = s->c;
    ve_check_cursor ();
    if (top == (size_t) -1) top = 0;
    size_t first = (size_t) -1;
    for (size_t k = 0; k < s->n; k++) if (s->v[k].at < first) first = s->v[k].at;
    if (!s->n) return 0;
    size_t start = first < had ? first : had;
    if (first > ve->n) first = ve->n;
    if (bottom < first) bottom = first;
    if (bottom > ve->n) bottom = ve->n;
    ve_changed_range (first, bottom);
    ve->mark['['].l = start;
    return 0;
}

static int
ve_undo (long n)
{
    int redo = 0, rc = 0;
    if (ve_cpo ('u')) {
        redo = ve->undoing;
        ve->undoing = !ve->undoing;
    }
    while (n-- > 0 && !rc) rc = ve_undo_step (redo);
    return rc;
}

/* With 'cpoptions' u this goes on in the direction of the last :undo. */
static int
ve_redo (void)
{
    return ve_undo_step (!(ve_cpo ('u') && ve->undoing));
}

/* ---- registers ---------------------------------------------------- */

static void
ve_reg_set (int r, const char *s, size_t n, int lines)
{
    ve_reg *g = &ve->reg[r];
    char *copy = xmalloc (n + 1);
    if (n) memcpy (copy, s, n);
    copy[n] = '\0';
    free (g->s);
    g->s = copy;
    g->n = n;
    g->lines = lines;
    g->set = 1;
}

/* Keep yanked (DELETED 0) or deleted text. NAME 0: no register given. */
static void
ve_reg_store (int name, const char *s, size_t n, int lines, int deleted)
{
    if (name == '_') return;
    if (name >= 'A' && name <= 'Z') {
        int r = name + 32;
        ve_reg *g = &ve->reg[r];
        if (g->set && g->n) {
            /* Lines appended to characters make the whole linewise. */
            size_t extra = lines && g->lines != 1;
            char *all = xmalloc (g->n + n + 3);
            size_t k = g->n;
            memcpy (all, g->s, g->n);
            if (extra) all[k++] = '\n';
            if (n) memcpy (all + k, s, n);
            k += n;
            int l = lines == 1 || g->lines == 1 ? 1 : lines ? lines : g->lines;
            if (l == 1 && lines != 1) all[k++] = '\n';
            ve_reg_set (r, all, k, l);
            free (all);
        } else ve_reg_set (r, s, n, lines);
        ve_reg_set ('"', ve->reg[r].s, ve->reg[r].n, ve->reg[r].lines);
        return;
    }
    if (name && name != '"') { ve_reg_set (name, s, n, lines); }
    else if (!deleted) ve_reg_set ('0', s, n, lines);
    if (deleted) {
        if (lines || memchr (s, '\n', n)) {
            free (ve->reg['9'].s);
            for (int i = '9'; i > '1'; i--) ve->reg[i] = ve->reg[i - 1];
            memset (&ve->reg['1'], 0, sizeof ve->reg['1']);
            ve_reg_set ('1', s, n, lines);
        } else if (!name || name == '"') ve_reg_set ('-', s, n, lines);
    }
    ve_reg_set ('"', s, n, lines);
}

static char *
ve_join_lines (size_t a, size_t b, size_t *out)
{
    size_t n = 0;
    for (size_t i = a; i <= b; i++) n += ve_at (i)->n + 1;
    char *s = xmalloc (n + 1), *p = s;
    for (size_t i = a; i <= b; i++) {
        ve_line *l = ve_at (i);
        if (l->n) memcpy (p, l->s, l->n);
        p += l->n;
        *p++ = '\n';
    }
    *p = '\0';
    *out = n;
    return s;
}

static void
ve_yank (size_t a, size_t b, int name, int deleted)
{
    if (name == '_') return;
    size_t n;
    char *s = ve_join_lines (a, b, &n);
    ve_reg_store (name, s, n, 1, deleted);
    free (s);
}

/* The text of register NAME, including those that are not stored. */
static const char *
ve_reg_get (int name, size_t *n, int *lines)
{
    if (name == 0) name = '"';
    if (name >= 'A' && name <= 'Z') name += 32;
    const char *s = NULL;
    switch (name) {
    case '%': s = ve->path; break;
    case '#': s = vb_alt (); break;
    case ':': s = ve->last_ex; break;
    case '/': s = ve->last_was_subst ? ve->pat_subst : ve->pat_search; break;
    case '.': s = ve->last_insert; break;
    default:
        if (!ve->reg[name & 255].set) return NULL;
        *n = ve->reg[name & 255].n;
        *lines = ve->reg[name & 255].lines;
        return ve->reg[name & 255].s;
    }
    if (!s) return NULL;
    *n = strlen (s);
    *lines = 0;
    return s;
}

static int
ve_reg_valid (int c, int writing)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return 1;
    if (c && strchr ("\"-_", c)) return 1;
    return !writing && c && strchr ("%#:/.", c);
}

/* ---- input -------------------------------------------------------- */

static int
ve_getc (void)
{
    if (ve->ipos < ve->ilen) return (unsigned char) ve->ibuf[ve->ipos++];
    if (ve->ieof) return EOF;
    fflush (stdout);
    if (ve->screen) return vs_input () ? (unsigned char) ve->ibuf[ve->ipos++] : EOF;
    for (;;) {
        ssize_t r = read (STDIN_FILENO, ve->ibuf, sizeof ve->ibuf);
        if (r < 0 && errno == EINTR) { CHECK_TERMSIG; continue; }
        if (r <= 0) { ve->ieof = 1; return EOF; }
        ve->ilen = (size_t) r;
        ve->ipos = 1;
        return (unsigned char) ve->ibuf[0];
    }
}

/* The next line of SRC without its newline, or NULL at the end. On standard
   input a line that ends in a backslash goes on with the next one, the two
   characters staying in the text. */
static char *
ve_getline (ve_src *src, size_t *len)
{
    if (src->kind == VE_NONE) return NULL;
    if (src->kind == VE_TEXT) {
        if (src->s >= src->e) return NULL;
        const char *nl = memchr (src->s, '\n', (size_t) (src->e - src->s));
        const char *end = nl ? nl : src->e;
        size_t n = (size_t) (end - src->s);
        char *s = xmalloc (n + 1);
        memcpy (s, src->s, n);
        s[n] = '\0';
        src->s = nl ? nl + 1 : src->e;
        *len = n;
        return s;
    }
    char *s = NULL;
    size_t n = 0, cap = 0;
    int c;
    while ((c = ve_getc ()) != EOF) {
        if (n + 34 > cap) { cap = cap ? cap * 2 : 128; s = xrealloc (s, cap); }
        /* The editing keys count here, also when nobody types them. */
        if (c == '\r') c = '\n';
        else if (c == 8 || c == 0x7f) {
            if (n) n--;
            if (ve->utf8) while (n && ((unsigned char) s[n] & 0xc0) == 0x80) n--;
            continue;
        } else if (c == 0x15) { n = 0; continue; }
        else if (c == 0x16 || c == 0x11) {
            if ((c = ve_getc ()) == EOF) break;
            if (c != '\n') { s[n++] = (char) c; continue; }
        } else if (c == 0x14 || c == 0x04) {
            /* ^T and ^D: more or less indent */
            size_t in = 0, col = 0, sw = (size_t) ve_shiftwidth (), ts = (size_t) ve_num ("tabstop");
            for (; in < n && (s[in] == ' ' || s[in] == '\t'); in++) col += s[in] == ' ' ? 1 : ts - col % ts;
            col = c == 0x14 ? (col / sw + 1) * sw : col ? (col - 1) / sw * sw : 0;
            size_t k = col;         /* blanks only, as vim */
            if (n - in + k + 34 > cap) { cap = (n + k + 34) * 2; s = xrealloc (s, cap); }
            memmove (s + k, s + in, n - in);
            memset (s, ' ', k);
            n = n - in + k;
            continue;
        }
        if (c == '\n') {
            if (!n || s[n - 1] != '\\' || ve->raw_text) break;
        }
        s[n++] = (char) c;
    }
    /* Text behind the last newline is not run. */
    if (c == EOF) { free (s); return NULL; }
    if (!s) s = xmalloc (1);
    s[n] = '\0';
    *len = n;
    return s;
}

/* The columns of a character. Vim counts <200b> for one that it would show
   that way, also where it writes the character itself. */
static size_t
ve_cells (uint32_t c)
{
    if (c < 0x20 || c == 0x7f) return 2;
    if (c < 0x80) return 1;
    if (c < 0xa0) return 4;
    if (!ve->utf8) return 1;
    if (c == 0x70f || (c >= 0x180b && c <= 0x180e) || (c >= 0x200b && c <= 0x200f)
        || (c >= 0x202a && c <= 0x202e) || (c >= 0x2060 && c <= 0x206f) || c == 0xfeff
        || (c >= 0xfff9 && c <= 0xfffb) || c == 0xfffe || c == 0xffff) return 6;
    int w = wcwidth ((wchar_t) c);
    return w < 0 ? 1 : (size_t) w;
}

/* ---- printing ----------------------------------------------------- */

static void
ve_print_line (size_t l, int number, int list)
{
    ve_line *p = ve_at (l);
    if (ve->quiet) return;
    ve_newline_if_open ();
    list = list || ve_on ("list");
    if (number || ve_on ("number")) printf ("%7zu ", l);
    size_t col = 0;
    long ts = ve_num ("tabstop");
    if (p->n == 0 && !list) putchar (' ');
    for (size_t i = 0; i < p->n; ) {
        uint32_t c;
        int n = vr_decode (ve->utf8, p->s + i, p->n - i, &c);
        if (c == '\t' && !list) {
            size_t to = col + (size_t) ts - col % (size_t) ts;
            for (; col < to; col++) putchar (' ');
        } else if (c < 0x20 || c == 0x7f) {
            putchar ('^');
            putchar ((int) (c ^ 0x40));
            col += 2;
        } else {
            fwrite (p->s + i, 1, (size_t) n, stdout);
            col += ve_cells (c);
        }
        i += (size_t) n;
    }
    if (list) putchar ('$');
    putchar ('\n');
    if (ve->beeped) { putchar ('\a'); ve->beeped = 0; }
    ve->no_reprint = 1;
}

/* ---- child processes ---------------------------------------------- */

/* Run CMD with the shell. IN: text for its input, or NULL to leave it the
   editor's. OUT: collect its output there, or NULL to leave it the editor's.
   MERGE: its error output goes the same way. */
static int
ve_shell (const char *cmd, const char *in, size_t in_n, char **out, size_t *out_n,
          int merge)
{
    int pi[2] = { -1, -1 }, po[2] = { -1, -1 };
    int screen = ve->tostatus && !out;
    fflush (stdout);
    if (screen) vs_leave ();
    if (in && ve_on ("shelltemp")) {
        /* A file, so that programs that look at the size of their input print
           the same as with vim's temporary file. */
        int fd = memfd_create ("vi", MFD_CLOEXEC);
        size_t k = 0;
        while (fd >= 0 && k < in_n) {
            ssize_t w = write (fd, in + k, in_n - k);
            if (w > 0) k += (size_t) w;
            else if (w == 0 || errno != EINTR) { close (fd); fd = -1; }
        }
        if (fd >= 0) { lseek (fd, 0, SEEK_SET); pi[0] = fd; }
    }
    if (in && pi[0] < 0 && pipe2 (pi, O_CLOEXEC) < 0) return ve_error ("E79: %s", strerror (errno));
    if (out && pipe2 (po, O_CLOEXEC) < 0) {
        if (in) { close (pi[0]); if (pi[1] >= 0) close (pi[1]); }
        return ve_error ("E79: %s", strerror (errno));
    }
    bos_child_wait w;
    if (bos_child_wait_begin (&w) < 0) {
        if (in) { close (pi[0]); if (pi[1] >= 0) close (pi[1]); }
        if (out) { close (po[0]); close (po[1]); }
        return ve_error ("E79: %s", strerror (errno));
    }
    pid_t pid = fork ();
    if (pid == 0) {
        bos_child_wait_child (&w);
        restore_original_signals ();
        if (in) dup2 (pi[0], 0);
        if (out) {
            dup2 (po[1], 1);
            if (merge) dup2 (po[1], 2);
        }
        const char *sh = ve_opt ("shell"), *flag = ve_opt ("shellcmdflag");
        execlp (sh, sh, *flag ? flag : "-c", cmd, (char *) NULL);
        fprintf (stderr, "Cannot execute shell %s\n", sh);
        fflush (stderr);
        _exit (127);
    }
    if (in) close (pi[0]);
    if (out) close (po[1]);
    if (pid < 0) {
        int e = errno;
        if (pi[1] >= 0) close (pi[1]);
        if (out) close (po[0]);
        bos_child_wait_end (&w);
        return ve_error ("E79: %s", strerror (e));
    }
    struct sigaction ign = { 0 }, old;
    ign.sa_handler = SIG_IGN;
    sigemptyset (&ign.sa_mask);
    sigaction (SIGPIPE, &ign, &old);
    size_t done = 0, cap = 0;
    if (out) { *out = NULL; *out_n = 0; }
    int wfd = in ? pi[1] : -1, rfd = out ? po[0] : -1;
    if (wfd >= 0) fcntl (wfd, F_SETFL, O_NONBLOCK);
    if (wfd >= 0 && in_n == 0) { close (wfd); wfd = -1; }
    while (wfd >= 0 || rfd >= 0) {
        struct pollfd f[2] = { { wfd, POLLOUT, 0 }, { rfd, POLLIN, 0 } };
        if (poll (f, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (wfd >= 0 && f[0].revents) {
            ssize_t r = write (wfd, in + done, in_n - done);
            if (r > 0) done += (size_t) r;
            if (done == in_n || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                close (wfd);
                wfd = -1;
            }
        }
        if (rfd >= 0 && f[1].revents) {
            if (*out_n + 65536 + 1 > cap) {
                cap = cap ? cap * 2 : 131072;
                *out = xrealloc (*out, cap);
            }
            ssize_t r = read (rfd, *out + *out_n, 65536);
            if (r > 0) *out_n += (size_t) r;
            else if (r == 0 || errno != EINTR) { close (rfd); rfd = -1; }
        }
    }
    sigaction (SIGPIPE, &old, NULL);
    int st = 0;
    while (waitpid (pid, &st, 0) < 0 && errno == EINTR) ;
    bos_child_wait_end (&w);
    if (screen) vs_enter ();
    if (st) {
        int code = WIFEXITED (st) ? WEXITSTATUS (st) : 128 + WTERMSIG (st);
        ve_message ("\nshell returned %d", code);
    }
    return 0;
}

/* ---- files -------------------------------------------------------- */

/* Whether the bytes are UTF-8 as a whole. */
static int
ve_valid_utf8 (const char *s, size_t n)
{
    for (size_t i = 0; i < n; ) {
        if ((unsigned char) s[i] < 0x80) { i++; continue; }
        uint32_t c;
        int k = vr_decode (1, s + i, n - i, &c);
        if (k == 1 || (k == 2 && c < 0x80) || (k == 3 && c < 0x800)
            || (k == 4 && (c < 0x10000 || c > 0x10ffff))) return 0;
        i += (size_t) k;
    }
    return 1;
}

typedef struct { int dos, latin1, bom, noeol, exists; const char *what; } ve_format;

/* ++ff=, ++enc= and ++bin before a file name. */
typedef struct { char ff; char enc; int bin; } ve_fileopts;

/* Split the file contents BUF (taken over, room for one more byte) into lines
   that point into it. Returns 0, or 1 after a message. */
static int
ve_split_file (char *buf, size_t n, ve_lines *out, ve_format *fm, const ve_fileopts *fo)
{
    char *s = buf;
    int bin = fo->bin ? fo->bin > 0 : ve_on ("binary");
    if (ve->utf8 && !bin && fo->enc != 'l') {
        if (n >= 2 && (memcmp (s, "\xff\xfe", 2) == 0 || memcmp (s, "\xfe\xff", 2) == 0)) {
            free (buf);
            ve_unsupported ("a file in UTF-16 or UTF-32");
            return 1;
        }
        if (n >= 3 && memcmp (s, "\xef\xbb\xbf", 3) == 0 && ve_valid_utf8 (s, n)) {
            fm->bom = 1;
            s += 3;
            n -= 3;
        }
    }
    if (ve->utf8 && (fo->enc == 'l' || (fo->enc != 'u' && !ve_valid_utf8 (s, n)))) {
        /* Read as latin1. */
        size_t hi = 0;
        for (size_t i = 0; i < n; i++) hi += (unsigned char) s[i] >= 0x80;
        char *u = xmalloc (n + hi + 1), *p = u;
        for (size_t i = 0; i < n; i++)
            p += vr_encode (1, (unsigned char) s[i], p);
        free (buf);
        buf = s = u;
        n += hi;
        fm->latin1 = 1;
    }
    /* Which line ends: dos when every line has CR LF. */
    const char *ffs = ve_opt ("fileformats");
    int dos = fo->ff == 'd';
    if (!fo->ff && !bin && strstr (ffs, "dos")) {
        const char *q = s, *e = s + n;
        size_t lines = 0;
        dos = n > 0;
        while (dos && q < e) {
            const char *nl = memchr (q, '\n', (size_t) (e - q));
            if (!nl) break;
            if (nl == q || nl[-1] != '\r') dos = 0;
            lines++;
            q = nl + 1;
            /* A long file is judged by its beginning when unix is allowed. */
        }
        if (!lines) dos = 0;
        if (!dos && !strstr (ffs, "unix") && !strstr (ffs, "mac")) dos = 1;
    }
    fm->dos = dos;
    char *q = s, *e = s + n;
    while (q < e) {
        char *nl = memchr (q, '\n', (size_t) (e - q));
        char *end = nl ? nl : e;
        if (!nl) fm->noeol = 1;
        size_t len = (size_t) (end - q);
        if (dos && len && end[-1] == '\r') len--;
        if (len > VE_LINE_MAX) {
            ve_error ("E340: Line is becoming too long");
            free (buf);
            ve_lines_free (out);
            return 1;
        }
        ve_line l = { q, (uint32_t) len, 0 };
        ve_lines_add (out, l);
        q = nl ? nl + 1 : e;
    }
    if (out->n) {
        ve->blocks = xrealloc (ve->blocks, (ve->nblocks + 1) * sizeof *ve->blocks);
        ve->blocks[ve->nblocks++] = buf;
    } else free (buf);
    return 0;
}

/* Read PATH (NULL: descriptor FD) and split it into lines. The contents stay
   in one block. Returns 0, -1 with errno set, or 1 after a message. */
static int
ve_read_file (const char *path, int fd, ve_lines *out, ve_format *fm,
              const ve_fileopts *fo)
{
    memset (fm, 0, sizeof *fm);
    if (path) {
        fd = open (path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        struct stat st;
        if (fstat (fd, &st) == 0 && S_ISDIR (st.st_mode)) {
            close (fd);
            errno = EISDIR;
            return -1;
        }
    }
    fm->exists = 1;
    char *buf = NULL;
    size_t n = 0, cap = 0;
    struct stat st;
    if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode) && st.st_size > 0)
        cap = (size_t) st.st_size + 2;
    for (;;) {
        if (n + 1 >= cap || !buf) {
            if (buf || !cap) cap = cap ? cap * 2 : 65536;
            buf = xrealloc (buf, cap);
        }
        ssize_t r = read (fd, buf + n, cap - n - 1);
        if (r < 0) {
            if (errno == EINTR) { CHECK_TERMSIG; continue; }
            int e = errno;
            if (path) close (fd);
            free (buf);
            errno = e;
            return -1;
        }
        if (r == 0) break;
        n += (size_t) r;
    }
    if (path) close (fd);
    return ve_split_file (buf, n, out, fm, fo);
}

/* Collect lines A to B as the bytes of a file. */
static int
ve_file_bytes (size_t a, size_t b, int whole_end, const ve_fileopts *fo,
               char **out, size_t *out_n)
{
    int dos = fo->ff ? fo->ff == 'd' : strcmp (ve_opt ("fileformat"), "dos") == 0;
    int latin1 = fo->enc ? fo->enc == 'l' : ve->latin1_file;
    int bin = fo->bin ? fo->bin > 0 : ve_on ("binary");
    if (bin) dos = 0;
    if (!ve->utf8) latin1 = 0;
    if (ve->empty) { *out = xmalloc (1); *out_n = 0; return 0; }
    size_t n = 4;
    for (size_t i = a; i <= b; i++) n += ve_at (i)->n + 2;
    char *s = xmalloc (n), *p = s;
    if (a == 1 && ve_on ("bomb") && ve->utf8 && !latin1 && !bin) {
        memcpy (p, "\xef\xbb\xbf", 3);
        p += 3;
    }
    int noeol = whole_end && !ve_on ("endofline")
              && (bin || !ve_on ("fixendofline"));
    for (size_t i = a; i <= b; i++) {
        ve_line *l = ve_at (i);
        if (latin1)
            for (size_t k = 0; k < l->n; ) {
                uint32_t c;
                k += (size_t) vr_decode (1, l->s + k, l->n - k, &c);
                if (c > 0xff) {
                    free (s);
                    return ve_error ("E513: Write error, conversion failed "
                                     "(make 'fenc' empty to override)");
                }
                *p++ = (char) c;
            }
        else if (l->n) { memcpy (p, l->s, l->n); p += l->n; }
        if (i == b && noeol) break;
        if (dos) *p++ = '\r';
        *p++ = '\n';
    }
    *out = s;
    *out_n = (size_t) (p - s);
    return 0;
}

static int
ve_write_all (int fd, const char *s, size_t n)
{
    while (n) {
        ssize_t r = write (fd, s, n);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        s += r;
        n -= (size_t) r;
    }
    return 0;
}

/* Does 'backupskip' name PATH? */
static int
ve_no_backup (const char *path)
{
    char *full = *path == '/' ? strdup (path) : NULL, *list = strdup (ve_opt ("backupskip"));
    if (!full && list) {
        char here[PATH_MAX];
        if (getcwd (here, sizeof here) && asprintf (&full, "%s/%s", here, path) < 0) full = NULL;
    }
    int skip = 0;
    char *rest = list;
    for (char *p; full && rest && !skip && (p = strsep (&rest, ","));)
        skip = *p && fnmatch (p, full, 0) == 0;
    free (full);
    free (list);
    return skip;
}

/* 'backup': keep the N bytes OLD of PATH beside it, with 'backupext'. An
   older backup goes away only when the new one is complete. */
static int
ve_keep_backup (const char *path, const char *old, size_t n, const struct stat *st)
{
    char *name, *temp = NULL;
    if (asprintf (&name, "%s%s", path, ve_opt ("backupext")) < 0) return -1;
    if (asprintf (&temp, "%s.XXXXXX", name) < 0) temp = NULL;
    int fd = temp ? mkstemp (temp) : -1, bad = fd < 0;
    if (!bad) {
        mode_t mode = st->st_mode & 0777;
        /* Without its group, the backup is not for more people than the file. */
        if (st->st_gid != getegid () && fchown (fd, (uid_t) -1, st->st_gid) < 0)
            mode &= ~070 | (mode & 7) << 3;
        bad = ve_write_all (fd, old, n) < 0 || fchmod (fd, mode) < 0;
        if (close (fd) < 0) bad = 1;
        if (!bad) bad = rename (temp, name) < 0;
        if (bad) unlink (temp);
    }
    free (temp);
    free (name);
    return bad ? -1 : 0;
}

/* Write lines A to B. The file keeps its inode, owner, mode and links; when
   writing fails, its old contents are put back. */
static int
ve_write_file (const char *path, size_t a, size_t b, int append, int bang,
               const ve_fileopts *fo)
{
    if (ve->nowrite) return ve_error ("E142: File not written: Writing is disabled by 'write' option");
    int own = ve->path && strcmp (path, ve->path) == 0;
    int whole = a == 1 && b == ve->n;
    struct stat st;
    int exists = stat (path, &st) == 0;
    if (append && !exists && !bang)
        return ve_error ("E212: Can't open file for writing: %s", path);
    if (!append) {
        if (own && !bang && !whole) return ve_error ("E140: Use ! to write partial buffer");
        if (own && !bang && ve_on ("readonly"))
            return ve_error ("E45: 'readonly' option is set (add ! to override)");
        if (exists && !bang && !ve_on ("writeany") && (!own || ve->notedited)) {
            if (S_ISDIR (st.st_mode)) return ve_error ("E17: \"%s\" is a directory", path);
            if (S_ISREG (st.st_mode) || S_ISLNK (st.st_mode))
                return ve_error ("E13: File exists (add ! to override)");
        }
    }
    if (exists && S_ISDIR (st.st_mode)) return ve_error ("E502: \"%s\" is a directory", path);
    if (exists && access (path, W_OK) < 0) {
        /* The owner may write with !, unless 'cpoptions' has W. */
        if (!bang || ve_cpo ('W') || errno != EACCES || st.st_uid != geteuid ())
            return ve_error ("E505: \"%s\" is read-only (add ! to override)", path);
    }
    char *data;
    size_t n;
    if (ve_file_bytes (a, b, b == ve->n, fo, &data, &n) < 0) return -1;
    mode_t restore = 0;
    if (exists && access (path, W_OK) < 0) {
        restore = st.st_mode & 07777;
        if (chmod (path, restore | S_IWUSR) < 0) restore = 0;
    }
    int regular = exists && S_ISREG (st.st_mode);
    int fd = open (path, append ? O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC
                   : (regular ? O_RDWR : O_WRONLY) | O_CREAT | O_CLOEXEC, 0666);
    if (fd < 0 && regular && !append)
        fd = open (path, O_WRONLY | O_CLOEXEC);
    int e = 0;
    if (fd < 0) e = errno;
    else if (append) {
        if (ve_write_all (fd, data, n) < 0) e = errno;
    } else {
        char *old = NULL;
        size_t have = 0;
        int refused = 0;
        if (regular && st.st_size > 0) {
            old = malloc ((size_t) st.st_size);
            while (old && have < (size_t) st.st_size) {
                ssize_t r = read (fd, old + have, (size_t) st.st_size - have);
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                have += (size_t) r;
            }
            lseek (fd, 0, SEEK_SET);
        }
        /* Do not start what could not be undone or lacks its backup. */
        if (regular && !bang && have != (size_t) st.st_size)
            refused = 1;
        if (regular && !refused && ve_on ("backup") && *ve_opt ("backupext") && !ve_no_backup (path)
            && have == (size_t) st.st_size && ve_keep_backup (path, old, have, &st) < 0 && !bang)
            refused = 1;
        if (refused) {
            free (old);
            close (fd);
            if (restore) chmod (path, restore);
            free (data);
            return ve_error ("E509: Cannot create backup file (add ! to override)");
        }
        if (ve_write_all (fd, data, n) < 0
            || ((regular || !exists) && ftruncate (fd, (off_t) n) < 0
                && errno != EINVAL)) {
            e = errno;
            if (have) {
                lseek (fd, 0, SEEK_SET);
                if (ve_write_all (fd, old, have) == 0)
                    (void) !ftruncate (fd, (off_t) have);
            }
        } else if (regular && ve_on ("fsync"))
            (void) fdatasync (fd);
        /* Writing takes the set-user-ID bits away. */
        if (regular && st.st_mode & 06000 && st.st_uid == geteuid ())
            (void) !fchmod (fd, st.st_mode & 07777);
        free (old);
    }
    if (fd >= 0 && close (fd) < 0 && !e) e = errno;
    if (restore) chmod (path, restore);
    free (data);
    if (e) {
        errno = e;
        return ve_error (fd < 0 ? "E212: Can't open file for writing: %s"
                                : "E514: Write error: %s", strerror (e));
    }
    ve->beeped = 0;
    ve_message ("\"%s\" %s%zuL, %zuB %s", path, exists ? "" : "[New] ",
                ve->empty ? 0 : b - a + 1, n, append ? "appended" : "written");
    if (whole && !append && (own || ve_cpo ('+'))) {
        ve->saved = ve->state;
        ve_opt_put ("modified", "0");
        if (own) ve->notedited = 0;
    }
    return 0;
}

static int ve_modified (void) { return ve->state != ve->saved; }

static void
ve_buffer_clear (int marks)
{
    for (size_t i = 0; i < ve->n; i++) {
        ve_line *l = ve_at (i + 1);
        if (l->flags & VE_OWNED) free (l->s);
    }
    while (ve->nstep) ve_step_free (&ve->step[--ve->nstep]);
    ve->curstep = 0;
    ve->open_step = 0;
    for (size_t i = 0; i < ve->nblocks; i++) free (ve->blocks[i]);
    free (ve->blocks);
    ve->blocks = NULL;
    ve->nblocks = 0;
    free (ve->v);
    ve->v = NULL;
    ve->gap = ve->gapn = ve->cap = ve->n = 0;
    ve->dropped = ve->seq_last = 0;
    if (marks) for (int i = 0; i < 256; i++) ve->mark[i].l = 0;
}

/* Make LINES the buffer. */
static void
ve_buffer_set (ve_lines *lines, const ve_format *fm)
{
    ve->empty = lines->n == 0;
    if (ve->empty) ve_lines_addstr (lines, "", 0);
    if (ve->n) {                /* read again: that can be undone */
        ve_sync ();
        ve_replace (1, ve->n, lines);
        ve_sync ();
    } else {
        ve_lines none = ve_swap (1, 0, lines);
        ve_lines_free (&none);
    }
    ve->visual = 0;
    ve->state = ve->saved = ve->next_state++;
    ve->latin1_file = fm->latin1;
    ve_opt_put ("fileformat", fm->dos ? "dos" : "unix");
    ve_opt_put ("endofline", fm->noeol ? "0" : "1");
    ve_opt_put ("bomb", fm->bom ? "1" : "0");
    ve_opt_put ("fileencoding", !ve->utf8 ? "" : fm->latin1 ? "latin1"
                                : fm->exists ? "utf-8" : "");
    ve->mark['['].l = 1;
    ve->mark[']'].l = ve->n;
    ve->mark['\''].l = 1;
    ve->notedited = 0;
}

static void
ve_set_path (char **slot, const char *s)
{
    char *new = s ? savestring (s) : NULL;
    free (*slot);
    *slot = new;
}

#include "vi-buffers.h"

/* Expand % # ~ $VAR and wildcards of a file argument. NULL after an error. */
static char *
ve_filename (const char *arg)
{
    size_t cap = strlen (arg) + 64, n = 0;
    char *out = xmalloc (cap);
    int wild = 0;
#define VE_PUT(str, len) do { size_t l_ = (len); \
        if (n + l_ + 1 > cap) { cap = (n + l_ + 1) * 2; out = xrealloc (out, cap); } \
        memcpy (out + n, (str), l_); n += l_; } while (0)
    const char *p = arg;
    if (*p == '~' && (p[1] == '/' || p[1] == '\0')) {
        const char *h = getenv ("HOME");
        if (h && *h) { VE_PUT (h, strlen (h)); p++; }
    }
    while (*p) {
        if (*p == '\\' && p[1] && strchr (" \t%#$*?[|\"\\~", p[1])) {
            if (strchr ("*?[", p[1])) VE_PUT (p, 1);
            p++;
            VE_PUT (p, 1);
            p++;
        } else if (*p == '%' || (*p == '#' && !(p[1] >= '1' && p[1] <= '9'))) {
            const char *f = *p == '%' ? ve->path : vb_alt ();
            if (!f) {
                free (out);
                ve_error (*p == '%' ? "E499: Empty file name for '%%' or '#', only works with \":p:h\""
                                    : "E194: No alternate file name to substitute for '#'");
                return NULL;
            }
            char *s = savestring (f);
            p++;
            while (*p == ':' && p[1] && strchr ("phtre", p[1])) {
                char *slash = strrchr (s, '/'), *dot;
                switch (p[1]) {
                case 'p':
                    if (s[0] != '/') {
                        char *cwd = getcwd (NULL, 0);
                        if (cwd) {
                            char *full = xmalloc (strlen (cwd) + strlen (s) + 2);
                            sprintf (full, "%s/%s", strcmp (cwd, "/") ? cwd : "", s);
                            free (cwd);
                            free (s);
                            s = full;
                        }
                    }
                    break;
                case 'h':
                    if (!slash) strcpy (s, strlen (s) ? "." : "");
                    else if (slash == s) s[1] = '\0';
                    else *slash = '\0';
                    break;
                case 't': if (slash) memmove (s, slash + 1, strlen (slash)); break;
                case 'r':
                    dot = strrchr (s, '.');
                    if (dot && dot > (slash ? slash + 1 : s)) *dot = '\0';
                    break;
                case 'e':
                    dot = strrchr (s, '.');
                    if (dot && dot > (slash ? slash + 1 : s)) memmove (s, dot + 1, strlen (dot));
                    else *s = '\0';
                    break;
                }
                p += 2;
            }
            VE_PUT (s, strlen (s));
            free (s);
        } else if (*p == '$' && (p[1] == '_' || p[1] == '{' || isalpha ((unsigned char) p[1]))) {
            const char *q = p + 1 + (p[1] == '{'), *e = q;
            while (*e == '_' || isalnum ((unsigned char) *e)) e++;
            char *name = substring (q, 0, (int) (e - q));
            const char *v = getenv (name);
            free (name);
            if (p[1] == '{' && *e == '}') e++;
            if (v) VE_PUT (v, strlen (v));
            else VE_PUT (p, (size_t) (e - p));
            p = e;
        } else if (*p == '`') {
            free (out);
            ve_unsupported ("` in a file name");
            return NULL;
        } else {
            if (strchr ("*?[", *p)) wild = 1;
            VE_PUT (p, 1);
            p++;
        }
    }
#undef VE_PUT
    out[n] = '\0';
    if (wild) {
        glob_t g;
        if (glob (out, 0, NULL, &g) == 0) {
            if (g.gl_pathc > 1 && ve->many) {
                ve_buf all = { NULL, 0, 0 };
                for (size_t i = 0; i < g.gl_pathc; i++) {
                    if (i) ve_buf_add (&all, "\n", 1);
                    ve_buf_add (&all, g.gl_pathv[i], strlen (g.gl_pathv[i]));
                }
                globfree (&g);
                free (out);
                return all.s;
            }
            if (g.gl_pathc > 1) {
                globfree (&g);
                free (out);
                ve_error ("E77: Too many file names");
                return NULL;
            }
            free (out);
            out = savestring (g.gl_pathv[0]);
            globfree (&g);
        }
    }
    return out;
}

/* Take ++opt words off the front of *P. */
static int
ve_fileopts_get (char **p, ve_fileopts *fo)
{
    memset (fo, 0, sizeof *fo);
    while (strncmp (*p, "++", 2) == 0) {
        char *w = *p + 2, *e = w;
        while (*e && *e != ' ' && *e != '\t') e++;
        size_t n = (size_t) (e - w);
        const char *eq = memchr (w, '=', n);
        size_t k = eq ? (size_t) (eq - w) : n;
        const char *v = eq ? eq + 1 : "";
        size_t vn = eq ? (size_t) (e - eq - 1) : 0;
        if ((k == 2 && !memcmp (w, "ff", 2)) || (k == 10 && !memcmp (w, "fileformat", 10))) {
            if (vn == 4 && !memcmp (v, "unix", 4)) fo->ff = 'u';
            else if (vn == 3 && !memcmp (v, "dos", 3)) fo->ff = 'd';
            else if (vn == 3 && !memcmp (v, "mac", 3)) return ve_unsupported ("++ff=mac");
            else return ve_error ("E474: Invalid argument");
        } else if ((k == 3 && !memcmp (w, "enc", 3)) || (k == 8 && !memcmp (w, "encoding", 8))) {
            if ((vn == 5 && !strncasecmp (v, "utf-8", 5)) || (vn == 4 && !strncasecmp (v, "utf8", 4)))
                fo->enc = 'u';
            else if ((vn == 6 && !strncasecmp (v, "latin1", 6))
                     || (vn == 10 && !strncasecmp (v, "iso-8859-1", 10))) fo->enc = 'l';
            else return ve_unsupported ("++enc=%.*s", (int) vn, v);
        } else if (n == 3 && !memcmp (w, "bin", 3)) fo->bin = 1;
        else if (n == 5 && !memcmp (w, "nobin", 5)) fo->bin = -1;
        else if (n == 4 && !memcmp (w, "edit", 4)) ;
        else if (n == 1 && *w == 'p') ;
        else return ve_error ("E474: Invalid argument");
        while (*e == ' ' || *e == '\t') e++;
        *p = e;
    }
    return 0;
}

/* ---- patterns ----------------------------------------------------- */

static const char *
ve_text_line (void *arg, size_t l, size_t *n)
{
    (void) arg;
    if (l < 1 || l > ve->n) return NULL;
    ve_line *p = ve_at (l);
    *n = p->n;
    return p->s;
}

static size_t
ve_text_mark (void *arg, int name, size_t *col)
{
    (void) arg;
    *col = ve->mark[name & 255].c;
    return ve->mark[name & 255].l;
}

static void
ve_text_init (vr_text *t)
{
    memset (t, 0, sizeof *t);
    t->line = ve_text_line;
    t->mark = ve_text_mark;
    t->utf8 = ve->utf8;
    t->isk_latin1 = strstr (ve_opt ("iskeyword"), "192-255") != NULL;
    t->cur_l = ve->l;
    t->cur_c = ve->c;
}

/* Compile PAT; empty means the last one (WHICH 's' the last of :substitute,
   '/' the last search, 0 whichever came last). MAGIC 0/1, -1 the option. IC:
   1 or -1 for the flags i and I. */
static int
ve_compile (vr_prog *g, const char *pat, int which, int ic, int magic, int subst)
{
    if (!*pat) {
        pat = which == 's' ? ve->pat_subst : which == '/' ? ve->pat_search
            : ve->last_was_subst ? ve->pat_subst : ve->pat_search;
        if (!pat) {
            if (which == 's') return ve_error ("E33: No previous substitute regular expression");
            return ve_error ("E35: No previous regular expression");
        }
    }
    char *keep = savestring (pat);
    if (subst != 2) {
        free (ve->pat_search);
        ve->pat_search = savestring (keep);
    }
    if (subst) {
        free (ve->pat_subst);
        ve->pat_subst = savestring (keep);
    }
    ve->last_was_subst = subst != 0;
    vr_opts o;
    memset (&o, 0, sizeof o);
    o.utf8 = ve->utf8;
    o.icase = ic ? ic > 0 : ve_on ("ignorecase");
    o.scase = ic ? 0 : ve_on ("smartcase");
    o.magic = magic < 0 ? ve_on ("magic") : magic;
    o.cpo_l = ve_cpo ('l');
    o.tilde = ve->sub ? ve->sub : "";
    if (!ve->sub || !ve->sub_n)
        for (const char *q = keep; *q; q++) {
            if (*q == '\\' && q[1]) { if (*++q != '~' || o.magic) continue; }
            else if (*q != '~' || !o.magic) continue;
            free (keep);
            return ve_error ("E33: No previous substitute regular expression");
        }
    o.tilde_len = ve->sub ? ve->sub_n : 0;
    int rc = vr_compile (g, keep, strlen (keep), &o);
    free (keep);
    if (rc < 0) {
        if (strstr (g->err, "not supported")) return ve_unsupported ("%s", g->err);
        return ve_error ("%s", g->err);
    }
    return 0;
}

/* Skip a pattern up to the delimiter DELIM or the end of the string. */
static char *
ve_skip_pattern (char *p, int delim, int magic)
{
    for (; *p && *p != delim; p++) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'v' || *p == 'm') magic = 1;
            else if (*p == 'M' || *p == 'V') magic = 0;
            else if (*p == '[' && !magic) goto bracket;
            continue;
        }
        if (*p == '[' && magic) {
            char *q;
        bracket:
            q = p + 1;
            if (*q == '^') q++;
            if (*q == ']' || *q == '-') q++;
            while (*q && *q != ']') {
                if (*q == '\\' && q[1] && (strchr ("]^\\-", q[1])
                                          || (!ve_cpo ('l') && strchr ("nretbdoxuU", q[1])))) q++;
                else {
                    int k, n = vr_named (q, q + strlen (q), &k);
                    if (n) q += n - 1;
                }
                q++;
            }
            if (!*q) return q;
            p = q;
        }
    }
    return p;
}

/* The pattern text between S and E; the delimiter loses its backslash. */
static char *
ve_pattern_text (const char *s, const char *e, int delim)
{
    char *out = xmalloc ((size_t) (e - s) + 1), *q = out;
    while (s < e) {
        if (*s == '\\' && s + 1 < e) {
            if (s[1] == delim && delim != '/' && !strchr ("|&<>(){}+=?@~.*[]^$%", delim)) s++;
            else if (s[1] == delim && (delim == '/' || delim == '?')) s++;
            else *q++ = *s++;
        }
        *q++ = *s++;
    }
    *q = '\0';
    return out;
}

/* Search from the cursor. DIR 1 or -1. In an address the current line is
   left out until the search wraps (WHOLE). Returns 1 and sets *L, *C. */
static int
ve_search (vr_prog *g, int dir, size_t l, size_t c, int whole, size_t *ol, size_t *oc,
           size_t *el, size_t *ec)
{
    vr_text t;
    ve_text_init (&t);
    int ws = ve_on ("wrapscan"), rc = 0;
    for (size_t i = 0; i <= ve->n; i++) {
        size_t line;
        if (l == 0 && dir > 0 && i == 0) continue;
        if (dir > 0) {
            line = l + i;
            if (line > ve->n) { if (!ws) break; line -= ve->n; if (ve->silent) ve->beeped = 0; }
        } else {
            if (i >= l) { if (!ws) break; line = l + ve->n - i; if (line > ve->n) line -= ve->n; }
            else line = l - i;
        }
        if (i == 0 && whole) continue;
        if ((i & 1023) == 0) QUIT;
        if (!vr_text_begin (&t, line)) break;
        size_t from = 0, limit = (size_t) -1;
        if (i == 0) { if (dir > 0) from = c; else limit = c; }
        vr_match m, best;
        int got = 0;
        for (;;) {
            size_t len = ve_at (line)->n;
            int r = from <= len ? vr_find (g, &t, from, &m) : 0;
            if (r < 0) { ve_unsupported ("a pattern that takes so many steps"); rc = -1; break; }
            if (!r) break;
            if (dir > 0) {
                if (i == 0 && m.start[0] == c && l == line) {   /* not at the cursor */
                    if (from >= len) break;
                    uint32_t ch;
                    from += (size_t) vr_decode (ve->utf8, t.buf + from, t.len - from, &ch);
                    continue;
                }
                best = m; got = 1;
                break;
            }
            if (m.start[0] >= limit) break;
            best = m; got = 1;
            size_t next = m.start[0] >= from ? m.start[0] : from;
            if (next >= len) break;
            uint32_t ch;
            from = next + (size_t) vr_decode (ve->utf8, t.buf + next, t.len - next, &ch);
        }
        if (rc < 0) break;
        if (got) {
            size_t a, b;
            vr_where (&t, best.start[0], &a, &b);
            *ol = line + a; *oc = b;
            if (el) {
                vr_where (&t, best.end[0], &a, &b);
                *el = line + a; *ec = b;
            }
            rc = 1;
            break;
        }
    }
    vr_text_free (&t);
    if (rc == 1 && *ol > ve->n) { *ol = ve->n; *oc = ve_at (ve->n)->n; }
    return rc;
}

/* ---- :substitute -------------------------------------------------- */

/* The case changes \u \l (one character) and \U \L (until \E). */
typedef struct { ve_buf *out; char one, all; } ve_case;

static void
ve_put_case (ve_case *k, uint32_t c)
{
    char tmp[4];
    char f = k->one ? k->one : k->all;
    k->one = 0;
    if (f == 'u') c = vr_upper (ve->utf8, c);
    else if (f == 'l') c = vr_lower (ve->utf8, c);
    ve_buf_add (k->out, tmp, (size_t) vr_encode (ve->utf8, c, tmp));
}

/* Append the replacement SUB for match M of T. In OUT a '\n' byte starts a
   new line; a NUL stays a NUL. */
static void
ve_expand_sub (const char *sub, size_t n, const vr_text *t, const vr_match *m,
               int magic, ve_buf *out)
{
    ve_case k = { out, 0, 0 };
    /* An expression has no value without the expression language. */
    if (n >= 2 && sub[0] == '\\' && sub[1] == '=') return;
    for (size_t i = 0; i < n; ) {
        unsigned char c = (unsigned char) sub[i];
        int group = -1;
        if (c == '&' && magic) { group = 0; i++; }
        else if (c == '\\' && i + 1 < n) {
            char x = sub[i + 1];
            i += 2;
            if (x == '&' && !magic) group = 0;
            else if (x >= '0' && x <= '9') group = x - '0';
            else if (x == 'u' || x == 'l') { k.one = x; continue; }
            else if (x == 'U' || x == 'L') { k.all = x == 'U' ? 'u' : 'l'; k.one = 0; continue; }
            else if (x == 'e' || x == 'E') { k.one = k.all = 0; continue; }
            else if (x == 'n' || x == '\n') { ve_put_case (&k, 0); continue; }
            else if (x == 'r') { ve_buf_add (out, "\n", 1); continue; }
            else if (x == 't') { ve_put_case (&k, '\t'); continue; }
            else if (x == 'b') { ve_put_case (&k, 8); continue; }
            else {
                uint32_t ch;
                i--;
                i += (size_t) vr_decode (ve->utf8, sub + i, n - i, &ch);
                ve_put_case (&k, ch);
                continue;
            }
        } else if (c == '\r') { ve_buf_add (out, "\n", 1); i++; continue; }
        else if (c == '\n') { ve_put_case (&k, 0); i++; continue; }
        if (group < 0) {
            uint32_t ch;
            i += (size_t) vr_decode (ve->utf8, sub + i, n - i, &ch);
            ve_put_case (&k, ch);
            continue;
        }
        size_t a = m->start[group], b = m->end[group];
        if (a == VR_NONE || b == VR_NONE) continue;
        while (a < b) {
            uint32_t ch;
            if (t->buf[a] == '\n') { ve_buf_add (out, "\n", 1); a++; continue; }
            a += (size_t) vr_decode (ve->utf8, t->buf + a, b - a, &ch);
            ve_put_case (&k, ch);
        }
    }
}

/* Replace ~ by the previous replacement string. */
static char *
ve_expand_tilde (const char *s, size_t n, int magic, size_t *out_n)
{
    ve_buf b = { NULL, 0, 0 };
    ve_buf_add (&b, "", 0);
    for (size_t i = 0; i < n; ) {
        if ((s[i] == '~' && magic) || (s[i] == '\\' && i + 1 < n && s[i + 1] == '~' && !magic)) {
            if (ve->sub) ve_buf_add (&b, ve->sub, ve->sub_n);
            i += magic ? 1 : 2;
        } else if (s[i] == '\\' && i + 1 < n) {
            if (s[i + 1] == '~' && magic) { ve_buf_add (&b, "~", 1); i += 2; }
            else { ve_buf_add (&b, s + i, 2); i += 2; }
        } else ve_buf_add (&b, s + i++, 1);
    }
    *out_n = b.n;
    return b.s;
}

/* Ask about one match for the c flag: y n a q l. EOF ends the editor. */
static int
ve_confirm (size_t line, size_t col)
{
    if (ve->screen) return vs_confirm (line, col);
    if (!ve->silent) {
        ve_print_line (line, 0, 0);
        printf ("%*s^", (int) (col > 200 ? 200 : col), "");
    }
    for (;;) {
        if (!ve->silent) { printf ("replace with %s (y/n/a/q/l)?", ve->sub ? ve->sub : ""); fflush (stdout); }
        /* An answer is a line; its first character counts. */
        int c = ve_getc (), more = c;
        while (more != EOF && more != '\n') more = ve_getc ();
        if (c == EOF) { ve->quit = 1; return 'q'; }
        if (strchr ("ynaql", c) && c) return c;
        if (c == 27) return 'q';
    }
}

/* Run the prepared substitution over lines A to B. Returns the number of
   matches, or -1. *LASTP is the last line that was changed. */
static long
ve_substitute (vr_prog *g, size_t a, size_t b, int magic, int count_only, size_t *lastp)
{
    vr_text t;
    long hits = 0;
    int ask = ve->s_ask, stop = 0, slow = 0;
    size_t from = 0, to = 0;
    ve_text_init (&t);
    ve->s_found = 0;
    vi_sub_lines = 0;
    *lastp = 0;
    for (size_t l = a; l <= b && l <= ve->n && !stop && !ve->quit; l++) {
        if (((l - a) & 1023) == 0 && ve->cwd < 0) QUIT;
        if (!vr_text_begin (&t, l)) break;
        /* CUR is the line the text starts at; lines L to CUR are replaced
           together. The text before COPY is already in OUT. */
        size_t cur = l, copy = 0, next = 0, prev = VR_NONE;
        size_t lend = ve_at (cur)->n;
        int changed = 0, again = 1;
        ve_buf out = { NULL, 0, 0 };
        while (again || ve->s_all) {
            again = 0;
            vr_match m;
            int r = next <= lend ? vr_find (g, &t, next, &m) : 0;
            if (r < 0) { slow = 1; break; }
            if (!r) break;
            size_t s = m.start[0], e = m.end[0], el, ec;
            if (s == e && prev == s) {
                /* An empty match right behind the last one: step on. */
                if (s >= lend) break;
                uint32_t ch;
                next = s + (size_t) vr_decode (ve->utf8, t.buf + s, t.len - s, &ch);
                if (next >= lend && !g->multiline) break;
                again = 1;
                continue;
            }
            int yes = 1;
            ve->s_found = 1;
            if (count_only) { hits++; yes = 0; }
            else if (ask) {
                int c = ve_confirm (cur, s);
                yes = c == 'y' || c == 'a' || c == 'l';
                if (c == 'a') ask = 0;
                if (c == 'q' || c == 'l') stop = 1;
            }
            if (yes) {
                hits++;
                changed = 1;
                ve_buf_add (&out, t.buf + copy, s - copy);
                ve_expand_sub (ve->sub, ve->sub_n, &t, &m, magic, &out);
                copy = e;
            }
            prev = next = e;
            vr_where (&t, e, &el, &ec);
            if (el > 0) {
                if (!yes) ve_buf_add (&out, t.buf + copy, e - copy);
                cur += el;
                copy = next = prev = ec;
                if (cur > ve->n) { cur = ve->n; copy = ve_at (cur)->n; break; }
                vr_text_begin (&t, cur);
                lend = ve_at (cur)->n;
                /* The rest of a joined line gets its own turn without g. */
                if (cur > b) break;
                again = 1;
            } else if (next >= lend && !g->multiline) break;
            if (stop) break;
        }
        if (slow) { free (out.s); break; }
        if (changed) {
            vi_sub_lines++;
            ve_line *p = ve_at (cur);
            ve_buf_add (&out, p->s + copy, p->n - copy);
            ve_lines new = { NULL, 0, 0 };
            char *q = out.s, *end = out.s + out.n;
            for (;;) {
                char *nl = memchr (q, '\n', (size_t) (end - q));
                size_t len = (size_t) ((nl ? nl : end) - q);
                if (len > VE_LINE_MAX) len = VE_LINE_MAX;
                ve_lines_addstr (&new, q, len);
                if (!nl) break;
                q = nl + 1;
            }
            size_t was = cur - l + 1, now = new.n;
            if (!from) ve_jump ();
            int marked = ve_at (l)->flags & VE_MARKED;
            ve_replace (l, was, &new);
            if (marked && now != was) {
                /* For :global the last piece is still that line. */
                ve_at (l)->flags &= ~VE_MARKED;
                ve_at (l + now - 1)->flags |= VE_MARKED;
            }
            ve->empty = 0;
            if (now != was) ve_marks_shift (cur, (long) now - (long) was);
            b = b + now - was;
            if (!from) from = l;
            l = l + now - 1;
            to = l;
        } else l = cur;
        free (out.s);
    }
    vr_text_free (&t);
    if (from) {
        ve_changed_range (from, to);
        *lastp = to;
    }
    if (slow)
        return ve_unsupported ("a pattern that takes so many steps");
    return hits;
}

/* ---- commands ----------------------------------------------------- */

typedef struct {
    size_t a, b;                /* the range */
    int naddr;
    int bang;
    char *arg;
    char *next;                 /* the command after | */
    int reg;
    long count;                 /* -1: none */
    int nu, list, print;        /* flags # l p */
    ve_src *src;
    char *cmd;                  /* the command name as typed */
} ve_cmd;

static char *
ve_skipwhite (char *p)
{
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

/* One address. Returns 1 when there was one, 0 for none, -1 on error. */
static int
ve_address (char **pp, size_t *out)
{
    char *p = ve_skipwhite (*pp);
    long l = -1;
    if (*p == '.') { l = (long) ve->l; p++; }
    else if (*p == '$') { l = (long) ve->n; p++; }
    else if (*p >= '0' && *p <= '9') {
        l = 0;
        while (*p >= '0' && *p <= '9') {
            l = l * 10 + (*p++ - '0');
            if (l > 0x7fffffff) l = 0x7fffffff;
        }
    } else if (*p == '\'') {
        p++;
        if (!*p) return ve_error ("E20: Mark not set");
        int m = (unsigned char) *p++;
        if (m == '`') m = '\'';
        if (!((m >= 'a' && m <= 'z') || (m >= 'A' && m <= 'Z') || strchr ("'[]<>.", m)))
            return ve_error ("E78: Unknown mark");
        l = (long) ve->mark[m].l;
        if (l == 0) return ve_error ("E20: Mark not set");
        if (l > (long) ve->n) return ve_error ("E19: Mark has invalid line number");
    } else if (*p == '/' || *p == '?' || *p == '\\') {
        size_t from = ve->l, line, col;
        for (;;) {
            /* Several patterns may follow each other. */
            int d = *p, which = 0;
            char *text;
            if (d == '\\') {
                p++;
                if (*p == '&') which = 's';
                else if (*p == '/' || *p == '?') which = '/';
                else return ve_error ("E10: \\ should be followed by /, ? or &");
                d = *p == '?' ? '?' : '/';
                p++;
                text = savestring ("");
            } else {
                char *e = ve_skip_pattern (p + 1, d, ve_on ("magic"));
                text = ve_pattern_text (p + 1, e, d);
                p = *e ? e + 1 : e;
            }
            vr_prog g;
            int rc = ve_compile (&g, text, which, 0, -1, 0);
            if (rc == 0) {
                ve->back = d == '?';
                rc = ve_search (&g, d == '/' ? 1 : -1, from, 0, 1, &line, &col, NULL, NULL);
                vr_free (&g);
                if (rc == 0)
                    ve_error ("E486: Pattern not found: %s", *text ? text : ve->pat_search);
            }
            free (text);
            if (rc <= 0) return -1;
            l = (long) line;
            if (*p == '+' || *p == '-' || (*p >= '0' && *p <= '9')) {
                /* An offset right behind the pattern stays in the text. */
                int back = *p == '-';
                if (*p == '+' || *p == '-') p++;
                long k = *p >= '0' && *p <= '9' ? 0 : 1;
                while (*p >= '0' && *p <= '9') {
                    k = k * 10 + (*p++ - '0');
                    if (k > 0x7fffffff) k = 0x7fffffff;
                }
                l = back ? l - k : l + k;
                if (l < 1) l = 1;
                if (l > (long) ve->n) l = (long) ve->n;
                line = (size_t) l;
            }
            from = line;
            if (*p != '/' && *p != '?' && *p != '\\') break;
        }
    }
    int seen = l >= 0;
    for (;;) {
        p = ve_skipwhite (p);
        if (*p != '+' && *p != '-' && !(*p >= '0' && *p <= '9')) break;
        if (!seen) l = (long) ve->l;
        int sign = *p == '-' ? -1 : 1;
        if (*p == '+' || *p == '-') p++;
        long n = 1;
        if (*p >= '0' && *p <= '9') {
            n = 0;
            while (*p >= '0' && *p <= '9') {
                n = n * 10 + (*p++ - '0');
                if (n > 0x7fffffff) n = 0x7fffffff;
            }
        }
        l += sign * n;
        seen = 1;
    }
    *pp = p;
    if (!seen) return 0;
    if (l < 0) return ve_error ("E16: Invalid range");
    *out = (size_t) l;
    return 1;
}

/* The range before a command. Returns 0, or -1 on error. */
static int
ve_range (char **pp, ve_cmd *c)
{
    char *p = *pp;
    int rc = 0;
    c->a = c->b = ve->l;
    c->naddr = 0;
    for (;;) {
        size_t v = ve->l;
        c->a = c->b;
        p = ve_skipwhite (p);
        int r = ve_address (&p, &v);
        if (r < 0) { rc = -1; break; }
        if (r == 0) {
            if (*p == '%') {
                p++;
                c->a = 1;
                c->b = ve->n;
                c->naddr++;
            } else if (*p == '*' && !ve_cpo ('*')) {
                p++;
                c->a = ve->mark['<'].l;
                c->b = ve->mark['>'].l;
                c->naddr++;
                if (!c->a) { ve_error ("E20: Mark not set"); rc = -1; break; }
            } else c->b = v;
        } else { c->b = v; c->naddr++; }
        p = ve_skipwhite (p);
        if (*p == ';') { if (c->b <= ve->n) { ve->l = c->b; ve->c = 0; } }
        else if (*p != ',') break;
        if (r == 0 && c->naddr == 0) c->naddr = 1;
        p++;
        /* A comma with nothing before it stands for the current line. */
        if (r == 0 || c->naddr == 0) c->naddr = c->naddr ? c->naddr : 1;
        char *q = ve_skipwhite (p);
        if (!*q || (!strchr (".$0123456789'/?\\+-%*,;", *q))) {
            c->a = c->b;
            c->b = ve->l;
            c->naddr++;
            break;
        }
    }
    if (c->naddr == 1) {
        /* One address, unless it was %, is both ends. */
        char *q = ve_skipwhite (*pp);
        if (*q != '%' && !(*q == '*' && !ve_cpo ('*')) && !memchr (*pp, ',', (size_t) (p - *pp))
            && !memchr (*pp, ';', (size_t) (p - *pp))) c->a = c->b;
    }
    *pp = p;
    return rc;
}

/* Cut ARG at a newline; a backslash before one keeps it, for :g and !. */
static void
ve_cut_line (ve_cmd *c)
{
    char *w = c->arg;
    for (char *p = c->arg; *p; p++) {
        if (*p == '\\' && p[1] == '\n') p++;
        else if (*p == '\n') { c->next = p + 1; break; }
        *w++ = *p;
    }
    *w = '\0';
}

/* Cut ARG at | or a newline (and at " when COMMENT is set) and take the
   backslash off \|. */
static void
ve_cut (ve_cmd *c, int comment)
{
    char *w = c->arg;
    for (char *p = c->arg; *p; p++) {
        if (*p == 0x16 && p[1]) { *w++ = *p++; *w++ = *p; continue; }
        if (*p == '\\' && p[1] == '|') { *w++ = '|'; p++; continue; }
        if (*p == '|' || *p == '\n') { c->next = p + 1; break; }
        if (*p == '"' && comment) {
            char *nl = strchr (p, '\n');
            if (nl) c->next = nl + 1;
            break;
        }
        *w++ = *p;
    }
    *w = '\0';
}

static void
ve_trim (char *s)
{
    size_t n = strlen (s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t') && !(n > 1 && s[n - 2] == '\\'))
        s[--n] = '\0';
}

/* [x] [count] [flags] behind a command, then the end. HAVE: which are taken:
   'x' a register, 'n' a count, 'f' the flags. */
static int
ve_tail (ve_cmd *c, const char *have)
{
    char *p = ve_skipwhite (c->arg);
    c->count = -1;
    if (strchr (have, 'x') && *p && !(*p >= '0' && *p <= '9') && ve_reg_valid ((unsigned char) *p, 1)
        && !(*p == '"' && (p[1] == '\0' || p[1] == ' '))) {
        c->reg = (unsigned char) *p++;
        p = ve_skipwhite (p);
    }
    if (strchr (have, 'n') && *p >= '0' && *p <= '9') {
        long n = 0;
        while (*p >= '0' && *p <= '9') {
            n = n * 10 + (*p++ - '0');
            if (n > 0x7fffffff) n = 0x7fffffff;
        }
        c->count = n;
        if (n == 0) return ve_error ("E939: Positive count required");
        p = ve_skipwhite (p);
    }
    if (strchr (have, 'f'))
        while (*p && strchr ("lp#", *p)) {
            if (*p == 'l') c->list = 1;
            else if (*p == '#') c->nu = 1;
            c->print = 1;
            p++;
            while (*p == ' ' || *p == '\t') p++;
        }
    if (*p == '"') return 0;
    if (*p) return ve_error ("E488: Trailing characters: %s", p);
    return 0;
}

/* Apply a count to the range: that many lines from its last one on. */
static void
ve_count_range (ve_cmd *c)
{
    if (c->count > 0) {
        c->a = c->b;
        c->b = c->a + (size_t) c->count - 1;
        if (c->b > ve->n) c->b = ve->n;
    }
}

static void
ve_print_flags (ve_cmd *c)
{
    if (c->print && !ve->empty) ve_print_line (ve->l, c->nu, c->list);
}

static int
ve_no_file (void)
{
    return ve_error ("E32: No file name");
}

static char *
ve_run_command_text (const char *arg)
{
    /* % # and ! stand for the file names and the last command. */
    ve_buf b = { NULL, 0, 0 };
    ve_buf_add (&b, "", 0);
    for (const char *p = arg; *p; p++) {
        if (*p == '\\' && p[1] && strchr ("%#!", p[1])) { ve_buf_add (&b, ++p, 1); continue; }
        if (*p == '!') {
            if (!ve->last_shell) {
                free (b.s);
                ve_error ("E34: No previous command");
                return NULL;
            }
            ve_buf_add (&b, ve->last_shell, strlen (ve->last_shell));
        } else if (*p == '%' || (*p == '#' && !(p[1] >= '0' && p[1] <= '9'))) {
            const char *q = p + 1;
            while (*q == ':' && q[1] && strchr ("phtre", q[1])) q += 2;
            if (*p == '#' && !vb_alt ()) {
                free (b.s);
                ve_error ("E194: No alternate file name to substitute for '#'");
                return NULL;
            }
            if (*p == '%' && !ve->path) {
                free (b.s);
                ve_error ("E499: Empty file name for '%%' or '#', only works with \":p:h\"");
                return NULL;
            }
            char *spec = substring (p, 0, (int) (q - p));
            char *f = ve_filename (spec);
            free (spec);
            if (!f) { free (b.s); return NULL; }
            ve_buf_add (&b, f, strlen (f));
            free (f);
            p = q - 1;
        } else ve_buf_add (&b, p, 1);
    }
    free (ve->last_shell);
    ve->last_shell = savestring (b.s);
    return b.s;
}

static void
ve_split_text (char *s, size_t n, ve_lines *out)
{
    char *e = s + n;
    while (s < e) {
        char *nl = memchr (s, '\n', (size_t) (e - s));
        size_t len = (size_t) ((nl ? nl : e) - s);
        ve_lines_addstr (out, s, len);
        s = nl ? nl + 1 : e;
    }
}

/* Text that a program wrote: valid UTF-8 or taken as latin1. */
static void
ve_split_output (char *s, size_t n, ve_lines *out)
{
    if (ve->utf8 && !ve_valid_utf8 (s, n)) {
        char *u = xmalloc (n * 2 + 1), *p = u;
        for (size_t i = 0; i < n; i++) p += vr_encode (1, (unsigned char) s[i], p);
        ve_split_text (u, (size_t) (p - u), out);
        free (u);
    } else ve_split_text (s, n, out);
}

/* :[range]!cmd */
static int
ve_cmd_bang (ve_cmd *c)
{
    if (ve->restricted)
        return ve_error ("E145: Shell commands and some functionality not allowed in rvim");
    char *cmd = ve_run_command_text (c->arg);
    if (!cmd) return -1;
    if (!c->naddr) {
        ve_newline_if_open ();
        ve->no_reprint = 1;
        int rc = ve_shell (cmd, NULL, 0, NULL, NULL, 0);
        free (cmd);
        return rc;
    }
    if (!ve_can_change ()) { free (cmd); return -1; }
    size_t n, on;
    char *in = ve_join_lines (c->a, c->b, &n), *out;
    if (ve->empty) n = 0;
    int rc = ve_shell (cmd, in, n, &out, &on, ve_on ("shelltemp"));
    free (in);
    free (cmd);
    if (rc < 0) return -1;
    ve_lines new = { NULL, 0, 0 };
    ve_split_output (out ? out : (char *) "", on, &new);
    free (out);
    size_t count = new.n, was = c->b - c->a + 1;
    ve_goto (ve_cpo ('R') ? c->b : c->a);       /* where :undo goes */
    if (count) {
        size_t keep = c->b;
        ve_insert_lines (c->b, &new);
        size_t last = ve->n;
        ve_delete_lines (c->a, keep);
        (void) last;
        (void) was;
        ve_changed_range (c->a, c->a + count - 1);
        ve_goto (c->a);
    } else {
        ve_delete_lines (c->a, c->b);
        ve_goto (c->a > ve->n ? ve->n : c->a);
        ve_changed_range (ve->l, ve->l);
    }
    return 0;
}

static int
ve_cmd_read (ve_cmd *c)
{
    if (!ve_can_change ()) return -1;
    char *arg = ve_skipwhite (c->arg);
    ve_lines new = { NULL, 0, 0 };
    char *owned = NULL;
    int from_file = 0;
    if (c->bang || *arg == '!') {
        if (!c->bang) arg++;
        if (ve->restricted)
            return ve_error ("E145: Shell commands and some functionality not allowed in rvim");
        char *cmd = ve_run_command_text (arg);
        if (!cmd) return -1;
        size_t n;
        int rc = ve_shell (cmd, NULL, 0, &owned, &n, ve_on ("shelltemp"));
        free (cmd);
        if (rc < 0) return -1;
        ve_split_output (owned ? owned : (char *) "", n, &new);
        free (owned);
    } else {
        ve_cut (c, 1);
        arg = ve_skipwhite (c->arg);
        ve_fileopts fo;
        if (ve_fileopts_get (&arg, &fo) < 0) return -1;
        ve_trim (arg);
        char *f = *arg ? ve_filename (arg) : ve->path ? savestring (ve->path) : NULL;
        if (!f) return *arg ? -1 : ve_no_file ();
        ve_format fm;
        int rc = ve_read_file (f, -1, &new, &fm, &fo);
        if (rc < 0) {
            if (errno == EISDIR) ve_error ("\"%s\" is a directory", f);
            else if (errno == ENOENT) ve_error ("E484: Can't open file %s", f);
            else ve_error ("E485: Can't read file %s", f);
        } else if (rc == 0) {
            ve_message ("\"%s\" %zuL", f, new.n);
            if (*arg && (!vb_alt () || strcmp (f, ve->path ? ve->path : ""))) vb_set_alt (f);
        }
        free (f);
        if (rc) return -1;
        from_file = 1;
    }
    size_t at = c->b, n = new.n;
    if (!n) {
        free (new.v);
        /* Reading nothing is an error for a file; a command without output
           leaves the buffer changed. */
        if (from_file || ve->empty) ve->err |= *arg != 0;
        if (!from_file) ve->state = ve->next_state++;
        return 0;
    }
    int was_empty = ve->empty;
    ve_insert_lines (at, &new);
    size_t first = at + 1, last = at + n;
    if (was_empty && from_file && ve->ex) {
        /* ex drops the empty line of a buffer without text. */
        size_t drop = at == 0 ? ve->n : 1;
        if (ve_at (drop)->n == 0) {
            ve_delete_lines (drop, drop);
            if (drop == 1) { first--; last--; }
        }
    }
    ve_changed_range (first, last);
    ve_goto (ve->ex ? last : first);
    return 0;
}

/* The target of :w, NULL after an error. */
static int
ve_cmd_write (ve_cmd *c)
{
    char *arg = ve_skipwhite (c->arg);
    size_t a = c->naddr ? c->a : 1, b = c->naddr ? c->b : ve->n;
    if (*arg == '!' && !c->bang && !(*c->cmd == 'u') && strchr (c->cmd, 'q') == NULL) {
        if (ve->restricted)
            return ve_error ("E145: Shell commands and some functionality not allowed in rvim");
        char *cmd = ve_run_command_text (arg + 1);
        if (!cmd) return -1;
        char *in, *out = NULL;
        size_t n, on = 0;
        ve_fileopts fo = { 'u', 'u', 0 };
        if (ve_file_bytes (a, b, 0, &fo, &in, &n) < 0) { free (cmd); return -1; }
        /* Without 'shelltemp' vim reads the output and shows it as a
           message, which is not seen in silent mode. */
        int collect = !ve_on ("shelltemp");
        ve_newline_if_open ();
        int rc = ve_shell (cmd, in, n, collect ? &out : NULL, collect ? &on : NULL, 0);
        if (collect && !ve->silent && on) fwrite (out, 1, on, stdout);
        free (out);
        free (in);
        free (cmd);
        ve->no_reprint = 1;
        return rc;
    }
    int append = 0;
    ve_cut (c, 1);
    arg = ve_skipwhite (c->arg);
    ve_fileopts fo;
    if (ve_fileopts_get (&arg, &fo) < 0) return -1;
    if (arg[0] == '>' && arg[1] == '>' && *c->cmd == 'w') { append = 1; arg = ve_skipwhite (arg + 2); }
    else if (*arg == '>' && *c->cmd == 'w') return ve_error ("E494: Use w or w>>");
    ve_trim (arg);
    char *f = NULL;
    if (*arg) {
        f = ve_filename (arg);
        if (!f) return -1;
    } else if (!ve->path) return ve_no_file ();
    int named = 0;
    if (f && !ve->path) {
        /* The first name a buffer is written to becomes its own. */
        if (ve_write_file (f, a, b, append, c->bang, &fo) < 0) { free (f); return -1; }
        ve->path = f;
        named = 1;
        if (a == 1 && b == ve->n) ve->saved = ve->state;
        return 0;
    }
    (void) named;
    int rc = ve_write_file (f ? f : ve->path, a, b, append, c->bang, &fo);
    if (f && rc == 0 && strcmp (f, ve->path)) vb_set_alt (f);
    free (f);
    return rc;
}

static int
ve_check_more (int bang)
{
    size_t left = ve->nfiles > ve->fileidx + 1 ? ve->nfiles - ve->fileidx - 1 : 0;
    if (bang || !left || ve->seen_last || ve->quitmore || ve->nwin > 1) return 0;
    ve_error ("E173: %zu more file%s to edit", left, left == 1 ? "" : "s");
    ve->quitmore = 2;
    return -1;
}

static int
ve_open_arg (size_t i)
{
    ve_fileopts fo = { 0, 0, 0 };
    ve->fileidx = i;
    if (i + 1 >= ve->nfiles) ve->seen_last = 1;
    return ve_open (ve->files[i], -1, &fo);
}

static int
ve_run_plus (char **arg, char **plus)
{
    /* +cmd before the file name of :e and :n */
    *plus = NULL;
    if (**arg != '+' || (*arg)[1] == '+') return 0;
    char *e = *arg + 1, *w = xmalloc (strlen (e) + 2), *q = w;
    while (*e && *e != ' ' && *e != '\t') {
        if (*e == '\\' && e[1]) e++;
        *q++ = *e++;
    }
    *q = '\0';
    if (!*w) strcpy (w, "$");
    *plus = w;
    *arg = ve_skipwhite (e);
    return 0;
}

static int
ve_cmd_edit (ve_cmd *c)
{
    ve_cut (c, 1);
    char *arg = ve_skipwhite (c->arg), *plus;
    ve_fileopts fo;
    if (ve_fileopts_get (&arg, &fo) < 0) return -1;
    ve_run_plus (&arg, &plus);
    ve_trim (arg);
    char *f = NULL;
    int rc = 0;
    if (*arg) {
        f = ve_filename (arg);
        if (!f) { free (plus); return -1; }
    }
    if ((!f || (ve->path && strcmp (f, ve->path) == 0)) && ve_modified () && !c->bang)
        rc = ve_error ("E37: No write since last change (add ! to override)");
    else if (f && (!ve->path || strcmp (f, ve->path)) && vb_may_leave (c->bang, 'e') < 0) rc = -1;
    else if (!f && !ve->path) {
        if (c->bang) {
            ve_lines none = { NULL, 0, 0 };
            ve_format fm;
            memset (&fm, 0, sizeof fm);
            ve_buffer_clear (1);
            ve_buffer_set (&none, &fm);
            ve->l = 1;
        }
        rc = ve_error ("E32: No file name");
    } else {
        char *name = f ? f : savestring (ve->path);
        f = NULL;
        rc = ve_open (name, -1, &fo);
        free (name);
        if (rc == 0 && plus) { rc = ve_do_lines (plus, NULL); }
    }
    free (plus);
    free (f);
    return rc;
}

static void
ve_file_add (const char *name)
{
    ve->files = xrealloc (ve->files, (ve->nfiles + 1) * sizeof *ve->files);
    ve->files[ve->nfiles++] = savestring (name);
    vb_get (name, 1);
}

/* Put the files named in ARG (which is changed) into the argument list at AT.
   Returns how many, or -1. */
static long
ve_files_add (char *arg, size_t at)
{
    long count = 0;
    for (char *q = arg; *q; ) {
        char *w = q;
        while (*w && *w != ' ' && *w != '\t') { if (*w == '\\' && w[1]) w++; w++; }
        char *after = *w ? ve_skipwhite (w + 1) : w;
        *w = '\0';
        ve->many = 1;
        char *f = ve_filename (q);
        ve->many = 0;
        if (!f) return -1;
        for (char *one = f; one; ) {
            char *nl = strchr (one, '\n');
            if (nl) *nl = '\0';
            ve_file_add (one);
            char *moved = ve->files[ve->nfiles - 1];
            memmove (ve->files + at + 1, ve->files + at, (ve->nfiles - 1 - at) * sizeof *ve->files);
            ve->files[at++] = moved;
            count++;
            one = nl ? nl + 1 : NULL;
        }
        free (f);
        q = after;
    }
    return count;
}

/* A new argument list, and its first file. */
static int
ve_files_set (char *arg, int edit)
{
    char *plus = NULL;
    ve_run_plus (&arg, &plus);
    size_t was = ve->fileidx;
    for (size_t i = 0; i < ve->nfiles; i++) free (ve->files[i]);
    ve->nfiles = 0;
    ve->fileidx = 0;
    ve->seen_last = 0;
    int rc = ve_files_add (arg, 0) < 0 ? -1 : 0;
    if (was < ve->nfiles) vb_seen ();
    if (rc == 0 && edit && ve->nfiles) rc = ve_open_arg (0);
    if (rc == 0 && plus) rc = ve_do_lines (plus, NULL);
    free (plus);
    return rc;
}

/* :args and its relatives; C->cmd tells which. */
static int
ve_cmd_args (ve_cmd *c)
{
    char *arg = ve_skipwhite (c->arg);
    ve_trim (arg);
    const char *kind = c->cmd + 3;      /* arga arge argd argu, args argl argg */
    if (*kind == 'a') {
        size_t at = c->naddr ? c->b : ve->fileidx + 1;
        if (at > ve->nfiles) at = ve->nfiles;
        char here[2] = "%";
        long n = ve_files_add (*arg ? arg : here, at);
        if (n > 0 && at <= ve->fileidx && ve->nfiles > (size_t) n) ve->fileidx += (size_t) n;
        return n < 0 ? -1 : 0;
    }
    if (*kind == 'e') {
        size_t at = ve->fileidx + 1;
        if (!*arg) return ve_error ("E471: Argument required");
        if (vb_may_leave (c->bang, 'e') < 0) return -1;
        if (at > ve->nfiles) at = ve->nfiles;
        if (ve_files_add (arg, at) < 0) return -1;
        return ve_open_arg (at);
    }
    if (*kind == 'd') {
        int rc = 0;
        if (*arg && c->naddr) return ve_error ("E474: Invalid argument");
        if (!*arg && !c->naddr) { c->a = c->b = ve->fileidx + 1; }
        do {
            char *w = arg;
            size_t hits = 0;
            while (*w && *w != ' ' && *w != '\t') w++;
            char *after = ve_skipwhite (w);
            *w = '\0';
            for (size_t i = 0, l = 1; i < ve->nfiles; l++) {
                int hit = *arg ? fnmatch (arg, ve->files[i], 0) == 0 : l >= c->a && l <= c->b;
                if (!hit) { i++; continue; }
                hits++;
                free (ve->files[i]);
                memmove (ve->files + i, ve->files + i + 1, (ve->nfiles - i - 1) * sizeof *ve->files);
                ve->nfiles--;
                if (ve->fileidx > i) ve->fileidx--;
            }
            if (*arg && !hits) rc = ve_error ("E480: No match: %s", arg);
            arg = after;
        } while (*arg);
        if (ve->fileidx && ve->fileidx >= ve->nfiles) ve->fileidx = ve->nfiles ? ve->nfiles - 1 : 0;
        return rc;
    }
    if (*kind == 'u') {
        size_t to = ve->fileidx + 1;
        if (c->naddr) to = c->b;
        else if (*arg >= '0' && *arg <= '9') to = strtoul (arg, &arg, 10);
        if (!ve->nfiles) return ve_error ("E163: There is only one file to edit");
        if (to < 1) return ve_error ("E16: Invalid range");
        if (to > ve->nfiles) return ve_error ("E165: Cannot go beyond last file");
        if (vb_may_leave (c->bang, 'n') < 0) return -1;
        return ve_open_arg (to - 1);
    }
    if (vb_may_leave (c->bang, 'e') < 0) return -1;
    return ve_files_set (arg, 1);
}

/* :next :previous :rewind :last, and with W the ones that write first. */
static int
ve_cmd_next (ve_cmd *c, int dir, int write)
{
    ve_cut (c, 1);
    char *arg = ve_skipwhite (c->arg);
    if (write) {
        ve_cmd w = *c;
        w.naddr = 0;
        w.cmd = (char *) "w";
        w.next = NULL;
        w.arg = arg;
        if (ve_cmd_write (&w) < 0) return -1;
    } else if (vb_may_leave (c->bang, 'n') < 0) return -1;
    if (dir == 2 && *arg && !write) {
        return ve_files_set (arg, 1);
    }
    if (*arg && !write) return ve_error ("E488: Trailing characters: %s", arg);
    long n = c->naddr ? (long) c->b : 1, to = (long) ve->fileidx;
    if (dir == 2) to += n;
    else if (dir == -1) to -= n;
    else if (dir == 0) to = 0;
    else to = (long) ve->nfiles - 1;
    if (to < 0 || to >= (long) ve->nfiles)
        return ve->nfiles <= 1 ? ve_error ("E163: There is only one file to edit")
             : to < 0 ? ve_error ("E164: Cannot go before first file")
             : ve_error ("E165: Cannot go beyond last file");
    return ve_open_arg ((size_t) to);
}

/* The text of :append, :insert and :change, up to a line with one dot. */
static void
ve_get_text (ve_cmd *c, size_t before, ve_lines *out)
{
    char *p = ve_skipwhite (c->arg);
    int ai = ve_on ("autoindent") != c->bang;
    size_t indent = 0;
    long ts = ve_num ("tabstop");
    ve_src from_text = { VE_TEXT, NULL, NULL };
    ve_src *src = c->src;
    if (ai && before >= 1 && before <= ve->n) {
        ve_line *l = ve_at (before);
        for (size_t i = 0; i < l->n; i++) {
            if (l->s[i] == ' ') indent++;
            else if (l->s[i] == '\t') indent += (size_t) ts - indent % (size_t) ts;
            else break;
        }
    }
    char *first = NULL;
    size_t first_n = 0;
    if (*p == '|') {
        char *nl = strchr (++p, '\n');
        first_n = nl ? (size_t) (nl - p) : strlen (p);
        first = xmalloc (first_n + 1);
        memcpy (first, p, first_n);
        first[first_n] = '\0';
        c->next = nl ? nl + 1 : NULL;
    } else {
        char *nl = strchr (p, '\n');
        c->next = nl ? nl + 1 : NULL;
    }
    int use_next = !src || src->kind == VE_NONE || c->next;
    if (use_next && c->next) { from_text.s = c->next; from_text.e = c->next + strlen (c->next); }
    for (;;) {
        size_t n;
        char *s = first;
        if (s) { n = first_n; first = NULL; }
        else if (use_next) {
            if (!from_text.s) break;
            s = ve_getline (&from_text, &n);
        } else { ve->raw_text = 1; s = ve_getline (src, &n); ve->raw_text = 0; }
        if (!s) break;
        if (n == 1 && s[0] == '.') { free (s); break; }
        if (ai && n && !(n == 0)) {
            size_t tabs = ve_on ("expandtab") ? 0 : indent / (size_t) ts;
            size_t spaces = indent - tabs * (size_t) ts;
            char *t = xmalloc (tabs + spaces + n + 1);
            memset (t, '\t', tabs);
            memset (t + tabs, ' ', spaces);
            memcpy (t + tabs + spaces, s, n);
            free (s);
            s = t;
            n += tabs + spaces;
            size_t col = 0;
            for (size_t i = 0; i < n; i++) {
                if (s[i] == ' ') col++;
                else if (s[i] == '\t') col += (size_t) ts - col % (size_t) ts;
                else break;
            }
            indent = col;
        }
        ve_lines_addstr (out, s, n);
        free (s);
    }
    if (use_next) c->next = from_text.s && from_text.s < from_text.e ? (char *) from_text.s : NULL;
}

static int
ve_cmd_append (ve_cmd *c, int kind)
{
    /* KIND: a, i or c */
    size_t at = kind == 'a' ? c->b : kind == 'c' ? (c->a ? c->a - 1 : 0) : c->b ? c->b - 1 : 0;
    ve_lines new = { NULL, 0, 0 };
    char *p = ve_skipwhite (c->arg);
    if (*p && *p != '|' && *p != '\n' && *p != '"') return ve_error ("E488: Trailing characters: %s", p);
    if (!ve_on ("modifiable")) return ve_can_change () - 1;
    int was_empty = ve->empty;
    ve_get_text (c, kind == 'c' ? c->a : c->b, &new);
    size_t n = new.n;
    ve->no_reprint = 1;
    if (was_empty) {
        if (n) {
            size_t keep = n;
            ve_marks_shift (0, 0);
            ve_replace (1, 1, &new);
            ve->empty = 0;
            ve_changed_range (1, keep);
            ve_goto (keep);
        }
        return 0;
    }
    if (kind == 'c') {
        if (n) ve_insert_lines (c->b, &new);
        ve_delete_lines (c->a, c->b);
        at = c->a - 1;
    } else if (n) ve_insert_lines (at, &new);
    if (n) { ve_changed_range (at + 1, at + n); ve_goto (at + n); }
    else if (kind == 'c') ve_goto (c->a > ve->n ? ve->n : c->a);
    else ve_goto (c->b);
    return 0;
}

/* Join lines A to B. SPACES: with one space, or as 'joinspaces' says. */
static void
ve_join (size_t a, size_t b, int spaces)
{
    ve_buf o = { NULL, 0, 0 };
    size_t col = 0;
    ve_buf_add (&o, ve_at (a)->s, ve_at (a)->n);
    int js = ve_on ("joinspaces"), all = ve_cpo ('j') ? 0 : 1;
    ve_line *f = ve_at (a);
    char e1 = f->n ? f->s[f->n - 1] : 0, e2 = f->n > 1 ? f->s[f->n - 2] : 0;
    for (size_t i = a + 1; i <= b; i++) {
        ve_line *l = ve_at (i);
        size_t k = 0;
        /* 'cpoptions' q: the cursor stays where the first two meet. */
        if (i == a + 1 || !ve_cpo ('q')) col = o.n;
        if (spaces) {
            while (k < l->n && (l->s[k] == ' ' || l->s[k] == '\t')) k++;
            if (k < l->n && l->s[k] != ')' && o.n) {
                if (e1 == '\t') ;
                else {
                    if (e1 == ' ') e1 = e2;
                    else ve_buf_add (&o, " ", 1);
                    if (js && (e1 == '.' || (all && (e1 == '?' || e1 == '!'))))
                        ve_buf_add (&o, " ", 1);
                }
            }
        }
        /* Marks go with the text. */
        for (int m = 1; m < 256; m++)
            if (ve->mark[m].l == i) {
                ve->mark[m].l = a;
                ve->mark[m].c = o.n + (ve->mark[m].c > k ? ve->mark[m].c - k : 0);
            }
        ve_buf_add (&o, l->s + k, l->n - k);
        e1 = l->n > k ? l->s[l->n - 1] : 0;
        e2 = l->n > k + 1 ? l->s[l->n - 2] : 0;
    }
    ve_lines new = { NULL, 0, 0 };
    ve_lines_addstr (&new, o.s, o.n);
    int marked = ve_at (a)->flags & VE_MARKED;
    ve_replace (a, b - a + 1, &new);
    if (marked) ve_at (a)->flags |= VE_MARKED;
    if (b > a) ve_marks_deleted (a + 1, b);
    free (o.s);
    ve_changed_range (a, a);
    ve->l = a;
    ve->c = col;
}

/* The indent of line L in columns; *END is the offset behind it. */
static size_t
ve_indent (size_t l, size_t *end)
{
    ve_line *p = ve_at (l);
    size_t col = 0, i = 0;
    size_t ts = (size_t) ve_num ("tabstop");
    for (; i < p->n; i++) {
        if (p->s[i] == ' ') col++;
        else if (p->s[i] == '\t') col += ts - col % ts;
        else break;
    }
    *end = i;
    return col;
}

static void
ve_set_indent (size_t l, size_t cols)
{
    size_t end;
    ve_indent (l, &end);
    ve_line *p = ve_at (l);
    size_t ts = (size_t) ve_num ("tabstop");
    size_t tabs = ve_on ("expandtab") ? 0 : cols / ts, sp = cols - tabs * ts;
    size_t n = tabs + sp + p->n - end;
    char *s = xmalloc (n + 1);
    memset (s, '\t', tabs);
    memset (s + tabs, ' ', sp);
    memcpy (s + tabs + sp, p->s + end, p->n - end);
    if (n != p->n || memcmp (s, p->s, n)) ve_set_line (l, s, n);
    free (s);
}

static void
ve_shift (size_t a, size_t b, int left, int amount)
{
    size_t sw = (size_t) ve_shiftwidth ();
    for (size_t l = a; l <= b; l++) {
        if (ve_at (l)->n == 0) continue;
        size_t end, in = ve_indent (l, &end);
        if (ve_on ("shiftround")) {
            size_t i = in / sw, j = in % sw;
            size_t k = (size_t) amount;
            if (j && left) k--;
            if (left) i = i > k ? i - k : 0; else i += k;
            in = i * sw;
        } else if (left) in = in > sw * (size_t) amount ? in - sw * (size_t) amount : 0;
        else in += sw * (size_t) amount;
        ve_set_indent (l, in);
    }
    ve_changed_range (a, b);
}

static int
ve_cmd_move (ve_cmd *c, int copy)
{
    char *p = c->arg;
    size_t to;
    int r = ve_address (&p, &to);
    if (r < 0) return -1;
    if (r == 0) return ve_error ("E14: Invalid address");
    /* What else stands behind it is ignored. */
    for (p = ve_skipwhite (p); *p && strchr ("lp#", *p); p++) {
        c->print = 1;
        if (*p == 'l') c->list = 1;
        if (*p == '#') c->nu = 1;
    }
    if (to > ve->n) return ve_error ("E16: Invalid range");
    size_t n = c->b - c->a + 1;
    if (!copy && to >= c->a && to < c->b)
        return ve_error ("E134: Cannot move a range of lines into itself");
    if (!copy && (to == c->b || to + 1 == c->a)) {
        /* Already there. */
        ve_goto (to >= c->a ? to : to + n);
        ve_print_flags (c);
        return 0;
    }
    ve_lines new = { NULL, 0, 0 };
    for (size_t i = c->a; i <= c->b; i++) {
        ve_line *l = ve_at (i);
        ve_line k = ve_mkline (l->s, l->n);
        if (!copy) k.flags |= l->flags & VE_MARKED;
        ve_lines_add (&new, k);
    }
    if (copy) {
        ve_insert_lines (to, &new);
        ve_changed_range (to + 1, to + n);
        ve_goto (to + n);
    } else {
        ve_pos save[256];
        memcpy (save, ve->mark, sizeof save);
        ve_insert_lines (to, &new);
        size_t a = c->a, b = c->b;
        if (to < a) { a += n; b += n; }
        ve_lines none = { NULL, 0, 0 };
        ve_replace (a, n, &none);
        size_t first = to < c->a ? to + 1 : to - n + 1;
        for (int i = 0; i < 256; i++) {
            size_t l = save[i].l;
            ve->mark[i] = save[i];
            if (!l) continue;
            if (l >= c->a && l <= c->b) ve->mark[i].l = first + (l - c->a);
            else if (to < c->a) { if (l > to && l < c->a) ve->mark[i].l = l + n; }
            else if (l > c->b && l <= to) ve->mark[i].l = l - n;
        }
        ve_changed_range (first, first + n - 1);
        ve_goto (first + n - 1);
    }
    ve_print_flags (c);
    return 0;
}

/* Putting an empty register is a change too, one of no lines. */
static void
ve_put_nothing (void)
{
    ve_open_step ();
    ve->mark['['].l = ve->mark[']'].l = ve->l;
    ve->mark['['].c = ve->mark[']'].c = ve->c;
}

static int
ve_cmd_put (ve_cmd *c)
{
    char *p = ve_skipwhite (c->arg);
    if (*p == '=') return ve_unsupported (":put =");
    if (*p && *p != '"' && ve_reg_valid ((unsigned char) *p, 0)) { c->reg = (unsigned char) *p; c->arg = p + 1; }
    if (ve_tail (c, "f") < 0) return -1;
    if (!ve_can_change ()) return -1;
    size_t n;
    int lines;
    ve_goto (c->b);
    const char *s = c->reg == '_' ? NULL : ve_reg_get (c->reg, &n, &lines);
    if (!s) ve_put_nothing ();
    if (!s) return ve_error ("E353: Nothing in register %c", c->reg ? c->reg : '"');
    ve_lines new = { NULL, 0, 0 };
    char *copy = xmalloc (n + 1);
    memcpy (copy, s, n);
    copy[n] = '\0';
    ve_split_text (copy, n, &new);
    free (copy);
    if (!new.n) ve_lines_addstr (&new, "", 0);
    size_t k = new.n;
    size_t at = c->bang ? (c->b ? c->b - 1 : 0) : c->b;
    ve_insert_lines (at, &new);
    ve_changed_range (at + 1, at + k);
    ve_goto (at + k);
    ve_print_flags (c);
    return 0;
}

/* :s and its relatives. KIND: 's', '&' or '~'. */
static int
ve_cmd_subst (ve_cmd *c, int kind, int force_magic)
{
    char *p = c->arg;
    int magic = force_magic >= 0 ? force_magic : ve_on ("magic");
    char *pat = NULL, *old = ve->sub;   /* ~ in the pattern is the old one */
    size_t old_n = ve->sub_n;
    int which = 0, keep_flags = 0;
    if (kind == 's' && *p && !isalnum ((unsigned char) *p) && !strchr (" \t|\"\n&~#", *p)) goto full;
    if (kind == 's' && *p && strchr ("#&~", *p) && p[1] && strchr (p + 1, *p)) goto full;
    if (kind == 's' && *p == '#' && p[1]) goto full;
    if (0) {
    full:
        if (*p == '\\') {
            p++;
            if (*p != '/' && *p != '?' && *p != '&')
                return ve_error ("E10: \\ should be followed by /, ? or &");
            which = *p == '&' ? 's' : '/';
            pat = savestring ("");
            char d = *p++;
            char *q = p;
            while (*q && *q != d) { if (*q == '\\' && q[1]) q++; q++; }
            size_t n;
            char *s = ve_expand_tilde (p, (size_t) (q - p), magic, &n);
            ve->sub = s;
            ve->sub_n = n;
            p = *q ? q + 1 : q;
        } else {
            char d = *p++;
            char *e = ve_skip_pattern (p, d, magic);
            pat = ve_pattern_text (p, e, d);
            p = *e ? e + 1 : e;
            char *q = p;
            while (*q && *q != d) { if (*q == '\\' && q[1]) q++; q++; }
            /* A backslash before the delimiter only keeps it there. */
            ve_buf r = { NULL, 0, 0 };
            ve_buf_add (&r, "", 0);
            for (char *k = p; k < q; k++) {
                if (*k == '\\' && k + 1 < q) {
                    if (k[1] == d && !isalnum ((unsigned char) d) && d != '&' && d != '~') k++;
                    else ve_buf_add (&r, k++, 1);
                }
                ve_buf_add (&r, k, 1);
            }
            size_t n;
            char *s = ve_expand_tilde (r.s, r.n, magic, &n);
            free (r.s);
            ve->sub = s;
            ve->sub_n = n;
            p = *q ? q + 1 : q;
        }
        ve->have_sub = 1;
    } else {
        if (!ve->have_sub) return ve_error ("E35: No previous regular expression");
        pat = savestring ("");
        which = kind == '~' ? '/' : 's';
    }
    if (*p == '&') { keep_flags = 1; p++; }
    if (!keep_flags) {
        ve->s_all = ve_on ("gdefault");
        ve->s_ask = ve->s_ic = ve->s_err = 0;
        ve->s_print = ve->s_nu = ve->s_list = ve->s_count = 0;
    }
    for (; *p; p++) {
        if (*p == 'g') ve->s_all = !ve->s_all;
        else if (*p == 'c') ve->s_ask = !ve->s_ask;
        else if (*p == 'e') ve->s_err = !ve->s_err;
        else if (*p == 'i') ve->s_ic = 1;
        else if (*p == 'I') ve->s_ic = -1;
        else if (*p == 'n') ve->s_count = 1;
        else if (*p == 'r') which = which == 's' ? 0 : which;
        else if (*p == 'p') ve->s_print = 1;
        else if (*p == '#') ve->s_print = ve->s_nu = 1;
        else if (*p == 'l') ve->s_print = ve->s_list = 1;
        else break;
    }
    int count_only = ve->s_count;
    c->arg = p;
    ve_cut (c, 1);
    if (ve_tail (c, "n") < 0) { if (old != ve->sub) free (old); free (pat); return -1; }
    c->print = ve->s_print;
    c->nu = ve->s_nu;
    c->list = ve->s_list;
    ve_count_range (c);
    if (!count_only && !ve_can_change ()) { if (old != ve->sub) free (old); free (pat); return -1; }
    vr_prog g;
    char *sub = ve->sub;
    size_t sub_n = ve->sub_n;
    ve->sub = old;
    ve->sub_n = old_n;
    int rc = ve_compile (&g, pat, which, ve->s_ic, magic, 1);
    ve->sub = sub;
    ve->sub_n = sub_n;
    if (old != sub) free (old);
    char *shown = savestring (*pat ? pat : ve->pat_subst ? ve->pat_subst : "");
    free (pat);
    if (rc < 0) { free (shown); return -1; }
    size_t last;
    long hits = ve_substitute (&g, c->a, c->b, magic, count_only, &last);
    vr_free (&g);
    if (hits < 0) { free (shown); return -1; }
    if (hits == 0 && !ve->quit) {
        if (!ve->global && !ve->s_err && !(ve->s_ask && !count_only && ve->s_found))
            rc = ve_error ("E486: Pattern not found: %s", shown);
        free (shown);
        return rc;
    }
    free (shown);
    if (count_only) {
        ve_message ("%ld match%s", hits, hits == 1 ? "" : "es");
        ve->no_reprint = 1;
        return 0;
    }
    if (last) ve_goto (last);
    if (hits > 2 && !ve->global)
        ve_note ("%ld substitutions on %ld line%s", hits, vi_sub_lines, vi_sub_lines == 1 ? "" : "s");
    ve_print_flags (c);
    return 0;
}

static int
ve_cmd_global (ve_cmd *c, int invert)
{
    char *p = c->arg;
    if (ve->global && (c->a != 1 || c->b != ve->n))
        return ve_error ("E147: Cannot do :global recursive with a range");
    char *pat;
    int which = 0;
    p = ve_skipwhite (p);
    if (!*p) return ve_error ("E148: Regular expression missing from global");
    if (*p == '\\') {
        p++;
        if (!*p || !strchr ("/?&", *p)) return ve_error ("E10: \\ should be followed by /, ? or &");
        which = *p == '&' ? 's' : '/';
        p++;
        pat = savestring ("");
    } else {
        char d = *p;
        if (isalnum ((unsigned char) d)) return ve_error ("E146: Regular expressions can't be delimited by letters");
        char *e = ve_skip_pattern (p + 1, d, ve_on ("magic"));
        pat = ve_pattern_text (p + 1, e, d);
        p = *e ? e + 1 : e;
    }
    vr_prog g;
    int rc = ve_compile (&g, pat, which, 0, -1, 2);
    if (rc == 0) {
        /* The pattern becomes the last one of both kinds. */
        const char *used = *pat ? pat : which == 's' ? ve->pat_subst : ve->pat_search;
        if (used) {
            char *k = savestring (used);
            free (ve->pat_search);
            ve->pat_search = k;
        }
    }
    free (pat);
    if (rc < 0) return -1;
    char *text = savestring (*p && *p != '\n' ? p : "p");
    vr_text t;
    ve_text_init (&t);
    vr_match m;
    if (ve->global) {
        int hit = vr_text_begin (&t, ve->l) ? vr_find (&g, &t, 0, &m) : 0;
        if (hit >= 0 && hit != invert) {
            char *run = savestring (text);
            rc = ve_do_lines (run, NULL);
            free (run);
        }
        vr_text_free (&t);
        vr_free (&g);
        free (text);
        return rc;
    }
    size_t marked = 0;
    for (size_t l = c->a; l <= c->b; l++) {
        if (((l - c->a) & 1023) == 0 && ve->cwd < 0) QUIT;
        int hit = vr_text_begin (&t, l) ? vr_find (&g, &t, 0, &m) : 0;
        if (hit < 0) {
            rc = ve_unsupported ("a pattern that takes so many steps");
            break;
        }
        if (hit != invert) { ve_at (l)->flags |= VE_MARKED; marked++; }
    }
    vr_text_free (&t);
    vr_free (&g);
    if (rc == 0 && marked) {
        ve_jump ();
        ve->global = 1;
        ve->low = c->a;
        size_t old = ve->l;
        while (!ve->quit) {
            size_t l = ve->low;
            while (l <= ve->n && !(ve_at (l)->flags & VE_MARKED)) l++;
            if (l > ve->n) break;
            ve->low = l;
            ve_at (l)->flags &= ~VE_MARKED;
            ve->l = l;
            ve->c = 0;
            char *run = savestring (text);
            int bad = ve_do_lines (run, NULL);
            free (run);
            if (bad < 0) break;
            if (ve->cwd < 0) QUIT;
        }
        ve->global = 0;
        (void) old;
        ve_check_cursor ();
    } else if (rc == 0 && !invert)
        ve_message ("Pattern not found: %s", ve->pat_search ? ve->pat_search : "");
    else if (rc == 0) ve_message ("Pattern found in every line: %s", ve->pat_search ? ve->pat_search : "");
    for (size_t l = 1; l <= ve->n; l++) ve_at (l)->flags &= ~VE_MARKED;
    free (text);
    return rc;
}

/* ---- :sort -------------------------------------------------------- */

typedef struct {
    size_t l, a, b;             /* the line and the part that is compared */
    int has;                    /* a number was found */
    long long num;
    double f;
} ve_key;

static int ve_sort_ic, ve_sort_kind;

static int
ve_key_cmp (const void *x, const void *y)
{
    const ve_key *p = x, *q = y;
    int r = 0;
    if (ve_sort_kind == 'f') r = p->f < q->f ? -1 : p->f > q->f;
    else if (ve_sort_kind) {
        if (p->has != q->has) r = p->has - q->has;
        else r = p->num < q->num ? -1 : p->num > q->num;
    } else {
        const char *s = ve_at (p->l)->s + p->a, *t = ve_at (q->l)->s + q->a;
        size_t n = p->b - p->a, m = q->b - q->a;
        for (size_t i = 0; i < n && i < m && !r; ) {
            unsigned char c = (unsigned char) s[i], d = (unsigned char) t[i];
            if (ve_sort_ic) {
                uint32_t cc, dd;
                int k = vr_decode (ve->utf8, s + i, n - i, &cc);
                vr_decode (ve->utf8, t + i, m - i, &dd);
                cc = vr_lower (ve->utf8, cc);
                dd = vr_lower (ve->utf8, dd);
                r = cc < dd ? -1 : cc > dd;
                i += (size_t) k;
            } else { r = c < d ? -1 : c > d; i++; }
        }
        if (!r) r = n < m ? -1 : n > m;
    }
    return r ? r : p->l < q->l ? -1 : 1;
}

static int
ve_cmd_sort (ve_cmd *c)
{
    int ic = 0, uniq = 0, kind = 0, twice = 0, use_match = 0, have_pat = 0;
    char *p = ve_skipwhite (c->arg);
    vr_prog g;
    if (!c->naddr) { c->a = 1; c->b = ve->n; }
    for (; *p; p++) {
        if (*p == ' ' || *p == '\t') continue;
        if (*p == 'i') ic = 1;
        else if (*p == 'l') { if (have_pat) vr_free (&g); return ve_unsupported (":sort l"); }
        else if (*p == 'r') use_match = 1;
        else if (*p == 'u') uniq = 1;
        else if (strchr ("nfxob", *p)) {
            twice |= kind;
            kind = *p;
        } else if (*p == '|' || *p == '\n') { c->next = p + 1; break; }
        else if (*p == '"') break;
        else if (!isalpha ((unsigned char) *p) && !have_pat) {
            char *e = ve_skip_pattern (p + 1, *p, 1);
            if (!*e) return ve_error ("E682: Invalid search pattern or delimiter");
            char *t = ve_pattern_text (p + 1, e, *p);
            int rc = ve_compile (&g, t, 0, 0, -1, 0);
            free (t);
            if (rc < 0) return -1;
            have_pat = 1;
            p = e;
        } else {
            if (have_pat) vr_free (&g);
            return ve_error ("E474: Invalid argument");
        }
    }
    if (twice || !ve_can_change ()) {
        if (have_pat) vr_free (&g);
        return twice ? ve_error ("E474: Invalid argument") : -1;
    }
    size_t n = c->b - c->a + 1;
    if (n <= 1) { if (have_pat) vr_free (&g); return 0; }
    ve_key *k = xmalloc (n * sizeof *k);
    vr_text t;
    ve_text_init (&t);
    for (size_t i = 0; i < n; i++) {
        size_t l = c->a + i;
        ve_line *ln = ve_at (l);
        ve_key *q = &k[i];
        memset (q, 0, sizeof *q);
        q->l = l;
        q->b = ln->n;
        vr_match m;
        if (have_pat && vr_text_begin (&t, l) && vr_find (&g, &t, 0, &m) > 0) {
            size_t e = m.end[0] < ln->n ? m.end[0] : ln->n;
            if (use_match) { q->a = m.start[0]; q->b = e; }
            else q->a = e;
        } else if (have_pat) q->b = 0;
        if (!kind) continue;
        /* The number in S to E. */
        char *text = xmalloc (q->b - q->a + 1), *s = text;
        memcpy (text, ln->s + q->a, q->b - q->a);
        text[q->b - q->a] = '\0';
        if (kind == 'f') {
            char *w = ve_skipwhite (s);
            if (*w == '+') w = ve_skipwhite (w + 1);
            q->f = *w ? strtod (w, NULL) : -1.7976931348623157e308;
        } else {
            const char *set = kind == 'n' || kind == 'o' ? "0123456789"
                            : kind == 'b' ? "01" : "0123456789abcdefABCDEF";
            while (*s && !strchr (set, *s)) s++;
            if (*s) {
                q->has = 1;
                int neg = kind != 'b' && s > text && s[-1] == '-';
                if (kind == 'x' && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
                q->num = strtoll (s, NULL, kind == 'n' ? 10 : kind == 'o' ? 8 : kind == 'b' ? 2 : 16);
                if (neg) q->num = -q->num;
            }
        }
        free (text);
    }
    vr_text_free (&t);
    if (have_pat) vr_free (&g);
    ve_sort_ic = ic;
    ve_sort_kind = kind;
    qsort (k, n, sizeof *k, ve_key_cmp);
    ve_lines new = { NULL, 0, 0 };
    ve_key *prev = NULL;
    for (size_t i = 0; i < n; i++) {
        ve_key *q = &k[c->bang ? n - 1 - i : i];
        if (uniq && prev) {
            /* Only whole lines that are the same count. */
            ve_line *u = ve_at (prev->l), *v = ve_at (q->l);
            int same = u->n == v->n;
            if (same && !ic) same = memcmp (u->s, v->s, u->n) == 0;
            else if (same)
                for (size_t h = 0; h < u->n && same; ) {
                    uint32_t cc, dd;
                    int step = vr_decode (ve->utf8, u->s + h, u->n - h, &cc);
                    vr_decode (ve->utf8, v->s + h, v->n - h, &dd);
                    same = vr_lower (ve->utf8, cc) == vr_lower (ve->utf8, dd);
                    h += (size_t) step;
                }
            if (same) continue;
        }
        ve_line *ln = ve_at (q->l);
        ve_lines_addstr (&new, ln->s, ln->n);
        prev = q;
    }
    size_t now = new.n;
    int changed = now != n;
    for (size_t i = 0; i < now && !changed; i++) {
        ve_line *ln = ve_at (c->a + i);
        changed = ln->n != new.v[i].n || memcmp (ln->s, new.v[i].s, ln->n);
    }
    free (k);
    if (changed) {
        ve_replace (c->a, n, &new);
        if (now < n) ve_marks_shift (c->b, (long) now - (long) n);
        ve_changed_quietly (c->a, c->a + now - 1);
    } else ve_lines_free (&new);
    ve_goto (c->a);
    ve->c = 0;
    return 0;
}

static int
ve_cmd_retab (ve_cmd *c)
{
    char *p = ve_skipwhite (c->arg);
    long ts = ve_num ("tabstop"), new = ts;
    if (!c->naddr) { c->a = 1; c->b = ve->n; }
    if (*p >= '0' && *p <= '9') {
        new = strtol (p, &p, 10);
        if (new < 0 || new > 9999) return ve_error ("E474: Invalid argument");
        if (new == 0) new = ts;
    }
    /* What is no number counts for nothing. */
    if (!ve_can_change ()) return -1;
    size_t from = 0, to = 0;
    for (size_t l = c->a; l <= c->b; l++) {
        ve_line *ln = ve_at (l);
        ve_buf o = { NULL, 0, 0 };
        size_t v = 0;
        ve_buf_add (&o, "", 0);
        for (size_t i = 0; i < ln->n; ) {
            if (ln->s[i] == ' ' || ln->s[i] == '\t') {
                size_t j = i, start = v;
                int tab = 0;
                for (; j < ln->n && (ln->s[j] == ' ' || ln->s[j] == '\t'); j++) {
                    if (ln->s[j] == '\t') { tab = 1; v += (size_t) ts - v % (size_t) ts; }
                    else v++;
                }
                size_t at = start, tabs = 0;
                if (tab || c->bang) {
                    if (!ve_on ("expandtab"))
                        while (at + (size_t) new - at % (size_t) new <= v) {
                            at += (size_t) new - at % (size_t) new;
                            tabs++;
                        }
                }
                /* Blanks alone change only when that makes them shorter. */
                if ((tab || c->bang) && (ve_on ("expandtab") || tab || tabs + v - at < v - start)) {
                    for (size_t k = 0; k < tabs; k++) ve_buf_add (&o, "\t", 1);
                    for (; at < v; at++) ve_buf_add (&o, " ", 1);
                } else ve_buf_add (&o, ln->s + i, j - i);
                i = j;
                continue;
            }
            uint32_t ch;
            int n = vr_decode (ve->utf8, ln->s + i, ln->n - i, &ch);
            ve_buf_add (&o, ln->s + i, (size_t) n);
            v += ve_cells (ch);
            i += (size_t) n;
        }
        if (o.n != ln->n || memcmp (o.s, ln->s, o.n)) {
            ve_set_line (l, o.s, o.n);
            if (!from) from = l;
            to = l;
        }
        free (o.s);
    }
    if (new != ts) {
        char b[24];
        snprintf (b, sizeof b, "%ld", new);
        ve_opt_put ("tabstop", b);
    }
    if (from) ve_changed_quietly (from, to);
    return 0;
}

/* ---- :set --------------------------------------------------------- */

static void
ve_show_option (int i)
{
    if (ve->quiet) return;
    const vo_def *d = &vo_defs[i];
    const char *v = ve->opt[i];
    if (strcmp (d->name, "modified") == 0) v = ve_modified () ? "1" : "0";
    if (d->type == 'b') printf ("%s%s", *v == '1' ? "  " : "no", d->name);
    else printf ("  %s=%s", d->name, v);
    ve->col_open = 1;
}

/* The options ALL, or those that were changed, in columns of 20; long ones
   follow on lines of their own. Silent mode leaves the blanks out. */
static void
ve_show_options (int all)
{
    int item[VE_NOPT];
    for (int run = 1; run <= 2; run++) {
        size_t n = 0;
        for (size_t i = 0; i < VE_NOPT; i++) {
            const char *first = ve->cp || !vo_defs[i].nocp ? vo_defs[i].cp : vo_defs[i].nocp;
            const char *k = vo_defs[i].name;
            if (!strcmp (k, "shell") || !strcmp (k, "encoding")) first = ve->opt[i];
            if (!strcmp (k, "scroll") || !strcmp (k, "fileencodings")) first = "";
            if (!all && !strcmp (ve->opt[i], first)) continue;
            size_t len = vo_defs[i].type == 'b' ? 1 : strlen (k) + strlen (ve->opt[i]) + 1;
            if ((len <= 17) == (run == 1)) item[n++] = (int) i;
        }
        size_t cols = run == 1 ? 4 : 1, rows = (n + cols - 1) / cols;
        for (size_t r = 0; r < rows; r++) {
            size_t col = 0;
            if (!ve->silent) ve_newline_if_open ();
            for (size_t i = r; i < n; i += rows) {
                if (!ve->silent && i > r) {
                    const vo_def *d = &vo_defs[item[i - rows]];
                    size_t w = 2 + strlen (d->name) + (d->type == 'b' ? 0 : 1 + strlen (ve->opt[item[i - rows]]));
                    col = 20 > w ? 20 - w : 0;
                    if (!ve->quiet) printf ("%*s", (int) col, "");
                }
                ve_show_option (item[i]);
            }
        }
    }
    ve_newline_if_open ();
}

static int
ve_hidden (const char *const *list, const char *s, size_t n)
{
    for (; *list; list++) if (strlen (*list) == n && !memcmp (*list, s, n)) return 1;
    return 0;
}

static int
ve_set_value (int i, const char *v, int op)
{
    const vo_def *d = &vo_defs[i];
    char num[32];
    if (d->type == 'n') {
        char *e;
        long x;
        if (!strcmp (d->name, "tabstop") && strchr (v, ',')) return ve_unsupported ("tab stops of several widths");
        if (!*v || !(isdigit ((unsigned char) *v) || (*v == '-' && isdigit ((unsigned char) v[1]))))
            return ve_error ("E521: Number required: %s", v);
        x = strtol (v, &e, 0);
        if (*e) return ve_error ("E521: Number required: %s", v);
        long old = strtol (ve->opt[i], NULL, 10);
        if (op == '+') x = old + x;
        else if (op == '-') x = old - x;
        else if (op == '^') x = old * x;
        if (!strcmp (d->name, "tabstop") || !strcmp (d->name, "shiftwidth")
            || !strcmp (d->name, "textwidth")) {
            if (x < 0 || (x == 0 && *d->name == 't' && d->name[1] == 'a'))
                return ve_error ("E487: Argument must be positive");
            if (x > 9999) return ve_error ("E474: Invalid argument");
        }
        snprintf (num, sizeof num, "%ld", x);
        ve_opt_put (d->name, num);
        return 0;
    }
    const char *old = ve->opt[i];
    char *new = xmalloc (strlen (old) + strlen (v) + 2);
    int flags = !strcmp (d->name, "cpoptions") || !strcmp (d->name, "formatoptions")
             || !strcmp (d->name, "shortmess") || !strcmp (d->name, "mouse");
    if (op == '+' || op == '^') {
        const char *sep = flags || !*old || !*v ? "" : ",";
        if (op == '+') sprintf (new, "%s%s%s", old, sep, v);
        else sprintf (new, "%s%s%s", v, sep, old);
    } else if (op == '-') {
        strcpy (new, old);
        char *at = *v ? strstr (new, v) : NULL;
        if (at) {
            size_t k = strlen (v);
            if (!flags && at[k] == ',') k++;
            else if (!flags && at > new && at[-1] == ',') { at--; k++; }
            memmove (at, at + k, strlen (at + k) + 1);
        }
    } else strcpy (new, v);
    int rc = 0;
    if (!strcmp (d->name, "fileformat")) {
        if (!strcmp (new, "mac")) rc = ve_unsupported ("'fileformat' mac");
        else if (strcmp (new, "unix") && strcmp (new, "dos")) rc = ve_error ("E474: Invalid argument");
        else if (strcmp (new, old)) ve->state = ve->next_state++;
    } else if (!strcmp (d->name, "fileencoding")) {
        if (!*new || !strcasecmp (new, "utf-8") || !strcasecmp (new, "utf8")) ve->latin1_file = 0;
        else if (!strcasecmp (new, "latin1") || !strcasecmp (new, "iso-8859-1")) ve->latin1_file = 1;
        else rc = ve_unsupported ("'fileencoding' %s", new);
        if (rc == 0 && strcmp (new, old)) ve->state = ve->next_state++;
    } else if (!strcmp (d->name, "encoding")) {
        if (strcasecmp (new, old)) rc = ve_unsupported ("changing 'encoding'");
    } else if (!strcmp (d->name, "iskeyword")) {
        if (strcmp (new, old)) rc = ve_unsupported ("changing 'iskeyword'");
    } else if (!strcmp (d->name, "background")) {
        if (strcmp (new, "light") && strcmp (new, "dark")) rc = ve_error ("E474: Invalid argument");
    }
    if (rc == 0) ve_opt_put (d->name, new);
    free (new);
    return rc;
}

static void
ve_switch (int i, int on)
{
    const char *n = vo_defs[i].name;
    if (!strcmp (n, "compatible")) {
        if (on || ve->cp) ve_compatible (on);
        return;
    }
    if (!strcmp (n, "modified")) {
        if (on) { if (!ve_modified ()) ve->saved = (size_t) -1; }
        else ve->saved = ve->state;
        return;
    }
    if (!strcmp (n, "endofline") || !strcmp (n, "bomb"))
        if (ve_on (n) != on) ve->state = ve->next_state++;
    ve_opt_put (n, on ? "1" : "0");
    if (!strcmp (n, "binary") && on) ve_opt_put ("textwidth", "0");
    if (!strcmp (n, "paste") && on) {
        ve_opt_put ("autoindent", "0");
        ve_opt_put ("expandtab", "0");
        ve_opt_put ("textwidth", "0");
        ve_opt_put ("softtabstop", "0");
    }
}

static int
ve_cmd_set (ve_cmd *c)
{
    char *p = ve_skipwhite (c->arg);
    int shown = 0, rc = 0;
    if (!*p || !strcmp (p, "all")) {
        ve_show_options (*p);
        ve->no_reprint = 1;
        return 0;
    }
    while (*p && rc == 0) {
        char *w = p, *q;
        /* The end of this word: a blank without a backslash. */
        ve_buf word = { NULL, 0, 0 };
        ve_buf_add (&word, "", 0);
        for (q = p; *q && *q != ' ' && *q != '\t'; q++) {
            if (*q == '\\' && q[1]) q++;
            ve_buf_add (&word, q, 1);
        }
        p = ve_skipwhite (q);
        (void) w;
        char *s = word.s;
        size_t n = 0;
        int prefix = 0;
        if (!strcmp (s, "all")) { free (s); continue; }
        if (!strcmp (s, "all&")) {
            for (size_t i = 0; i < VE_NOPT; i++) {
                const char *k = vo_defs[i].name;
                if (strcmp (k, "fileformat") && strcmp (k, "encoding") && strcmp (k, "endofline")
                    && strcmp (k, "fileencoding") && strcmp (k, "compatible") && strcmp (k, "shell"))
                    ve_opt_put (k, vo_defs[i].cp);
            }
            ve->cp = 1;
            ve_compatible (1);
            free (s);
            continue;
        }
        char *name = s;
        while (isalnum ((unsigned char) name[n]) || name[n] == '_') n++;
        int i = ve_opt_index (name, n);
        if (i < 0 && !strncmp (s, "no", 2) && n > 2) { prefix = 'n'; name += 2; n -= 2; }
        else if (i < 0 && !strncmp (s, "inv", 3) && n > 3) { prefix = 'i'; name += 3; n -= 3; }
        if (prefix) i = ve_opt_index (name, n);
        char *t = name + n;
        while (*t == ' ') t++;
        if (n > 1 && name[0] == 't' && name[1] == '_') { free (s); continue; }
        if (i < 0) {
            if (ve_hidden (vo_hidden_switch, name, n)) {
                if (*t == '?') rc = ve_error ("E519: Option not supported: %s", s);
                free (s);
                continue;
            }
            if (ve_hidden (vo_hidden_value, name, n) && !prefix
                && (*t == '=' || *t == ':' || *t == '&')) { free (s); continue; }
            rc = ve_error (ve_hidden (vo_hidden_value, name, n)
                           ? "E519: Option not supported: %s" : "E518: Unknown option: %s", s);
            free (s);
            break;
        }
        int bool_opt = vo_defs[i].type == 'b';
        if (*t == '?' && !t[1] && !prefix) { ve_show_option (i); shown = 1; }
        else if (*t == '&') {
            const char *d = ve->cp || !vo_defs[i].nocp ? vo_defs[i].cp : vo_defs[i].nocp;
            if (!strcmp (t, "&vim") && vo_defs[i].nocp) d = vo_defs[i].nocp;
            else if (!strcmp (t, "&vi")) d = vo_defs[i].cp;
            if (bool_opt) ve_switch (i, *d == '1');
            else ve_opt_put (vo_defs[i].name, d);
        } else if (bool_opt) {
            if (*t == '!' && !t[1] && !prefix) ve_switch (i, *ve->opt[i] != '1');
            else if (*t) rc = ve_error ("E474: Invalid argument: %s", s);
            else ve_switch (i, prefix == 'n' ? 0 : prefix == 'i' ? *ve->opt[i] != '1' : 1);
        } else if (prefix || *t == '!') rc = ve_error ("E474: Invalid argument: %s", s);
        else if (!*t) { ve_show_option (i); shown = 1; }
        else {
            int op = 0;
            if (*t == '+' || *t == '-' || *t == '^') op = *t++;
            if (*t != '=' && *t != ':') rc = ve_error ("E474: Invalid argument: %s", s);
            else rc = ve_set_value (i, t + 1, op);
        }
        free (s);
    }
    if (shown && rc == 0) ve_newline_if_open ();
    if (shown) ve->no_reprint = 1;
    return rc;
}

/* ---- the command table -------------------------------------------- */

typedef enum {
    X_APPEND, X_INSERT, X_CHANGE, X_DELETE, X_YANK, X_PUT, X_PRINT, X_NUMBER, X_LIST,
    X_COPY, X_MOVE, X_JOIN, X_SUBST, X_SMAGIC, X_SNOMAGIC, X_GLOBAL, X_VGLOBAL,
    X_READ, X_WRITE, X_EDIT, X_NEXT, X_PREV, X_REWIND, X_LAST, X_WNEXT, X_WPREV,
    X_QUIT, X_QUITALL, X_CQUIT, X_WQ, X_XIT, X_WALL, X_WQALL, X_XALL, X_UPDATE, X_SAVEAS,
    X_FILE, X_SET, X_NORMAL, X_MARK, X_DELMARKS, X_UNDO, X_REDO, X_SORT, X_RETAB,
    X_SOURCE, X_SILENT, X_MODIFIER, X_EXECUTE, X_LEFT, X_RIGHT, X_CENTER, X_CD, X_PWD,
    X_VISUAL, X_NOTHING, X_REPORT, X_ABSENT, X_IF, X_MAP, X_ENEW, X_SHELL, X_Z, X_SLEEP, X_BUFFER,
    X_ONLY, X_ARGS, X_ARGDO, X_BUFDO, X_WINDO, X_UNSUPPORTED, X_BDELETE, X_BADD, X_SPLIT, X_CLOSE,
    X_HIDE, X_WINCMD, X_TAB, X_BALL, X_PLACE, X_FIND, X_HIGHLIGHT, X_AUTOCMD, X_STOP, X_OPEN,
    X_EARLIER, X_QUIET, X_SSUFFIX
} ve_id;

/* Ranges: 'n' none, 'l' lines (default the current one), '0' lines from 0,
   'a' lines (default all), 'c' a number of another kind. */
static const struct { const char *name; int min; ve_id id; char range; } ve_table[] = {
    { "append", 1, X_APPEND, '0' }, { "args", 2, X_ARGS, 'n' }, { "argument", 4, X_ARGS, 'c' },
    { "argedit", 4, X_ARGS, 'c' }, { "argdelete", 4, X_ARGS, 'c' },
    { "arglocal", 4, X_ARGS, 'n' }, { "argglobal", 4, X_ARGS, 'n' }, { "all", 2, X_BALL, 'c' },
    { "aboveleft", 3, X_PLACE, 'n' },
    { "argadd", 4, X_ARGS, 'c' },
    { "argdo", 5, X_ARGDO, 'c' }, { "autocmd", 2, X_AUTOCMD, 'n' },
    { "augroup", 3, X_UNSUPPORTED, 'n' }, { "buffer", 1, X_BUFFER, 'c' },
    { "buffers", 7, X_REPORT, 'n' }, { "ball", 2, X_BALL, 'c' }, { "bNext", 2, X_BUFFER, 'c' },
    { "badd", 3, X_BADD, 'n' }, { "bfirst", 2, X_BUFFER, 'n' }, { "blast", 2, X_BUFFER, 'n' },
    { "brewind", 2, X_BUFFER, 'n' }, { "bmodified", 2, X_BUFFER, 'c' },
    { "bunload", 3, X_BDELETE, 'c' }, { "bwipeout", 2, X_BDELETE, 'c' },
    { "belowright", 3, X_PLACE, 'n' }, { "botright", 2, X_PLACE, 'n' }, { "bdelete", 2, X_BDELETE, 'c' },
    { "bnext", 2, X_BUFFER, 'c' }, { "bprevious", 2, X_BUFFER, 'c' },
    { "bufdo", 5, X_BUFDO, 'c' }, { "change", 1, X_CHANGE, 'l' }, { "changes", 7, X_QUIET, 'n' }, { "close", 3, X_CLOSE, 'c' },
    { "call", 3, X_ABSENT, 'l' }, { "cd", 2, X_CD, 'n' }, { "center", 2, X_CENTER, 'l' },
    { "chdir", 3, X_CD, 'n' }, { "copy", 2, X_COPY, 'l' },
    { "colorscheme", 4, X_HIGHLIGHT, 'n' }, { "command", 3, X_UNSUPPORTED, 'n' },
    { "confirm", 4, X_MODIFIER, 'n' }, { "browse", 3, X_MODIFIER, 'n' }, { "cquit", 2, X_CQUIT, 'c' },
    { "delete", 1, X_DELETE, 'l' }, { "delmarks", 4, X_DELMARKS, 'n' },
    { "display", 2, X_REPORT, 'n' }, { "edit", 1, X_EDIT, 'n' },
    { "echo", 2, X_ABSENT, 'n' }, { "echomsg", 5, X_ABSENT, 'n' },
    { "else", 2, X_ABSENT, 'n' }, { "elseif", 5, X_ABSENT, 'n' },
    { "endif", 2, X_ABSENT, 'n' }, { "earlier", 2, X_EARLIER, 'n' }, { "endwhile", 4, X_ABSENT, 'n' },
    { "enew", 3, X_ENEW, 'n' }, { "ex", 2, X_EDIT, 'n' }, { "execute", 3, X_EXECUTE, 'n' },
    { "exit", 3, X_XIT, 'a' }, { "file", 1, X_FILE, 'c' }, { "files", 5, X_REPORT, 'n' }, { "find", 3, X_FIND, 'c' },
    { "filetype", 5, X_NOTHING, 'n' }, { "first", 3, X_REWIND, 'n' },
    { "function", 2, X_ABSENT, 'n' }, { "global", 1, X_GLOBAL, 'a' },
    { "help", 1, X_NOTHING, 'n' }, { "hide", 3, X_HIDE, 'c' },
    { "highlight", 2, X_HIGHLIGHT, 'n' }, { "history", 3, X_REPORT, 'n' },
    { "insert", 1, X_INSERT, 'l' }, { "if", 2, X_IF, 'n' }, { "join", 1, X_JOIN, 'l' },
    { "jumps", 2, X_REPORT, 'n' }, { "keepjumps", 5, X_MODIFIER, 'n' },
    { "keepalt", 5, X_MODIFIER, 'n' }, { "keepmarks", 3, X_MODIFIER, 'n' },
    { "keeppatterns", 5, X_MODIFIER, 'n' }, { "list", 1, X_LIST, 'l' },
    { "last", 2, X_LAST, 'n' }, { "language", 3, X_HIGHLIGHT, 'n' }, { "later", 3, X_EARLIER, 'n' },
    { "leftabove", 5, X_PLACE, 'n' }, { "lcd", 2, X_CD, 'n' }, { "left", 2, X_LEFT, 'l' },
    { "let", 3, X_ABSENT, 'n' }, { "lockmarks", 3, X_MODIFIER, 'n' },
    { "ls", 2, X_REPORT, 'n' }, { "move", 1, X_MOVE, 'l' }, { "mark", 2, X_MARK, 'l' },
    { "mkexrc", 2, X_UNSUPPORTED, 'n' }, { "mksession", 3, X_UNSUPPORTED, 'n' },
    { "mkview", 5, X_UNSUPPORTED, 'n' }, { "mkvimrc", 3, X_UNSUPPORTED, 'n' },
    { "make", 3, X_ABSENT, 'n' }, { "marks", 5, X_REPORT, 'n' }, { "messages", 3, X_REPORT, 'n' },
    { "next", 1, X_NEXT, 'c' }, { "new", 3, X_SPLIT, 'c' },
    { "noautocmd", 3, X_MODIFIER, 'n' }, { "nohlsearch", 3, X_ABSENT, 'n' },
    { "normal", 4, X_NORMAL, 'l' }, { "noswapfile", 3, X_MODIFIER, 'n' },
    { "number", 2, X_NUMBER, 'l' }, { "Next", 1, X_PREV, 'c' }, { "only", 2, X_ONLY, 'c' }, { "open", 1, X_OPEN, 'l' },
    { "print", 1, X_PRINT, 'l' }, { "Print", 1, X_PRINT, 'l' },
    { "previous", 4, X_PREV, 'c' }, { "put", 2, X_PUT, '0' }, { "pwd", 2, X_PWD, 'n' },
    { "quit", 1, X_QUIT, 'c' }, { "quitall", 5, X_QUITALL, 'n' }, { "qall", 2, X_QUITALL, 'n' },
    { "read", 1, X_READ, '0' }, { "redir", 4, X_UNSUPPORTED, 'n' },
    { "redo", 3, X_REDO, 'n' }, { "redraw", 4, X_NOTHING, 'n' },
    { "registers", 3, X_REPORT, 'n' }, { "retab", 3, X_RETAB, 'a' },
    { "rewind", 3, X_REWIND, 'n' }, { "right", 2, X_RIGHT, 'l' }, { "rightbelow", 6, X_PLACE, 'n' }, { "resize", 3, X_NOTHING, 'c' },
    { "substitute", 1, X_SUBST, 'l' }, { "saveas", 3, X_SAVEAS, 'n' },
    { "scriptencoding", 7, X_NOTHING, 'n' }, { "set", 2, X_SET, 'n' },
    { "setglobal", 4, X_SET, 'n' }, { "setlocal", 4, X_SET, 'n' },
    { "shell", 2, X_SHELL, 'n' }, { "silent", 3, X_SILENT, 'n' },
    { "sleep", 2, X_SLEEP, 'c' }, { "smagic", 2, X_SMAGIC, 'l' },
    { "snomagic", 3, X_SNOMAGIC, 'l' }, { "source", 2, X_SOURCE, 'n' },
    { "sort", 3, X_SORT, 'a' }, { "split", 2, X_SPLIT, 'c' }, { "stop", 2, X_STOP, 'n' }, { "suspend", 3, X_STOP, 'n' },
    { "sview", 2, X_SPLIT, 'c' }, { "sunhide", 4, X_BALL, 'c' }, { "startgreplace", 6, X_NOTHING, 'n' },
    { "startreplace", 6, X_NOTHING, 'n' }, { "smile", 3, X_QUIET, 'n' },
    { "startinsert", 4, X_NOTHING, 'n' }, { "stopinsert", 5, X_NOTHING, 'n' },
    { "syntax", 2, X_ABSENT, 'n' }, { "t", 1, X_COPY, 'l' }, { "tabedit", 4, X_SPLIT, 'c' }, { "tabnew", 6, X_SPLIT, 'c' }, { "tabfind", 4, X_FIND, 'c' },
    { "tab", 3, X_PLACE, 'n' }, { "tabclose", 4, X_TAB, 'c' }, { "tabdo", 4, X_WINDO, 'c' },
    { "tabfirst", 6, X_TAB, 'n' }, { "tablast", 4, X_TAB, 'n' }, { "tabmove", 4, X_UNSUPPORTED, 'c' },
    { "tabnext", 4, X_TAB, 'c' }, { "tabNext", 4, X_TAB, 'c' }, { "tabonly", 4, X_TAB, 'c' },
    { "tabprevious", 4, X_TAB, 'c' }, { "tabrewind", 4, X_TAB, 'n' }, { "tabs", 4, X_REPORT, 'n' },
    { "tcd", 3, X_CD, 'n' }, { "tchdir", 4, X_CD, 'n' }, { "topleft", 2, X_PLACE, 'n' },
    { "tag", 2, X_UNSUPPORTED, 'n' }, { "try", 3, X_ABSENT, 'n' },
    { "undo", 1, X_UNDO, 'c' }, { "undojoin", 5, X_NOTHING, 'n' }, { "undolist", 5, X_QUIET, 'n' }, { "unhide", 3, X_BALL, 'c' },
    { "unlet", 3, X_ABSENT, 'n' },
    { "unsilent", 3, X_MODIFIER, 'n' }, { "update", 2, X_UPDATE, 'a' },
    { "vglobal", 1, X_VGLOBAL, 'a' }, { "verbose", 4, X_MODIFIER, 'c' },
    { "version", 2, X_REPORT, 'n' }, { "visual", 2, X_VISUAL, 'n' },
    { "view", 3, X_VISUAL, 'n' }, { "vsplit", 2, X_SPLIT, 'c' }, { "vnew", 3, X_SPLIT, 'c' }, { "vertical", 4, X_PLACE, 'n' },
    { "write", 1, X_WRITE, 'a' },
    { "wNext", 2, X_WPREV, 'c' }, { "wall", 2, X_WALL, 'n' }, { "while", 2, X_ABSENT, 'n' },
    { "windo", 5, X_WINDO, 'c' }, { "wincmd", 4, X_WINCMD, 'c' }, { "wnext", 2, X_WNEXT, 'c' },
    { "wprevious", 2, X_WPREV, 'c' }, { "wq", 2, X_WQ, 'a' }, { "wqall", 3, X_WQALL, 'n' },
    { "xit", 1, X_XIT, 'a' }, { "xall", 2, X_XALL, 'n' }, { "yank", 1, X_YANK, 'l' },
    { "z", 1, X_Z, 'l' },
    /* A window first, then the command behind the s. */
    { "sNext", 2, X_SSUFFIX, 'c' }, { "sall", 3, X_SSUFFIX, 'c' }, { "sargument", 2, X_SSUFFIX, 'c' },
    { "sbNext", 3, X_SSUFFIX, 'c' }, { "sball", 3, X_SSUFFIX, 'c' }, { "sbfirst", 3, X_SSUFFIX, 'n' },
    { "sblast", 3, X_SSUFFIX, 'n' }, { "sbmodified", 3, X_SSUFFIX, 'c' }, { "sbnext", 3, X_SSUFFIX, 'c' },
    { "sbprevious", 3, X_SSUFFIX, 'c' }, { "sbrewind", 3, X_SSUFFIX, 'n' }, { "sbuffer", 2, X_SSUFFIX, 'c' },
    { "sfind", 2, X_SSUFFIX, 'c' }, { "sfirst", 4, X_SSUFFIX, 'n' }, { "slast", 3, X_SSUFFIX, 'n' },
    { "snext", 2, X_SSUFFIX, 'c' }, { "sprevious", 3, X_SSUFFIX, 'c' }, { "srewind", 3, X_SSUFFIX, 'n' },
};

/* Show the file I that keeps the editor from being left. */
static int
ve_unsaved (size_t i)
{
    vw_sync ();
    const char *name = vb_name (i);
    ve_error ("E162: No write since last change for buffer \"%s\"", name ? name : "[No Name]");
    for (size_t w = 0; w < ve->nwin; w++)
        if (ve->win[w].buf == i) { vw_goto (w); return -1; }
    vb_goto (i, 1);
    return -1;
}

/* May the editor end while other files are not written? */
static int
ve_check_hidden (int bang)
{
    if (!bang)
        for (size_t i = 0; i < ve->nbuf; i++)
            if (i != ve->cur && vb_modified (i)) return ve_unsaved (i);
    return 0;
}

/* :quit, or the end of :wq. DONE: the file was written. */
static int
ve_leave (int bang, int done)
{
    if (!done && vb_may_leave (bang, 'e') < 0) return -1;
    if (ve->nwin > 1) { vw_close (ve->curw, bang); return 0; }
    if (!done && ve_modified () && !bang) return ve_unsaved (ve->cur);
    if (ve_check_more (bang) < 0 || ve_check_hidden (bang) < 0) return -1;
    ve->quit = 1;
    return 0;
}

static int
ve_quit_all (int bang)
{
    if (!bang) {
        if (ve_modified ()) return ve_error ("E37: No write since last change (add ! to override)");
        if (ve_check_hidden (0) < 0) return -1;
    }
    ve->quit = 1;
    return 0;
}

/* Write every changed file. */
static int
ve_write_all_files (int bang)
{
    int rc = 0;
    size_t was = ve->cur;
    for (size_t i = 0; i < ve->nbuf; i++) {
        if (!vb_modified (i)) continue;
        if (i != ve->cur) { vb_store (); vb_load (i); }
        ve_fileopts fo = { 0, 0, 0 };
        if (!ve->path) rc = ve_error ("E141: No file name for buffer %zu", i + 1);
        else if (ve_write_file (ve->path, 1, ve->n, 0, bang, &fo) < 0) rc = -1;
    }
    if (was != ve->cur) { vb_store (); vb_load (was); }
    return rc;
}

/* :bdelete, :bunload and :bwipeout. */
static int
ve_cmd_bdelete (ve_cmd *c)
{
    int kind = c->cmd[1] == 'w' ? 'w' : c->cmd[1] == 'u' ? 'u' : 'd', rc = 0;
    char *arg = ve_skipwhite (c->arg);
    ve_trim (arg);
    size_t *list = xmalloc ((ve->nbuf + strlen (arg) + 1) * sizeof *list), n = 0;
    if (c->naddr)
        for (size_t i = c->a ? c->a : 1; i <= c->b && i <= ve->nbuf; i++)
            if (!ve->buf[i - 1].gone) list[n++] = i - 1;
    if (!*arg && !c->naddr) list[n++] = ve->cur;
    while (*arg) {
        char *w = arg;
        while (*w && *w != ' ' && *w != '\t') { if (*w == '\\' && w[1]) w++; w++; }
        char *after = ve_skipwhite (w);
        *w = '\0';
        long i = vb_lookup (arg);
        if (i < 0) { rc = -1; break; }
        list[n++] = (size_t) i;
        arg = after;
    }
    for (size_t k = 0; k < n && !rc; k++) {
        size_t i = list[k];
        if (ve->buf[i].gone) continue;
        if (!c->bang && vb_modified (i)) {
            rc = ve_error ("E89: No write since last change for buffer %zu (add ! to override)", i + 1);
            break;
        }
        for (size_t w = ve->nwin; w-- > 0 && ve->nwin > 1; )
            if (ve->win[w].buf == i || (w == ve->curw && ve->cur == i)) vw_close (w, c->bang);
        if (i == ve->cur) {
            size_t to = vb_before (i);
            if (to == i) {
                vb_enew (0);
                /* Standard input ends in an empty text then. */
                if (c->src && c->src->kind == VE_STDIN) ve_error ("E749: Empty buffer");
            }
            else if (vb_goto (to, 0) < 0) { rc = -1; break; }
        }
        if (i != ve->cur) vb_unload (i);
        if (kind != 'u') ve->buf[i].listed = 0;
        if (kind == 'w' && i != ve->cur) { ve->buf[i].gone = 1; if (ve->altb == (long) i) ve->altb = -1; }
    }
    free (list);
    return rc;
}

/* A window for each file: of the arguments, or of the list. */
static int
ve_cmd_ball (int args, int loaded)
{
    if (ve->tostatus) return ve_unsupported ("more than one window on the screen");
    vw_sync ();
    for (size_t k = 1; k < ve->nwin; k++)
        if (ve->win[k].tab != ve->win[0].tab) return ve_unsupported ("windows for all files with tab pages");
    size_t n = 0, max = args ? ve->nfiles : ve->nbuf, was = ve->cur;
    ve_win *w = xmalloc ((max + 1) * sizeof *w);
    for (size_t k = 0; k < max; k++) {
        size_t i = args ? vb_get (ve->files[k], 1) : k;
        if (ve->buf[i].gone || !ve->buf[i].listed || (loaded && i != ve->cur && !ve->buf[i].loaded)) continue;
        if (vb_goto (i, 1) < 0) { free (w); return -1; }
        ve_win one = { i, ve->l, ve->c, args ? k : ve->fileidx, ve->win[0].tab, 0, 's', ++ve->winid, { 0 }, 0 };
        w[n++] = one;
    }
    if (n < 1) { free (w); return 0; }
    for (size_t k = 0; k < n; k++) if (w[k].buf == was) { w[k].l = ve->win[ve->curw].l; w[k].c = ve->win[ve->curw].c; }
    free (ve->win);
    ve->win = w;
    ve->nwin = n;
    ve->prevw = -1;
    ve->curw = 0;
    if (n == 1) w[0].kind = 0;
    vw_enter (0);
    return 0;
}

/* Run TEXT for each window, or each tab page. */
static int
ve_cmd_windo (ve_cmd *c, int pages)
{
    if (!*c->arg) return ve_error ("E471: Argument required");
    if (c->naddr) return ve_unsupported (":windo and :tabdo with a range");
    /* As many times as there are windows now, for TEXT may make more; the one
       to go on with is known before TEXT runs. */
    size_t many, at = vw_page (&many);
    if (pages) {
        at = 0;
        many = 1;
        for (size_t k = 1; k < ve->nwin; k++) many += ve->win[k].tab != ve->win[k - 1].tab;
    }
    while (many-- > 0) {
        size_t next = at + 1, end = ve->nwin;
        if (pages) {
            size_t to = at;
            while (next < end && ve->win[next].tab == ve->win[at].tab) next++;
            for (size_t k = at; k < next; k++) if (ve->win[k].last) to = k;
            vw_goto (to);
        } else {
            vw_goto (at);
            size_t n, first = vw_page (&n);
            end = first + n;
        }
        int more = next < end;
        int tab = more ? ve->win[next].tab : 0;
        unsigned id = more ? ve->win[next].id : 0;
        char *text = savestring (c->arg);
        ve_do_lines (text, NULL);
        free (text);
        if (ve->abort == 2) return -1;
        if (!more || ve->quit) return 0;
        for (at = 0; at < ve->nwin; at++)
            if (pages ? ve->win[at].tab == tab
                      : ve->win[at].id == id && ve->win[at].tab == ve->win[ve->curw].tab) break;
        if (at == ve->nwin) return 0;
    }
    return 0;
}

/* :argdo and :bufdo. */
static int
ve_cmd_each (ve_cmd *c, int bufs)
{
    if (!*c->arg) return ve_error ("E471: Argument required");
    size_t n = bufs ? ve->nbuf : ve->nfiles;
    size_t a = c->naddr ? c->a : 1, b = c->naddr ? c->b : n;
    if (!bufs && !n) a = b = 1;
    if (a < 1) a = 1;
    if (c->naddr && (b > n || a > b)) return ve_error ("E16: Invalid range");
    int rc = 0;
    if (vb_may_leave (c->bang, 'n') < 0) return -1;
    ve_jump ();
    ve->each++;
    for (size_t i = a - 1; i < b && !ve->quit; i++) {
        if (bufs) {
            if (ve->buf[i].gone || !ve->buf[i].listed) continue;
            if (i != ve->cur && (vb_may_leave (c->bang, 'n') < 0 || vb_goto (i, c->bang) < 0)) { rc = -1; break; }
        } else if (i < ve->nfiles && (i != ve->fileidx || strcmp (ve->files[i], ve->path ? ve->path : ""))) {
            if (vb_may_leave (c->bang, 'n') < 0 || ve_open_arg (i) < 0) { rc = -1; break; }
        }
        char *text = savestring (c->arg);
        if (ve_do_lines (text, NULL) < 0) rc = -1;
        free (text);
        if (ve->abort == 2) { rc = -1; break; }
    }
    ve->each--;
    return rc;
}

/* A window and what it shows: :split :vsplit :new :sview :tabedit. */
static int
ve_cmd_split (ve_cmd *c, int how, int empty, int view)
{
    char *arg = ve_skipwhite (c->arg), *plus, *f = NULL;
    ve_fileopts fo;
    if (ve_fileopts_get (&arg, &fo) < 0) return -1;
    ve_run_plus (&arg, &plus);
    ve_trim (arg);
    if (*arg && !(f = ve_filename (arg))) { free (plus); return -1; }
    size_t was = ve->cur, was_l = ve->buf[was].left_l, was_c = ve->buf[was].left_c;
    int rc = vw_split (how);
    if (rc == 0 && f && ve->path && !strcmp (f, ve->path)) vb_recall (ve->n);
    else if (rc == 0 && f) rc = ve_open (f, -1, &fo);
    else if (rc == 0 && !f && empty) vb_enew (0);
    /* The file that was split has not been left. */
    ve->buf[was].left_l = was_l;
    ve->buf[was].left_c = was_c;
    if (rc == 0 && view) ve_opt_put ("readonly", "1");
    if (rc == 0 && plus) rc = ve_do_lines (plus, NULL);
    free (f);
    free (plus);
    return rc;
}

/* :find: beside the file in use, in /usr/include, or here. */
static int
ve_cmd_find (ve_cmd *c, int tab)
{
    char *arg = ve_skipwhite (c->arg), *plus, *f;
    ve_run_plus (&arg, &plus);
    ve_trim (arg);
    if (!*arg) { free (plus); return ve_error ("E471: Argument required"); }
    f = ve_filename (arg);
    int rc = f ? 0 : -1;
    if (f && *f != '/') {
        const char *slash = ve->path ? strrchr (ve->path, '/') : NULL;
        int dir = slash ? (int) (slash - ve->path) + 1 : 0;
        char *try = xmalloc (strlen (f) + (size_t) dir + 16);
        sprintf (try, "%.*s%s", dir, dir ? ve->path : "", f);
        if (access (try, F_OK) < 0) sprintf (try, "/usr/include/%s", f);
        if (access (try, F_OK) < 0) strcpy (try, f);
        if (access (try, F_OK) < 0) rc = ve_error ("E345: Can't find file \"%s\" in path", f);
        free (f);
        f = try;
    }
    ve_fileopts fo = { 0, 0, 0 };
    if (rc == 0) rc = tab ? vw_split ('t') : vb_may_leave (c->bang, 'e');
    if (rc == 0) rc = ve_open (f, -1, &fo);
    if (rc == 0 && plus) rc = ve_do_lines (plus, NULL);
    free (f);
    free (plus);
    return rc;
}

static int
ve_cmd_tab (ve_cmd *c)
{
    const char *kind = c->cmd + 3;
    char *arg = ve_skipwhite (c->arg);
    ve_trim (arg);
    size_t many = 1, first, page;
    for (size_t k = 1; k < ve->nwin; k++) many += ve->win[k].tab != ve->win[k - 1].tab;
    if (*kind == 'f' || *kind == 'r') return vw_tab (1, 0);
    if (*kind == 'l') { if (many == 1) ve_beep (); return vw_tab ((long) many, 0); }
    if (*kind == 'o' || *kind == 'c') {
        if (*arg || c->naddr) return ve_unsupported (":tabonly and :tabclose with a number");
        if (*kind == 'o') return vw_only (c->bang, 1);
        if (many == 1) return ve_error ("E784: Cannot close last tab page");
        vw_sync ();
        first = vw_page (&page);
        for (size_t k = first; k < first + page; k++)
            if (!c->bang && vb_modified (ve->win[k].buf) && !ve_on ("hidden"))
                return ve_error ("E37: No write since last change (add ! to override)");
        while (page--) vw_close (ve->curw, c->bang);
        return 0;
    }
    long n = c->naddr ? (long) c->b : 0;
    int sign = 0;
    if (*arg) {
        if (*arg == '+' || *arg == '-') sign = *arg++;
        if (*arg == '$' && !arg[1]) n = (long) many;
        else {
            char *e;
            n = strtol (arg, &e, 10);
            if (*e || (e == arg && !sign)) return ve_error ("E475: Invalid argument: %s", arg);
            if (e == arg) n = 1;
        }
        if (!n) return ve_error ("E475: Invalid argument: %s", arg);
    }
    if (*kind == 'n') return n ? vw_tab (sign == '-' ? -n : n, sign != 0) : vw_tab (1, 1);
    return vw_tab (-(n ? n : 1), 1);
}

/* :undo N: go to the state behind change N. */
static int
ve_undo_to (size_t n)
{
    ve_sync ();
    size_t to = 0;
    if (n) {
        while (to < ve->nstep && ve->step[to].seq != n) to++;
        if (to == ve->nstep) {
            if (n > ve->seq_last) return ve_error ("E830: Undo number %zu not found", n);
            return ve_unsupported (":undo to a change that was replaced");
        }
        to++;
    } else if (ve->dropped) return ve_unsupported (":undo further back than 'undolevels'");
    while (ve->curstep > to) if (ve_undo_step (0)) return -1;
    while (ve->curstep < to) if (ve_undo_step (1)) return -1;
    return 0;
}

/* :z. The lines around L, or behind it. */
static int
ve_cmd_z (ve_cmd *c)
{
    const char *x = ve_skipwhite (c->arg), *kind;
    long size = c->bang ? 23 : ve->nwin == 1 ? 2 * ve_num ("scroll") : 8;
    long l = (long) c->b, first, last, cur, turns = 0;
    int nu = c->nu;
    if (size < 1) size = 1;
    if (*x == '#' && x[1] && strchr ("-+=^.", x[1])) { nu = 1; x++; }
    kind = x;
    if (*x && strchr ("-+=^.#", *x)) x++;
    while (*x == '-' || *x == '+') x++;
    if (*x) {
        if (!isdigit ((unsigned char) *x)) return ve_error ("E144: Non-numeric argument to :z");
        size = atol (x);
        if (size > 2 * (long) ve->n) size = 2 * (long) ve->n;
        char num[24];
        snprintf (num, sizeof num, "%ld", size);
        ve_opt_put ("window", num);
        if (*kind == '=') size += 2;
    }
    for (x = kind + (*kind != '\0'); *x && *x == *kind; x++) turns++;
    if (*kind == '#') nu = 1;
    switch (*kind) {
    case '-':
        first = l - size * (turns + 1) + 1;
        last = cur = first + size - 1;
        break;
    case '=': case '.':
        first = l - (size + 1) / 2 + 1;
        last = l + (size + 1) / 2 - 1;
        cur = *kind == '=' ? l : last;
        break;
    case '^':
        first = l - size * 2;
        last = cur = l - size;
        break;
    default:
        first = l;
        if (*kind == '+') first += size * turns + 1;
        else if (!c->naddr) first++;
        last = cur = first + size - 1;
        break;
    }
    if (first < 1) first = 1;
    if (last > (long) ve->n) last = (long) ve->n;
    if (cur > (long) ve->n) cur = (long) ve->n;
    if (cur < 1) cur = 1;
    for (long i = first; i <= last; i++) ve_print_line ((size_t) i, nu, 0);
    ve_goto ((size_t) cur);
    return 0;
}

/* The column that the bytes A to B of a line end in when they start in COL. */
static long
ve_width (ve_line *p, size_t a, size_t b, long col)
{
    long ts = ve_num ("tabstop");
    while (a < b) {
        uint32_t ch;
        a += (size_t) vr_decode (ve->utf8, p->s + a, b - a, &ch);
        col += ch == '\t' ? ts - col % ts : (long) ve_cells (ch);
    }
    return col;
}

static int
ve_align (ve_cmd *c, int how)
{
    char *p = ve_skipwhite (c->arg);
    long w = atol (p);
    if (!ve_can_change ()) return -1;
    if (how != 'l' && w <= 0) {
        w = ve_num ("textwidth");
        if (w <= 0) w = 80;
    }
    for (size_t l = c->a; l <= c->b; l++) {
        size_t end;
        ve_indent (l, &end);
        ve_line *ln = ve_at (l);
        size_t n = ln->n;
        while (n > end && (ln->s[n - 1] == ' ' || ln->s[n - 1] == '\t')) n--;
        long have = (long) ve_indent (l, &end), len = ve_width (ln, end, n, have) - have;
        if (how != 'l' && len == 0) continue;
        long in = how == 'l' ? w : how == 'r' ? w - len : (w - len) / 2;
        if (how == 'r' && memchr (ln->s + end, '\t', n - end)) {
            /* Tabs get other widths when the text moves. */
            for (; in > 0; in--) if (ve_width (ln, end, n, in) <= w) break;
            if (in > 0) {
                do in++; while (ve_width (ln, end, n, in) <= w);
                in--;
            }
        }
        ve_set_indent (l, in > 0 ? (size_t) in : 0);
    }
    ve_changed_quietly (c->a, c->b);
    ve_goto (ve->l);
    return 0;
}

#include "vi-maps.h"

/* The strings and numbers of :execute, joined with a space, or directly
   after a dot. NULL when there is anything else. */
static char *
ve_exec_text (const char *p)
{
    ve_buf b = { NULL, 0, 0 };
    int glue = 1;
    ve_buf_add (&b, "", 0);
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '.' && !glue) { glue = 1; p++; if (*p == '.') p++; continue; }
        if (!*p || *p == '|') break;
        if (!glue) ve_buf_add (&b, " ", 1);
        glue = 0;
        if (*p == '\'') {
            for (p++; *p; p++) {
                if (*p == '\'') { if (p[1] != '\'') break; p++; }
                ve_buf_add (&b, p, 1);
            }
            if (*p != '\'') goto bad;
            p++;
        } else if (*p == '"') {
            for (p++; *p && *p != '"'; p++) {
                char ch = *p;
                if (ch == '\\' && p[1]) {
                    static const struct { const char *n; char c; } keys[] = {
                        { "<Esc>", 27 }, { "<CR>", 13 }, { "<Tab>", 9 }, { "<BS>", 8 },
                        { "<Space>", ' ' }, { "<lt>", '<' }, { "<Bar>", '|' }, { "<NL>", 10 }
                    };
                    p++;
                    size_t k;
                    for (k = 0; k < sizeof keys / sizeof keys[0]; k++)
                        if (!strncasecmp (p, keys[k].n, strlen (keys[k].n))) break;
                    if (k < sizeof keys / sizeof keys[0]) {
                        ve_buf_add (&b, &keys[k].c, 1);
                        p += strlen (keys[k].n) - 1;
                        continue;
                    }
                    if (*p == '<' || *p == 'x' || *p == 'u' || *p == 'U' || (*p >= '0' && *p <= '7')) goto bad;
                    ch = *p == 'n' ? '\n' : *p == 'r' ? '\r' : *p == 't' ? '\t'
                       : *p == 'e' ? 27 : *p == 'b' ? 8 : *p == 'f' ? 12 : *p;
                }
                ve_buf_add (&b, &ch, 1);
            }
            if (*p != '"') goto bad;
            p++;
        } else if (isdigit ((unsigned char) *p)) {
            const char *q = p;
            while (isdigit ((unsigned char) *q)) q++;
            if (isalpha ((unsigned char) *q) || *q == '_') goto bad;
            ve_buf_add (&b, p, (size_t) (q - p));
            p = q;
        } else goto bad;
    }
    return b.s;
bad:
    free (b.s);
    return NULL;
}

static int
ve_source (const char *name)
{
    if (ve->depth >= VE_DEPTH_MAX) return ve_error ("E22: Scripts nested too deep");
    int fd = open (name, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && fstat (fd, &st) == 0 && S_ISDIR (st.st_mode)) { close (fd); fd = -1; errno = EISDIR; }
    if (fd < 0) return ve_error ("E484: Can't open file %s", name);
    ve_buf b = { NULL, 0, 0 };
    char tmp[4096];
    ssize_t r;
    ve_buf_add (&b, "", 0);
    while ((r = read (fd, tmp, sizeof tmp)) > 0 || (r < 0 && errno == EINTR))
        if (r > 0) ve_buf_add (&b, tmp, (size_t) r);
    close (fd);
    ve_src src = { VE_TEXT, b.s, b.s + b.n };
    char *line;
    size_t n;
    ve->depth++;
    while (!ve->quit && (line = ve_getline (&src, &n))) {
        if (n && line[n - 1] == '\r') line[--n] = '\0';
        char *t = ve_skipwhite (line);
        /* Lines that start with a backslash continue the one before. */
        while (!ve_cpo ('C') && src.s < src.e) {
            const char *q = src.s;
            while (q < src.e && (*q == ' ' || *q == '\t')) q++;
            if (q >= src.e || *q != '\\') break;
            src.s = q + 1;
            size_t m;
            char *more = ve_getline (&src, &m);
            if (!more) break;
            size_t at = (size_t) (t - line);
            line = xrealloc (line, n + m + 1);
            memcpy (line + n, more, m + 1);
            n += m;
            free (more);
            t = line + at;
        }
        if (ve->nomsg) ve_sync ();
        if (*t) ve_do_lines (t, &src);
        ve->abort = 0;
        free (line);
        if (ve->cwd < 0) QUIT;
    }
    ve->depth--;
    free (b.s);
    return 0;
}

static char *ve_do_one (char *p, ve_src *src);

static int
ve_bang_allowed (ve_id id, const char *cmd)
{
    switch (id) {
    case X_DELETE: case X_YANK: case X_PRINT: case X_NUMBER: case X_LIST: case X_COPY:
    case X_MOVE: case X_SET: case X_REDO: case X_LEFT: case X_RIGHT: case X_CENTER:
    case X_PWD: case X_Z: case X_SLEEP: case X_EXECUTE: case X_IF: case X_MARK: return 0;
    case X_MAP: return *cmd != 'a' && strncmp (cmd, "ia", 2) && cmd[0] != 'i' && cmd[0] != 'v';
    case X_REPORT: return *cmd == 'l' || *cmd == 'f' || *cmd == 'b';
    default: return 1;
    }
}

/* Run the commands of TEXT (which is changed), separated by | and newlines.
   SRC gives the lines behind it for :append and the like. After a command
   that fails the others still run, unless TYPED: a line of standard input or
   of the : command. */
static int
ve_do_text (char *text, ve_src *src, int typed)
{
    int save = ve->abort, failed = 0;
    if (ve->depth >= VE_DEPTH_MAX) return ve_error ("E169: Command too recursive");
    ve->depth++;
    ve->abort = 0;
    char *p = text;
    while (p && !ve->quit) {
        p = ve_do_one (p, src);
        if (ve->abort > failed) failed = ve->abort;
        if (ve->abort && (typed || ve->nomsg || ve->abort == 2)) break;
        ve->abort = 0;
        if (p && !*p) break;
    }
    ve->depth--;
    ve->abort = save > failed ? save : failed;
    return failed ? -1 : 0;
}

static int
ve_do_lines (char *text, ve_src *src)
{
    return ve_do_text (text, src, src == &ve->in);
}

static int
ve_cd (const char *dir)
{
    if (ve->cwd < 0) {
        ve->cwd = open (".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (ve->cwd < 0) return ve_error ("E472: Command failed");
    }
    /* Names stay those of the directory they were given in. */
    char *cwd = getcwd (NULL, 0);
    if (cwd && chdir (dir) == 0) {
        for (size_t i = 0; i < ve->nbuf + ve->nfiles; i++) {
            char **f = i >= ve->nbuf ? &ve->files[i - ve->nbuf]
                     : i == ve->cur ? &ve->path : &ve->buf[i].part.path;
            if (!*f || **f == '/') continue;
            char *full = xmalloc (strlen (cwd) + strlen (*f) + 2);
            sprintf (full, "%s/%s", strcmp (cwd, "/") ? cwd : "", *f);
            free (*f);
            *f = full;
        }
        free (cwd);
        return 0;
    }
    free (cwd);
    return ve_error ("E344: Can't find directory \"%s\" in cdpath", dir);
}

/* Skip the lines of an :if up to its :endif. Builds without the expression
   language, such as vim.tiny, do that too. */
static int
ve_skip_if (ve_cmd *c)
{
    int level = 1;
    char *p = strpbrk (c->arg, "|\n");
    ve_src text = { VE_TEXT, NULL, NULL };
    size_t n;
    char *line = NULL;
    c->next = NULL;
    for (;;) {
        while (p && *p) {
            char *w = p + (*p == '|' || *p == '\n');
            while (*w == ' ' || *w == '\t' || *w == ':') w++;
            size_t k = 0;
            while (isalpha ((unsigned char) w[k])) k++;
            if (k == 2 && !strncmp (w, "if", 2)) level++;
            else if (k >= 2 && k <= 5 && !strncmp (w, "endif", k)) level--;
            p = strpbrk (w, "|\n");
            if (level == 0) {
                if (p && !line) c->next = p + 1;
                free (line);
                return 0;
            }
        }
        free (line);
        line = NULL;
        /* Each line of standard input stands for itself. */
        if (!c->src || c->src->kind == VE_STDIN || !(line = ve_getline (c->src, &n))) break;
        char *joined = xmalloc (n + 2);
        joined[0] = '|';
        memcpy (joined + 1, line, n + 1);
        free (line);
        line = p = joined;
    }
    (void) text;
    /* The end of the input ends the editor before that is seen. */
    if (c->src && c->src->kind == VE_STDIN) return 0;
    return ve_error ("E171: Missing :endif");
}

static int
ve_at_command (ve_cmd *c)
{
    char *p = ve_skipwhite (c->arg);
    int r = *p ? (unsigned char) *p : '@';
    if (r == '@' || r == '*') r = ve->last_at ? ve->last_at : r;
    size_t n;
    int lines;
    if (*p && p[1]) return ve_error ("E488: Trailing characters: %s", p + 1);
    const char *s = r == ':' ? ve->last_ex : ve_reg_get (r, &n, &lines);
    if (!s && r != ':' && r != '@' && r != '*') { ve->last_at = r; ve_beep (); return 0; }
    if (!s) {
        ve_error (r == ':' ? "E30: No previous command line" : "E748: No previously used register");
        ve_beep ();
        return -1;
    }
    if (r == ':') n = strlen (s);
    ve->last_at = (char) r;
    ve_goto (c->b);
    char *text = xmalloc (n + 1);
    memcpy (text, s, n);
    text[n] = '\0';
    while (n && text[n - 1] == '\n') text[--n] = '\0';
    int rc = ve_do_lines (text, NULL);
    free (text);
    return rc;
}

/* Run the command at P. Returns the one behind it, or NULL. */
static char *
ve_do_one (char *p, ve_src *src)
{
    ve_cmd c;
    memset (&c, 0, sizeof c);
    c.src = src;
    c.count = -1;
    char *start = p;
    int from_ex = src == &ve->in && ve->ex;
    if (ve->quitmore) ve->quitmore--;
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p == '"') { char *nl = strchr (p, '\n'); return nl ? nl + 1 : NULL; }
    if (!*p && from_ex && ve->depth == 1) {
        /* An empty line shows the next one. */
        if (ve->l < ve->n) { ve_goto (ve->l + 1); ve->tick++; }
        else ve->pressed_return = 1;
        return NULL;
    }
    if (!*p) return NULL;
    (void) start;
    /* Modifiers */
    int quiet = ve->quiet, quiet_err = ve->quiet_err;
    char *ret = NULL;
    int range_done = 0;
    char *hidden = NULL;
    ve->win_after = ve->win_tab = ve->win_vert = 0;
    for (;;) {
        char *w = p;
        while (*w >= '0' && *w <= '9') w++;
        size_t k = 0;
        while (isalpha ((unsigned char) w[k])) k++;
        ve_id id = X_NOTHING;
        for (size_t i = 0; k && i < sizeof ve_table / sizeof ve_table[0]; i++)
            if (k >= (size_t) ve_table[i].min && k <= strlen (ve_table[i].name)
                && !strncmp (ve_table[i].name, w, k)
                && (ve_table[i].id == X_SILENT || ve_table[i].id == X_MODIFIER
                    || ve_table[i].id == X_PLACE || ve_table[i].id == X_HIDE)) {
                id = ve_table[i].id;
                break;
            }
        if (id == X_NOTHING || (w > p && strncmp (w, "verb", 4) && !(id == X_PLACE && *w == 't'))) break;
        if (id == X_HIDE) {
            /* A command of its own, or before another one. */
            char *q = ve_skipwhite (w + k);
            if (!isalpha ((unsigned char) *q)) break;
            if (!hidden) hidden = savestring (ve_opt ("hidden"));
            ve_opt_put ("hidden", "1");
        }
        if (id == X_PLACE) {
            if (*w == 't' && w[1] == 'a') ve->win_tab = 1;
            else if (*w == 'v') ve->win_vert = 1;
            else ve->win_after = *w == 't' ? 'T' : *w == 'a' || *w == 'l' ? 'b' : w[1] == 'o' ? 'E' : 'a';
        }
        if (id == X_SILENT) {
            ve->quiet = 1;
            if (w[k] == '!') { ve->quiet_err = 1; k++; }
        } else if (!strncmp (w, "uns", 3)) ve->quiet = 0;
        else if (w[k] == '!') k++;
        p = w + k;
        while (*p == ' ' || *p == '\t' || *p == ':') p++;
    }
    if (!*p || *p == '"') goto out;
    char *range_at = p;
    if (ve_range (&p, &c) < 0) goto out;
    range_done = p > range_at;
    while (*p == ' ' || *p == '\t' || *p == ':') p++;

    /* No command: go to the line, and in ex mode print the range. */
    if (!*p || *p == '"' || *p == '|' || *p == '\n') {
        if (*p == '|' || *p == '\n') ret = p + 1;
        if (*p == '"' && !range_done) goto out;
        if (*p == '|' || (ve->ex && range_done)) {
            if (c.b > ve->n || c.a > ve->n) { ve_error ("E16: Invalid range"); goto out; }
            if (c.a > c.b) { ve_error ("E493: Backwards range given"); goto out; }
            if (ve->empty) { if (!ve->nomsg) ve_error ("E749: Empty buffer"); goto out; }
            if (!c.a) c.a = 1;
            if (!c.b) c.b = 1;
            if (c.naddr) ve_jump ();
            for (size_t l = c.a; l <= c.b; l++) ve_print_line (l, 0, 0);
            ve_goto (c.b);
        } else if (range_done) {
            if (c.b > ve->n) {
                if (ve_cpo ('-')) { ve_error ("E16: Invalid range"); goto out; }
                c.b = ve->n;
            }
            ve_goto (c.b);
        }
        goto out;
    }

    /* The name of the command. */
    const char *syms = "&~<>!=@*#";
    c.cmd = p;
    int sym = 0, forced = -1, flag = 0;
    ve_id id = X_NOTHING;
    char range = 'n';
    if (strchr (syms, *p)) {
        sym = *p++;
        range = sym == '=' || sym == '!' ? '0' : 'l';
        if (sym == '&' && *p == '&') { p++; forced = '&'; }
    } else {
        size_t k = 0;
        while (isalpha ((unsigned char) p[k])) k++;
        if (*p == 'k' && !(k >= 4 && !strncmp (p, "keep", 4))) { k = 1; id = X_MARK; range = 'l'; }
        else if (k == 0) { ve_error ("E492: Not an editor command: %s", p); goto out; }
        else {
            /* :dl and :dp are :d with a flag. */
            if (*p == 'd') {
                size_t j = 0;
                while (j < k && "delete"[j] && p[j] == "delete"[j]) j++;
                if (j > 0 && j == k - 1 && (p[k - 1] == 'l' || p[k - 1] == 'p')) flag = p[--k];
            }
            size_t i, count = sizeof ve_table / sizeof ve_table[0];
            for (i = 0; i < count; i++)
                if (k >= (size_t) ve_table[i].min && k <= strlen (ve_table[i].name)
                    && !strncmp (ve_table[i].name, p, k)) break;
            if (vm_command (p, k) >= 0) id = X_MAP;
            else if (i == count) {
                /* :s with flags or :s followed by letters */
                if (*p == 's' && strspn (p + 1, "cegiInp#lr&") == k - 1) { k = 1; id = X_SUBST; range = 'l'; }
                else {
                    char *nl = strpbrk (p, "\n");
                    ve_error ("E492: Not an editor command: %.*s",
                              nl ? (int) (nl - p) : 200, p);
                    goto out;
                }
            } else { id = ve_table[i].id; range = ve_table[i].range; }
        }
        p += k + (flag != 0);
    }
    if (sym) id = X_NOTHING;
    if (*p == '!' && !sym && id != X_SUBST && id != X_SMAGIC && id != X_SNOMAGIC && id != X_MARK) {
        c.bang = 1;
        p++;
    }
    c.arg = ve_skipwhite (p);
    if (c.bang && !ve_bang_allowed (id, c.cmd)) { ve_error ("E477: No ! allowed"); goto out; }
    if (id == X_IF) { ve_skip_if (&c); ret = c.next; goto out; }
    if (id == X_ABSENT) {
        /* Not in vim.tiny either. Some of them take the bar as an argument. */
        if (c.cmd[0] == 'n' || !strncmp (c.cmd, "mak", 3)) { ve_cut (&c, 1); ret = c.next; }
        ve_error ("E319: Sorry, the command is not available in this version: %.40s", c.cmd);
        goto out;
    }
    if (id == X_UNSUPPORTED) {
        size_t k = 0;
        while (isalpha ((unsigned char) c.cmd[k])) k++;
        ve_unsupported (":%.*s", (int) k, c.cmd);
        goto out;
    }

    /* The range. */
    if (range == 'n' && range_done) { ve_error ("E481: No range allowed"); goto out; }
    if (range != 'c' && range != 'n') {
        if (!c.naddr && range == 'a') { c.a = 1; c.b = ve->n; }
        if (c.a > c.b) {
            if (ve->silent || !ve->ex || ve->nomsg) { ve_error ("E493: Backwards range given"); goto out; }
            size_t x = c.a; c.a = c.b; c.b = x;
        }
        if (c.b > ve->n) { ve_error ("E16: Invalid range"); goto out; }
        if (range != '0') { if (!c.a) c.a = 1; if (!c.b) c.b = 1; }
        else if (sym == '!' && c.naddr) { if (!c.a) c.a = 1; if (!c.b) c.b = 1; }
    }

    if (sym) switch (sym) {
    case '&': case '~':
        if (forced == '&') { c.arg--; while (*c.arg != '&') c.arg--; }
        ve_cmd_subst (&c, sym, -1);
        ret = c.next;
        goto out;
    case '!': {
        c.arg = ve_skipwhite (p);
        ve_cut_line (&c);
        ret = c.next;
        ve_cmd_bang (&c);
        goto out;
    }
    case '=': {
        ve_cut (&c, 1);
        ret = c.next;
        if (ve_tail (&c, "f") == 0) {
            ve_message ("%zu", c.naddr ? c.b : ve->n);
            ve_print_flags (&c);
            ve->no_reprint = 1;
        }
        goto out;
    }
    case '<': case '>': {
        int amount = 1;
        while (*c.arg == sym) { amount++; c.arg++; }
        ve_cut (&c, 1);
        ret = c.next;
        if (ve_tail (&c, "nf") < 0 || !ve_can_change ()) goto out;
        ve_count_range (&c);
        ve_jump ();
        ve_goto (c.a);
        ve_shift (c.a, c.b, sym == '<', amount);
        ve_goto (c.b);
        ve_print_flags (&c);
        goto out;
    }
    case '@': case '*':
        ve_cut (&c, 0);
        ret = c.next;
        ve_at_command (&c);
        goto out;
    case '#': goto print;
    }

    switch (id) {
    case X_APPEND: case X_INSERT: case X_CHANGE:
        ve_cmd_append (&c, id == X_APPEND ? 'a' : id == X_INSERT ? 'i' : 'c');
        ret = c.next;
        goto out;
    case X_SUBST: case X_SMAGIC: case X_SNOMAGIC:
        c.arg = p;
        while (*c.arg == ' ' || *c.arg == '\t') c.arg++;
        ve_cmd_subst (&c, 's', id == X_SUBST ? -1 : id == X_SMAGIC);
        ret = c.next;
        goto out;
    case X_GLOBAL: case X_VGLOBAL:
        ve_cut_line (&c);
        ret = c.next;
        ve_cmd_global (&c, id == X_VGLOBAL || c.bang);
        goto out;
    case X_NORMAL: {            /* line ends are keys too */
        if (!*c.arg) { ve_error ("E471: Argument required"); goto out; }
        size_t n = strlen (c.arg);
        if (!c.naddr) ve_normal (c.arg, n, c.bang);
        else {
            /* Also when an earlier line made the text shorter. */
            for (size_t l = c.a; l <= c.b && !ve->quit; l++) {
                ve->l = l;
                ve->c = 0;
                ve_normal (c.arg, n, c.bang);
            }
        }
        if (!ve->quit) ve_check_cursor ();
        goto out;
    }
    case X_READ:
        if (c.bang || *c.arg == '!') ve_cut_line (&c);
        ve_cmd_read (&c);
        ret = c.next;
        goto out;
    case X_WRITE: case X_UPDATE:
        if (id == X_UPDATE && !ve_modified ()) { ve_cut (&c, 1); ret = c.next; goto out; }
        if (*p == '!' || (id == X_WRITE && *c.arg == '!' && !c.bang)) {
            ve_cut_line (&c);
        }
        ve_cmd_write (&c);
        ret = c.next;
        goto out;
    case X_WQ: case X_XIT: {
        /* :x writes only when there is something to write. */
        ve_cut (&c, 1);
        ret = c.next;
        c.next = NULL;
        c.cmd = (char *) "wq";
        if (id == X_WQ || ve_modified ())
            if (ve_cmd_write (&c) < 0) goto out;
        ve_leave (c.bang, 1);
        goto out;
    }
    case X_EDIT: case X_VISUAL: {
        char *q = ve_skipwhite (c.arg);
        if (id == X_VISUAL && (!*q || *q == '|')) {
            if (ve->ex) ve->to_visual = 1;
            goto out;
        }
        int view = id == X_VISUAL && c.cmd[2] == 'e';
        if (ve_cmd_edit (&c) == 0 && view) ve_opt_put ("readonly", "1");
        if (id == X_VISUAL && ve->ex) ve->to_visual = 1;
        ret = c.next;
        goto out;
    }
    case X_NEXT: ve_cmd_next (&c, 2, 0); ret = c.next; goto out;
    case X_PREV: ve_cmd_next (&c, -1, 0); ret = c.next; goto out;
    case X_REWIND: ve_cmd_next (&c, 0, 0); ret = c.next; goto out;
    case X_LAST: ve_cmd_next (&c, 1, 0); ret = c.next; goto out;
    case X_WNEXT: ve_cmd_next (&c, 2, 1); ret = c.next; goto out;
    case X_WPREV: ve_cmd_next (&c, -1, 1); ret = c.next; goto out;
    case X_SORT: ve_cmd_sort (&c); ret = c.next; goto out;
    case X_EXECUTE: {
        char *text = ve_exec_text (c.arg);
        if (!text) {
            if (!*c.arg) goto out;
            ve_unsupported (":execute with more than strings and numbers");
            goto out;
        }
        ve_do_lines (text, NULL);
        free (text);
        goto out;
    }
    /* The rest of the line belongs to these. */
    case X_WINDO: ve_cmd_windo (&c, *c.cmd == 't'); goto out;
    case X_ARGDO: ve_cmd_each (&c, 0); goto out;
    case X_BUFDO: ve_cmd_each (&c, 1); goto out;
    case X_MAP: vm_define (&c); ret = c.next; goto out;
    case X_PLACE: goto out;
    default: break;
    }

    /* The commands that end at a bar. */
    ve_cut (&c, 1);
    ret = c.next;
    char *arg = ve_skipwhite (c.arg);
    switch (id) {
    case X_PRINT: case X_NUMBER: case X_LIST: print: {
        vi_printed = 1;
        if (sym) { ve_cut (&c, 1); ret = c.next; }
        if (ve_tail (&c, "nf") < 0) break;
        ve_count_range (&c);
        if (ve->empty) { if (!ve->nomsg) ve_error ("E749: Empty buffer"); break; }
        for (size_t l = c.a; l <= c.b; l++) {
            ve_print_line (l, c.nu || id == X_NUMBER || sym == '#', c.list || id == X_LIST);
            if ((l & 1023) == 0 && ve->cwd < 0) QUIT;
        }
        ve_jump ();
        ve_goto (c.b);
        break;
    }
    case X_DELETE: case X_YANK:
        c.arg = arg + (*arg == '#');
        if (ve_tail (&c, "xn") < 0) break;
        if (flag) { c.print = 1; if (flag == 'l') c.list = 1; }
        ve_count_range (&c);
        if (id == X_YANK) {
            ve_yank (c.a, c.b, c.reg, 0);
            ve->mark['['].l = c.a; ve->mark['['].c = 0;
            ve->mark[']'].l = c.b; ve->mark[']'].c = 0;
            break;
        }
        if (!ve_can_change ()) break;
        if (ve->empty) break;
        ve_yank (c.a, c.b, c.reg, 1);
        ve_jump ();
        ve_goto (c.a);
        ve_delete_lines (c.a, c.b);
        ve_goto (c.a > ve->n ? ve->n : c.a);
        ve_changed_range (c.a, c.a);
        if (ve->empty && c.print) { puts (c.list ? "$" : " "); ve->no_reprint = 1; }
        ve_print_flags (&c);
        break;
    case X_PUT: ve_cmd_put (&c); break;
    case X_COPY: case X_MOVE:
        if (!ve_can_change ()) break;
        ve_cmd_move (&c, id == X_COPY);
        break;
    case X_JOIN:
        if (ve_tail (&c, "nf") < 0 || !ve_can_change ()) break;
        if (c.count > 0) {
            c.a = c.b;
            c.b = c.a + (size_t) c.count - 1;
            if (c.b > ve->n) c.b = ve->n;
        }
        if (c.a == c.b) {
            if (c.naddr >= 2 && c.count < 0) break;     /* :2,2join */
            if (c.b == ve->n) { ve_beep (); break; }
            c.b++;
        }
        ve_goto (c.a);
        ve_join (c.a, c.b, !c.bang);
        ve_goto (c.a);
        ve_print_flags (&c);
        break;
    case X_MARK: {
        unsigned char m = (unsigned char) *arg;
        if (!m) { ve_error ("E471: Argument required"); break; }
        if (arg[1] && *ve_skipwhite (arg + 1)) { ve_error ("E488: Trailing characters: %s", arg + 1); break; }
        if (m == '`') m = '\'';
        if (!isalpha (m) && !strchr ("'<>[]", m) && !isdigit (m)) {
            ve_error ("E191: Argument must be a letter or forward/backward quote");
            break;
        }
        ve->mark[m].l = c.b;
        ve->mark[m].c = 0;
        break;
    }
    case X_DELMARKS:
        if (c.bang && !*arg) { for (int i = 'a'; i <= 'z'; i++) ve->mark[i].l = 0; break; }
        if (!*arg) { ve_error ("E471: Argument required"); break; }
        for (; *arg; arg++) {
            if (*arg == ' ') continue;
            if (arg[1] == '-' && isalnum ((unsigned char) *arg) && isalnum ((unsigned char) arg[2])) {
                for (int i = (unsigned char) *arg; i <= (unsigned char) arg[2]; i++) ve->mark[i].l = 0;
                arg += 2;
            } else ve->mark[(unsigned char) *arg].l = 0;
        }
        break;
    case X_UNDO:
        if (range_done || *arg) {
            if (range_done && !*arg) { ve_undo_to (c.b); break; }
            if (*arg && !isdigit ((unsigned char) *arg)) ve_error ("E488: Trailing characters: %s", arg);
            else {
                char *e;
                size_t to = strtoul (arg, &e, 10);
                if (*ve_skipwhite (e)) ve_error ("E488: Trailing characters: %s", e);
                else ve_undo_to (to);
            }
            break;
        }
        ve_undo (1);
        break;
    case X_REDO:
        if (*arg) { ve_error ("E488: Trailing characters: %s", arg); break; }
        ve_redo ();
        break;
    case X_QUIT:
        if (c.naddr && ve->nwin > 1) { ve_unsupported (":quit with a number"); break; }
        ve_leave (c.bang, 0);
        break;
    case X_QUITALL: ve_quit_all (c.bang); break;
    case X_CQUIT: {
        long v = 1;
        if (c.naddr) v = (long) c.b;
        else if (*arg) {
            char *e;
            v = strtol (arg, &e, 10);
            if (*ve_skipwhite (e)) { ve_error ("E488: Trailing characters: %s", arg); break; }
        }
        ve->quit = 1;
        /* An error before counts one more. */
        ve->status = (int) ((v + (ve->err != 0)) & 255) + 256;
        break;
    }
    case X_WALL: case X_WQALL: case X_XALL:
        if (ve_write_all_files (c.bang) < 0) break;
        if (id != X_WALL) ve->quit = 1;
        break;
    case X_SAVEAS: {
        ve_fileopts fo;
        if (ve_fileopts_get (&arg, &fo) < 0) break;
        ve_trim (arg);
        if (!*arg) { ve_error ("E471: Argument required"); break; }
        char *f = ve_filename (arg);
        if (!f) break;
        if (ve_write_file (f, 1, ve->n, 0, c.bang, &fo) == 0) {
            vb_rename (f);
            if (ve->altb >= 0) ve->buf[ve->altb].listed = 1;
            ve->saved = ve->state;
            ve_opt_put ("readonly", "0");
        } else free (f);
        break;
    }
    case X_FILE:
        ve_trim (arg);
        if (c.naddr) {
            if (c.b || *arg) { ve_error ("E474: Invalid argument"); break; }
            if (ve->path) { char *old = ve->path; ve->path = NULL; vb_set_alt (old); free (old); }
        }
        if (*arg) {
            char *f = ve_filename (arg);
            if (!f) break;
            if (!ve->path || strcmp (f, ve->path)) {
                vb_rename (f);
                ve->notedited = 1;
            } else free (f);
        }
        if (ve->screen && !ve_on ("ruler") && !ve->empty) {
            char col[48];
            vs_column_told (col, sizeof col);
            ve_message ("\"%s\"%s line %zu of %zu --%zu%%-- col %s", ve->path ? ve->path : "[No Name]",
                        ve_modified () ? " [Modified]" : "", ve->l, ve->n, ve->l * 100 / ve->n, col);
        } else if (ve->screen && ve->empty)
            ve_message ("\"%s\"%s --No lines in buffer--", ve->path ? ve->path : "[No Name]",
                        ve_modified () ? " [Modified]" : "");
        else ve_message ("\"%s\"%s %zu line%s --%zu%%--", ve->path ? ve->path : "[No Name]",
                    ve_modified () ? " [Modified]" : "", ve->empty ? 0 : ve->n,
                    ve->n == 1 ? "" : "s", ve->n ? ve->l * 100 / ve->n : 0);
        ve->no_reprint = 1;
        break;
    case X_SET: ve_cmd_set (&c); break;
    case X_RETAB: ve_cmd_retab (&c); break;
    case X_SOURCE: {
        ve_trim (arg);
        if (!*arg) { ve_error ("E471: Argument required"); break; }
        char *f = ve_filename (arg);
        if (!f) break;
        int gl = ve->global;
        ve_source (f);
        ve->global = gl;
        free (f);
        break;
    }
    case X_LEFT: case X_RIGHT: case X_CENTER:
        ve_align (&c, id == X_LEFT ? 'l' : id == X_RIGHT ? 'r' : 'c');
        break;
    case X_CD: {
        ve_trim (arg);
        if (!*arg) {
            const char *h = ve->cp ? NULL : getenv ("HOME");
            if (h && *h) ve_cd (h);
            break;
        }
        char *f = ve_filename (arg);
        if (f) { ve_cd (f); free (f); }
        break;
    }
    case X_PWD: {
        char *w = getcwd (NULL, 0);
        ve_message ("%s", w ? w : "Unknown");
        ve->no_reprint = 1;
        free (w);
        break;
    }
    case X_ARGS: {
        /* :args alone lists; the others are named arga, arge and so on. */
        char k = strlen (c.cmd) > 3 && !strncmp (c.cmd, "arg", 3) ? c.cmd[3] : 's';
        if (!strchr ("adeu", k) || !k) {
            if (*arg) ve_cmd_args (&c);
            else if (!ve->silent && !ve->quiet) {
                for (size_t i = 0; i < ve->nfiles; i++)
                    printf (i == ve->fileidx ? "[%s] " : "%s ", ve->files[i]);
                putchar ('\n');
                ve->no_reprint = 1;
            }
        } else ve_cmd_args (&c);
        break;
    }
    case X_BUFFER: {
        const char *k = c.cmd + 1;
        long n = c.naddr ? (long) c.b : 0, to = (long) ve->cur;
        ve_trim (arg);
        if (isalpha ((unsigned char) *k) && !strncmp (c.cmd, "buffer", (size_t) (c.arg > c.cmd ? 2 : 1))) k = "";
        if (*k == 'u') k = "";
        if (isalpha ((unsigned char) *k)) {
            if (*arg) {
                char *e;
                n = strtol (arg, &e, 10);
                if (*e || n < 1) { ve_error ("E488: Trailing characters: %s", arg); break; }
            }
            if (n < 1) n = 1;
            if (*k == 'f' || *k == 'r') { for (to = 0; !ve->buf[to].listed && to + 1 < (long) ve->nbuf; to++) ; }
            else if (*k == 'l') { for (to = (long) ve->nbuf - 1; !ve->buf[to].listed && to > 0; to--) ; }
            else if (*k == 'm') {
                size_t i = ve->cur, t = 0;
                while (n > 0 && t++ <= ve->nbuf * 2) { i = (i + 1) % ve->nbuf; if (vb_modified (i)) { n--; to = (long) i; } }
                if (n) { ve_error ("E84: No modified buffer found"); break; }
            } else to = (long) vb_step (*k == 'n' ? n : -n);
        } else {
            if (*arg == '#' && ve->altb < 0) break;
            if (*arg) to = vb_lookup (arg);
            else if (c.naddr) {
                char num[24];
                snprintf (num, sizeof num, "%ld", n);
                to = vb_lookup (num);
            }
            if (to < 0) break;
        }
        if ((size_t) to == ve->cur) break;
        if (vb_may_leave (c.bang, 'n') == 0) vb_goto ((size_t) to, c.bang);
        break;
    }
    case X_BADD: {
        ve_trim (arg);
        if (*arg == '+') arg = ve_skipwhite (arg + strcspn (arg, " \t"));
        if (!*arg) { ve_error ("E471: Argument required"); break; }
        char *f = ve_filename (arg);
        if (f) vb_get (f, 1);
        free (f);
        break;
    }
    case X_BDELETE: ve_cmd_bdelete (&c); break;
    case X_BALL: ve_cmd_ball (!strncmp (c.cmd, "al", 2), strstr (c.cmd, "unh") != NULL); break;
    case X_SPLIT: {
        int new = strstr (c.cmd, "ne") && c.cmd + 4 > strstr (c.cmd, "ne"), tab = *c.cmd == 't';
        ve_cmd_split (&c, tab ? 't' : *c.cmd == 'v' || ve->win_vert ? 'v' : 's', new || tab,
                      !strncmp (c.cmd, "sv", 2));
        break;
    }
    case X_FIND: ve_cmd_find (&c, *c.cmd == 't'); break;
    case X_TAB: ve_cmd_tab (&c); break;
    case X_CLOSE: case X_HIDE:
        if (c.naddr) { ve_unsupported (":close and :hide with a number"); break; }
        if (ve->nwin == 1) { ve_error ("E444: Cannot close last window"); break; }
        if (id == X_CLOSE && vb_may_leave (c.bang, 'e') < 0) break;
        vw_close (ve->curw, id == X_CLOSE && c.bang);
        break;
    case X_ONLY:
        if (c.naddr) { ve_unsupported (":only with a number"); break; }
        vw_only (c.bang, 0);
        break;
    case X_WINCMD: {
        if (!*arg) { ve_error ("E471: Argument required"); break; }
        if (*ve_skipwhite (arg + 1)) { ve_error ("E474: Invalid argument"); break; }
        if (*arg == 'q') { ve_leave (0, 0); break; }
        if (*arg == 'c') {
            if (ve->nwin == 1) ve_error ("E444: Cannot close last window");
            else if (vb_may_leave (0, 'e') == 0) vw_close (ve->curw, 0);
            break;
        }
        int bad = vw_command ((unsigned char) *arg, c.naddr ? (long) c.b : 0);
        if (bad > 0) ve_beep ();
        else if (bad < 0) ve_unsupported (":wincmd %c", *arg);
        break;
    }
    case X_SSUFFIX: {
        size_t k = 0, i = 0;
        while (isalpha ((unsigned char) c.cmd[k])) k++;
        while (k < (size_t) ve_table[i].min || k > strlen (ve_table[i].name)
               || strncmp (ve_table[i].name, c.cmd, k)) i++;
        const char *name = ve_table[i].name;
        int all = !strcmp (name, "sall") || !strcmp (name, "sball");
        char *text = xmalloc (strlen (c.arg) + 64), num[24] = "";
        if (c.naddr) snprintf (num, sizeof num, "%zu", c.b);
        sprintf (text, "%s%s%s %s", num, name + 1, c.bang ? "!" : "", c.arg);
        size_t was = ve->cur, was_l = ve->buf[was].left_l, was_c = ve->buf[was].left_c;
        if (all || vw_split (ve->win_vert ? 'v' : 's') == 0) ve_do_lines (text, NULL);
        if (!all) { ve->buf[was].left_l = was_l; ve->buf[was].left_c = was_c; }
        free (text);
        break;
    }
    case X_HIGHLIGHT: {
        /* Colours are not shown; what is wrong is still an error. */
        char *second = arg + strcspn (arg, " \t");
        if (!*arg || (*c.cmd == 'h' && (*ve_skipwhite (second) || !strcmp (arg, "clear")))) break;
        if (*c.cmd == 'h') ve_error ("E411: Highlight group not found: %s", arg);
        else if (*c.cmd == 'c') ve_error ("E185: Cannot find color scheme '%s'", arg);
        else ve_error ("E319: Sorry, the command is not available in this version: %.40s", c.cmd);
        break;
    }
    case X_AUTOCMD: {
        int words = 0;
        for (char *q = arg; *q; q = ve_skipwhite (q + strcspn (q, " \t"))) words++;
        if (words > 2) ve_unsupported (":autocmd");
        break;
    }
    case X_QUIET: break;
    case X_STOP:
        if (*arg) { ve_error ("E488: Trailing characters: %s", arg); break; }
        if (ve->screen) vs_stop ();
        else if ((!ve->silent && ve->ex && isatty (STDIN_FILENO))) ve_unsupported (":%.7s", c.cmd);
        break;
    case X_OPEN:
        if (!ve->ex) break;
        ve_goto (c.b);
        ve->to_visual = 1;
        break;
    case X_EARLIER: {
        long n = *arg ? strtol (arg, &arg, 10) : 1;
        if (*arg) { ve_unsupported (":%.7s with a time or f", c.cmd); break; }
        ve_sync ();
        while (n-- > 0 && ve_undo_step (*c.cmd == 'l') == 0) ;
        break;
    }
    case X_NOTHING: break;
    case X_REPORT:
        /* Lists that vim prints as messages: nothing in silent mode. */
        if (!ve->silent && !ve->quiet) {
            if (!strncmp (c.cmd, "ve", 2)) ve_message ("vi, bash-os");
            else ve_unsupported (":%.20s in an ex session on a terminal", c.cmd);
        }
        break;
    case X_ENEW:
        if (vb_may_leave (c.bang, 'e') == 0) vb_enew (0);
        break;
    case X_SHELL: {
        if (ve->restricted) {
            ve_error ("E145: Shell commands and some functionality not allowed in rvim");
            break;
        }
        const char *sh = ve_opt ("shell");
        ve_shell (sh, NULL, 0, NULL, NULL, 0);
        break;
    }
    case X_SLEEP: {
        long v = c.naddr ? (long) c.b : *arg ? strtol (arg, &arg, 10) : 1;
        struct timespec ts = { v, 0 };
        if (*arg == 'm') { arg++; ts.tv_sec = v / 1000; ts.tv_nsec = v % 1000 * 1000000; }
        if (*ve_skipwhite (arg)) { ve_error ("E475: Invalid argument: %s", arg); break; }
        if (!v) { ve_error ("E939: Positive count required"); break; }
        fflush (stdout);
        nanosleep (&ts, NULL);
        break;
    }
    case X_Z: ve_cmd_z (&c); break;
    default: break;
    }
out:
    ve->quiet = quiet;
    ve->quiet_err = quiet_err;
    if (hidden) { ve_opt_put ("hidden", hidden); free (hidden); }
    return ve->abort == 2 ? NULL : ret;
}

/* ---- starting ----------------------------------------------------- */

#include "vi-normal.h"
#include "vi-screen.h"

static void
ve_free (void)
{
    if (!ve) return;
    if (ve->cwd >= 0) {
        (void) !fchdir (ve->cwd);
        close (ve->cwd);
    }
    ve_buffer_clear (1);
    free (ve->step);
    free (ve->path);
    vb_free_others ();
    while (ve->nmaps) vm_free (ve->nmaps - 1);
    free (ve->maps);
    for (size_t i = 0; i < ve->nfiles; i++) free (ve->files[i]);
    free (ve->files);
    for (int i = 0; i < 256; i++) free (ve->reg[i].s);
    if (ve->opt) for (size_t i = 0; i < VE_NOPT; i++) free (ve->opt[i]);
    free (ve->opt);
    free (ve->last_ex);
    free (ve->last_shell);
    free (ve->last_insert);
    free (ve->pat_search);
    free (ve->pat_subst);
    free (ve->sub);
    free (ve->dot);
    free (ve);
    ve = NULL;
}

static void
ve_new (const char *who)
{
    ve_free ();
    ve = xmalloc (sizeof *ve);
    memset (ve, 0, sizeof *ve);
    ve->who = who;
    ve->cwd = -1;
    ve->next_state = 1;
    ve->low = 1;
    const char *cs = nl_langinfo (CODESET);
    ve->utf8 = MB_CUR_MAX > 1 && (!strcasecmp (cs, "UTF-8") || !strcasecmp (cs, "UTF8"));
    ve->opt = xmalloc (VE_NOPT * sizeof *ve->opt);
    for (size_t i = 0; i < VE_NOPT; i++) ve->opt[i] = savestring (vo_defs[i].cp);
    ve_compatible (1);
    ve_opt_put ("encoding", ve->utf8 ? "utf-8" : "latin1");
    const char *sh = getenv ("SHELL");
    if (sh && *sh) ve_opt_put ("shell", sh);
    vb_new (NULL, 1);
    ve->altb = ve->prevw = -1;
    ve->win = xmalloc (sizeof *ve->win);
    memset (ve->win, 0, sizeof *ve->win);
    ve->nwin = ve->win->last = 1;
    ve_lines none = { NULL, 0, 0 };
    ve_format fm;
    memset (&fm, 0, sizeof fm);
    ve_buffer_set (&none, &fm);
    ve->l = 1;
}

typedef struct {
    int ex, silent, readonly, binary, nocp, nowrite, nomodify, restricted, lisp;
    int from_stdin, batch, clean, keymode;
    const char *keys, *rc;
    const char *cmd[10], *pre[10];
    unsigned source;            /* bit I: cmd[I] is a file to :source */
    int ncmd, npre;
    char **files;
    size_t nfiles;
} ve_args;

static int
ve_usage_error (const char *who, const char *what, const char *arg)
{
    fprintf (stderr, "%s: %s", who, what);
    if (arg) fprintf (stderr, ": \"%s\"", arg);
    fprintf (stderr, "\nMore info with: \"%s -h\"\n", who);
    return 1;
}

static int
ve_add_cmd (ve_args *a, const char *s, int source)
{
    if (a->ncmd == 10) return -1;
    if (source) a->source |= 1u << a->ncmd;
    a->cmd[a->ncmd++] = s;
    return 0;
}

/* Parse the words of a command line as vim does. Returns 0, a status to exit
   with, or -2 for the help and -3 for the version. */
static int
ve_parse_args (const char *who, char **v, size_t n, ve_args *a)
{
    static const char many[] = "Too many \"+command\", \"-c command\" or \"--cmd command\" arguments";
    int only_files = 0;
    for (size_t i = 0; i < n; i++) {
        const char *w = v[i];
        if (*w == '+' && !only_files) {
            if (ve_add_cmd (a, w[1] ? w + 1 : "$", 0) < 0) return ve_usage_error (who, many, NULL);
            continue;
        }
        if (*w != '-' || only_files) { a->files[a->nfiles++] = v[i]; continue; }
        if (!w[1]) {
            if (a->ex) a->silent = 1;
            else if (a->from_stdin || a->nfiles) return ve_usage_error (who, "Too many edit arguments", w);
            else a->from_stdin = 1;
            continue;
        }
        for (const char *p = w + 1; p && *p; ) {
            int c = *p++;
            int wants = 0;
            switch (c) {
            case '-':
                if (p != w + 2) return ve_usage_error (who, "Unknown option argument", w);
                if (!*p) only_files = 1;
                else if (!strcasecmp (p, "help")) return -2;
                else if (!strcasecmp (p, "version")) return -3;
                else if (!strcasecmp (p, "ex")) a->batch = 1;
                else if (!strcmp (p, "keys") && i + 1 < n && !a->keys) { a->keys = v[++i]; a->keymode = 1; }
                else if (!strcasecmp (p, "binary")) a->binary = 1;
                else if (!strcasecmp (p, "readonly")) a->readonly = 1;
                else if (!strcasecmp (p, "clean")) a->clean = 1;
                else if (!strcasecmp (p, "literal") || !strcasecmp (p, "noplugin")
                         || !strcasecmp (p, "not-a-term") || !strcasecmp (p, "ttyfail")) ;
                else if (!strcasecmp (p, "cmd")) {
                    if (i + 1 >= n) return ve_usage_error (who, "Argument missing after", w);
                    if (a->npre == 10) return ve_usage_error (who, many, NULL);
                    a->pre[a->npre++] = v[++i];
                } else if (!strcasecmp (p, "startuptime") || !strcasecmp (p, "log")) {
                    fprintf (stderr, "%s: not supported: %s\n", who, w);
                    return 1;
                } else return ve_usage_error (who, "Unknown option argument", w);
                p = NULL;
                break;
            case 'b': a->binary = 1; break;
            case 'C': a->nocp = -1; break;
            case 'N': a->nocp = 1; break;
            case 'e': case 'E': a->ex = 1; break;
            case 'v': a->ex = 0; break;
            case 'h': case '?': return -2;
            case 'l': a->lisp = 1; break;
            case 'm': a->nowrite = 1; break;
            case 'M': a->nowrite = a->nomodify = 1; break;
            case 'n': case 'f': case 'X': case 'D' + 256: break;
            case 'R': a->readonly = 1; break;
            case 'Z': a->restricted = 1; break;
            case 's':
                if (a->ex) a->silent = 1;
                else wants = 1;
                break;
            case 'c': case 'i': case 'S': case 'T': case 'u': wants = 1; break;
            case 'd': case 'L': case 'o': case 'O': case 'p': case 'q': case 'r': case 't':
            case 'V': case 'w': case 'W': case 'x': case 'y': case 'P': case 'U': case 'g':
                fprintf (stderr, "%s: not supported: -%c\n", who, c);
                return 1;
            default: return ve_usage_error (who, "Unknown option argument", w);
            }
            if (!wants) continue;
            const char *val;
            if (*p && c == 'c') val = p;
            else if (*p) return ve_usage_error (who, "Garbage after option argument", w);
            else if (i + 1 < n) val = v[++i];
            else if (c == 'S') val = "Session.vim";
            else return ve_usage_error (who, "Argument missing after", w);
            p = NULL;
            if (c == 'S' && *val == '-') { i--; val = "Session.vim"; }
            if (c == 'c' || c == 'S') {
                if (ve_add_cmd (a, val, c == 'S') < 0) return ve_usage_error (who, many, NULL);
            } else if (c == 'u') a->rc = val;
            else if (c == 's') {
                if (a->keys) return ve_usage_error (who, "Attempt to open script file again", val);
                a->keys = val;
            }
        }
    }
    return 0;
}

/* Run the commands of the command line, as one change for undo. */
static void
ve_run_commands (const ve_args *a)
{
    if (!a->ncmd) return;
    ve_sync ();
    if (ve->l <= 1) ve->l = 0;
    for (int i = 0; i < a->ncmd && !ve->quit && !ve->to_visual; i++) {
        char *s = savestring (a->cmd[i]);
        ve->abort = 0;
        if (a->batch) ve_sync ();       /* each can be undone */
        if (a->source & (1u << i)) ve_source (s);
        else ve_do_lines (s, NULL);
        free (s);
    }
    ve->abort = 0;
    if (ve->l == 0) ve->l = 1;
    ve_sync ();
}

/* Read commands from standard input until the editor is left. */
static void
ve_ex_loop (int prompt)
{
    ve->in.kind = VE_STDIN;
    while (!ve->quit && !ve->to_visual) {
        size_t n, l = ve->l, tick = ve->tick;
        ve->no_reprint = ve->pressed_return = 0;
        if (prompt) { ve_newline_if_open (); fputs (":", stdout); fflush (stdout); }
        char *line = ve_getline (&ve->in, &n);
        if (!line) {
            if (prompt) putchar ('\n');
            break;
        }
        char *p = ve_skipwhite (line);
        ve_sync ();
        ve->abort = 0;
        ve_do_lines (p, &ve->in);
        free (line);
        if (ve->quit || ve->to_visual) break;
        ve_check_cursor ();
        if ((l != ve->l || tick != ve->tick) && !ve->no_reprint) {
            if (ve->empty) { if (ve->nstep) ve_error ("E749: Empty buffer"); }
            else if (!ve->silent) ve_print_line (ve->l, 0, 0);
        } else if (ve->pressed_return && !ve->no_reprint)
            ve_error (ve->empty ? "E749: Empty buffer" : "E501: At end-of-file");
        ve->abort = 0;
        fflush (stdout);
    }
    ve_newline_if_open ();
}

/* Run the keys of a file or of standard input. */
static void
ve_typed_keys (const char *s, size_t n)
{
    vn_keys k = { s, n, 0, 0, 0, 0, 1, 1, NULL, NULL, 0 };
    ve->typed = 1;
    ve_check_cursor ();
    vn_want_set = vn_want_end = 0;
    while (k.p < k.n && !ve->quit) {
        size_t errs = (size_t) ve->err;
        ve->err = 0;
        ve->abort = 0;
        ve_sync ();
        ve->mapped = 0;
        vn_command (&k, 0);
        int stop = ve->unsup;
        k.fail = 0;
        ve->err |= (int) errs;
        if (stop) break;
    }
    vn_done (&k);
    ve->visual = 0;
    ve->abort = 0;
    ve_check_cursor ();
}

static char *
ve_read_fd (int fd, size_t *n)
{
    ve_buf b = { NULL, 0, 0 };
    char tmp[8192];
    ve_buf_add (&b, "", 0);
    /* What the ex commands left of it. */
    if (fd == STDIN_FILENO && ve->ipos < ve->ilen) ve_buf_add (&b, ve->ibuf + ve->ipos, ve->ilen - ve->ipos);
    for (;;) {
        ssize_t r = read (fd, tmp, sizeof tmp);
        if (r < 0 && errno == EINTR) { CHECK_TERMSIG; continue; }
        if (r <= 0) break;
        ve_buf_add (&b, tmp, (size_t) r);
    }
    *n = b.n;
    return b.s;
}

static ssize_t bv_path_first_nul (const char *path);

/* Edit as WHO with the words V. HELP and VERSION print those texts. */
static int
ve_main (const char *who, char **v, size_t n, int ex, int readonly,
         void (*help) (void), void (*version) (void))
{
    ve_args a;
    memset (&a, 0, sizeof a);
    a.ex = ex;
    a.readonly = readonly;
    a.files = xmalloc ((n + 1) * sizeof *a.files);
    int rc = ve_parse_args (who, v, n, &a);
    if (rc) {
        free (a.files);
        if (rc == -2) { help (); return EXECUTION_SUCCESS; }
        if (rc == -3) { version (); return EXECUTION_SUCCESS; }
        return rc;
    }
    if ((a.batch || a.keymode) && !a.nocp) a.nocp = 1;     /* undo and redo go step by step */
    ssize_t nul = (a.batch || a.keymode) && !a.binary && a.nfiles ? bv_path_first_nul (a.files[0]) : -1;
    if (nul >= 0) {
        fprintf (stderr, "%s: %s: NUL byte at offset %zd; use -b to open anyway\n", who,
                 a.files[0], nul);
        free (a.files);
        return 1;
    }
    int keyfd = -1;
    if (a.keys && !a.batch) {
        keyfd = open (a.keys, O_RDONLY | O_CLOEXEC);
        if (keyfd < 0) {
            fprintf (stderr, "%s: Cannot open for reading: \"%s\"\n", who, a.keys);
            free (a.files);
            return a.keymode ? 1 : 2;
        }
    }
    int tty = isatty (STDIN_FILENO);
    ve_new (who);
    ve->ex = a.ex || a.batch;
    ve->nomsg = a.batch;
    ve->silent = a.silent || (a.ex && !tty && !a.batch);
    ve->romode = a.readonly;
    ve->nowrite = a.nowrite;
    ve->restricted = a.restricted;
    if (!a.ex && !a.batch && (a.keymode || (tty && !a.keys))) {
        /* On the screen a file is taken as UTF-8 in every locale: in another
           one the x of vim cuts a character into pieces. */
        ve->utf8 = 1;
        ve_opt_put ("encoding", "utf-8");
    }
    if (a.nocp > 0 || a.clean) ve_compatible (0);
    if (!a.ex && !a.nocp && !a.rc && !a.keys && (tty || a.from_stdin)) {
        /* On the screen, where no startup file sets them. */
        ve_compatible (0);
        ve_opt_put ("backspace", "indent,eol,start");
        ve_opt_put ("ruler", "1");
    }
    if (a.readonly) ve_opt_put ("readonly", "1");
    if (a.binary) {
        ve_opt_put ("binary", "1");
        ve_opt_put ("textwidth", "0");
        ve_opt_put ("expandtab", "0");
    }
    if (a.nfiles) ve->path = savestring (a.files[0]);
    for (size_t i = 0; i < a.nfiles; i++) ve_file_add (a.files[i]);
    for (int i = 0; i < a.npre && !ve->quit; i++) {
        char *s = savestring (a.pre[i]);
        ve->abort = 0;
        ve_do_lines (s, NULL);
        free (s);
    }
    if (a.rc && strcmp (a.rc, "NONE") && strcmp (a.rc, "NORC") && strcmp (a.rc, "DEFAULTS")
        && !ve->quit) {
        ve->abort = 0;
        ve_source (a.rc);
    }
    ve->abort = 0;
    ve_fileopts fo;
    memset (&fo, 0, sizeof fo);
    if (!ve->quit) {
        if (a.from_stdin) {
            ve_open (NULL, STDIN_FILENO, &fo);
            /* The text is not in a file yet. */
            ve->saved = (size_t) -1;
            if (ve->empty) ve->saved = ve->state;
        } else if (ve->nfiles) ve_open_arg (0);
        else ve->seen_last = 1;
        if (!ve->ex) { ve->l = 1; ve->c = 0; }
        else {
            ve->mark['\''].l = ve->n;
            ve->before.l = 1;
            ve->before.c = 0;
            ve->jump[0].l = ve->n;
            ve->njump = ve->atjump = 1;
        }
    }
    if (a.batch) {
        /* This program's own mode: from the first line on, and a missing last
           newline stays missing. */
        ve->l = 1;
        ve->c = 0;
        ve_opt_put ("fixendofline", "0");
    }
    if (a.keymode) {            /* the same there, with keys */
        ve_opt_put ("fixendofline", "0");
        if (ve->empty) ve_opt_put ("endofline", "0");
        ve_opt_put ("backspace", "indent,eol,start");
    }
    if (a.nomodify) ve_opt_put ("modifiable", "0");
    ve_run_commands (&a);
    if (ve->ex && !ve->quit) {
        if (a.batch) {
            if (a.keys && !ve->err) ve_source (a.keys);
            ve->quit = 1;
        } else if (!ve->to_visual) {
            ve_ex_loop (!ve->silent);
            if (!ve->to_visual) ve->quit = 1;
        }
    }
    if (!ve->quit) {
        /* The screen, or keys that come from a file. */
            ve->ex = 0;
        if (tty) ve->silent = 0;
        size_t k;
        if (keyfd >= 0) {
            char *s = ve_read_fd (keyfd, &k);
            ve_typed_keys (s, k);
            free (s);
        }
        if (a.keymode) {
            ve->quit = 1;
            ve->status = 256 | (ve->status & 255 || ve->err || ve->unsup);
        }
        if (!ve->quit && !ve->unsup) {
            if (tty || a.from_stdin) {
                fflush (stdout);
                rc = vs_main ();
                ve->quit = 1;
                ve->status = rc | 256;
            } else {
                char *s = ve_read_fd (STDIN_FILENO, &k);
                ve_typed_keys (s, k);
                free (s);
            }
        }
        if (!ve->quit) {
            if (!ve->unsup && !ve->silent)
                fprintf (stderr, "%s: Error reading input, exiting...\n", who);
            ve->status = (ve->silent && !ve->unsup ? 0 : 1) | 256;
        } else if (!(ve->status & 256)) ve->status = 256 | (ve->unsup ? 1 : 0);
    }
    if (keyfd >= 0) close (keyfd);
    rc = ve->status & 256 ? ve->status & 255 : ve->err && (a.ex || a.batch);
    if (ve->unsup && !rc) rc = 1;
    free (a.files);
    ve_free ();
    if (fflush (stdout) || ferror (stdout)) { clearerr (stdout); rc = rc ? rc : 1; }
    return rc;
}

#endif
