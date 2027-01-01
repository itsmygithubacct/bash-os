/* SPDX-License-Identifier: MIT */
/* vi-buffers.h: the files that are being edited, and the windows on them.
 *
 * The text in use lies in the fields of ve->part. Every other file is an entry
 * of ve->buf, with its text when it is hidden or stands in another window, and
 * else with its name and marks only. A window is a file and a cursor. Without
 * a screen that is all there is to it: one window is in use, and the others
 * wait for :q, :wincmd or :tabnext.
 */
#ifndef BOS_VI_BUFFERS_H
#define BOS_VI_BUFFERS_H

/* The options that belong to one file. */
static const char *const vb_local[VE_LOCAL] = {
    "fileformat", "endofline", "bomb", "fileencoding", "readonly", "modifiable"
};

static const char *
vb_name (size_t i)
{
    return i == ve->cur ? ve->path : ve->buf[i].part.path;
}

static int
vb_modified (size_t i)
{
    if (i == ve->cur) return ve_modified ();
    return ve->buf[i].loaded && ve->buf[i].part.state != ve->buf[i].part.saved;
}

/* Is file I in a window other than W? */
static int
vb_shown (size_t i, size_t w)
{
    for (size_t j = 0; j < ve->nwin; j++)
        if (j != w && (j == ve->curw ? ve->cur : ve->win[j].buf) == i) return 1;
    return 0;
}

static int
vb_same_file (const char *a, const char *b)
{
    while (a[0] == '.' && a[1] == '/') { a += 2; while (*a == '/') a++; }
    while (b[0] == '.' && b[1] == '/') { b += 2; while (*b == '/') b++; }
    if (!strcmp (a, b)) return 1;
    struct stat x, y;
    if ((*a == '/' || *b == '/' || strstr (a, "../") || strstr (b, "../"))
        && stat (a, &x) == 0 && stat (b, &y) == 0)
        return x.st_dev == y.st_dev && x.st_ino == y.st_ino;
    return 0;
}

/* The entry of the file NAME, or -1. */
static long
vb_find (const char *name)
{
    for (size_t i = 0; i < ve->nbuf; i++) {
        const char *s = vb_name (i);
        if (!ve->buf[i].gone && s && vb_same_file (s, name)) return (long) i;
    }
    return -1;
}

/* A new entry. NAME may be NULL. */
static size_t
vb_new (const char *name, int listed)
{
    ve->buf = xrealloc (ve->buf, (ve->nbuf + 1) * sizeof *ve->buf);
    ve_bufrec *b = &ve->buf[ve->nbuf];
    memset (b, 0, sizeof *b);
    b->listed = listed;
    b->part.path = name ? savestring (name) : NULL;
    return ve->nbuf++;
}

static size_t
vb_get (const char *name, int listed)
{
    long i = vb_find (name);
    if (i < 0) return vb_new (name, listed);
    if (listed) ve->buf[i].listed = 1;
    return (size_t) i;
}

static const char *
vb_alt (void)
{
    return ve->altb >= 0 && !ve->buf[ve->altb].gone ? vb_name ((size_t) ve->altb) : NULL;
}

static void
vb_set_alt (const char *name)
{
    size_t i = vb_get (name, 0);
    if (i != ve->cur) ve->altb = (long) i;
}

/* The file in use gets the name NEW (taken over); the old one stays known. */
static void
vb_rename (char *new)
{
    char *old = ve->path;
    ve->path = NULL;
    long i = vb_find (new);
    if (i >= 0 && (size_t) i != ve->cur && !ve->buf[i].loaded) ve->buf[i].gone = 1;
    ve->path = new;
    if (old) { vb_set_alt (old); free (old); }
}

/* Move the text in use into its entry, or out of it. */
static void
vb_store (void)
{
    ve_bufrec *b = &ve->buf[ve->cur];
    b->part = ve->part;
    b->loaded = 1;
    b->l = ve->l;
    b->c = ve->c;
    for (int i = 0; i < VE_LOCAL; i++) {
        free (b->local[i]);
        b->local[i] = savestring (ve_opt (vb_local[i]));
    }
    memset (&ve->part, 0, sizeof ve->part);
}

static void
vb_load (size_t i)
{
    ve_bufrec *b = &ve->buf[i];
    ve->cur = i;
    ve->part = b->part;
    memset (&b->part, 0, sizeof b->part);
    ve->l = b->l;
    ve->c = b->c;
    for (int k = 0; k < VE_LOCAL; k++)
        if (b->local[k]) ve_opt_put (vb_local[k], b->local[k]);
    ve->tick++;
}

/* Drop the text of entry I; its name and marks stay. */
static void
vb_unload (size_t i)
{
    if (i == ve->cur) { ve_buffer_clear (0); return; }
    if (!ve->buf[i].loaded) return;
    size_t l = ve->l, c = ve->c, was = ve->cur;
    vb_store ();
    vb_load (i);
    ve_buffer_clear (0);
    vb_store ();
    ve->buf[i].loaded = 0;
    vb_load (was);
    ve->l = l;
    ve->c = c;
}

/* May the text in use be left? KIND: 'e' for :edit and the like, 'n' where
   'autowrite' writes it first. */
static int
vb_may_leave (int bang, int kind)
{
    if (bang || !ve_modified () || ve_on ("hidden") || vb_shown (ve->cur, ve->curw)) return 0;
    if ((ve_on ("autowriteall") || (kind == 'n' && ve_on ("autowrite"))) && ve->path
        && !ve_on ("readonly")) {
        ve_fileopts fo = { 0, 0, 0 };
        if (ve_write_file (ve->path, 1, ve->n, VE_WRITE, 0, &fo) == 0) return 0;
        return -1;
    }
    return ve_error ("E37: No write since last change (add ! to override)");
}

/* Leave the text in use. KEEP: its changes stay although nothing shows it. */
static void
vb_leave (int keep)
{
    size_t i = ve->cur;
    ve->buf[i].left_l = ve->l;
    ve->buf[i].left_c = ve->c;
    if (keep || ve_on ("hidden") || vb_shown (i, ve->curw)) { vb_store (); return; }
    size_t l = ve->l, c = ve->c;
    if (!ve->path) ve->buf[i].listed = 0;
    ve_buffer_clear (0);
    ve->l = l;
    ve->c = c;
    vb_store ();
    ve->buf[i].loaded = 0;
}

/* The cursor goes where it was when the text in use was left, else to line L. */
static void
vb_recall (size_t l)
{
    ve_bufrec *b = &ve->buf[ve->cur];
    ve->l = b->left_l ? b->left_l : l;
    ve->c = b->left_l ? b->left_c : 0;
    ve_check_cursor ();
}

/* The message about the file that was read. */
static void
vb_message (const char *path, int rc, int e, const ve_format *fm)
{
    if (rc < 0 && e != ENOENT) {
        if (e == EISDIR) ve_message ("\"%s\" is a directory", path);
        else ve_message ("\"%s\" [Permission Denied]", path);
    } else if (rc < 0) ve_message ("\"%s\" [New]", path);
    else {
        size_t bytes = 0;
        for (size_t i = 1; i <= ve->n; i++) bytes += ve_at (i)->n + 1u + (size_t) fm->dos;
        if (fm->noeol) bytes--;
        ve_message ("\"%s\" %s%zuL, %zuB", path, fm->noeol ? "[noeol] " : "",
                    ve->empty ? 0 : ve->n, ve->empty ? 0 : bytes);
    }
}

/* Read PATH, or standard input when it is NULL and FD is not negative, into
   entry I and use it. KEEP: the changes of the file that is left stay.
   AGAIN: it is the file in use. */
static int
vb_read (size_t i, const char *path, int fd, const ve_fileopts *fo, int keep, int again)
{
    ve_lines lines = { NULL, 0, 0 };
    ve_format fm;
    char **blocks = ve->blocks;
    size_t nblocks = ve->nblocks;
    char *name = path ? savestring (path) : NULL;
    ve->blocks = NULL;
    ve->nblocks = 0;
    memset (&fm, 0, sizeof fm);
    int rc = name || fd >= 0 ? ve_read_file (name, fd, &lines, &fm, fo) : -1;
    int e = name || fd >= 0 ? errno : ENOENT;
    char **nb = ve->blocks;
    size_t nn = ve->nblocks;
    ve->blocks = blocks;
    ve->nblocks = nblocks;
    if (rc > 0) { free (name); return -1; }
    size_t last = 0;
    if (i != ve->cur) {
        vb_leave (keep);
        last = ve->buf[i].l;
        vb_load (i);
        ve->buf[i].loaded = 1;
    }
    if (again && ve->seen_file && ve->n && (long) ve->n <= ve_num ("undoreload")) {
        /* The same file again: the old text stays for undo. */
        ve->blocks = xrealloc (ve->blocks, (ve->nblocks + nn + 1) * sizeof *nb);
        for (size_t k = 0; k < nn; k++) ve->blocks[ve->nblocks++] = nb[k];
        free (nb);
    } else {
        ve_buffer_clear (0);
        ve->blocks = nb;
        ve->nblocks = nn;
    }
    if (rc < 0) memset (&fm, 0, sizeof fm);
    ve_buffer_set (&lines, &fm);
    ve->isnew = rc < 0;
    ve->seen_file = 1;
    if (name) {
        struct stat st;
        int ro = rc == 0 && access (name, W_OK) < 0 && stat (name, &st) == 0;
        ve_opt_put ("readonly", ro || ve->romode ? "1" : "0");
        if (!ve->path) ve->path = savestring (name);
    }
    for (int k = 0; k < 256; k++)
        if (ve->mark[k].l > ve->n) ve->mark[k].l = 0;
    ve_goto (ve->ex ? ve->n : last ? last : ve->screen ? 1 : ve->n);
    if (name && rc == 0) ve_seen (name, &fm.st, fm.sum);
    else ve->was_read.name = 0;
    if (name) vb_message (name, rc, e, &fm);
    free (name);
    return 0;
}

/* Edit PATH, or standard input when it is NULL and FD is not negative. */
static int
ve_open (const char *path, int fd, const ve_fileopts *fo)
{
    if (!path) return vb_read (ve->cur, NULL, fd, fo, 0, 0);
    long i = vb_find (path);
    if (i < 0 && !ve->path && ve->empty && !ve_modified () && !vb_shown (ve->cur, ve->curw))
        i = (long) ve->cur;             /* nothing was in this one yet */
    if (i < 0) i = (long) vb_new (path, 1);
    ve->buf[i].listed = 1;
    if ((size_t) i == ve->cur) {
        size_t l = ve->l;
        int again = ve->path != NULL;
        if (vb_read ((size_t) i, path, fd, fo, 0, again) < 0) return -1;
        if (again && !ve->ex) ve_goto (l);
        return 0;
    }
    size_t from = ve->cur;
    ve_trail (from);
    if (ve->buf[i].loaded) { vb_leave (0); vb_load ((size_t) i); vb_recall (ve->ex ? ve->n : 1); }
    else if (vb_read ((size_t) i, path, fd, fo, 0, 0) < 0) return -1;
    ve->altb = (long) from;
    return 0;
}

/* The last argument was seen once its file is in use. */
static void
vb_seen (void)
{
    if (ve->nfiles && ve->path && vb_same_file (ve->path, ve->files[ve->nfiles - 1])) ve->seen_last = 1;
}

/* Go to entry I. KEEP: changes stay in the file that is left. */
static int
vb_goto (size_t i, int keep)
{
    ve_fileopts fo = { 0, 0, 0 };
    if (i == ve->cur) return 0;
    size_t from = ve->cur;
    ve_trail (from);
    if (ve->buf[i].loaded) {
        vb_leave (keep);
        vb_load (i);
        vb_recall (1);
    } else if (vb_read (i, ve->buf[i].part.path, -1, &fo, keep, 0) < 0) return -1;
    else if (ve->screen && !ve->buf[i].left_l) ve->c = 0;
    vb_seen ();
    ve->altb = (long) from;
    return 0;
}

/* Where :bdelete goes from entry I: the file of the last jump, else a
   neighbour in the list, and one with its text before one without. I: none. */
static size_t
vb_before (size_t i)
{
    size_t to = i;
#define VB_TRY(j) do { size_t x = (j); \
        if (x < ve->nbuf && x != i && ve->buf[x].listed && !ve->buf[x].gone) { \
            if (ve->buf[x].loaded) return x; \
            if (to == i) to = x; \
        } } while (0)
    for (size_t k = ve->ntrail; k-- > 0; ) VB_TRY (ve->trail[k]);
    if (to != i) return to;
    for (size_t j = i + 1; j < ve->nbuf; j++) VB_TRY (j);
    for (size_t j = i; j-- > 0; ) VB_TRY (j);
#undef VB_TRY
    return to;
}

/* An empty text without a name. */
static void
vb_enew (int keep)
{
    ve_lines none = { NULL, 0, 0 };
    ve_format fm;
    memset (&fm, 0, sizeof fm);
    if (ve->path || !ve->empty || ve_modified () || vb_shown (ve->cur, ve->curw)) {
        size_t from = ve->cur, i = vb_new (NULL, 1);
        vb_leave (keep);
        vb_load (i);
        ve->buf[i].loaded = 1;
        ve->altb = (long) from;
        ve_opt_put ("readonly", "0");
        ve_opt_put ("modifiable", "1");
        ve_buffer_set (&none, &fm);
    }
    ve->l = 1;
    ve->c = 0;
}

/* The entry of a :buffer argument: a number, # or a part of the name. */
static long
vb_lookup (char *s)
{
    char *e;
    ve_trim (s);
    if (*s >= '0' && *s <= '9') {
        long n = strtol (s, &e, 10);
        if (!*e) {
            if (n < 1 || (size_t) n > ve->nbuf || ve->buf[n - 1].gone)
                return ve_error ("E86: Buffer %ld does not exist", n);
            return n - 1;
        }
    }
    if (!strcmp (s, "%")) return (long) ve->cur;
    if (!strcmp (s, "#")) {
        if (ve->altb < 0 || ve->buf[ve->altb].gone) return ve_error ("E86: Buffer 0 does not exist");
        return ve->altb;
    }
    long hit = vb_find (s);
    if (hit >= 0) return hit;
    if (strpbrk (s, "*?[\\^$")) return ve_unsupported ("a file pattern for :buffer");
    size_t n = strlen (s);
    /* The end of a name counts more than its start, that more than the rest. */
    for (int round = 0; round < 3; round++) {
        size_t found = 0;
        for (size_t i = 0; i < ve->nbuf; i++) {
            const char *b = vb_name (i);
            char full[PATH_MAX];
            if (!b || ve->buf[i].gone || !ve->buf[i].listed) continue;
            size_t m = strlen (b);
            int ok = round == 0 ? m >= n && !strcmp (b + m - n, s)
                   : round == 1 ? !strncmp (b, s, n) : strstr (b, s) != NULL;
            if (!ok && round != 1 && *b != '/' && getcwd (full, sizeof full)
                && strlen (full) + m + 2 < sizeof full) {
                strcat (strcat (full, "/"), b);
                m = strlen (full);
                ok = round == 0 ? m >= n && !strcmp (full + m - n, s) : strstr (full, s) != NULL;
            }
            if (ok) { hit = (long) i; found++; }
        }
        if (found > 1) return ve_error ("E93: More than one match for %s", s);
        if (found) return hit;
    }
    return ve_error ("E94: No matching buffer for %s", s);
}

/* The listed file N steps behind the one in use, wrapping around. */
static size_t
vb_step (long n)
{
    size_t i = ve->cur, all = 0;
    for (size_t k = 0; k < ve->nbuf; k++) all += ve->buf[k].listed && !ve->buf[k].gone;
    if (!all) return i;
    if (n > 0) n = (n - 1) % (long) all + 1;
    else n = -((-n - 1) % (long) all + 1);
    while (n) {
        i = n > 0 ? (i + 1) % ve->nbuf : (i + ve->nbuf - 1) % ve->nbuf;
        if (ve->buf[i].listed && !ve->buf[i].gone) n += n > 0 ? -1 : 1;
    }
    return i;
}

static void
vb_free_others (void)
{
    for (size_t i = 0; i < ve->nbuf; i++) {
        if (i != ve->cur) {
            if (ve->buf[i].loaded) { ve->part = ve->buf[i].part; ve_buffer_clear (1); free (ve->step); free (ve->path); }
            else { free (ve->buf[i].part.path); free (ve->buf[i].part.step); }
        }
        for (int k = 0; k < VE_LOCAL; k++) free (ve->buf[i].local[k]);
    }
    free (ve->buf);
    free (ve->win);
}

/* ---- windows ------------------------------------------------------ */

static void
vw_sync (void)
{
    ve_win *w = &ve->win[ve->curw];
    w->buf = ve->cur;
    w->l = ve->l;
    w->c = ve->c;
    w->arg = ve->fileidx;
    memcpy (w->trail, ve->trail, sizeof w->trail);
    w->ntrail = ve->ntrail;
}

/* Use window I. */
static void
vw_enter (size_t i)
{
    ve_win *w = &ve->win[i];
    size_t from = ve->cur;
    ve->curw = i;
    if (w->buf != ve->cur) {
        vb_store ();
        vb_load (w->buf);
        if (!vb_shown (from, (size_t) -1) && !ve_on ("hidden") && !vb_modified (from)) {
            size_t l = ve->l, c = ve->c;
            vb_unload (from);
            ve->l = l;
            ve->c = c;
        }
    }
    for (size_t k = 0; k < ve->nwin; k++) if (ve->win[k].tab == w->tab) ve->win[k].last = k == i;
    ve->l = w->l;
    ve->c = w->c;
    ve->fileidx = w->arg;
    memcpy (ve->trail, w->trail, sizeof w->trail);
    ve->ntrail = w->ntrail;
    ve_check_cursor ();
    ve->tick++;
}

static void
vw_goto (size_t i)
{
    if (i == ve->curw) return;
    vw_sync ();
    size_t was = ve->curw;
    vw_enter (i);
    ve->prevw = (long) was;
}

/* The windows of this tab page: the first and how many. */
static size_t
vw_page (size_t *n)
{
    size_t a = ve->curw, b = a;
    int tab = ve->win[a].tab;
    while (a > 0 && ve->win[a - 1].tab == tab) a--;
    while (b + 1 < ve->nwin && ve->win[b + 1].tab == tab) b++;
    *n = b - a + 1;
    return a;
}

/* Another window on the same text. HOW: 's' above, 'v' to the left, 't' a
   tab page; ve->win_after puts it on the other side. */
static int
vw_split (int how)
{
    if (ve->tostatus) return ve_unsupported ("more than one window on the screen");
    vw_sync ();
    if (ve->win_tab) how = 't';
    else if (ve->win_vert && how == 's') how = 'v';
    size_t at = ve->curw;
    int after = ve->win_after == 'a'
             || (!ve->win_after && ve_on (how == 'v' ? "splitright" : "splitbelow"));
    ve_win w = ve->win[at];
    w.id = ++ve->winid;
    if (how == 't') {
        while (at + 1 < ve->nwin && ve->win[at + 1].tab == w.tab) at++;
        at++;
        w.tab = ++ve->tabs;
        w.kind = 0;
    } else {
        size_t many, first = vw_page (&many);
        if (ve->win_after == 'T') at = first;
        else if (ve->win_after == 'E') at = first + many;
        else if (after) at++;
        w.kind = how;
        for (size_t k = 0; k < ve->nwin; k++)
            if (ve->win[k].tab == w.tab) {
                if (ve->win[k].kind && ve->win[k].kind != how) w.kind = 'x';
            }
        for (size_t k = 0; k < ve->nwin; k++)
            if (ve->win[k].tab == w.tab) ve->win[k].kind = w.kind;
    }
    ve->win = xrealloc (ve->win, (ve->nwin + 1) * sizeof *ve->win);
    memmove (ve->win + at + 1, ve->win + at, (ve->nwin - at) * sizeof *ve->win);
    ve->nwin++;
    ve->win[at] = w;
    ve->prevw = (long) (ve->curw + (at <= ve->curw));
    ve->curw = at;
    for (size_t k = 0; k < ve->nwin; k++) if (ve->win[k].tab == w.tab) ve->win[k].last = k == at;
    return 0;
}

/* Close window I, which is not the only one. DROP: forget changes when no
   other window has the text. */
static void
vw_close (size_t i, int drop)
{
    size_t to;
    vw_sync ();
    size_t gone = ve->win[i].buf;
    int tab = ve->win[i].tab;
    if (i != ve->curw) to = ve->curw;
    else {
        int after = ve_on (ve->win[i].kind == 'v' ? "splitright" : "splitbelow");
        int next = i + 1 < ve->nwin && ve->win[i + 1].tab == tab;
        int prev = i > 0 && ve->win[i - 1].tab == tab;
        if (next || prev) to = next && !(prev && after) ? i + 1 : i - 1;
        else {
            /* The tab page goes with its last window. */
            int t = i + 1 < ve->nwin ? ve->win[i + 1].tab : ve->win[i - 1].tab;
            to = i + 1 < ve->nwin ? i + 1 : i - 1;
            for (size_t k = 0; k < ve->nwin; k++)
                if (ve->win[k].tab == t && ve->win[k].last) to = k;
        }
    }
    for (size_t k = i + 1; k < ve->nwin; k++) ve->win[k - 1] = ve->win[k];
    ve->nwin--;
    if (to > i) to--;
    int alone = 1;
    for (size_t k = 0; k < ve->nwin; k++)
        if (k != to && ve->win[k].tab == ve->win[to].tab) alone = 0;
    if (alone) ve->win[to].kind = 0;
    ve->prevw = -1;
    ve->curw = to;
    vw_enter (to);
    if (gone != ve->cur && !vb_shown (gone, (size_t) -1) && ve->buf[gone].loaded
        && (drop || (!ve_on ("hidden") && !vb_modified (gone)))) vb_unload (gone);
}

/* Lines moved: the cursors of the other windows on this text move too. */
static void
vw_shift (size_t a, size_t gone, long d)
{
    for (size_t k = 0; k < ve->njump; k++) {
        ve_pos *j = &ve->jump[k];
        if (j->l < a) continue;
        if (j->l < a + gone) j->l = a > ve->n ? ve->n : a;
        else j->l = (size_t) ((long) j->l + d);
    }
    for (size_t k = 0; k < ve->nwin; k++) {
        ve_win *w = &ve->win[k];
        if (k == ve->curw || w->buf != ve->cur || w->l < a) continue;
        if (w->l < a + gone) w->l = a > 1 && a > ve->n ? ve->n : a;
        else w->l = (size_t) ((long) w->l + d);
        if (w->l < 1) w->l = 1;
    }
}

/* Tab page number N (from 1), or a step from this one when REL is set. */
static int
vw_tab (long n, int rel)
{
    long pages = 0, here = 0;
    for (size_t k = 0; k < ve->nwin; k++) {
        if (!k || ve->win[k].tab != ve->win[k - 1].tab) pages++;
        if (k == ve->curw) here = pages;
    }
    if (rel) n = ((here - 1 + n) % pages + pages) % pages + 1;
    if (n < 1 || n > pages) return ve_error ("E475: Invalid argument: %ld", n);
    if (n == here) return 0;
    long p = 0;
    size_t to = 0;
    for (size_t k = 0; k < ve->nwin; k++) {
        if (!k || ve->win[k].tab != ve->win[k - 1].tab) { p++; if (p == n) to = k; }
        if (p == n && ve->win[k].last) to = k;
    }
    vw_goto (to);
    return 0;
}

/* Close the other windows (PAGES: the other tab pages). */
static int
vw_only (int bang, int pages)
{
    vw_sync ();
    int tab = ve->win[ve->curw].tab;
    for (size_t k = ve->nwin; k-- > 0; ) {
        if (k == ve->curw || (ve->win[k].tab == tab) == pages) continue;
        size_t b = ve->win[k].buf;
        if (!bang && b != ve->cur && vb_modified (b) && !vb_shown (b, k) && !ve_on ("hidden")) {
            ve_error ("E445: Other window contains changes");
            continue;
        }
        size_t old = ve->prevw >= 0 ? (size_t) ve->prevw : k;
        vw_close (k, 0);
        ve->prevw = old == k ? -1 : old > k ? (long) old - 1 : (long) old;
    }
    return 0;
}

/* CTRL-W with KEY and a count (0: none). Returns 1 when it cannot be done. */
static int
vw_command (int key, long n)
{
    size_t many, first = vw_page (&many), at = ve->curw - first;
    int kind = ve->win[ve->curw].kind;
    if (key > 0 && key < 27) key |= 0x60;       /* CTRL-W CTRL-X is CTRL-W x */
    long k = n > 0 ? n : 1;
    switch (key) {
    case 'w': case 'W':
        if (many == 1) return 1;
        if (n > 0) at = (size_t) n > many ? many - 1 : (size_t) n - 1;
        else at = key == 'w' ? (at + 1) % many : (at + many - 1) % many;
        break;
    case 'j': case 'k': case 'l': case 'h':
        if (many == 1) return 0;
        if (kind == 'x') { ve_unsupported (":wincmd %c in such a layout", key); return 0; }
        if (kind != (key == 'j' || key == 'k' ? 's' : 'v')) return 0;
        if (key == 'j' || key == 'l') at = at + (size_t) k >= many ? many - 1 : at + (size_t) k;
        else at = (size_t) k > at ? 0 : at - (size_t) k;
        break;
    case 't': at = 0; break;
    case 'b': at = many - 1; break;
    case 'p': {
        if (ve->prevw < 0 || (size_t) ve->prevw >= ve->nwin || (size_t) ve->prevw == ve->curw) return 1;
        vw_goto ((size_t) ve->prevw);
        return 0;
    }
    case 's': case 'S': vw_split ('s'); return 0;
    case 'v': vw_split ('v'); return 0;
    case 'n': {
        size_t was = ve->cur, was_l = ve->buf[was].left_l;
        if (vw_split ('s') == 0) { vb_enew (0); ve->buf[was].left_l = was_l; }
        return 0;
    }
    case 'o': vw_only (0, 0); return 0;
    case '=': case '+': case '-': case '_': case '|': case '<': case '>': return 0;
    default: return -1;
    }
    vw_goto (first + at);
    return 0;
}

#endif
