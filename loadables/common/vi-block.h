/* SPDX-License-Identifier: MIT */
/* vi-block.h: Visual blocks and p in Visual mode, for vi-normal.h.
 *
 * A block is a range of screen columns. Where one of its edges is in the middle
 * of a tab, the tab counts as the spaces that it shows.
 */
#ifndef BOS_VI_BLOCK_H
#define BOS_VI_BLOCK_H

/* What a block has of one line. */
typedef struct {
    size_t a, b;                /* the bytes that it touches, */
    size_t fa, fb;              /* and those that are whole in it */
    size_t pre, post;           /* columns it has of a character at its edges */
    size_t left, right;         /* columns of those that are outside */
    size_t gap;                 /* so many columns from the line's end to it */
    int beyond;                 /* the line ends in front of it */
} vk_part;

static vk_part
vk_look (size_t l, size_t from, size_t to)
{
    ve_line *p = ve_at (l);
    size_t ts = (size_t) ve_num ("tabstop"), col = 0, i = 0, w = 0;
    vk_part k;
    memset (&k, 0, sizeof k);
    int n = 0;
    for (;; i += (size_t) n, col += w) {
        if (i >= p->n) {
            k.a = k.b = k.fa = k.fb = p->n;
            k.gap = from - col;
            k.beyond = 1;
            return k;
        }
        uint32_t ch = vn_at (l, i, &n);
        w = ch == '\t' ? ts - col % ts : ve_cells (ch);
        if (col + w > from) break;
    }
    k.a = k.fa = i;
    if (col < from) {
        k.left = from - col;
        k.pre = (col + w < to ? col + w : to) - from;
        if (col + w > to) k.right = col + w - to;
        i += (size_t) n;
        col += w;
        k.fa = i;
    }
    k.fb = k.b = i;
    while (i < p->n && col < to) {
        uint32_t ch = vn_at (l, i, &n);
        w = ch == '\t' ? ts - col % ts : ve_cells (ch);
        i += (size_t) n;
        k.b = i;
        if (col + w > to) { k.post = to - col; k.right = col + w - to; break; }
        k.fb = i;
        col += w;
    }
    return k;
}

static void vk_spaces (ve_buf *b, size_t n) { while (n-- > 0) ve_buf_add (b, " ", 1); }

/* The text of the block as a register has it. *WIDE: its widest line. */
static char *
vk_text (size_t a, size_t b, size_t from, size_t to, size_t *n, size_t *wide)
{
    ve_buf o = { NULL, 0, 0 };
    *wide = 0;
    ve_buf_add (&o, "", 0);
    for (size_t l = a; l <= b; l++) {
        vk_part k = vk_look (l, from, to);
        size_t s = o.n;
        vk_spaces (&o, k.pre);
        ve_buf_add (&o, ve_at (l)->s + k.fa, k.fb - k.fa);
        vk_spaces (&o, k.post);
        size_t w = vn_width (o.s + s, o.n - s, 0);
        if (w > *wide) *wide = w;
        if (l < b) ve_buf_add (&o, "\n", 1);
    }
    if (to != (size_t) -1) *wide = to - from;
    *n = o.n;
    return o.s;
}

static void
vk_delete (size_t a, size_t b, size_t from, size_t to)
{
    for (size_t l = a; l <= b; l++) {
        ve_line *p = ve_at (l);
        vk_part k = vk_look (l, from, to);
        if (k.beyond) continue;
        ve_buf o = { NULL, 0, 0 };
        ve_buf_add (&o, p->s, k.a);
        vk_spaces (&o, k.left + k.right);
        ve_buf_add (&o, p->s + k.b, p->n - k.b);
        ve_set_line (l, o.s, o.n);
        free (o.s);
    }
    ve_changed_range (a, b);
}

/* Make column COL of line L the start of a character, PAD: also behind the end
   of the line. Returns its byte. */
static size_t
vk_open (size_t l, size_t col, int pad)
{
    vk_part k = vk_look (l, col, col + 1);
    ve_line *p = ve_at (l);
    if (!(k.beyond ? pad && k.gap : k.left)) return k.a;
    ve_buf o = { NULL, 0, 0 };
    ve_buf_add (&o, p->s, k.a);
    vk_spaces (&o, k.beyond ? k.gap : k.left + k.pre + k.right);
    if (!k.beyond) ve_buf_add (&o, p->s + k.b, p->n - k.b);
    size_t at = k.a + (k.beyond ? k.gap : k.left);
    ve_set_line (l, o.s, o.n);
    free (o.s);
    return at;
}

/* Put the block S, WIDE columns, COUNT times at column COL of the lines from L
   on. */
static void
vk_put (const char *s, size_t n, size_t wide, long count, size_t l, size_t col)
{
    const char *e = s + n;
    size_t first = l;
    for (;; l++) {
        const char *nl = memchr (s, '\n', (size_t) (e - s));
        size_t len = (size_t) ((nl ? nl : e) - s);
        if (l > ve->n) {
            ve_lines new = { NULL, 0, 0 };
            ve_lines_addstr (&new, "", 0);
            ve_insert_lines (ve->n, &new);
        }
        size_t at = vk_open (l, col, 1), w = vn_width (s, len, 0);
        ve_line *p = ve_at (l);
        ve_buf o = { NULL, 0, 0 };
        ve_buf_add (&o, p->s, at);
        for (long i = 0; i < count; i++) {
            ve_buf_add (&o, s, len);
            if ((i + 1 < count || at < p->n) && w < wide) vk_spaces (&o, wide - w);
        }
        ve_buf_add (&o, p->s + at, p->n - at);
        ve_set_line (l, o.s, o.n);
        free (o.s);
        if (!nl) break;
        s = nl + 1;
    }
    ve->empty = 0;
    ve_changed_range (first, l);
}

/* I, A and what follows c: type at column COL of line A, and the same in the
   other lines up to B. KEY: 'I', 'A', '$' (each at its end) or 'c'. */
static void
vk_insert (vn_keys *k, int key, size_t a, size_t b, size_t col)
{
    size_t c = key == '$' ? ve_at (a)->n : vk_open (a, col, key == 'A');
    ve_pos at = { a, c };
    size_t lines = ve->n;
    vn_insert (k, at, 1);
    if (k->fail || k->kept || ve->n != lines || !ve->last_insert || !*ve->last_insert) return;
    char *text = savestring (ve->last_insert);
    size_t n = strlen (text);
    ve_pos end = { ve->l, ve->c };
    for (size_t l = a + 1; l <= b && l <= ve->n; l++) {
        ve_pos to = { l, ve_at (l)->n };
        if (key != '$') {
            vk_part p = vk_look (l, col, col + 1);
            if (p.beyond && key != 'A' && (p.gap || (key != 'I' && col))) continue;
            to.c = vk_open (l, col, key == 'A');
        }
        vn_insert_text (to, text, n);
    }
    free (text);
    if (key == 'c') { ve->l = end.l; ve->c = end.c; }
    else { ve->l = a; ve->c = key == '$' ? vn_column (a, col) : key == 'A' ? end.c : c; }
    ve_changed_range (a, b);
    ve_check_cursor ();
}

/* KEY on the block from line A to B. Returns 0 when it is none of these. */
static int
vk_command (vn_keys *k, int key, size_t start)
{
    size_t a = ve->vis.l, b = ve->l, from, to, n, wide;
    ve_pos at = { ve->l, ve->c };
    long count = k->count ? k->count : 1;
    if (key == 'g') {
        int g = vn_more (k) ? (unsigned char) k->k[k->p] : 0;
        if (!g || !strchr ("uU~?", g)) return 0;
        k->p++;
        key = g;
    } else if (key != 'O' && (key > 255 || !strchr ("dxyYcsCDIAr~uU<>$O", key) || key == '$')) return 0;
    if (a > b) { size_t x = a; a = b; b = x; }
    vn_block_columns (&from, &to);
    if (key == 'O') {
        /* To the other corner of the same line. */
        size_t x = vn_vcol (ve->vis.l, ve->vis.c), y = vn_vcol (at.l, at.c);
        ve->vis.c = vn_column (ve->vis.l, y);
        ve->c = vn_column (at.l, x);
        ve_check_cursor ();
        return 1;
    }
    const char *with = NULL;
    char one[8];
    size_t len = 0;
    if (key == 'r') {
        len = vn_char (k, &with);
        if (!len) return 1;
        if (*with == 27) { ve->visual = 0; return 1; }
        memcpy (one, with, len);
    }
    if (strchr ("CD", key)) to = (size_t) -1;
    int dollar = vn_want_end;
    ve_pos lo = ve->vis, hi = at;
    if (lo.l > hi.l) { ve_pos x = lo; lo = hi; hi = x; }
    ve->mark['<'] = lo;
    ve->mark['>'] = hi;
    ve->vis_swap = ve->vis.l > at.l;
    ve->last_visual = ve->visual;
    ve->visual = 0;
    vn_want_set = vn_want_end = 0;
    if (!strchr ("yY", key) && !ve_can_change ()) { k->fail = 2; return 1; }
    ve_open_step ();
    ve->l = a;
    if (strchr ("dxyYcsCD", key)) {
        char *s = vk_text (a, b, from, to, &n, &wide);
        ve_reg_store (k->reg, s, n, VE_BLOCK (wide), !strchr ("yY", key));
        free (s);
        if (strchr ("yY", key)) {
            if (b - a >= 2) ve_note ("block of %zu lines yanked", b - a + 1);
        } else vk_delete (a, b, from, to);
        ve->c = vn_column (a, from);
        if (strchr ("csC", key)) vk_insert (k, 'c', a, b, from);
        ve_check_cursor ();
    } else if (key == 'I') vk_insert (k, 'I', a, b, from);
    else if (key == 'A') {
        size_t had = ve->n;
        vk_insert (k, dollar ? '$' : 'A', a, b, dollar ? from : to);
        /* It ends at the corner of the block, not behind the text. */
        if (!k->fail && !k->kept && ve->n == had && ve->last_insert && *ve->last_insert) { ve->l = a; ve->c = vn_column (a, from); ve_check_cursor (); }
    }
    else {
        for (size_t l = a; l <= b; l++) {
            vk_part p = vk_look (l, from, to);
            if (p.beyond) continue;
            if (key == 'r') {
                ve_line *q = ve_at (l);
                ve_buf o = { NULL, 0, 0 };
                size_t cells = p.pre + p.post + vn_count (l, p.fa, p.fb), v = 0;
                /* A tab gives as many as it is wide. */
                for (size_t i = 0; i < p.fb; ) {
                    int m;
                    uint32_t ch = vn_at (l, i, &m);
                    size_t w = ch == '\t' ? (size_t) ve_num ("tabstop") - v % (size_t) ve_num ("tabstop") : ve_cells (ch);
                    if (ch == '\t' && i >= p.fa) cells += w - 1;
                    i += (size_t) m;
                    v += w;
                }
                ve_buf_add (&o, q->s, p.a);
                vk_spaces (&o, p.left);
                while (cells-- > 0) ve_buf_add (&o, one, len);
                vk_spaces (&o, p.right);
                ve_buf_add (&o, q->s + p.b, q->n - p.b);
                ve_set_line (l, o.s, o.n);
                free (o.s);
            } else if (key == '>') {
                size_t sw = (size_t) ve_num ("shiftwidth"), c = vk_open (l, from, 0), e = c;
                if (!sw) sw = (size_t) ve_num ("tabstop");
                ve_line *q = ve_at (l);
                while (e < q->n && vn_white (q->s[e])) e++;
                ve_buf o = { NULL, 0, 0 };
                size_t cols = vn_width (q->s + c, e - c, from) - from + sw * (size_t) count, x = from;
                ve_buf_add (&o, q->s, c);
                size_t ts = (size_t) ve_num ("tabstop");
                if (!ve_on ("expandtab"))
                    while (x + (ts - x % ts) <= from + cols) { ve_buf_add (&o, "\t", 1); x += ts - x % ts; }
                vk_spaces (&o, from + cols - x);
                ve_buf_add (&o, q->s + e, q->n - e);
                ve_set_line (l, o.s, o.n);
                free (o.s);
            } else if (key == '<') {
                size_t sw = (size_t) ve_num ("shiftwidth"), e, c = p.a;
                if (!sw) sw = (size_t) ve_num ("tabstop");
                ve_line *q = ve_at (l);
                if (!vn_white (q->s[c])) continue;
                for (e = c; e < q->n && vn_white (q->s[e]); ) e++;
                size_t end = vn_width (q->s, e, 0), less = sw * (size_t) count;
                size_t col = end > from + less ? end - less : from;
                ve_buf o = { NULL, 0, 0 };
                ve_buf_add (&o, q->s, c);
                vk_spaces (&o, col - vn_width (q->s, c, 0));
                ve_buf_add (&o, q->s + e, q->n - e);
                ve_set_line (l, o.s, o.n);
                free (o.s);
            } else {
                ve_pos x = { l, p.a }, y = { l, p.b };
                vn_case_range (x, y, key);
            }
        }
        ve_changed_range (a, b);
        ve->l = a;
        ve->c = strchr ("<>", key) ? vn_column (a, from) : vn_column (a, from);
        ve_check_cursor ();
    }
    if (!strchr ("yY", key)) {
        ve_pos x = { a, 0 }, y = { b, to == (size_t) -1 ? to : to - from };
        vn_keep (k, start, 0x16, x, y);
    }
    return 1;
}

/* p and P on a selection: the register takes its place. */
static void
vk_replace (vn_keys *k, int key, size_t start)
{
    size_t n, m, wide = 0, from = 0, to = 0;
    int lines, visual = ve->visual;
    const char *s = ve_reg_get (k->reg, &n, &lines);
    long count = k->count ? k->count : 1;
    int void_was = ve->empty;
    int none = !s && k->reg != '_';     /* the selection goes all the same */
    if (!s) { s = ""; n = 0; lines = 0; count = 1; }
    if (count > 100000 || n * (size_t) count > (size_t) 1 << 30) { k->fail = 1; return; }
    if (!ve_can_change ()) { k->fail = 2; return; }
    ve_pos a = ve->vis, b = { ve->l, ve->c };
    if (a.l > b.l || (a.l == b.l && a.c > b.c)) { ve_pos x = a; a = b; b = x; }
    if (visual == 0x16) vn_block_columns (&from, &to);
    ve->mark['<'] = a;
    ve->mark['>'] = b;
    ve->last_visual = visual;
    ve->visual = 0;
    vn_want_set = vn_want_end = 0;
    ve_buf o = { NULL, 0, 0 };
    ve_buf_add (&o, "", 0);
    if (VE_IS_BLOCK (lines)) ve_buf_add (&o, s, n);
    else for (long i = 0; i < count; i++) {
        ve_buf_add (&o, s, n);
        if (visual == 'V' && !lines) ve_buf_add (&o, "\n", 1);
    }
    /* What it takes the place of goes to the register afterwards. */
    char *old;
    int kind = 0;
    if (visual == 0x16) { old = vk_text (a.l, b.l, from, to, &m, &wide); kind = VE_BLOCK (wide); }
    else if (visual == 'V') { old = ve_join_lines (a.l, b.l, &m); kind = 1; }
    else {
        ve_pos e = b;
        e.c = ve_at (b.l)->n ? vn_next (b.l, b.c) : 0;
        if (b.c >= ve_at (b.l)->n && b.l < ve->n) { e.l++; e.c = 0; }
        b = e;
        old = vn_span (a, b, &m);
    }
    ve->l = a.l;
    ve->c = a.c;
    ve_open_step ();
    if (visual == 'V') {
        ve_lines new = { NULL, 0, 0 };
        if (none) {
            ve_delete_lines (a.l, b.l);
            ve->l = a.l < ve->n ? a.l : ve->n;
            ve->c = ve_first_nonblank (ve->l);
        } else if (VE_IS_BLOCK (lines)) {
            ve_lines_addstr (&new, "", 0);
            ve_replace (a.l, b.l - a.l + 1, &new);
            ve_marks_deleted (a.l + 1, b.l);
            vk_put (o.s, o.n, VE_WIDTH (lines), count, a.l, 0);
            ve->c = 0;
        } else {
            ve_split_text (o.s, o.n, &new);
            size_t had = b.l - a.l + 1, now = new.n;
            ve_replace (a.l, had, &new);
            if (now > had) ve_marks_shift (b.l, (long) (now - had));
            else if (had > now) ve_marks_deleted (a.l + now, b.l);
            ve_changed_range (a.l, a.l + now - 1);
            ve->c = ve_first_nonblank (a.l);
        }
        if (!none) ve->empty = 0;
    } else {
        if (visual == 0x16) { vk_delete (a.l, b.l, from, to); a.c = vn_column (a.l, from); }
        else vn_cut (a, b);
        if (VE_IS_BLOCK (lines)) {
            size_t col = visual == 0x16 ? from : vn_vcol (a.l, a.c);
            vk_put (o.s, o.n, VE_WIDTH (lines), count, a.l, col);
            ve->c = vn_column (a.l, col);
        } else if (lines && visual == 0x16) {
            /* Lines go below the block. */
            ve_lines new = { NULL, 0, 0 };
            ve_split_text (o.s, o.n, &new);
            ve_insert_lines (b.l, &new);
            ve->l = b.l + 1;
            ve->c = ve_first_nonblank (ve->l);
        } else if (lines) {
            /* The line is split around them. */
            ve_pos end = vn_insert_text (a, "\n", 1);
            (void) end;
            ve_lines new = { NULL, 0, 0 };
            ve_split_text (o.s, o.n, &new);
            ve_insert_lines (a.l, &new);
            ve->l = a.l + 1;
            ve->c = ve_first_nonblank (ve->l);
        } else if (o.n && visual == 0x16 && !memchr (o.s, '\n', o.n)) {
            for (size_t l = a.l; l <= b.l; l++) {
                vk_part p = vk_look (l, from, from + 1);
                if (p.beyond && p.gap) continue;
                ve_pos x = { l, vk_open (l, from, 0) };
                vn_insert_text (x, o.s, o.n);
            }
            ve->l = a.l;
            ve->c = a.c + o.n - 1;
        } else if (o.n) {
            ve_pos end = vn_insert_text (a, o.s, o.n);
            if (end.l == a.l) ve->c = end.c ? vn_prev (end.l, end.c) : 0;
        }
    }
    free (o.s);
    if (key == 'p') ve_reg_store (0, old, m, kind, 1);
    free (old);
    ve_check_cursor ();
    ve_pos x = { a.l, 0 }, y = { b.l, visual == 0x16 ? to - from : a.l == b.l ? vn_count (a.l, a.c, b.c) : b.c };
    if (none && void_was) ve->empty = 1;
    if (none) { ve_error ("E353: Nothing in register %c", k->reg ? k->reg : '"'); k->fail = 2; return; }
    vn_keep (k, start, visual, x, y);
}

#endif
