/* SPDX-License-Identifier: MIT */
/* vi-insert.h: mapped keys, inserted text and :normal gq for vi-normal.h.
 *
 * The keys of a run are copied when a mapping changes them: what was read
 * stays in front, so that "." still finds its command there.
 */
#ifndef BOS_VI_INSERT_H
#define BOS_VI_INSERT_H

#define VN_NOREMAP 1            /* a key that is not mapped again */
#define VN_NOABBR 2             /* and one that completes no abbreviation */
#define VN_STUFFED 4            /* and one that was not typed */
#define VN_MAPS_MAX 200000      /* mappings used in one run */

/* Put N bytes of S in the place of DEL keys at AT. */
static void
vn_splice (vn_keys *k, size_t at, size_t del, const char *s, size_t n, int flag)
{
    size_t rest = k->n - at - del, need = at + n + rest;
    if (!k->own || need + 1 > k->cap) {
        size_t cap = need * 2 + 64;
        char *t = xmalloc (cap);
        unsigned char *f = xmalloc (cap);
        memcpy (t, k->k, k->n);
        if (k->own) memcpy (f, k->flag, k->n); else memset (f, 0, k->n);
        free (k->own);
        free (k->flag);
        k->k = k->own = t;
        k->flag = f;
        k->cap = cap;
    }
    memmove (k->own + at + n, k->own + at + del, rest);
    memmove (k->flag + at + n, k->flag + at + del, rest);
    if (n) memcpy (k->own + at, s, n);
    memset (k->flag + at, flag, n);
    k->n = need;
}

static void
vn_done (vn_keys *k)
{
    free (k->own);
    free (k->flag);
    k->own = NULL;
    k->flag = NULL;
}

/* Replace the keys that come next by what they are mapped to in MODE. */
static void
vn_map (vn_keys *k, int mode)
{
    if (!k->map || !ve->nmaps || !vn_more (k)) return;
    for (int round = 0; k->p < k->n; round++) {
        vm_map *best = NULL;
        for (size_t i = 0; k->live && i < ve->nmaps; i++) {
            /* Is it the beginning of one? */
            vm_map *m = &ve->maps[i];
            size_t n = k->n - k->p;
            if (m->abbr || !(m->modes & mode) || m->ln <= n || memcmp (m->lhs, k->k + k->p, n)
                || (k->flag && k->flag[k->p] & VN_NOREMAP)) continue;
            if (!vs_read (k, (int) ve_num ("timeoutlen"))) break;
            i = (size_t) -1;
        }
        for (size_t i = 0; i < ve->nmaps; i++) {
            vm_map *m = &ve->maps[i];
            if (m->abbr || !(m->modes & mode) || m->ln > k->n - k->p || (best && best->ln >= m->ln)
                || memcmp (m->lhs, k->k + k->p, m->ln)) continue;
            size_t j = 0;
            if (k->own) while (j < m->ln && !(k->flag[k->p + j] & VN_NOREMAP)) j++;
            if (!k->own || j == m->ln) best = m;
        }
        if (!best) {
            if (round && !k->live && k->k[k->p] == VM_SPECIAL) {
                ve_unsupported ("a mapping to a key without a character");
                k->fail = 2;
            }
            return;
        }
        if (round >= 1000 || ++ve->mapped > VN_MAPS_MAX) {
            ve_error ("E223: Recursive mapping");
            k->fail = 1;
            return;
        }
        /* Such a key can only be the first, and be mapped itself. */
        char *special = memchr (best->rhs, VM_SPECIAL, best->rn);
        if (special == best->rhs && !best->nore && best->rn > 1
            && memchr (best->rhs + 1, VM_SPECIAL, best->rn - 1) == best->rhs + best->rn - 1) special = NULL;
        if (k->live) special = NULL;
        if (best->expr || special) {
            ve_unsupported (best->expr ? "a mapping with <expr>" : "a mapping to a key without a character");
            k->fail = 2;
            return;
        }
        int self = !best->nore && best->rn >= best->ln && !memcmp (best->rhs, best->lhs, best->ln);
        size_t rn = best->rn;
        int nore = best->nore;
        vn_splice (k, k->p, best->ln, best->rhs, rn, (nore ? VN_NOREMAP : 0) | VN_STUFFED);
        if (self) k->flag[k->p] = VN_NOREMAP | VN_STUFFED;
        if ((nore || self) && rn) return;
    }
}

static int vn_white (int c) { return c == ' ' || c == '\t'; }

/* ---- inserted text ------------------------------------------------ */

typedef struct {
    vn_keys *k;
    ve_pos at;                  /* where the text goes */
    ve_buf o;                   /* the text */
    ve_buf raw;                 /* and without the line breaks of 'textwidth' */
    int over;                   /* R */
    int wrapped, returned, back;
    size_t left;                /* R: the old characters that are still there */
    size_t line, col;           /* where inserting began */
    size_t width;               /* the screen column of the cursor */
    long tw;                    /* the widest line, or 0 */
    int stuck;                  /* there is nowhere to break this line */
    const char *fo;
    char leave[24];             /* a key that ends it here, to go on elsewhere */
    size_t ended;               /* the keys of the text end here */
    struct vn_comp *comp;       /* a completion that is open */
    int nothing;                /* the key of one that found nothing */
    char said[120];             /* and what the last line says about it */
} vn_ins;

static void vs_typing (vn_ins *i);

/* Where the text that R leaves begins: a character went for each new one. */
static size_t
vn_over_end (vn_ins *i)
{
    size_t e = i->at.c;
    for (size_t j = 0; j < i->o.n; ) {
        uint32_t ch;
        j += (size_t) vr_decode (ve->utf8, i->o.s + j, i->o.n - j, &ch);
        if (ch != '\n') e = vn_next (i->at.l, e);
    }
    return e;
}

/* Something that is not there. On the screen the text stays, with a beep. */
static int
vn_ins_refuse (vn_ins *i, const char *what)
{
    if (!i->k->live) { vn_unsupported (i->k, what); return 1; }
    snprintf (vi_status, sizeof vi_status, "Not supported: %s", what);
    return 0;
}

/* Take text in front of where inserting began. WHAT: a character, or CTRL-W
   for a word, CTRL-U for the line. */
static void
vn_ins_before (vn_ins *i, int what)
{
    const char *bs = ve_opt ("backspace");
    ve_pos a = i->at;
    ve_line *p = ve_at (a.l);
    if (i->over) {              /* R only goes back over it */
        if (a.c) a.c = vn_prev (a.l, a.c);
        else if (a.l > 1) { a.l--; a.c = ve_at (a.l)->n; }
        else { ve_beep (); return; }
        i->at = a;
        return;
    }
    if (!strstr (bs, "start") && !strchr (bs, '2') && !strchr (bs, '3')) { ve_beep (); return; }
    if (!a.c) {
        if (a.l <= 1 || (!strstr (bs, "eol") && !isdigit ((unsigned char) *bs))) { ve_beep (); return; }
        a.l--;
        a.c = ve_at (a.l)->n;
    } else if (what == 0x17) {
        while (a.c && vn_white (p->s[a.c - 1])) a.c--;
        if (a.c) {
            int w = vn_class (a.l, vn_prev (a.l, a.c), 0);
            while (a.c && vn_class (a.l, vn_prev (a.l, a.c), 0) == w) a.c = vn_prev (a.l, a.c);
        }
    } else if (what == 0x15) a.c = 0;
    else a.c = vn_prev (a.l, a.c);
    vn_cut (a, i->at);
    i->at = a;
    i->line = a.l;
    i->col = a.c;
    i->back = 1;
}

static size_t
vn_width (const char *s, size_t n, size_t col)
{
    size_t ts = (size_t) ve_num ("tabstop");
    for (size_t i = 0; i < n; ) {
        uint32_t ch;
        i += (size_t) vr_decode (ve->utf8, s + i, n - i, &ch);
        col += ch == '\t' ? ts - col % ts : ve_cells (ch);
    }
    return col;
}

/* White space that is COLS wide. */
static void
vn_white_add (ve_buf *b, size_t cols)
{
    size_t ts = (size_t) ve_num ("tabstop");
    if (!ve_on ("expandtab")) for (; cols >= ts; cols -= ts) ve_buf_add (b, "\t", 1);
    while (cols-- > 0) ve_buf_add (b, " ", 1);
}

static size_t
vn_blanks (const char *s, size_t n)
{
    size_t i = 0;
    while (i < n && vn_white (s[i])) i++;
    return i;
}

/* The bytes of S that begin a comment, with the blanks around them. ODD: of a
   kind that goes on differently in the next line. */
static size_t
vn_leader (const char *s, size_t n, int *odd)
{
    size_t i = vn_blanks (s, n), start = i;
#define VN_IS(w) (n - i >= sizeof (w) - 1 && !memcmp (s + i, w, sizeof (w) - 1))
#define VN_END(k) (i + (k) >= n || vn_white (s[i + (k)]))
    *odd = 0;
    if (VN_IS ("/*") || VN_IS ("*/") || (VN_IS ("*") && VN_END (1)) || (VN_IS ("-") && VN_END (1))) {
        *odd = VN_IS ("-") ? 2 : 1;
        return 0;
    }
    for (;;) {
        if (VN_IS (">")) i++;
        else if (VN_IS ("//")) i += 2;
        else if (VN_IS ("#") && VN_END (1)) i++;
        else if (VN_IS ("%")) i++;
        else if (VN_IS ("XCOMM")) i += 5;
        else break;
        int nested = s[i - 1] == '>';
        i += vn_blanks (s + i, n - i);
        if (!nested) break;
    }
#undef VN_IS
#undef VN_END
    return i > start ? i : 0;
}

/* Where to break the line S that is wider than TW: the blanks from *A to *B.
   Not before FROM, and not in the first LEAD bytes. */
static int
vn_break (const char *s, size_t n, long tw, size_t from, size_t lead, int single, size_t *a, size_t *b)
{
    int found = 0;
    for (size_t j = n; j-- > 0; ) {
        if (!vn_white (s[j])) continue;
        if (j < from) break;
        size_t end = j + 1;
        while (j > 0 && vn_white (s[j])) j--;
        if (vn_white (s[j]) || j < lead) break;
        /* fo-1: not behind a word of one letter. */
        if (single && (j == 0 || j <= lead)) break;
        if (single && vn_white (s[j - 1])) continue;
        *a = j + 1;
        *b = end;
        found = 1;
        if ((long) vn_width (s, *a, 0) <= tw) break;
    }
    return found;
}

/* The options that decide how lines are broken. Returns -1 for a kind that is
   not supported. */
static int
vn_format_kind (void)
{
    if (!strpbrk (ve_opt ("formatoptions"), "aw2npmMb]")) return 0;
    return ve_unsupported ("breaking lines with formatoptions=%.40s", ve_opt ("formatoptions"));
}

/* The line up to the cursor; *SEG: where it begins in the text, *PRE: how much
   of it stands in the buffer. */
static ve_buf
vn_ins_line (vn_ins *i, size_t *seg, size_t *pre)
{
    ve_buf b = { NULL, 0, 0 };
    char *nl = memrchr (i->o.s, '\n', i->o.n);
    *seg = nl ? (size_t) (nl - i->o.s) + 1 : 0;
    *pre = nl ? 0 : i->at.c;
    ve_buf_add (&b, "", 0);
    if (!nl) ve_buf_add (&b, ve_at (i->at.l)->s, i->at.c);
    ve_buf_add (&b, i->o.s + *seg, i->o.n - *seg);
    return b;
}

static void
vn_ins_measure (vn_ins *i)
{
    size_t seg, pre;
    ve_buf b = vn_ins_line (i, &seg, &pre);
    i->width = vn_width (b.s, b.n, 0);
    i->stuck = 0;
    free (b.s);
}

static void
vn_buf_cut (ve_buf *b, size_t a, size_t n)
{
    memmove (b->s + a, b->s + a + n, b->n - a - n + 1);
    b->n -= n;
}

/* Break the line so that a character of CELLS more fits. */
static void
vn_ins_wrap (vn_ins *i, size_t cells)
{
    while ((long) (i->width + cells) > i->tw) {
        size_t seg, pre, a, b, lead = 0;
        int odd = 0, first;
        ve_buf s = vn_ins_line (i, &seg, &pre);
        first = seg == 0 && i->at.l == i->line;
        if (strchr (i->fo, 'c')) lead = vn_leader (s.s, s.n, &odd);
        if ((!lead && !odd && !strchr (i->fo, 't'))
            || !vn_break (s.s, s.n, i->tw, first && strchr (i->fo, 'v') ? i->col : 0, lead,
                          strchr (i->fo, '1') != NULL, &a, &b)) {
            free (s.s);
            i->stuck = 1;
            return;
        }
        if (vn_format_kind () < 0
            || (odd && ve_unsupported ("breaking a comment of this kind") < 0)) {
            i->k->fail = 2;
            free (s.s);
            return;
        }
        ve_buf in = { NULL, 0, 0 };
        ve_buf_add (&in, "\n", 1);
        if (lead) ve_buf_add (&in, s.s, lead);
        else if (ve_on ("autoindent")) vn_white_add (&in, vn_width (s.s, vn_blanks (s.s, s.n), 0));
        if (a >= pre) {
            ve_buf t = { NULL, 0, 0 };
            ve_buf_add (&t, i->o.s, seg + a - pre);
            ve_buf_add (&t, in.s, in.n);
            ve_buf_add (&t, i->o.s + seg + b - pre, i->o.n - (seg + b - pre));
            free (i->o.s);
            i->o = t;
        } else {
            size_t stop = b < pre ? b : pre;
            ve_pos x = { i->at.l, a }, y = { i->at.l, stop };
            if (b > pre) vn_buf_cut (&i->o, 0, b - pre);
            vn_cut (x, y);
            vn_insert_text (x, in.s, in.n);
            i->at.l++;
            i->at.c = in.n - 1 + pre - stop;
        }
        free (in.s);
        free (s.s);
        i->wrapped = 1;
        vn_ins_measure (i);
    }
}

/* Type the character of N bytes at S. */
static void
vn_ins_char (vn_ins *i, const char *s, size_t n)
{
    uint32_t ch;
    vr_decode (ve->utf8, s, n, &ch);
    if (*s == '\n') {
        ve_buf_add (&i->o, "\n", 1);
        ve_buf_add (&i->raw, "\n", 1);
        i->returned = 1;
        i->width = 0;
        i->stuck = 0;
        return;
    }
    if (vn_white (*s)) i->stuck = 0;
    if (i->tw > 0) {
        size_t ts = (size_t) ve_num ("tabstop"), w = ch == '\t' ? ts - i->width % ts : ve_cells (ch);
        if (!vn_white (*s) && !i->stuck && !i->left && (long) (i->width + w) > i->tw)
            vn_ins_wrap (i, w);
        i->width += w;
    }
    if (i->left) i->left--;
    ve_buf_add (&i->o, s, n);
    ve_buf_add (&i->raw, s, n);
}

static void
vn_ins_text (vn_ins *i, const char *s, size_t n)
{
    for (size_t p = 0; p < n && !i->k->fail; ) {
        uint32_t ch;
        size_t len = (size_t) vr_decode (ve->utf8, s + p, n - p, &ch);
        vn_ins_char (i, s + p, len);
        p += len;
    }
}

/* Take the last character of the text away. */
static void
vn_ins_drop (vn_ins *i)
{
    for (int r = 0; r < 2; r++) {
        ve_buf *b = r ? &i->raw : &i->o;
        if (!b->n) continue;
        b->n--;
        if (ve->utf8) while (b->n && ((unsigned char) b->s[b->n] & 0xc0) == 0x80) b->n--;
        b->s[b->n] = '\0';
    }
}

/* Is there an abbreviation in front of the cursor? Then its text comes next.
   FORCE: a key ends it that is no character, which counts for all kinds. */
static int
vn_abbreviation (vn_ins *i, int force)
{
    vn_keys *k = i->k;
    char *nl = memrchr (i->o.s, '\n', i->o.n);
    size_t seg = nl ? (size_t) (nl - i->o.s) + 1 : 0, n = i->o.n, from = n;
    int any = 0;
    for (size_t m = 0; m < ve->nmaps; m++) any |= ve->maps[m].abbr;
    if (!any || from <= seg) return 0;
    const char *s = i->o.s;
    int last = -1, kind = -1;
    while (from > seg) {
        size_t c = from - 1;
        uint32_t ch;
        if (ve->utf8) while (c > seg && ((unsigned char) s[c] & 0xc0) == 0x80) c--;
        vr_decode (ve->utf8, s + c, n - c, &ch);
        int w = vr_iskeyword (ve->utf8, 1, ch) != 0;
        if (ch == ' ' || ch == '\t') break;
        /* A word; or other characters and one of a word; or anything that
           ends in another character. */
        if (last < 0) last = w;
        else if (last && kind < 0) kind = w;
        else if (last && w != kind) break;
        from = c;
    }
    if (from == n || (!last && !force)) return 0;
    for (size_t m = 0; m < ve->nmaps; m++) {
        vm_map *a = &ve->maps[m];
        if (!a->abbr || !(a->modes & VM_I) || a->ln != n - from || memcmp (a->lhs, s + from, a->ln)) continue;
        if (a->expr || memchr (a->rhs, VM_SPECIAL, a->rn)) {
            ve_unsupported ("an abbreviation with <expr> or a key without a character");
            k->fail = 2;
            return 1;
        }
        /* Backspaces take it away, so that "." has all the keys too. */
        size_t p = k->p, back = 0;
        for (size_t c = from; c < n; back++) {
            uint32_t ch;
            c += (size_t) vr_decode (ve->utf8, s + c, n - c, &ch);
        }
        char *del = xmalloc (back + 1);
        memset (del, '\b', back);
        vn_splice (k, p, 0, del, back, VN_NOABBR | VN_NOREMAP);
        free (del);
        vn_splice (k, p + back, 0, a->rhs, a->rn, VN_NOABBR | (a->nore ? VN_NOREMAP : 0));
        p += back + a->rn;
        if (p < k->n) k->flag[p] = VN_NOABBR | VN_NOREMAP;
        return 1;
    }
    return 0;
}

/* CTRL-T and CTRL-D: one 'shiftwidth' more or less; 0: no indent. */
static void
vn_ins_indent (vn_ins *i, int how)
{
    size_t seg, pre, sw = (size_t) ve_num ("shiftwidth");
    if (!sw) sw = (size_t) ve_num ("tabstop");
    ve_buf s = vn_ins_line (i, &seg, &pre), in = { NULL, 0, 0 };
    size_t j = vn_blanks (s.s, s.n), cols = vn_width (s.s, j, 0);
    cols = how == '>' ? (cols / sw + 1) * sw : how == '<' && cols ? (cols - 1) / sw * sw : 0;
    ve_buf_add (&in, "", 0);
    vn_white_add (&in, cols);
    if (j > pre || seg) {
        size_t cut = j - pre;
        vn_buf_cut (&i->o, seg, cut);
        if (seg) {
            ve_buf t = { NULL, 0, 0 };
            ve_buf_add (&t, i->o.s, seg);
            ve_buf_add (&t, in.s, in.n);
            ve_buf_add (&t, i->o.s + seg, i->o.n - seg);
            free (i->o.s);
            i->o = t;
        }
        j = pre;
    }
    if (!seg) {
        ve_line *p = ve_at (i->at.l);
        size_t len = in.n;
        ve_buf_add (&in, p->s + j, p->n - j);
        ve_set_line (i->at.l, in.s, in.n);
        i->at.c = len + pre - j;
    }
    free (in.s);
    free (s.s);
    vn_ins_measure (i);
}

/* The character above (or below) the cursor, for CTRL-Y and CTRL-E. */
static int
vn_ins_copy (vn_ins *i, int below)
{
    char *nl = memrchr (i->o.s, '\n', i->o.n);
    const char *s;
    size_t n, c = 0, col = 0, want, ts = (size_t) ve_num ("tabstop");
    vn_ins_measure (i);
    want = i->width;
    if (!below && nl) {
        char *up = memrchr (i->o.s, '\n', (size_t) (nl - i->o.s));
        if (!up) {
            /* The first line stands in part in the buffer. */
            ve_buf b = { NULL, 0, 0 };
            ve_buf_add (&b, ve_at (i->at.l)->s, i->at.c);
            ve_buf_add (&b, i->o.s, (size_t) (nl - i->o.s));
            size_t at = 0;
            while (at < b.n) {
                uint32_t ch;
                size_t len = (size_t) vr_decode (ve->utf8, b.s + at, b.n - at, &ch);
                size_t w = ch == '\t' ? ts - col % ts : ve_cells (ch);
                if (col + w > want) { vn_ins_char (i, b.s + at, len); break; }
                col += w;
                at += len;
            }
            int ok = at < b.n;
            free (b.s);
            return ok;
        }
        s = up + 1;
        n = (size_t) (nl - up) - 1;
    } else {
        size_t l = below ? i->at.l + 1 : i->at.l - 1;
        if (l < 1 || l > ve->n) return 0;
        s = ve_at (l)->s;
        n = ve_at (l)->n;
    }
    while (c < n) {
        uint32_t ch;
        size_t len = (size_t) vr_decode (ve->utf8, s + c, n - c, &ch);
        size_t w = ch == '\t' ? ts - col % ts : ve_cells (ch);
        if (col + w > want) {
            char one[8];
            memcpy (one, s + c, len);
            vn_ins_char (i, one, len);
            return 1;
        }
        col += w;
        c += len;
    }
    return 0;
}

#include "vi/vi-complete.h"

static void
vn_typed_keys (vn_ins *i)
{
    vn_keys *k = i->k;
    int ai = ve_on ("autoindent"), et = ve_on ("expandtab"), ended = 0;
    long ts = ve_num ("tabstop"), sts = ve_num ("softtabstop");
    ve_buf_add (&i->o, "", 0);
    ve_buf_add (&i->raw, "", 0);
    i->line = i->at.l;
    i->col = i->at.c;
    i->fo = ve_opt ("formatoptions");
    i->tw = ve_num ("textwidth");
    if (!i->tw && ve_num ("wrapmargin") > 0) i->tw = 80 - ve_num ("wrapmargin");
    if (i->tw < 0) i->tw = 1;
    if (i->tw > 0) {
        ve_line *p = ve_at (i->at.l);
        i->width = vn_width (p->s, i->at.c, 0);
        /* Like vi: not when it began that far to the right. */
        if (strchr (i->fo, 'v') && (long) i->at.c >= 8 * i->tw) i->tw = 0;
        else if (strchr (i->fo, 'l') && (long) vn_width (p->s, p->n, 0) > i->tw) i->tw = 0;
    }
    if (i->over) i->left = vn_count (i->at.l, i->at.c, ve_at (i->at.l)->n);
    while (k->fail != 2) {
        vn_map (k, VM_I);
        if (k->fail) return;
        i->ended = k->p;
        if (!vn_more (k)) {
            if (ended || !k->abbr) return;
            ended = 1;
            if (!vn_abbreviation (i, 1)) return;
            continue;
        }
        i->ended = k->p;
        if (k->live && i->comp && vc_special (i)) continue;
        i->said[0] = '\0';
        if (k->live && vn_special (k, i->leave)) return;
        size_t was = k->p;
        int flag = k->own ? k->flag[was] : 0;
        unsigned char c = (unsigned char) k->k[k->p++];
        if (i->comp && c != 0x18 && vc_key (i, c)) continue;
        if (i->nothing && c == i->nothing) {
            /* Once more: there is still nothing. */
            vn_splice (k, was, 1, "", 0, 0);
            k->p = i->ended = was;
            ve_beep ();
            continue;
        }
        i->nothing = 0;
        if (c == 0x18) {
            strcpy (i->said, "-- ^X mode (^F^L^N^P)");
            char name[24];
            if (!vn_more (k)) return;
            size_t at = k->p;
            int special = k->live && vn_special (k, name), next = special ? 0 : (unsigned char) k->k[at];
            i->said[0] = '\0';
            k->p = at + !special;
            if (special) { vn_splice (k, was, 1, "", 0, 0); k->p = was; continue; }
            if (vc_mode (i, next, was)) continue;
            /* The key goes its own way. */
            char own = (char) next;
            vn_splice (k, k->p, 0, &own, 1, 0);
            continue;
        }
        if ((c == 0x0e || c == 0x10) && *ve_opt ("complete")) { vc_begin (i, 'n', c == 0x0e ? 1 : -1, was); continue; }
        /* A key that is no part of a word may complete an abbreviation. */
        if (c == 0x1d || (k->abbr && !flag
                          && (c == 27 || c == '\r' || c == '\n' || c == '\t'
                              || (c >= 0x20 && c < 0x7f && !vr_iskeyword (ve->utf8, 1, c))))) {
            k->p = was;
            int hit = !(flag & VN_NOABBR) && vn_abbreviation (i, c < 0x20);
            if (k->fail) return;
            if (hit) continue;
            k->p = was + 1;
        }
        switch (c) {
        case 27: return;
        case 0x1d: case 0x1e: continue;
        case 0x07:              /* CTRL-G and a key that says where to go */
            if (vn_more (k)) { k->p++; ve_beep (); }
            continue;
        case 0x16: case 0x11: {
            if (!vn_more (k)) return;
            if (k->live) {
                /* All digits of a number. */
                int x = k->k[k->p] | 32, m = x == 'x' ? 3 : x == 'u' ? k->k[k->p] == 'U' ? 9 : 5 : x == 'o' ? 4 : 3;
                size_t at = k->p;
                if (isdigit ((unsigned char) k->k[at]) || strchr ("xuo", x))
                    for (int j = isdigit ((unsigned char) k->k[at]) ? 0 : 1; j < m; j++) {
                        if (at + (size_t) j >= k->n && !vs_read (k, -1)) return;
                        if (x == 'x' || x == 'u' ? !isxdigit ((unsigned char) k->k[at + (size_t) j])
                                                 : !isdigit ((unsigned char) k->k[at + (size_t) j])) break;
                    }
                if (k->k[k->p] == VM_SPECIAL) { char name[24]; if (vn_special (k, name)) { ve_beep (); continue; } }
            }
            if (isdigit ((unsigned char) k->k[k->p]) || strchr ("xXuUoO", k->k[k->p])) {
                char kind = k->k[k->p] | 32;
                const char *e, *s = k->k + k->p + (isdigit ((unsigned char) k->k[k->p]) ? 0 : 1);
                uint32_t v;
                if (kind == 'x' || kind == 'u' || kind == 'o')
                    e = vr_codepoint (s, k->k + k->n, kind == 'u' && k->k[k->p] == 'U' ? 'U' : kind, &v);
                else {
                    const char *lim = s + 3 < k->k + k->n ? s + 3 : k->k + k->n;
                    e = vr_codepoint (s, lim, 'd', &v);
                }
                if (e) {
                    char tmp[4];
                    vn_ins_char (i, tmp, (size_t) vr_encode (ve->utf8, v, tmp));
                    k->p = (size_t) (e - k->k);
                    continue;
                }
            }
            uint32_t ch;
            char one[8];
            size_t n = (size_t) vr_decode (ve->utf8, k->k + k->p, k->n - k->p, &ch);
            memcpy (one, k->k + k->p, n);
            k->p += n;
            if (*one == '\n') *one = '\0';      /* a NUL, as in vim */
            vn_ins_char (i, one, n);
            continue;
        }
        case '\r': case '\n': {
            size_t seg, pre;
            ve_buf s = vn_ins_line (i, &seg, &pre);
            size_t j = vn_blanks (s.s, s.n);
            vn_ins_char (i, "\n", 1);
            if (ai && j) {
                /* A line with nothing but its indent loses that. */
                ve_buf_add (&i->o, s.s, j);
                ve_buf_add (&i->raw, s.s, j);
                if (i->tw > 0) vn_ins_measure (i);
            }
            free (s.s);
            continue;
        }
        case 8: case 0x7f:
            if (!i->o.n) vn_ins_before (i, c);
            else vn_ins_drop (i);
            if (i->over) i->left = vn_count (i->at.l, i->at.c, ve_at (i->at.l)->n);
            if (i->tw > 0) vn_ins_measure (i);
            continue;
        case 0x17: {            /* CTRL-W */
            if (!i->o.n) vn_ins_before (i, c);
            while (i->o.n && vn_white (i->o.s[i->o.n - 1])) vn_ins_drop (i);
            if (i->o.n && i->o.s[i->o.n - 1] != '\n') {
                int w = vr_iskeyword (ve->utf8, 1, (unsigned char) i->o.s[i->o.n - 1]);
                while (i->o.n && !vn_white (i->o.s[i->o.n - 1]) && i->o.s[i->o.n - 1] != '\n'
                       && vr_iskeyword (ve->utf8, 1, (unsigned char) i->o.s[i->o.n - 1]) == w)
                    vn_ins_drop (i);
            }
            if (i->tw > 0) vn_ins_measure (i);
            continue;
        }
        case 0x15:              /* CTRL-U */
            if (!i->o.n) vn_ins_before (i, c);
            while (i->o.n && i->o.s[i->o.n - 1] != '\n') vn_ins_drop (i);
            if (i->tw > 0) vn_ins_measure (i);
            continue;
        case 0x12: {            /* CTRL-R */
            int r = vn_key (k), lines;
            size_t n;
            if (r < 0) { k->fail = 0; return; }
            if (r == 27) continue;
            if (r == '=' || !ve_reg_valid (r, 0)) { if (vn_ins_refuse (i, "i_^R with an expression")) return; continue; }
            const char *s = ve_reg_get (r, &n, &lines);
            if (!s) {
                ve_beep ();
                /* No such text at all: that ends the keys. */
                if (!k->live && strchr ("./#:", r)) { ve->err = 1; k->p = k->n; return; }
                continue;
            }
            char *copy = xmalloc (n + 1);
            memcpy (copy, s, n);
            vn_ins_text (i, copy, n);
            free (copy);
            continue;
        }
        case 0x01: {            /* CTRL-A */
            if (!ve->last_insert) { ve_error ("E29: No inserted text yet"); if (k->live) continue; k->p = k->n; return; }
            char *copy = savestring (ve->last_insert);
            vn_ins_text (i, copy, strlen (copy));
            free (copy);
            continue;
        }
        case 0x05: case 0x19:
            if (!vn_ins_copy (i, c == 5)) ve_beep ();
            continue;
        case 0x14: vn_ins_indent (i, '>'); continue;
        case 0x04: {
            size_t seg, pre;
            ve_buf s = vn_ins_line (i, &seg, &pre);
            size_t j = vn_blanks (s.s, s.n);
            int all = s.n == j + 1 && s.s[j] == '0' && i->o.n, hat = s.n == j + 1 && s.s[j] == '^' && i->o.n;
            free (s.s);
            if (hat) { if (vn_ins_refuse (i, "i_^^D")) return; continue; }
            if (all) vn_ins_drop (i);
            vn_ins_indent (i, all ? '0' : '<');
            continue;
        }
        case '\t':
            if (et || sts) {
                if (sts && !et) { if (vn_ins_refuse (i, "a tab with 'softtabstop'")) return; break; }
                size_t w = (size_t) (sts > 0 ? sts : ts);
                vn_ins_measure (i);
                for (size_t m = w - i->width % w; m > 0; m--) {
                    ve_buf_add (&i->o, " ", 1);
                    ve_buf_add (&i->raw, " ", 1);
                }
                vn_ins_measure (i);
                continue;
            }
            break;
        case 0x0e: case 0x10:
        case 0x02: case 0x06: case 0x0b: case 0x0c: case 0x13: case 0x1a: case 0x1c: case 0x1f: break;
        default:
            if (c < 0x20) {
                char w[8];
                snprintf (w, sizeof w, "i_^%c", c ^ 0x40);
                if (k->live && c == 0x0f) { strcpy (i->leave, "O"); return; }
                if (vn_ins_refuse (i, w)) return;
                continue;
            }
        }
        uint32_t ch;
        char one[8];
        size_t n = (size_t) vr_decode (ve->utf8, k->k + k->p - 1, k->n - k->p + 1, &ch);
        memcpy (one, k->k + k->p - 1, n);
        k->p += n - 1;
        vn_ins_char (i, one, n);
    }
}

/* Read inserted text up to <Esc> or the end of the keys, applying the editing
   keys. I->at moves when a line in front of the cursor is broken. */
static void
vn_typed (vn_ins *i)
{
    vn_typed_keys (i);
    vc_end (i);
    i->said[0] = '\0';
}

#define VN_REPEAT_MAX ((size_t) 1 << 26)        /* bytes that a count may make */

/* Insert TEXT at AT as if it was typed again. Returns the place behind it. */
static ve_pos
vn_insert_again (ve_pos at, const char *text)
{
    vn_keys none;
    vn_ins i;
    memset (&none, 0, sizeof none);
    none.k = "";
    memset (&i, 0, sizeof i);
    i.k = &none;
    i.at = at;
    vn_typed (&i);
    vn_ins_text (&i, text, strlen (text));
    ve_pos end = i.o.n ? vn_insert_text (i.at, i.o.s, i.o.n) : i.at;
    free (i.o.s);
    free (i.raw.s);
    ve->mark['^'] = end;
    return end;
}

/* Keep the keys from START to END, behind PREFIX, for ".". */
static void
vn_keep_text (vn_keys *k, const char *prefix, size_t start, size_t end)
{
    ve_buf b = { NULL, 0, 0 };
    if (ve->replaying) return;
    ve_buf_add (&b, prefix, strlen (prefix));
    ve_buf_add (&b, k->k + start, end - start);
    ve_buf_add (&b, "\033", 1);
    free (ve->dot);
    ve->dot = b.s;
    ve->dot_n = b.n;
    ve->dot_visual = 0;
}

static void vs_one_command (vn_keys *k, int over);

/* Has the key NAME nowhere to go from AT? */
static int
vn_ins_stuck (const char *name, ve_pos at)
{
    return !strcmp (name, "Up") ? at.l <= 1 : !strcmp (name, "Down") ? at.l >= ve->n
         : !strcmp (name, "Left") ? !at.c : !strcmp (name, "Right") && at.c >= ve_at (at.l)->n;
}

/* The key NAME in Insert mode, with the cursor at END: where to go on. */
static ve_pos
vn_ins_move (vn_keys *k, const char *name, ve_pos end, int *over)
{
    ve->l = end.l;
    ve->c = end.c;
    ve_line *p = ve_at (end.l);
    int up = !strcmp (name, "Up"), keep = up || !strcmp (name, "Down");
    if (!keep) vn_want_set = vn_want_end = 0;
    if (keep) {
        size_t l = up ? end.l - 1 : end.l + 1;
        if (l < 1 || l > ve->n) ve_beep ();
        else {
            size_t c = vn_wanted (l);
            ve->l = l;
            ve->c = c < ve_at (l)->n ? c : ve_at (l)->n;
        }
    } else if (!strcmp (name, "Left")) {
        if (end.c) ve->c = vn_prev (end.l, end.c); else ve_beep ();
    } else if (!strcmp (name, "Right")) {
        if (end.c < p->n) ve->c = vn_next (end.l, end.c); else ve_beep ();
    } else if (!strcmp (name, "Home")) ve->c = 0;
    else if (!strcmp (name, "End")) { ve->c = p->n; vn_want_set = vn_want_end = 1; }
    else if (!strcmp (name, "C-Home")) { ve->l = 1; ve->c = 0; }
    else if (!strcmp (name, "C-End")) { ve->l = ve->n; ve->c = ve_at (ve->n)->n; }
    else if (!strcmp (name, "S-Left") || !strcmp (name, "C-Left")) vn_word_back (&ve->l, &ve->c, 1, 0);
    else if (!strcmp (name, "S-Right") || !strcmp (name, "C-Right")) vn_word (&ve->l, &ve->c, 1, 0, 0);
    else if (!strncmp (name, "Page", 4)) { k->count = 0; vs_scroll (k, name[4] == 'U' ? 2 : 6); }
    else if (!strcmp (name, "Insert")) *over = !*over;
    else if (!strcmp (name, "Del")) {
        ve_pos b = end;
        if (end.c < p->n) b.c = vn_next (end.l, end.c);
        else if (end.l < ve->n && strstr (ve_opt ("backspace"), "eol")) { b.l++; b.c = 0; }
        else { ve_beep (); return end; }
        vn_cut (end, b);
        ve->l = end.l;
        ve->c = end.c;
    } else if (!strcmp (name, "O")) {
        /* At the end of a line it is on the last character meanwhile. */
        int behind = end.c && end.c >= p->n;
        /* What goes to the left starts behind it. */
        if (behind && vn_more (k) && k->k[k->p] && strchr ("0^|hbB\b", k->k[k->p])) behind = 0;
        if (behind) ve->c = vn_prev (end.l, end.c);
        size_t l = ve->l, c = ve->c, tick = ve->tick;
        vs_one_command (k, *over);
        if (behind && ve->l == l && ve->c == c && ve->tick == tick) ve->c = ve_at (l)->n;
    }
    ve_pos at = { ve->l, ve->c };
    return at;
}

/* Insert typed text at AT, COUNT times; the cursor ends on its last
   character. OVER: the text takes the place of as many characters. */
static void
vn_insert_as (vn_keys *k, ve_pos at, long count, int over)
{
    size_t from = k->start, first = k->start;
    int moved = 0;
again: ;
    vn_ins i;
    memset (&i, 0, sizeof i);
    i.k = k;
    i.at = at;
    i.over = over;
    ve->l = at.l;
    ve->c = at.c;
    if (k->live) vs_typing (&i);
    vn_typed (&i);
    if (k->live) vs_typing (NULL);
    /* A count is for text that is typed in one place. */
    long wanted = count;
    if (*i.leave) count = 1;
    if (k->fail != 2 && count > 1 && i.back && !k->live) vn_unsupported (k, "a count with backspace over older text");
    if (!k->fail && count > 1 && i.raw.n * (size_t) count > VN_REPEAT_MAX)
        vn_unsupported (k, "a count that large");
    if (!k->fail && (i.tw > 0 || over) && count > 1 && i.raw.n) {
        /* Lines are broken in the copies too. */
        char *text = savestring (i.raw.s);
        size_t n = i.raw.n;
        for (; count > 1 && !k->fail; count--) vn_ins_text (&i, text, n);
        i.raw.n = n;
        i.raw.s[n] = '\0';
        free (text);
    }
    ve_pos end = i.at;
    if (!k->fail || (k->live && i.o.n)) {
        if (over && i.o.n) {
            ve_pos b = { i.at.l, i.wrapped ? ve_at (i.at.l)->n : vn_over_end (&i) };
            if (b.c > i.at.c) vn_cut (i.at, b);
        }
        end = i.o.n ? vn_insert_text (i.at, i.o.s, i.o.n) : i.at;
        if (count > 1 && i.raw.n) {
            ve_buf copies = { NULL, 0, 0 };
            for (long j = 1; j < count; j++) ve_buf_add (&copies, i.raw.s, i.raw.n);
            end = vn_insert_text (end, copies.s, copies.n);
            free (copies.s);
        }
        ve->l = end.l;
        ve->c = end.c ? vn_prev (end.l, end.c) : 0;
        ve->mark['^'] = end;
        if (i.raw.n || !moved) ve_set_path (&ve->last_insert, i.raw.n ? i.raw.s : "");
    }
    if (k->fail) ve_check_cursor ();
    /* A new line that got only its indent becomes empty. */
    ve_line *p = ve_at (ve->l);
    if (ve_on ("autoindent") && !i.raw.n && !i.back && !moved && p->n && strspn (p->s, " \t") >= p->n) {
        ve_set_line (ve->l, "", 0);
        ve->c = 0;
        end.c = 0;
    }
    char *raw = i.raw.s;
    int typed = i.raw.n != 0;
    free (i.o.s);
    if (*i.leave && !k->fail && !ve->quit) {
        if (!moved) vn_keep_text (k, "", first, i.ended);
        else if (typed) vn_keep_text (k, over ? "R" : "i", from, i.ended);
        if (typed) vn_want_set = vn_want_end = 0;
        /* A key that leads nowhere does not end the text. */
        int same = !strcmp (i.leave, "Del") || !strcmp (i.leave, "Insert") || vn_ins_stuck (i.leave, end);
        free (raw);
        if (!same) ve_sync ();
        at = vn_ins_move (k, i.leave, end, &over);
        if (!same) ve_sync ();
        from = k->p;
        moved = 1;
        count = same ? wanted : 1;
        goto again;
    }
    if (moved) {
        if (typed) vn_keep_text (k, over ? "R" : "i", from, i.ended);
        k->kept = 1;
    }
    free (raw);
}

static void vn_insert (vn_keys *k, ve_pos at, long count) { vn_insert_as (k, at, count, 0); }

/* gq: fill the paragraphs between the lines A and B. Returns the last line. */
static size_t
vn_format (vn_keys *k, size_t a, size_t b)
{
    const char *fo = ve_opt ("formatoptions");
    long tw = ve_num ("textwidth");
    if (*ve_opt ("formatprg")) { vn_unsupported (k, "gq with 'formatprg'"); return 0; }
    if (vn_format_kind () < 0) { k->fail = 2; return 0; }
    if (!tw && ve_num ("wrapmargin") > 0) tw = 80 - ve_num ("wrapmargin");
    if (tw <= 0) tw = 79;
    int comments = strchr (fo, 'q') != NULL, single = strchr (fo, '1') != NULL;
    size_t last = b;
    for (size_t l = a; l <= last; l++) {
        ve_line *p = ve_at (l);
        int odd = 0, bad = 0;
        size_t lead = comments ? vn_leader (p->s, p->n, &odd) : 0, e = l;
        if (lead >= p->n || vn_blanks (p->s, p->n) == p->n || vn_void (l)) continue;
        while (e < last) {
            ve_line *q = ve_at (e + 1);
            size_t m = comments ? vn_leader (q->s, q->n, &bad) : 0;
            if (vn_void (e + 1) || m >= q->n || vn_blanks (q->s, q->n) == q->n || bad || !m != !lead) break;
            if (lead) {
                /* The same signs, whatever the indent. */
                size_t x = vn_blanks (p->s, lead), y = 0;
                for (; y < m; y++)
                    if (vn_white (q->s[y])) while (x < lead && vn_white (p->s[x])) x++;
                    else if (x >= lead || p->s[x++] != q->s[y]) break;
                if (y < m || x < lead) break;
                char *rest = substring (q->s, (int) m, (int) q->n);
                ve_set_line (e + 1, rest, strlen (rest));
                free (rest);
                p = ve_at (l);
            }
            e++;
        }
        if (odd && ((e > l && odd == 1) || (long) vn_width (p->s, p->n, 0) > tw)) {
            ve_unsupported ("filling a comment of this kind");
            k->fail = 2;
            return 0;
        }
        if (e > l) { ve_join (l, e, 1); last -= e - l; }
        p = ve_at (l);
        if ((long) vn_width (p->s, p->n, 0) <= tw) continue;
        ve_lines out = { NULL, 0, 0 };
        ve_buf in = { NULL, 0, 0 }, s = { NULL, 0, 0 };
        ve_buf_add (&in, "", 0);
        ve_buf_add (&s, p->s, p->n);
        if (lead) ve_buf_add (&in, p->s, lead);
        else if (ve_on ("autoindent")) vn_white_add (&in, vn_width (p->s, vn_blanks (p->s, p->n), 0));
        ve_pos *cut = NULL;     /* where each line starts: offset, its indent */
        size_t at = 0;          /* the rest begins here, with the indent IN */
        for (;;) {
            /* No more of it than what can matter: a line and a word. */
            size_t x, y, n = s.n - at, some = (size_t) tw * 4 + 256;
            char *t;
            for (;;) {
                size_t m = n < some ? n : some;
                while (m < n && !vn_white (s.s[at + m])) m++;
                ve_buf line = { NULL, 0, 0 };
                if (at) ve_buf_add (&line, in.s, in.n);
                size_t pre = line.n;
                ve_buf_add (&line, s.s + at, m);
                int hit = (long) vn_width (line.s, line.n, 0) > tw
                       && vn_break (line.s, line.n, tw, 0, at || lead ? (lead ? lead : 0) : 0, single, &x, &y);
                if (hit && y >= line.n && m == n) hit = 0;      /* only blanks behind it */
                if (!hit && m < n) { some *= 4; free (line.s); continue; }
                t = line.s;
                if (!(out.n & (out.n + 1))) cut = xrealloc (cut, (out.n + 1) * 2 * sizeof *cut);
                cut[out.n].l = at;
                cut[out.n].c = pre;
                ve_lines_addstr (&out, t, hit ? x : line.n);
                free (t);
                if (!hit) at = s.n + 1;
                else at += y - pre;
                break;
            }
            if (at > s.n) break;
        }
        size_t more = out.n - 1;
        ve_replace (l, 1, &out);
        if (more) ve_marks_shift (l, (long) more);
        for (int m = 1; m < 256; m++)
            if (ve->mark[m].l == l) {
                size_t j = more, c = ve->mark[m].c;
                while (j && cut[j].l > c) j--;
                ve->mark[m].l = l + j;
                ve->mark[m].c = c - cut[j].l + cut[j].c;
            }
        free (cut);
        l += more;
        last += more;
        free (in.s);
        free (s.s);
    }
    ve_changed_range (a, last);
    return last;
}

#endif
