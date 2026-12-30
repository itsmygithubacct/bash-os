/* SPDX-License-Identifier: MIT */
/* The text objects of vi that are made of words, sentences and paragraphs:
   iw aw iW aW is as ip ap, with a count, and going on from a selection.

   Written from the manual of vim and from what it does; no code of it.
   Both ends of a range are part of it. ON: 0 the object at the cursor, 1 on
   from the end of a selection, -1 back from its start. */

static size_t vn_blanks (const char *s, size_t n);
static int vo_sentence_was, vo_words_were;

/* ---- words -------------------------------------------------------- */

/* The place behind P, on the next line after the last character of one. An
   empty line has one place. Returns 0 at the end of the text. */
static int
vo_next (ve_pos *p)
{
    size_t n = ve_at (p->l)->n;
    if (n && vn_next (p->l, p->c) < n) { p->c = vn_next (p->l, p->c); return 1; }
    if (p->l >= ve->n) return 0;
    p->l++;
    p->c = 0;
    return 1;
}

static int
vo_prev (ve_pos *p)
{
    if (p->c) { p->c = vn_prev (p->l, p->c); return 1; }
    if (p->l <= 1) return 0;
    p->l--;
    size_t n = ve_at (p->l)->n;
    p->c = n ? vn_prev (p->l, n) : 0;
    return 1;
}

/* What stands at P: 0 blanks, -1 an empty line, or the kind of a word. */
static int
vo_kind (ve_pos p, int big)
{
    return ve_at (p.l)->n ? vn_class (p.l, p.c, big) : -1;
}

/* From P to the end (or, with DIR -1, the start) of the piece it is in. */
static ve_pos
vo_run (ve_pos p, int big, int dir)
{
    int kind = vo_kind (p, big);
    for (ve_pos q = p; (dir > 0 ? vo_next (&q) : vo_prev (&q)) && q.l == p.l && vo_kind (q, big) == kind; ) p = q;
    return p;
}

/* There are not as many as were asked for: the cursor stays on the last. */
static int
vo_short (ve_pos at)
{
    ve->l = at.l;
    ve->c = at.c;
    return -1;
}

static int
vo_words (int big, int around, long n, int on, ve_pos *a, ve_pos *b, int *empty)
{
    int dir = on < 0 ? -1 : 1, white = 0, first = 0;
    ve_pos at = { ve->l, ve->c }, end;
    if (!ve_at (at.l)->n) at.c = 0;
    else if (at.c >= ve_at (at.l)->n) at.c = vn_prev (at.l, ve_at (at.l)->n);
    ve_pos from = on ? at : vo_run (at, big, -1);
    if (on && !(dir > 0 ? vo_next (&at) : vo_prev (&at))) return -1;
    end = at;
    for (long i = 0; i < n; i++) {
        if (i) {
            at = end;
            if (!(dir > 0 ? vo_next (&at) : vo_prev (&at))) return vo_short (end);
        }
        int blank = vo_kind (at, big) == 0;
        end = vo_run (at, big, dir);
        /* On from a selection empty lines count as one. */
        if (on > 0 && vo_kind (at, big) < 0)
            while (end.l < ve->n && !ve_at (end.l + 1)->n) end.l++;
        if (!i) first = blank;
        if (!around) continue;
        if (!on && n == 1 && end.l < ve->n && vo_kind (at, big) < 0) {
            /* An empty line counts as blanks: up to the next one, or the word. */
            end.l++;
            end.c = 0;
            if (vo_kind (end, big) == 0) {
                ve_pos more = vo_run (end, big, 1);
                end = more;
                if (vo_next (&more) && more.l == end.l) end = more;
            }
            if (vo_kind (end, big) > 0) end = vo_run (end, big, 1);
            continue;
        }
        ve_pos more = end;
        int is = dir > 0 ? vo_next (&more) : vo_prev (&more);
        if (blank) {
            /* Blanks with the word on their other side, over a line end too. */
            while (is && more.l != end.l && vo_kind (more, big) == 0) {
                end = vo_run (more, big, dir);
                more = end;
                is = dir > 0 ? vo_next (&more) : vo_prev (&more);
            }
            if (!is) return vo_short (end);
            end = vo_run (more, big, dir);
        } else if ((white = is && more.l == end.l && vo_kind (more, big) == 0)) end = vo_run (more, big, dir);
    }
    if (around && !on && !first && !white) {
        /* No blanks behind: those in front, but not the indent. */
        ve_pos q = from;
        if (vo_prev (&q) && q.l == from.l && vo_kind (q, big) == 0) {
            q = vo_run (q, big, -1);
            if (q.c) from = q;
        }
    }
    *a = on ? ve->vis : from;
    *b = end;
    *empty = !around && !on && !ve->visual && from.l == end.l && !ve_at (from.l)->n;
    return 0;
}

/* ---- paragraphs --------------------------------------------------- */

static int
vo_paragraphs (int around, long n, int on, ve_pos *a, ve_pos *b, int *linewise)
{
    size_t l = ve->l, s = l, e = l;
    int dir = on < 0 ? -1 : 1, white = 0, first = 0;
    /* A selection within one line is no paragraph yet. */
    if (on && ve->vis.l == l) on = 0, dir = 1;
#define VO_IN(x) ((x) >= 1 && (x) <= ve->n)
    if (on) {
        if (!VO_IN (l + (size_t) dir)) return -1;
        l += (size_t) dir;
    } else {
        int blank = vn_blank (l);
        while (s > 1 && vn_blank (s - 1) == blank && (blank || !vn_void (s))) s--;
    }
    e = l;
    for (long i = 0; i < n; i++) {
        if (i) {
            if (!VO_IN (e + (size_t) dir)) return -1;
            e += (size_t) dir;
        }
        for (int part = 0; part < 1 + around; part++) {
            int blank = vn_blank (e);
            if (!i && !part) first = blank;
            while (VO_IN (e + (size_t) dir) && vn_blank (e + (size_t) dir) == blank
                   && (blank || !vn_void (dir > 0 ? e + 1 : e))) e += (size_t) dir;
            if (!around || part) continue;
            size_t next = e + (size_t) dir;
            white = VO_IN (next) && vn_blank (next) != blank;
            if (!white) {
                if (blank) return -1;
                break;
            }
            e = next;
        }
    }
#undef VO_IN
    if (around && !on && !first && !white) while (s > 1 && vn_blank (s - 1)) s--;
    a->l = on ? ve->vis.l : s;
    b->l = e;
    a->c = on ? ve->vis.c : 0;
    b->c = 0;
    *linewise = 1;
    return 0;
}

/* ---- sentences ---------------------------------------------------- */

/* The sentence ends where a new line begins; and what the last object was. */
static int vo_at_end;

static int vo_before (ve_pos a, ve_pos b) { return a.l < b.l || (a.l == b.l && a.c < b.c); }

/* The blanks in front of P: where they begin. */
static ve_pos
vo_blanks_back (ve_pos p)
{
    for (ve_pos q = p; vo_prev (&q) && vo_kind (q, 1) <= 0 && (q.l == p.l || !vn_void (q.l)); ) p = q;
    return p;
}

/* The piece P is in, a sentence or the blanks behind one: *S where it begins,
   *E the place behind it. Returns whether it is blanks. */
static int
vo_sentence (ve_pos p, ve_pos *s, ve_pos *e)
{
    ve_pos q = p;
    if (vn_void (p.l)) {
        /* Empty lines count one by one. */
        *s = p; s->c = 0;
        *e = *s;
        if (p.l < ve->n) e->l++; else e->c = ve_at (p.l)->n;
        return 0;
    }
    ve_pos start = p;
    if (vo_next (&q) && vn_sentence_back (&q) && !vo_before (p, q)) start = q;
    ve_pos next = start;
    if (start.l == 1 && start.c <= vn_blanks (ve_at (1)->s, ve_at (1)->n)) start.c = 0;     /* the text begins here */
    if (!vn_sentence_next (&next)) { next.l = ve->n; next.c = ve_at (ve->n)->n; }
    ve_pos gap = vo_blanks_back (next);
    if (vo_before (p, gap)) { *s = start; *e = gap; return 0; }
    *s = gap;
    *e = next;
    return 1;
}

static int
vo_sentences (int around, long n, int on, ve_pos *a, ve_pos *b)
{
    ve_pos p = { ve->l, ve->c }, s, e;
    int blank, white = 0;
    vo_at_end = 0;
    /* The indentation of a paragraph belongs to its first sentence. */
    if (!on && p.l > 1 && !vn_void (p.l) && vn_void (p.l - 1)) {
        size_t in = vn_blanks (ve_at (p.l)->s, ve_at (p.l)->n);
        if (p.c < in && in < ve_at (p.l)->n) p.c = in;
    }
    if (on < 0) {
        /* Back from the start, piece by piece. */
        for (long i = 0; i < n; i++)
            for (int part = 0, last = 0; part < 1 + around; part++) {
                ve_pos q = p;
                if (!vo_prev (&q)) break;
                int is = vo_sentence (q, &s, &e);
                if (part && is == last) break;
                last = is;
                p = s;
            }
        *a = ve->vis;
        *b = p;
        return 0;
    }
    if (on && !vo_next (&p)) return -1;
    blank = vo_sentence (p, &s, &e);
    ve_pos from = on ? ve->vis : s;
    int first = blank;
    ve_pos end = { ve->n, ve_at (ve->n)->n };
    for (long i = 0; i < n; i++) {
        if (i) {
            if (!vo_before (e, end)) return -1;
            blank = vo_sentence (e, &s, &e);
        }
        if (!around) continue;
        /* With the blanks behind it, or the sentence behind the blanks. */
        ve_pos s2, e2;
        white = 0;
        if (!vo_before (e, end)) { if (blank) return -1; break; }
        int is = vo_sentence (e, &s2, &e2);
        if (is == blank) continue;
        white = is;
        e = e2;
    }
    if (around && !on && !first && !white) from = vo_blanks_back (from);
    *a = from;
    /* E is behind the end. */
    *b = e;
    if (!e.c && e.l > from.l) { b->l--; b->c = ve_at (b->l)->n; vo_at_end = !ve->visual; if (ve->visual && b->c) b->c = vn_prev (b->l, b->c); }
    else if (e.c) b->c = vn_prev (e.l, e.c);
    return 0;
}
