/* SPDX-License-Identifier: MIT */
/* vi-normal.h: the Normal mode commands that :normal runs in vi-ex.h.
 *
 * Keys come from a string. A command that cannot be done (a motion that
 * fails, a search without a match) drops the rest of them, as in vim, and an
 * unfinished one is dropped at the end; text that is being inserted ends
 * there as with <Esc>. A command that is not supported is reported and stops
 * the run with a failure, so nothing is edited by guesswork.
 */
#ifndef BOS_VI_NORMAL_H
#define BOS_VI_NORMAL_H

typedef struct {
    const char *k;
    size_t n, p;
    int fail;                   /* 1: beep and stop, 2: stop */
    int reg;
    long count;                 /* 0: none given */
    int map, abbr;              /* mappings and abbreviations count */
    char *own;                  /* the keys once a mapping changed them, */
    unsigned char *flag;        /* with a flag for each */
    size_t cap;
    int adjusted;               /* the operator left out the last line */
    int live;                   /* more of them come from the terminal */
    size_t start;               /* where the command begins */
    int kept;                   /* it has set what "." does by itself */
    int last;                   /* the key of the command */
} vn_keys;

/* Where a motion ended, and how an operator takes it. */
typedef struct { size_t l, c; int linewise, inclusive, ok; } vn_to;

static int vs_read (vn_keys *k, int ms);
static char *vs_command_line (vn_keys *k, int sign, const char *first);
static int vs_ex (char *cmd);
static int vs_scroll (vn_keys *k, int key);
static void vs_place (int z);
static void vs_fit (void);
static int vs_height (void);
static int vs_record (vn_keys *k, int reg);
static int vs_recording (void);

/* Is there another key? */
static int
vn_more (vn_keys *k)
{
    return k->p < k->n || (k->live && k->fail != 2 && vs_read (k, -1));
}

/* Take a key without a character (an arrow, say) and give its name. */
static int
vn_special (vn_keys *k, char name[24])
{
    if (k->p >= k->n || k->k[k->p] != VM_SPECIAL) return 0;
    const char *s = k->k + k->p + 1, *e = memchr (s, VM_SPECIAL, k->n - k->p - 1);
    if (!e || e - s > 23 || !isupper ((unsigned char) *s)) return 0;
    for (const char *q = s; q < e; q++) if (!isalnum ((unsigned char) *q) && *q != '-') return 0;
    memcpy (name, s, (size_t) (e - s));
    name[e - s] = '\0';
    k->p = (size_t) (e + 1 - k->k);
    return 1;
}

/* These stand for keys that have a character, or for one of their own. */
#define VN_HOME (0x100 | '0')
static int
vn_key_of (const char *name)
{
    static const struct { const char *name; int key; } keys[] = {
        { "Up", 'k' }, { "Down", 'j' }, { "Left", 'h' }, { "Right", 'l' }, { "Home", VN_HOME },
        { "End", '$' }, { "Del", 'x' }, { "Insert", 'i' }, { "PageUp", 2 }, { "PageDown", 6 },
        { "S-Up", 2 }, { "S-Down", 6 }, { "S-Left", 'b' }, { "S-Right", 'w' }, { "C-Left", 'B' },
        { "C-Right", 'W' }, { "C-End", 'G' }
    };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++)
        if (!strcmp (keys[i].name, name)) return keys[i].key;
    return 0x100;
}

static int
vn_key (vn_keys *k)
{
    char name[24];
    if (!vn_more (k)) { k->fail = 2; return -1; }
    if (vn_special (k, name)) {
        int key = vn_key_of (name);
        if (key < 256) return key;
        k->fail = 1;
        return -1;
    }
    return (unsigned char) k->k[k->p++];
}

/* The same where the key is a motion: <Home> is not the 0 of a count. */
static int
vn_motion_key (vn_keys *k)
{
    size_t p = k->p;
    char name[24];
    if (vn_more (k) && vn_special (k, name) && vn_key_of (name) == VN_HOME) return VN_HOME;
    k->p = p;
    return vn_key (k);
}

/* A key that may be a character of several bytes. */
static size_t
vn_char (vn_keys *k, const char **s)
{
    char name[24];
    if (!vn_more (k)) { k->fail = 2; return 0; }
    if (vn_special (k, name)) { k->fail = 1; return 0; }
    if (k->k[k->p] == 0x16) {
        k->p++;
        if (!vn_more (k)) k->p--;
    }
    uint32_t c;
    int len = vr_decode (ve->utf8, k->k + k->p, k->n - k->p, &c);
    *s = k->k + k->p;
    k->p += (size_t) len;
    return (size_t) len;
}

static int vn_unsupported (vn_keys *k, const char *what)
{
    k->fail = 2;
    return ve_unsupported ("the Normal mode command %s", what);
}

static char *vn_line (vn_keys *k, int sign, const char *first);

/* Take the keys of a motion that a command wants which is not there. They
   would be commands of their own otherwise, and change the text. */
static void
vn_skip_motion (vn_keys *k)
{
    int c = vn_key (k);
    while (c >= 0 && (isdigit (c) || c == 'v' || c == 'V' || c == 0x16)) c = vn_key (k);
    if (c == '/' || c == '?') {
        char *text = vn_line (k, c, "");
        free (text);
    } else if (c > 0 && c < 256 && strchr ("iafFtT'`gz[]", c)) vn_key (k);
}

/* The text that such a command takes, up to its Escape. */
static void
vn_skip_text (vn_keys *k)
{
    int c;
    while ((c = vn_key (k)) >= 0 && c != 27) if (c == 0x16) vn_key (k);
}

static int
vn_unsupported_motion (vn_keys *k, const char *what)
{
    if (k->live) vn_skip_motion (k);
    return vn_unsupported (k, what);
}

/* Escape after a key that waits for another one ends the command, no error. */
static int
vn_given_up (vn_keys *k, int key)
{
    if (!key || key > 255 || !strchr ("fFtTmgz\"", key) || !vn_more (k) || k->k[k->p] != 27) return 0;
    k->p++;
    return 1;
}

/* CTRL-O and CTRL-I: N places back (or on, when negative). */
static int
vn_jump_back (long n)
{
    /* Of two places in one line the later one counts. */
    size_t w = 0, at = ve->atjump;
    for (size_t i = 0; i < ve->njump; i++) {
        size_t j = i + 1;
        while (j < ve->njump && ve->jump[j].l != ve->jump[i].l) j++;
        if (j < ve->njump) { if (i < ve->atjump) at--; }
        else ve->jump[w++] = ve->jump[i];
    }
    ve->njump = w;
    ve->atjump = at;
    if (n > 0 && (size_t) n > at && ve->altb >= 0)
        return ve_unsupported ("CTRL-O into another file") * 2;
    if ((n > 0 ? (size_t) n > at : at + (size_t) -n >= w)) return -1;
    if (at == w) {
        ve_jump ();
        at = ve->njump - 1;
    }
    ve->atjump = (size_t) ((long) at - n);
    ve_pos to = ve->jump[ve->atjump];
    if (to.l > ve->n) to.l = ve->n;
    ve->l = to.l;
    ve->c = to.c < ve_at (to.l)->n ? to.c : 0;
    ve_check_cursor ();
    return 0;
}

static uint32_t
vn_at (size_t l, size_t c, int *len)
{
    ve_line *p = ve_at (l);
    uint32_t ch;
    if (c >= p->n) { *len = 0; return 0; }
    *len = vr_decode (ve->utf8, p->s + c, p->n - c, &ch);
    return ch;
}

static size_t
vn_prev (size_t l, size_t c)
{
    ve_line *p = ve_at (l);
    if (!c) return 0;
    c--;
    if (ve->utf8) while (c && ((unsigned char) p->s[c] & 0xc0) == 0x80) c--;
    return c;
}

static size_t
vn_next (size_t l, size_t c)
{
    int n;
    vn_at (l, c, &n);
    return c + (size_t) n;
}

/* 0 blank, 1 punctuation, 2 word; BIG: only blank or not. */
static int
vn_class (size_t l, size_t c, int big)
{
    int n;
    uint32_t ch = vn_at (l, c, &n);
    if (!n || ch == ' ' || ch == '\t' || ch == 0) return 0;
    if (big) return 1;
    return vr_iskeyword (ve->utf8, !ve->cp, ch) ? 2 : 1;
}

/* One character on, over line ends. Returns 0 at the end of the text; 1
   within the line, 2 onto a new line. */
static int
vn_step (size_t *l, size_t *c)
{
    ve_line *p = ve_at (*l);
    size_t n = vn_next (*l, *c);
    if (n < p->n) { *c = n; return 1; }
    if (*l >= ve->n) return 0;
    (*l)++;
    *c = 0;
    return 2;
}

static int
vn_step_back (size_t *l, size_t *c)
{
    if (*c) { *c = vn_prev (*l, *c); return 1; }
    if (*l <= 1) return 0;
    (*l)--;
    *c = ve_at (*l)->n ? vn_prev (*l, ve_at (*l)->n) : 0;
    return 2;
}

static int
vn_word (size_t *l, size_t *c, long count, int big, int stop)
{
    while (count-- > 0) {
        int cls = vn_class (*l, *c, big), last = *l == ve->n, r;
        r = vn_step (l, c);
        if (r == 0) {
            *c = ve_at (*l)->n;
            return count == 0 || last ? (count > 0 || last ? 1 : 1) : 0;
        }
        if (r == 2 && stop && count == 0) return 0;
        if (cls)
            while (r == 1 && vn_class (*l, *c, big) == cls) {
                r = vn_step (l, c);
                if (r == 0) { *c = ve_at (*l)->n; return 0; }
                if (r == 2 && stop && count == 0) return 0;
            }
        while (vn_class (*l, *c, big) == 0) {
            if (*c == 0 && ve_at (*l)->n == 0) break;
            r = vn_step (l, c);
            if (r == 0) { *c = ve_at (*l)->n; return 0; }
            if (r == 2 && stop && count == 0 && ve_at (*l)->n == 0) break;
        }
    }
    return 0;
}

static int
vn_word_back (size_t *l, size_t *c, long count, int big)
{
    while (count-- > 0) {
        if (!vn_step_back (l, c)) return -1;
        while (vn_class (*l, *c, big) == 0) {
            if (*c == 0 && ve_at (*l)->n == 0) goto next;
            if (!vn_step_back (l, c)) return 0;
        }
        int cls = vn_class (*l, *c, big);
        while (*c && vn_class (*l, vn_prev (*l, *c), big) == cls) *c = vn_prev (*l, *c);
    next: ;
    }
    return 0;
}

static int
vn_word_end (size_t *l, size_t *c, long count, int big, int stop)
{
    while (count-- > 0) {
        int cls = vn_class (*l, *c, big), r;
        size_t pl = *l, pc = *c;
        r = vn_step (l, c);
        if (!r) return -1;
        if (r == 1 && cls && vn_class (*l, *c, big) == cls) goto run;
        if (stop && cls && !(r == 1 && vn_class (*l, *c, big) == cls)) {
            /* cw on the last character of a word */
            *l = pl; *c = pc;
            stop = 0;
            continue;
        }
        while (vn_class (*l, *c, big) == 0) if (!vn_step (l, c)) return -1;
    run:
        cls = vn_class (*l, *c, big);
        for (;;) {
            size_t n = vn_next (*l, *c);
            if (n >= ve_at (*l)->n || vn_class (*l, n, big) != cls) break;
            *c = n;
        }
        stop = 0;
    }
    return 0;
}

static int
vn_find (vn_to *t, int kind, int ch, long count, int repeat)
{
    ve_line *p = ve_at (t->l);
    size_t c = t->c;
    if (kind == 'f' || kind == 't') {
        if (repeat && kind == 't' && !ve_cpo (';') && count == 1) {
            size_t n = vn_next (t->l, c);
            if (n < p->n && (unsigned char) p->s[n] == ch) c = n;
        }
        while (count-- > 0) {
            c = vn_next (t->l, c);
            while (c < p->n && (unsigned char) p->s[c] != ch) c = vn_next (t->l, c);
            if (c >= p->n) return -1;
        }
        if (kind == 't') c = vn_prev (t->l, c);
        t->inclusive = 1;
    } else {
        if (repeat && kind == 'T' && !ve_cpo (';') && count == 1 && c) {
            size_t n = vn_prev (t->l, c);
            if ((unsigned char) p->s[n] == ch) c = n;
        }
        while (count-- > 0) {
            for (;;) {
                if (!c) return -1;
                c = vn_prev (t->l, c);
                if ((unsigned char) p->s[c] == ch) break;
            }
        }
        if (kind == 'T') c = vn_next (t->l, c);
    }
    t->c = c;
    return 0;
}

/* The bracket that goes with the one at L,C (or behind it in the line). */
static int
vn_match (size_t *l, size_t *c)
{
    static const char open[] = "([{", close[] = ")]}";
    ve_line *p = ve_at (*l);
    size_t i = *c;
    while (i < p->n && !strchr ("()[]{}", p->s[i])) i++;
    if (i >= p->n || !p->s[i]) return -1;
    const char *o = strchr (open, p->s[i]);
    char a = p->s[i], b = o ? close[o - open] : open[strchr (close, a) - close];
    long depth = 0;
    size_t line = *l;
    for (;;) {
        p = ve_at (line);
        if (i < p->n) {
            if (p->s[i] == a) depth++;
            else if (p->s[i] == b && --depth == 0) { *l = line; *c = i; return 0; }
        }
        if (o) {
            if (++i >= p->n) { if (line >= ve->n) return -1; line++; i = 0; }
        } else {
            while (i == 0) {
                if (line <= 1) return -1;
                line--;
                i = ve_at (line)->n;
            }
            i--;
        }
    }
}

static void vn_map (vn_keys *k, int mode);
static void vn_command (vn_keys *k, int depth);

/* The text of a command line, up to a return. NULL when it does not end. */
static char *
vn_line (vn_keys *k, int sign, const char *first)
{
    if (k->live) return vs_command_line (k, sign, first);
    size_t s = k->p;
    for (;;) {
        vn_map (k, VM_C);
        if (k->fail || k->p >= k->n) { if (!k->fail) k->fail = 2; return NULL; }
        int c = (unsigned char) k->k[k->p];
        if (c == '\r' || c == '\n' || (c == 27 && ve_cpo ('x'))) break;
        if (c == 27) { k->p++; k->fail = 0; return NULL; }
        if (c == 0x16 && k->p + 1 < k->n) k->p++;
        else if (c < 0x20 && strchr ("\b\22\25\27\2\5\16\20\1\4\24\13", c) && c) {
            vn_unsupported (k, "with an editing key in a command line");
            return NULL;
        }
        k->p++;
    }
    char *text = xmalloc (strlen (first) + k->p - s + 1);
    strcpy (text, first);
    memcpy (text + strlen (first), k->k + s, k->p - s);
    text[strlen (first) + k->p - s] = '\0';
    k->p++;
    for (size_t i = 0; k->abbr && i < ve->nmaps; i++) {
        vm_map *m = &ve->maps[i];
        if (!m->abbr || !(m->modes & VM_C) || !m->ln) continue;
        for (char *q = text; (q = strstr (q, m->lhs)); q++) {
            if ((q > text && isalnum ((unsigned char) q[-1])) || isalnum ((unsigned char) q[m->ln])) continue;
            free (text);
            vn_unsupported (k, "with an abbreviation in a command line");
            return NULL;
        }
    }
    return text;
}

/* Move the place P by D characters; the end of a line counts as one. Returns
   0 when the text ends before that. */
static int
vn_step_chars (ve_pos *p, long d)
{
    for (; d > 0; d--) {
        size_t n = ve_at (p->l)->n;
        if (p->c < n) p->c = vn_next (p->l, p->c);
        if (p->c >= n) {
            if (p->l >= ve->n) { p->c = n; return 0; }
            p->l++;
            p->c = 0;
        }
    }
    for (; d < 0; d++) {
        if (p->c) p->c = vn_prev (p->l, p->c);
        else if (p->l > 1) { p->l--; p->c = ve_at (p->l)->n; if (p->c) p->c = vn_prev (p->l, p->c); }
        else return 0;
    }
    return 1;
}

static int vn_sooner (ve_pos a, ve_pos b) { return a.l < b.l || (a.l == b.l && a.c < b.c); }

/* The next match in the direction DIR from *P, which becomes its start, or
   with the offset e its last character. */
static int
vn_search_one (vr_prog *g, int dir, ve_pos *p)
{
    ve_pos from = *p, m, e, was = { 0, 0 };
    if (ve->off_kind != 'e') return ve_search (g, dir, p->l, p->c, 0, &p->l, &p->c, NULL, NULL);
    /* The end counts: a match that starts before the cursor may end behind it. */
    if (dir > 0) {
        from.c = (size_t) -1;
        if (from.l && --from.l == 0 && ve_on ("wrapscan")) from.l = ve->n;
    }
    for (int round = 0;; round++) {
        int rc = ve_search (g, dir, from.l, from.c, 0, &m.l, &m.c, &e.l, &e.c);
        if (rc <= 0) return rc;
        if (e.l != m.l || e.c != m.c) {
            if (e.c) e.c = vn_prev (e.l, e.c);
            else if (e.l > m.l) { e.l--; e.c = ve_at (e.l)->n; }
        }
        if (!round) was = m;
        /* Round the end of the text any match will do. */
        int turned = round && (dir > 0 ? !vn_sooner (from, m) : !vn_sooner (m, from));
        if (turned || (dir > 0 ? vn_sooner (*p, e) || vn_sooner (e, (ve_pos) { p->l, 0 }) : vn_sooner (e, *p) || vn_sooner (*p, m))
            || (round && m.l == was.l && m.c == was.c)) break;
        from = m;
    }
    *p = e;
    return 1;
}

/* Search N times from T. Once the search has come round to its first match, the
   whole rounds need not be made. */
static int
vn_search_times (vr_prog *g, int dir, long n, vn_to *t)
{
    size_t l = 0, c = 0;
    long m = 0;
    /* The offset is taken off before the search and put on after the last. */
    ve_pos p = { t->l, t->c };
    int chars = ve->off_kind && ve->off_kind != '+' && ve->off;
    if (chars && !vn_step_chars (&p, -ve->off)) {
        if (ve->off > 0) p.l = 0;
        p.c = (size_t) -1;
    }
    while (n-- > 0) {
        size_t fl = p.l, fc = p.c;
        int rc = vn_search_one (g, dir, &p);
        if (rc > 0 && ve->screen) {
            /* It came round when it did not go on in its direction. */
            int on = p.l > fl || (p.l == fl && p.c > fc);
            if (dir > 0 ? !on : on || (p.l == fl && p.c == fc))
                ve_note (dir > 0 ? "search hit BOTTOM, continuing at TOP" : "search hit TOP, continuing at BOTTOM");
        }
        if (rc == 0) return ve_error ("E486: Pattern not found: %s", ve->pat_search);
        if (rc < 0) return rc;
        if (!l) { l = p.l; c = p.c; }
        else if (m >= 0 && ++m && p.l == l && p.c == c) { n %= m; m = -1; }
    }
    if (ve->off_kind == '+') {
        long to = (long) p.l + ve->off;
        p.l = to < 1 ? 1 : to > (long) ve->n ? ve->n : (size_t) to;
        p.c = 0;
    } else if (chars) vn_step_chars (&p, ve->off);
    t->l = p.l;
    t->c = p.c;
    if (ve->off_kind == '+') t->linewise = 1;
    if (ve->off_kind == 'e') t->inclusive = 1;
    return 0;
}

/* The offset at S. Returns what follows it. */
static char *
vn_search_offset (char *s)
{
    ve->off_kind = 0;
    ve->off = 0;
    if (*s == 'e' || *s == 's' || *s == 'b') { ve->off_kind = *s == 'e' ? 'e' : 's'; s++; }
    int sign = *s == '-' ? -1 : 1, signed_ = *s == '+' || *s == '-';
    if (!signed_ && !isdigit ((unsigned char) *s)) return s;
    if (!ve->off_kind) ve->off_kind = '+';
    if (signed_) s++;
    long n = isdigit ((unsigned char) *s) ? 0 : 1;
    for (; isdigit ((unsigned char) *s); s++) if (n < 100000000) n = n * 10 + *s - '0';
    ve->off = sign * n;
    return s;
}

static int
vn_search_keys (vn_keys *k, vn_to *t, int dir)
{
    char *text = vn_line (k, dir > 0 ? '/' : '?', "");
    if (!text) return -1;
    int rc = 0;
    long n = k->count ? k->count : 1;
    for (char *s = text;;) {
        char *e = ve_skip_pattern (s, dir > 0 ? '/' : '?', ve_on ("magic")), *next = NULL;
        char *pat = ve_pattern_text (s, e, dir > 0 ? '/' : '?');
        if (*e) next = vn_search_offset (e + 1);
        else if (*pat) ve->off_kind = 0;
        vr_prog g;
        rc = ve_compile (&g, pat, '/', 0, -1, 0);
        free (pat);
        if (rc < 0) break;
        ve->back = dir < 0;
        t->linewise = t->inclusive = 0;
        rc = vn_search_times (&g, dir, n, t);
        vr_free (&g);
        if (rc < 0 || !next || *next != ';') break;
        if (next[1] != '/' && next[1] != '?') { rc = ve_error ("E386: Expected '?' or '/' after ';'"); break; }
        dir = next[1] == '/' ? 1 : -1;
        s = next + 2;
        n = 1;
    }
    free (text);
    if (rc >= 0) ve_jump ();
    return rc < 0 ? -1 : 0;
}

static int
vn_search_again (vn_keys *k, vn_to *t, int same)
{
    vr_prog g;
    if (ve_compile (&g, "", '/', 0, -1, 0) < 0) return -1;
    int dir = ve->back ? -1 : 1, rc;
    if (!same) dir = -dir;
    ve_note ("%c%s", dir > 0 ? '/' : '?', ve->pat_search ? ve->pat_search : "");
    long n = k->count ? k->count : 1;
    rc = vn_search_times (&g, dir, n, t);
    vr_free (&g);
    if (rc >= 0) ve_jump ();
    return rc < 0 ? -1 : 0;
}

/* Column C for the screen column V (from 0) of line L. */
static size_t
vn_column (size_t l, size_t v)
{
    ve_line *p = ve_at (l);
    size_t col = 0, c = 0, ts = (size_t) ve_num ("tabstop");
    while (c < p->n) {
        int n;
        uint32_t ch = vn_at (l, c, &n);
        size_t w = ch == '\t' ? ts - col % ts : ve_cells (ch);
        if (col + w > v) break;
        col += w;
        c += (size_t) n;
    }
    return c;
}

static size_t
vn_vcol (size_t l, size_t c)
{
    size_t col = 0, i = 0, ts = (size_t) ve_num ("tabstop");
    while (i < c) {
        int n;
        uint32_t ch = vn_at (l, i, &n);
        if (!n) break;
        col += ch == '\t' ? ts - col % ts : ve_cells (ch);
        i += (size_t) n;
    }
    return col;
}

/* The columns FROM up to TO that a Visual block has. */
static int vn_want_set, vn_want_end;
static void
vn_block_columns (size_t *from, size_t *to)
{
    ve_pos at = { ve->l, ve->c }, *p[2] = { &ve->vis, &at };
    *from = (size_t) -1;
    *to = 0;
    for (int i = 0; i < 2; i++) {
        size_t a = vn_vcol (p[i]->l, p[i]->c), b = vn_vcol (p[i]->l, vn_next (p[i]->l, p[i]->c));
        if (b == a) b++;
        if (a < *from) *from = a;
        if (b > *to) *to = b;
    }
    if (vn_want_end) *to = (size_t) -1;
}

/* Does a paragraph begin or end in line L: an empty line, a form feed, or an
   nroff macro of the options 'paragraphs' and 'sections'? */
static int
vn_void (size_t l)
{
    ve_line *p = ve_at (l);
    if (!p->n || p->s[0] == '\f') return 1;
    if (p->s[0] != '.') return 0;
    char x = p->n > 1 ? p->s[1] : ' ', y = p->n > 2 ? p->s[2] : ' ';
    for (int i = 0; i < 2; i++)
        for (const char *m = ve_opt (i ? "sections" : "paragraphs"); m[0]; m += m[1] ? 2 : 1)
            if (m[0] == x && (m[1] ? m[1] : ' ') == y) return 1;
    return 0;
}

/* Is nothing left between L,C and the end of the line but closing signs? The
   end of a sentence, or 0; else the column behind it and its blanks. */
static size_t
vn_sentence_end (size_t l, size_t c)
{
    ve_line *p = ve_at (l);
    if (!strchr (".!?", p->s[c]) || !p->s[c]) return 0;
    for (c++; c < p->n && p->s[c] && strchr (")]\"'", p->s[c]); c++) ;
    if (c >= p->n) return c;
    if (p->s[c] != ' ' && p->s[c] != '\t') return 0;
    if (ve_cpo ('J') && p->s[c] == ' ' && c + 1 < p->n && p->s[c + 1] != ' ') return 0;
    while (c < p->n && (p->s[c] == ' ' || p->s[c] == '\t')) c++;
    return c;
}

/* The next sentence behind A. Returns 0 at the end of the text. */
static int
vn_sentence_next (ve_pos *a)
{
    size_t l = a->l, c = a->c;
    ve_line *p = ve_at (l);
    if (vn_void (l)) {
        if (p->n) { if (l == ve->n) return 0; l++; }
        else while (l < ve->n && !ve_at (l)->n) l++;
        if (!ve_at (l)->n && !p->n) return 0;
        a->l = l;
        a->c = ve_first_nonblank (l);
        return 1;
    }
    /* From the indent of a line to its text. */
    if (c < p->n && strspn (p->s, " \t") > c && strspn (p->s, " \t") < p->n
        && (l == 1 || vn_void (l - 1))) {
        a->c = strspn (p->s, " \t");
        return 1;
    }
    for (;; l++, c = 0) {
        p = ve_at (l);
        if (vn_void (l)) { a->l = l; a->c = 0; return 1; }
        for (; c < p->n; c++) {
            size_t e = vn_sentence_end (l, c);
            if (!e) continue;
            if (e < p->n) { a->l = l; a->c = e; return 1; }
            if (l >= ve->n) break;
            a->l = l + 1;
            a->c = ve_first_nonblank (l + 1);
            return 1;
        }
        if (l >= ve->n) return 0;
    }
}

static int
vn_sentence_back (ve_pos *a)
{
    size_t s = a->l;
    if (a->l == 1 && !a->c) return 0;
    /* The paragraph that holds what is in front of A. */
    if (!a->c || a->c <= strspn (ve_at (s)->s, " \t")) {
        if (s == 1) { a->c = 0; return 1; }
        s--;
        if (vn_void (s)) {
            if (ve_at (s)->n || ve_at (a->l)->n) { a->l = s; a->c = 0; return 1; }
            while (s > 1 && !ve_at (s)->n) s--;
            if (!ve_at (s)->n) { a->l = 1; a->c = 0; return 1; }
        }
    }
    while (s > 1 && !vn_void (s - 1)) s--;
    ve_pos x = { s, ve_first_nonblank (s) }, best = x;
    while (vn_sentence_next (&x) && (x.l < a->l || (x.l == a->l && x.c < a->c))
           && !vn_void (x.l)) best = x;
    *a = best;
    return 1;
}

/* Does a section begin in line L: a brace, a form feed or an nroff macro? */
static int
vn_section (size_t l, int brace)
{
    ve_line *p = ve_at (l);
    if (!p->n) return 0;
    if (p->s[0] == brace || p->s[0] == '\f') return 1;
    if (p->s[0] != '.' || brace == '}') return 0;
    char x = p->n > 1 ? p->s[1] : ' ', y = p->n > 2 ? p->s[2] : ' ';
    for (const char *m = ve_opt ("sections"); m[0] && m[1]; m += 2)
        if (m[0] == x && (m[1] == y || (m[1] == ' ' && y == ' '))) return 1;
    return 0;
}

/* ---- the lines that a window of 23 would show --------------------- */

static void
vn_view (void)
{
    if (ve->screen) { vs_fit (); return; }
    if (ve->bot_ok) return;
    ve->bot = ve->top + 23 < ve->n + 1 ? ve->top + 23 : ve->n + 1;
    ve->bot_ok = 1;
}

/* Keep L inside the view. */
static size_t
vn_inside (size_t l)
{
    size_t so = (size_t) ve_num ("scrolloff"), a = ve->top, b = ve->bot > 1 ? ve->bot - 1 : 1;
    if (a > 1) a += so;
    if (ve->bot <= ve->n) b = b > so ? b - so : 1;
    if (so && a > b) a = b = (ve->top + ve->bot) / 2;
    if (l < a) l = a;
    if (l > b) l = b;
    return l;
}

/* CTRL-E CTRL-F CTRL-B and the ones that begin with z. */
static int
vn_scroll (vn_keys *k, int key)
{
    size_t n = k->count ? (size_t) k->count : 1, end = ve->n;
    size_t window = (size_t) ve_num ("window"), page;
    if (ve->screen) return vs_scroll (k, key);
    switch (key) {
    case 0x05:
        ve->l = ve->l + n > end ? end : ve->l + n;
        ve->bot_ok = 0;
        break;
    case 0x19: ve->bot_ok = 0; return 0;
    case 0x06:
        if (ve->l == end) return -1;
        while (n-- > 0 && ve->l < end) {
            page = window != 23 && window > 2 ? window - 2 : 23 - (end - ve->l < 2 ? end - ve->l : 2);
            ve->l = ve->l + page > end ? end : ve->l + page;
        }
        ve->bot_ok = 1;
        ve->c = ve_first_nonblank (ve->l);
        break;
    case 0x02:
        if (ve->l == 1) return -1;
        page = window != 23 && window > 2 ? window - 2 : 23 - (end - ve->l < 2 ? end - ve->l : 2);
        if (n > end) n = end;
        ve->l = (ve->l > page * n ? ve->l - page * n : 1) + 22;
        if (ve->l > end) ve->l = end;
        ve->bot_ok = 1;
        ve->c = ve_first_nonblank (ve->l);
        break;
    }
    ve_check_cursor ();
    ve->seen = ve->l;
    return 0;
}

/* A line that a window shows in one row. */
static int
vn_one_row (vn_keys *k, size_t l, const char *what)
{
    if (vn_vcol (l, ve_at (l)->n) <= 80) return 1;
    vn_unsupported (k, what);
    return 0;
}

/* Up and down keep the column, also over shorter lines. */
static size_t vn_want;

/* The byte in line L for that column. */
static size_t
vn_wanted (size_t l)
{
    if (!vn_want_set) {
        vn_want = vn_vcol (ve->l, ve->c);
        vn_want_set = 1;
        /* On a tab the cursor stands at its end, but not while typing or at
           the start of a selection. */
        ve_line *p = ve_at (ve->l);
        if (ve->c < p->n && p->s[ve->c] == '\t' && !vs_typing_now () && !ve_on ("list")
            && !(ve->visual && (ve->l < ve->vis.l || (ve->l == ve->vis.l && ve->c < ve->vis.c))))
            vn_want = vn_vcol (ve->l, ve->c + 1) - 1;
    }
    return vn_want_end ? ve_at (l)->n : vn_column (l, vn_want);
}

static void
vn_to_line (size_t l)
{
    size_t c = vn_wanted (l), n = ve_at (l)->n;
    ve->l = l;
    ve->c = c < n ? c : n ? vn_prev (l, n) : 0;
}

/* The line in the middle of the view. */
static size_t vs_centre (void);

/* ---- U ------------------------------------------------------------- */

/* The line that U gives back: its text before the commands that changed only
   it, one after the other. */
static struct {
    size_t file, l, c;          /* L is 0 when there is none */
    char *s;
    size_t n;
} vn_u_line;

/* The line in use before a command. */
typedef struct { size_t file, l, c, lines, tick, n; char *s; } vn_before;

static void
vn_line_before (vn_before *b)
{
    ve_line *p = ve_at (ve->l);
    b->file = ve->cur;
    b->l = ve->l;
    b->c = ve->c;
    b->lines = ve->n;
    b->tick = ve->state;
    b->n = p->n;
    b->s = NULL;
    if (vn_u_line.l == b->l && vn_u_line.file == b->file) return;   /* it is there */
    b->s = xmalloc (p->n + 1);
    memcpy (b->s, p->s, p->n);
}

/* KEY has been run. */
static void
vn_line_after (vn_before *b, int key)
{
    int same = b->file == ve->cur && b->lines == ve->n;
    if (vn_u_line.l && (vn_u_line.file != ve->cur || vn_u_line.l > ve->n
                      || (b->file == ve->cur && !same && (key > 255 || !strchr ("Jpu\022", key))))) vn_u_line.l = 0;
    if (!same && (key == 'o' || key == 'O') && b->file == ve->cur && ve->n == b->lines + 1) {
        /* What was typed there goes. */
        free (vn_u_line.s);
        vn_u_line.file = ve->cur;
        vn_u_line.l = ve->l;
        vn_u_line.c = vn_u_line.n = 0;
        vn_u_line.s = xmalloc (1);
    }
    if (b->s && same && b->tick != ve->state && key < 256 && !strchr ("Uu\022:&", key) && !ve->visual
        && ve->mark['['].l == b->l && ve->mark[']'].l == b->l
        && (ve_at (b->l)->n != b->n || memcmp (ve_at (b->l)->s, b->s, b->n))) {
        free (vn_u_line.s);
        vn_u_line.file = b->file;
        vn_u_line.l = b->l;
        vn_u_line.c = b->c;
        vn_u_line.s = b->s;
        vn_u_line.n = b->n;
        return;
    }
    free (b->s);
}

static void vn_command (vn_keys *k, int depth);

/* One command as it is typed. */
static void
vn_one (vn_keys *k)
{
    vn_before line;
    vn_line_before (&line);
    k->last = 0;
    vn_command (k, 0);
    vn_line_after (&line, k->last);
}

static void
vn_undo_line (vn_keys *k)
{
    if (!vn_u_line.l || vn_u_line.file != ve->cur || vn_u_line.l > ve->n) { k->fail = 1; return; }
    if (!ve_can_change ()) { k->fail = 2; return; }
    ve_line *p = ve_at (vn_u_line.l);
    size_t n = p->n, c = ve->c;
    char *now = xmalloc (n + 1);
    memcpy (now, p->s, n);
    ve_open_step ();
    ve_set_line (vn_u_line.l, vn_u_line.s, vn_u_line.n);
    ve_changed_range (vn_u_line.l, vn_u_line.l);
    free (vn_u_line.s);
    vn_u_line.s = now;
    vn_u_line.n = n;
    if (ve->l == vn_u_line.l) { ve->c = vn_u_line.c; vn_u_line.c = c; }
    ve->l = vn_u_line.l;
    vn_want_set = vn_want_end = 0;
    ve_check_cursor ();
}

/* Is the byte C of the line between double quotes? */
static int
vn_quoted (ve_line *p, size_t c)
{
    size_t all = 0, before = 0;
    for (size_t i = 0; i < p->n; i++) {
        if (p->s[i] == '\\') { i++; continue; }
        if (p->s[i] == '"') { all++; before += i < c; }
    }
    return !(all & 1) && (before & 1);
}

/* The Nth bracket WHAT around L, C: ( and { before it, ) and } behind it,
   without those that belong together. */
static int
vn_unclosed (size_t *l, size_t *c, int what, long n)
{
    int back = what == '(' || what == '{', other = what == '(' ? ')' : what == '{' ? '}' : what == ')' ? '(' : '{';
    size_t line = *l, at = *c;
    int quoted = vn_quoted (ve_at (line), at), got = 0;
    long depth = 0;
    for (;;) {
        ve_line *p = ve_at (line);
        if (back ? at == 0 : at + 1 >= p->n) {
            if (back ? line == 1 : line == ve->n) return got ? 0 : -1;
            line = back ? line - 1 : line + 1;
            p = ve_at (line);
            if (!p->n) { at = 0; continue; }
            at = back ? p->n : (size_t) -1;
        }
        at = back ? at - 1 : at + 1;
        int ch = (unsigned char) p->s[at];
        if ((ch != what && ch != other) || (!quoted && vn_quoted (p, at))) continue;
        if (ch == other) { depth++; continue; }
        if (depth) { depth--; continue; }
        *l = line;
        *c = at;
        got = 1;
        if (--n <= 0) return 0;
    }
}

/* gn and gN: the match at the cursor, or the next one in the direction DIR.
   A is its start, B its last character. */
static int
vn_match_here (int dir, ve_pos *a, ve_pos *b)
{
    vr_prog g;
    if (ve_compile (&g, "", '/', 0, -1, 0) < 0) return -1;
    size_t n = ve_at (ve->l)->n;
    ve_pos e;
    int rc = ve_search (&g, -1, ve->l, ve->c < n ? ve->c + 1 : n + 1, 0, &a->l, &a->c, &e.l, &e.c);
    int here = rc > 0 && (a->l < ve->l || (a->l == ve->l && a->c <= ve->c)) && (e.l > ve->l || (e.l == ve->l && e.c > ve->c));
    if (rc > 0 && !here && dir > 0) rc = ve_search (&g, 1, ve->l, ve->c, 0, &a->l, &a->c, &e.l, &e.c);
    vr_free (&g);
    if (rc == 0) return ve_error ("E486: Pattern not found: %s", ve->pat_search);
    if (rc < 0) return -1;
    b->l = e.l;
    b->c = e.c ? vn_prev (e.l, e.c) : 0;
    if (e.l == a->l && e.c == a->c) b->c = a->c;
    /* One that ends with a newline ends behind the last sign of that line, for
       there need not be another one. */
    else if (!e.c && e.l > a->l) { b->l = e.l - 1; b->c = ve_at (b->l)->n; }
    return 0;
}

/* K: the manual page (or what 'keywordprg' is) of the word at the cursor. */
static void
vn_manual (vn_keys *k)
{
    ve_line *p = ve_at (ve->l);
    size_t c = ve->c, e;
    while (c < p->n && vn_class (ve->l, c, 0) != 2) c = vn_next (ve->l, c);
    int big = c >= p->n;
    if (big) for (c = ve->c; c < p->n && vn_class (ve->l, c, 1) == 0; ) c = vn_next (ve->l, c);
    if (c >= p->n) { ve_error ("E349: No identifier under cursor"); k->fail = 2; return; }
    int kind = big ? 1 : 2;
#define VN_IN(x) (big ? vn_class (ve->l, x, 1) != 0 : vn_class (ve->l, x, 0) == kind)
    while (c && VN_IN (vn_prev (ve->l, c))) c = vn_prev (ve->l, c);
    for (e = c; e < p->n && VN_IN (e); ) e = vn_next (ve->l, e);
#undef VN_IN
    ve_buf b = { NULL, 0, 0 };
    char t[32];
    const char *with = ve_opt ("keywordprg");
    ve_buf_add (&b, "!", 1);
    ve_buf_add (&b, with, strlen (with));
    if (k->count) ve_buf_add (&b, t, (size_t) snprintf (t, sizeof t, " %ld", k->count));
    ve_buf_add (&b, p->s[c] == '-' ? " -- '" : " '", p->s[c] == '-' ? 5 : 2);
    for (; c < e; c++) {
        if (p->s[c] == '\'') ve_buf_add (&b, "'\\'", 3);
        else if (strchr ("%#!", p->s[c])) ve_buf_add (&b, "\\", 1);
        ve_buf_add (&b, p->s + c, 1);
    }
    ve_buf_add (&b, "'", 1);
    if (vs_ex (b.s) < 0) k->fail = 2;
    free (b.s);
}

/* A motion that starts with KEY, from the cursor. OP: the operator it is for,
   or 0. Returns 0, 1 when KEY is no motion, or -1 when it fails. */
static int
vn_motion (vn_keys *k, int key, int op, vn_to *t)
{
    long n = k->count ? k->count : 1;
    memset (t, 0, sizeof *t);
    t->l = ve->l;
    t->c = ve->c;
    t->ok = 1;
    int keep_want = 0;
    ve_line *p = ve_at (t->l);
    switch (key) {
    case 'h': case 8: case 0x7f:
        if (t->c == 0 && !op) return -1;
        while (n-- > 0 && t->c) t->c = vn_prev (t->l, t->c);
        break;
    case 'l': case ' ': {
        /* An operator and Visual mode may reach behind the last character. */
        size_t start = t->c;
        while (n-- > 0) {
            size_t x = vn_next (t->l, t->c);
            if (x >= p->n && !op && !ve->visual) break;
            t->c = x;
            if (x >= p->n) break;
        }
        if (t->c == start && !op) return -1;
        break;
    }
    case 'j': case '\n': case 14: case 'k': case 16:
    case '+': case '\r': case '-': case '_': {
        int up = key == 'k' || key == 16 || key == '-';
        size_t d = (size_t) (key == '_' ? n - 1 : n);
        if (up ? t->l <= d : t->l + d > ve->n) {
            /* Past the end: an error for vi, the last line for vim. */
            if (ve_cpo ('-') || (up ? t->l == 1 : t->l == ve->n)) return -1;
            t->l = up ? 1 : ve->n;
        } else t->l = up ? t->l - d : t->l + d;
        t->linewise = 1;
        if (strchr ("+\r-_", key)) t->c = ve_first_nonblank (t->l);
        else {
            keep_want = 1;
            ve_line *q = ve_at (t->l);
            t->c = vn_wanted (t->l);
            if (t->c >= q->n) t->c = q->n ? vn_prev (t->l, q->n) : 0;
        }
        break;
    }
    case '0': case VN_HOME: t->c = 0; break;
    case '^': t->c = ve_first_nonblank (t->l); break;
    case '|': t->c = vn_column (t->l, (size_t) n - 1);
        if (t->c >= p->n) t->c = p->n ? vn_prev (t->l, p->n) : 0;
        break;
    case '$':
        if (t->l + (size_t) n - 1 > ve->n) {
            if (ve_cpo ('-') || t->l == ve->n) return -1;
            t->l = ve->n;
        } else t->l += (size_t) n - 1;
        p = ve_at (t->l);
        t->c = p->n ? vn_prev (t->l, p->n) : 0;
        t->inclusive = 1;
        vn_want_end = vn_want_set = keep_want = 1;
        break;
    case 'w': case 'W': {
        int big = key == 'W';
        if (op == 'c' && p->n && vn_class (t->l, t->c, big)) {
            /* cw changes to the end of the word. */
            if (vn_word_end (&t->l, &t->c, n, big, 1) < 0) t->c = vn_prev (t->l, ve_at (t->l)->n);
            t->inclusive = 1;
            break;
        }
        if (op == 'c' && n == 1 && p->n) {
            /* cw on a blank changes just that. */
            t->c = vn_next (t->l, t->c);
            break;
        }
        size_t l0 = t->l, c0 = t->c;
        vn_word (&t->l, &t->c, n, big, op != 0);
        /* An empty line is a word of its own. */
        if (op && t->l > l0 && (n > 1 || p->n)) {
            /* The last word of a line does not take the line end along. */
            size_t q = 0;
            ve_line *e = ve_at (t->l);
            while (q < t->c && q < e->n && (e->s[q] == ' ' || e->s[q] == '\t')) q++;
            if (q >= t->c) { t->l--; t->c = ve_at (t->l)->n; t->ok = 2; }
        }
        if (!op && t->c >= ve_at (t->l)->n) {
            t->c = ve_at (t->l)->n ? vn_prev (t->l, ve_at (t->l)->n) : 0;
            if (t->l == l0 && t->c == c0) return -1;
        }
        break;
    }
    case 'b': case 'B':
        /* A count that is too large goes to the start. */
        if (vn_word_back (&t->l, &t->c, n, key == 'B') < 0) {
            if (ve->l == 1 && !ve->c) return -1;
            t->l = 1;
            t->c = 0;
        }
        break;
    case 'e': case 'E':
        if (vn_word_end (&t->l, &t->c, n, key == 'E', 0) < 0 && !op) {
            /* The cursor goes to the end all the same. */
            ve->l = ve->n;
            ve->c = ve_at (ve->n)->n;
            ve_check_cursor ();
            return -1;
        }
        t->inclusive = 1;
        break;
    case 'G':
        t->l = k->count && (size_t) n < ve->n ? (size_t) n : ve->n;
        t->c = ve_first_nonblank (t->l);
        t->linewise = 1;
        ve_jump ();
        break;
    case 'f': case 't': case 'F': case 'T': {
        const char *s;
        size_t len = vn_char (k, &s);
        if (!len) return -1;
        if (len > 1) return vn_unsupported (k, "f and t with a character above ASCII");
        ve->find_ch = (unsigned char) *s;
        ve->find_kind = key;
        if (vn_find (t, key, ve->find_ch, n, 0) < 0) return -1;
        break;
    }
    case ';': case ',': {
        int kind = ve->find_kind;
        if (!kind) return -1;
        if (key == ',') kind = kind == 'f' ? 'F' : kind == 'F' ? 'f' : kind == 't' ? 'T' : 't';
        if (vn_find (t, kind, ve->find_ch, n, 1) < 0) return -1;
        break;
    }
    case '%':
        if (k->count) {
            if (n > 100) return -1;
            t->l = ((size_t) n * ve->n + 99) / 100;
            t->c = ve_first_nonblank (t->l);
            t->linewise = 1;
            ve_jump ();
            break;
        }
        if (vn_match (&t->l, &t->c) < 0) return -1;
        ve_jump ();
        t->inclusive = 1;
        break;
    case '}': case '{':
        while (n-- > 0) {
            size_t l = t->l, end = key == '}' ? ve->n : 1;
            int step = key == '}' ? 1 : -1, text = 0;
            for (size_t i = l;; i = step > 0 ? i + 1 : i - 1) {
                if (ve_at (i)->n) text = 1;
                if (text && i != l && vn_void (i)) { l = i; break; }
                if (i == end) { if (n > 0) return -1; l = i; break; }
            }
            t->l = l;
            t->c = 0;
            if (key == '}' && l == ve->n && ve_at (l)->n) {
                t->c = vn_prev (l, ve_at (l)->n);
                t->inclusive = 1;
            }
        }
        ve_jump ();
        break;
    case '/': case '?':
        if (vn_search_keys (k, t, key == '/' ? 1 : -1) < 0) { if (!k->fail) k->fail = 2; return -1; }
        break;
    case 'n': case 'N':
        if (vn_search_again (k, t, key == 'n') < 0) { k->fail = 2; return -1; }
        break;
    case '*': case '#': {
        size_t c = t->c, e;
        while (c < p->n && vn_class (t->l, c, 0) != 2) c = vn_next (t->l, c);
        int word = c < p->n;
        if (!word) {
            /* No word: what stands under the cursor, up to a blank. */
            c = t->c;
            while (c < p->n && vn_class (t->l, c, 1) == 0) c = vn_next (t->l, c);
            if (c >= p->n) { ve_error ("E348: No string under cursor"); k->fail = 2; return -1; }
            while (c && vn_class (t->l, vn_prev (t->l, c), 1)) c = vn_prev (t->l, c);
            ve_buf w = { NULL, 0, 0 };
            for (e = c; e < p->n && vn_class (t->l, e, 1); e++) {
                if (strchr ("\\/.*$^~[]?", p->s[e])) ve_buf_add (&w, "\\", 1);
                ve_buf_add (&w, p->s + e, 1);
            }
            free (ve->pat_search);
            ve->pat_search = w.s;
            ve->last_was_subst = 0;
            ve->back = key == '#';
            ve->off_kind = 0;
            t->c = c;
            if (vn_search_again (k, t, 1) < 0) { k->fail = 2; return -1; }
            break;
        }
        while (c && vn_class (t->l, vn_prev (t->l, c), 0) == 2) c = vn_prev (t->l, c);
        for (e = c; e < p->n && vn_class (t->l, e, 0) == 2; ) e = vn_next (t->l, e);
        char *w = xmalloc (e - c + 5);
        sprintf (w, "\\<%.*s\\>", (int) (e - c), p->s + c);
        free (ve->pat_search);
        ve->pat_search = w;
        ve->last_was_subst = 0;
        ve->back = key == '#';
            ve->off_kind = 0;
        t->c = c;
        if (vn_search_again (k, t, 1) < 0) { k->fail = 2; return -1; }
        break;
    }
    case '\'': case '`': {
        int m = vn_key (k);
        if (m < 0) return -1;
        if (m == '`') m = '\'';
        ve_pos to = ve->mark[m & 255];
        if (!to.l || to.l > ve->n) { ve_error ("E20: Mark not set"); k->fail = 2; return -1; }
        t->l = to.l;
        t->c = to.c;
        if (to.c >= ve_at (to.l)->n) t->c = ve_at (to.l)->n ? vn_prev (to.l, ve_at (to.l)->n) : 0;
        if (key == '\'') { t->linewise = 1; t->c = ve_first_nonblank (t->l); }
        ve_jump ();
        break;
    }
    case 'g': {
        size_t at = k->p;
        int g = vn_key (k);
        if (g == 'g') {
            t->l = k->count && (size_t) n < ve->n ? (size_t) n : k->count ? ve->n : 1;
            t->c = ve_first_nonblank (t->l);
            t->linewise = 1;
            ve_jump ();
            break;
        }
        if (g == '_') {
            if (t->l + (size_t) n - 1 > ve->n) return -1;
            t->l += (size_t) n - 1;
            p = ve_at (t->l);
            t->c = p->n;
            while (t->c && vn_class (t->l, vn_prev (t->l, t->c), 1) == 0) t->c = vn_prev (t->l, t->c);
            if (t->c) t->c = vn_prev (t->l, t->c);
            t->inclusive = 1;
            break;
        }
        if (g == 'e' || g == 'E') {
            int big = g == 'E';
            while (n-- > 0) {
                int cls = vn_class (t->l, t->c, big), r = vn_step_back (&t->l, &t->c);
                if (!r) return -1;
                while (r == 1 && cls && vn_class (t->l, t->c, big) == cls)
                    if (!(r = vn_step_back (&t->l, &t->c))) goto start;
                while (vn_class (t->l, t->c, big) == 0) {
                    if (ve_at (t->l)->n == 0 && t->c == 0) break;
                    if (!vn_step_back (&t->l, &t->c)) goto start;
                }
                continue;
            start:
                t->l = 1; t->c = 0;
                break;
            }
            t->inclusive = 1;
            break;
        }
        if (g == '\'' || g == '`') {
            /* As without the g, but no jump. */
            size_t nj = ve->njump, aj = ve->atjump;
            ve_pos old = ve->mark['\''];
            int rc = vn_motion (k, g, op, t);
            ve->njump = nj; ve->atjump = aj;
            ve->mark['\''] = old;
            return rc;
        }
        if (g == 'j' || g == 'k') {
            int rc = vn_motion (k, g, op, t);
            size_t x = ve->l < t->l ? ve->l : t->l, y = ve->l < t->l ? t->l : ve->l;
            if (y - x < 10000) for (size_t l = x; l <= y; l++) if (!vn_one_row (k, l, "gj and gk over a long line")) return -1;
            t->linewise = 0;
            return rc;
        }
        if (g == '0' || g == '^' || g == '$' || g == 'm') {
            if (!vn_one_row (k, t->l, "g0 and the like in a long line")) return -1;
            if (g == 'm') {
                t->c = vn_column (t->l, 40);
                if (t->c >= p->n) t->c = p->n ? vn_prev (t->l, p->n) : 0;
                break;
            }
            return vn_motion (k, g, op, t);
        }
        k->p = at;
        return 1;
    }
    case 'H': case 'L': case 'M': {
        size_t c = (size_t) n - 1;
        vn_view ();
        if (key == 'H') t->l = ve->top + c;
        else if (key == 'L') t->l = c + 1 >= ve->bot ? 1 : ve->bot - 1 - c;
        else if (ve->screen) t->l = vs_centre ();
        else t->l = ve->top + (23 - (23 - (ve->bot - ve->top)) + 1) / 2 - 1;
        if (key == 'M' && t->l < ve->top) t->l = ve->top;
        if (t->l > ve->n) t->l = ve->n;
        if (t->l < 1) t->l = 1;
        if (!op) t->l = vn_inside (t->l);
        t->c = ve_first_nonblank (t->l);
        t->linewise = 1;
        if (!op && t->l != ve->l) ve->bot_ok = 0;
        ve_jump ();
        break;
    }
    case ')': case '(': {
        ve_pos a = { t->l, t->c };
        while (n-- > 0)
            if (!(key == ')' ? vn_sentence_next (&a) : vn_sentence_back (&a))) {
                if (n > 0)
                    return -1;
                if (key == '(') break;
                a.l = ve->n;
                p = ve_at (a.l);
                a.c = p->n;
                if (!op && p->n) a.c = vn_prev (a.l, p->n);
            }
        t->l = a.l;
        t->c = a.c;
        ve_jump ();
        break;
    }
    case '[': case ']': {
        int c = vn_key (k), brace = c == key ? '{' : '}';
        if (c < 0) return -1;
        if (c < 256 && c && strchr (key == '[' ? "({" : ")}", c)) {
            if (vn_unclosed (&t->l, &t->c, c, n) < 0) return -1;
            ve_jump ();
            t->inclusive = op == 0 && ve->visual;
            break;
        }
        if (c != '[' && c != ']') {
            char w[3] = { (char) key, (char) c, 0 };
            return vn_unsupported (k, w);
        }
        size_t l = t->l;
        int both = op && key == ']' && brace == '{';
        while (n-- > 0) {
            if (key == ']' ? l >= ve->n : l <= 1) { if (n > 0) return -1; break; }
            do l = key == ']' ? l + 1 : l - 1;
            while (l > 1 && l < ve->n && !vn_section (l, brace) && !(both && ve_at (l)->s[0] == '}' && ve_at (l)->n));
            /* An operator also stops below the end of a function. */
            if (both && l < ve->n && !vn_section (l, brace)) l++;
            if (n > 0 && !vn_section (l, brace)) return -1;
        }
        t->l = l;
        t->c = 0;
        if (op && key == ']' && l == ve->n && !vn_section (l, brace)) { t->c = ve_at (l)->n; t->ok = 2; }
        else if (!op) t->c = ve_first_nonblank (l);
        ve_jump ();
        break;
    }
    default: return 1;
    }
    if (!keep_want) vn_want_set = vn_want_end = 0;
    return 0;
}

static int
vn_blank (size_t l)
{
    ve_line *p = ve_at (l);
    for (size_t i = 0; i < p->n; i++) if (p->s[i] != ' ' && p->s[i] != '\t') return 0;
    return 1;
}

#include "vi/vi-objects.h"

/* A text object: the range it stands for, both ends included. EMPTY: there is
   nothing between the brackets. */
static int
vn_object (vn_keys *k, int around, ve_pos *a, ve_pos *b, int *linewise, int *empty)
{
    int o = vn_key (k);
    if (o < 0) return -1;
    long n = k->count ? k->count : 1;
    if (n > (long) ve->n + 100000) n = (long) ve->n + 100000;
    size_t l = ve->l, c = ve->c;
    ve_line *p = ve_at (l);
    *linewise = *empty = vo_at_end = 0;
    a->l = b->l = l;
    /* A selection of more than one place goes on from its end. */
    int on = !ve->visual || (ve->vis.l == l && ve->vis.c == c) ? 0
           : ve->vis.l < l || (ve->vis.l == l && ve->vis.c < c) ? 1 : -1;
    vo_sentence_was = o == 's';
    vo_words_were = o == 'w' || o == 'W';
    if (o == 'w' || o == 'W') return vo_words (o == 'W', around, n, on, a, b, empty);
    if (o == 'p') return vo_paragraphs (around, n, on, a, b, linewise);
    if (o == 's') return vo_sentences (around, n, on, a, b);
    if (o == '"' || o == '\'' || o == '`') {
        /* Quotes pair up from the start of the line. */
        size_t s = (size_t) -1, e = 0;
        int in = 0, found = 0;
        for (size_t i = 0; i < p->n; i++) {
            if (p->s[i] == '\\') { i++; continue; }
            if (p->s[i] != o) continue;
            if (!in) { s = i; in = 1; }
            else { e = i; in = 0; if (e >= c) { found = 1; break; } }
        }
        if (!found) return -1;
        if (!around) {
            if (e == s + 1) { *empty = 1; a->c = b->c = e; return 0; }
            a->c = s + 1; b->c = vn_prev (l, e);
            return 0;
        }
        size_t x = e + 1;
        while (x < p->n && (p->s[x] == ' ' || p->s[x] == '\t')) x++;
        if (x > e + 1) e = x - 1;
        else while (s && (p->s[s - 1] == ' ' || p->s[s - 1] == '\t')) s--;
        a->c = s; b->c = e;
        return 0;
    }
    const char *pair = strchr ("()b[]{}B<>", o);
    if (pair) {
        int left = o == 'b' || o == ')' ? '(' : o == 'B' || o == '}' ? '{' : o == ']' ? '['
                 : o == '>' ? '<' : o;
        int right = left == '(' ? ')' : left == '{' ? '}' : left == '[' ? ']' : '>';
        /* Back to the bracket that is open here. */
        long depth = 0;
        size_t sl = l, sc = c;
        int found = 0;
        if (c < p->n && p->s[c] == left && --n == 0) found = 1;
        else {
            size_t i = c;
            size_t line = l;
            for (;;) {
                ve_line *q = ve_at (line);
                if (i == 0) {
                    if (line == 1) break;
                    line--;
                    i = ve_at (line)->n;
                    continue;
                }
                i--;
                q = ve_at (line);
                if (q->s[i] == right) depth++;
                else if (q->s[i] == left) {
                    if (depth) depth--;
                    else if (--n == 0) { found = 1; sl = line; sc = i; break; }
                }
            }
        }
        if (!found && !(c < p->n && p->s[c] == left)) {
            /* Not inside one: the next one, N deep. */
            n = k->count ? k->count : 1;
            depth = 0;
            for (sl = l, sc = c; sl <= ve->n && !found; ) {
                ve_line *q = ve_at (sl);
                if (sc >= q->n) { sl++; sc = 0; continue; }
                if (q->s[sc] == left) { if (++depth == n) { found = 1; break; } }
                else if (q->s[sc] == right && depth-- == 0) break;
                sc++;
            }
        }
        if (!found) return -1;
        size_t el = sl, ec = sc;
        depth = 0;
        for (;;) {
            ve_line *q = ve_at (el);
            if (ec >= q->n) { if (el >= ve->n) return -1; el++; ec = 0; continue; }
            if (q->s[ec] == left) depth++;
            else if (q->s[ec] == right && --depth == 0) break;
            ec++;
        }
        if (around) { a->l = sl; a->c = sc; b->l = el; b->c = ec; return 0; }
        /* Inside: whole lines when the brackets end and start their lines. */
        a->l = sl; a->c = sc + 1;
        if (a->c >= ve_at (sl)->n && sl < el) { a->l++; a->c = 0; }
        size_t q = 0;
        while (q < ec && (ve_at (el)->s[q] == ' ' || ve_at (el)->s[q] == '\t')) q++;
        if (el > sl && q == ec) {
            if (a->l > el - 1) { *empty = 1; b->l = a->l; b->c = 0; return 0; }
            b->l = el - 1;
            b->c = ve_at (el - 1)->n;
            *linewise = a->c == 0;
            if (!*linewise && b->c) b->c = vn_prev (b->l, b->c);
            return 0;
        }
        if (a->l == el && a->c == ec) { *empty = 1; b->l = el; b->c = ec; return 0; }
        b->l = el;
        b->c = ec ? vn_prev (el, ec) : 0;
        return 0;
    }
    char w[3] = { around ? 'a' : 'i', (char) o, 0 };
    return vn_unsupported (k, w);
}

/* The text from A up to but not including B. */
static char *
vn_span (ve_pos a, ve_pos b, size_t *out)
{
    ve_buf o = { NULL, 0, 0 };
    ve_buf_add (&o, "", 0);
    for (size_t l = a.l; l <= b.l; l++) {
        ve_line *p = ve_at (l);
        size_t s = l == a.l ? a.c : 0, e = l == b.l ? b.c : p->n;
        if (e > p->n) e = p->n;
        if (s < e) ve_buf_add (&o, p->s + s, e - s);
        if (l < b.l) ve_buf_add (&o, "\n", 1);
    }
    *out = o.n;
    return o.s;
}

static void
vn_cut (ve_pos a, ve_pos b)
{
    ve_line *p = ve_at (a.l), *q = ve_at (b.l);
    size_t bc = b.c > q->n ? q->n : b.c;
    size_t n = a.c + q->n - bc;
    char *s = xmalloc (n + 1);
    memcpy (s, p->s, a.c);
    memcpy (s + a.c, q->s + bc, q->n - bc);
    if (a.l == b.l) ve_set_line (a.l, s, n);
    else {
        ve_lines new = { NULL, 0, 0 };
        ve_lines_addstr (&new, s, n);
        ve_replace (a.l, b.l - a.l + 1, &new);
        ve_marks_deleted (a.l + 1, b.l);
    }
    free (s);
    ve_changed_range (a.l, a.l);
}

/* Insert text that may hold newlines at AT; the cursor position behind it. */
static ve_pos
vn_insert_text (ve_pos at, const char *s, size_t n)
{
    ve_line *p = ve_at (at.l);
    ve_buf o = { NULL, 0, 0 };
    ve_buf_add (&o, p->s, at.c);
    ve_buf_add (&o, s, n);
    ve_pos end = at;
    const char *nl = memrchr (s, '\n', n);
    size_t extra = 0;
    for (size_t i = 0; i < n; i++) extra += s[i] == '\n';
    end.l += extra;
    end.c = nl ? (size_t) (s + n - nl - 1) : at.c + n;
    ve_buf_add (&o, p->s + at.c, p->n - at.c);
    if (!extra) ve_set_line (at.l, o.s, o.n);
    else {
        ve_lines new = { NULL, 0, 0 };
        char *q = o.s, *e = o.s + o.n;
        for (;;) {
            char *m = memchr (q, '\n', (size_t) (e - q));
            ve_lines_addstr (&new, q, (size_t) ((m ? m : e) - q));
            if (!m) break;
            q = m + 1;
        }
        ve_replace (at.l, 1, &new);
        ve_marks_shift (at.l, (long) extra);
        ve->empty = 0;
    }
    free (o.s);
    ve_changed_range (at.l, end.l);
    return end;
}

/* The characters between the columns A and B of line L. */
static size_t
vn_count (size_t l, size_t a, size_t b)
{
    size_t n = 0;
    for (; a < b && a < ve_at (l)->n; n++) a = vn_next (l, a);
    return n;
}

#include "vi/vi-insert.h"

static void
vn_case_range (ve_pos a, ve_pos b, int how)
{
    for (size_t l = a.l; l <= b.l; l++) {
        ve_line *p = ve_at (l);
        size_t s = l == a.l ? a.c : 0, e = l == b.l ? b.c : p->n;
        if (e > p->n) e = p->n;
        ve_buf o = { NULL, 0, 0 };
        ve_buf_add (&o, p->s, s);
        for (size_t i = s; i < e; ) {
            uint32_t ch, r;
            char tmp[4];
            i += (size_t) vr_decode (ve->utf8, p->s + i, p->n - i, &ch);
            r = how == 'u' ? vr_lower (ve->utf8, ch) : how == 'U' ? vr_upper (ve->utf8, ch)
              : how == '?' ? (ch < 128 && isalpha ((int) ch) ? (ch & 96) + (ch - (ch & 96) + 12) % 26 + 1 : ch)
              : vr_lower (ve->utf8, ch) != ch ? vr_lower (ve->utf8, ch) : vr_upper (ve->utf8, ch);
            ve_buf_add (&o, tmp, (size_t) vr_encode (ve->utf8, r, tmp));
        }
        ve_buf_add (&o, p->s + e, p->n - e);
        if (o.n != p->n || memcmp (o.s, p->s, o.n)) ve_set_line (l, o.s, o.n);
        free (o.s);
    }
    ve_changed_range (a.l, b.l);
}

static void
vn_yanked (vn_keys *k, size_t n)
{
    char into[24] = "";
    if (k->reg && k->reg != '"') snprintf (into, sizeof into, " into \"%c", k->reg);
    if (n > 2) ve_note ("%zu lines yanked%s", n, into);
}

/* Is nothing but blanks left of the lines A to B without what is between? */
static int
vn_nothing_else (ve_pos a, ve_pos b)
{
    ve_line *f = ve_at (a.l), *z = ve_at (b.l);
    return b.l > a.l && a.c <= vn_blanks (f->s, f->n) && (b.c >= z->n || b.c + vn_blanks (z->s + b.c, z->n - b.c) >= z->n);
}

/* Do operator OP on A to B: whole lines, or up to but not including B. */
static void
vn_operate (vn_keys *k, int op, ve_pos a, ve_pos b, int linewise, long count)
{
    size_t n, col = a.c;
    ve->l = a.l;
    ve->c = a.c;
    switch (op) {
    case 'd': case 'y': case 'c':
        if (linewise) {
            if (op == 'y') {
                ve_yank (a.l, b.l, k->reg, 0);
                ve->mark['['].l = a.l; ve->mark[']'].l = b.l;
                ve->l = a.l;
                ve_check_cursor ();
                vn_yanked (k, b.l - a.l + 1);
                return;
            }
            if (op == 'd' && ve->empty) return;
            ve_yank (a.l, b.l, k->reg, 1);
            if (op == 'c') {
                size_t end = 0;
                if (ve_on ("autoindent")) ve_indent (a.l, &end);
                char *in = xmalloc (end + 1);
                memcpy (in, ve_at (a.l)->s, end);
                if (b.l > a.l) ve_delete_lines (a.l + 1, b.l);
                if (!ve->empty) ve_set_line (a.l, in, end);
                free (in);
                ve_pos at = { a.l, end };
                vn_insert (k, at, 1);
                return;
            }
            ve_delete_lines (a.l, b.l);
            ve_note_lines ((long) a.l - (long) b.l - 1);
            ve_goto (a.l > ve->n ? ve->n : a.l);
            ve_changed_range (a.l, a.l);
            return;
        }
        {
            char *s = vn_span (a, b, &n);
            if (op == 'y' || n) ve_reg_store (k->reg, s, n, 0, op != 'y');
            free (s);
        }
        if (op != 'y' && n) vn_cut (a, b);
        ve->l = a.l;
        ve->c = a.c;
        if (op == 'c') { vn_insert (k, a, 1); return; }
        if (op == 'y') { ve->mark['['] = a; ve->mark[']'] = b; vn_yanked (k, b.l - a.l + 1); }
        else ve_note_lines ((long) a.l - (long) b.l);
        ve_check_cursor ();
        return;
    case '<': case '>':
        ve_shift (a.l, b.l, op == '<', (int) count);
        if (b.l - a.l >= 2) ve_note ("%zu lines %ced %ld time%s", b.l - a.l + 1, op, count, count == 1 ? "" : "s");
        ve_goto (a.l);
        ve->c = ve_first_nonblank (a.l);
        return;
    case 'q': case 'w': {
        /* w: the cursor stays where it was. */
        ve_pos was = ve->vis;
        ve->mark[1] = was;
        size_t last = vn_format (k, a.l, b.l);
        if (!last) return;
        ve_goto (last);
        if (op == 'w') { ve->l = ve->mark[1].l; ve->c = ve->mark[1].c; }
        /* Behind it when the motion had ended there, so that . goes on. */
        else if (k->adjusted && last < ve->n) ve_goto (last + 1);
        if (op != 'w') ve->c = ve_first_nonblank (ve->l);
        ve_check_cursor ();
        return;
    }
    case 'u': case 'U': case '~': case '?':
        if (linewise) { a.c = 0; b.c = ve_at (b.l)->n; }
        /* At the start of a line an empty piece still is one character. */
        else if (a.l == b.l && !a.c && !b.c && ve_at (a.l)->n) b.c = vn_next (a.l, 0);
        ve_open_step ();        /* something to undo, whatever changes */
        vn_case_range (a, b, op);
        if (b.l - a.l >= 2) ve_note ("%zu lines changed", b.l - a.l + 1);
        ve->l = a.l;
        ve->c = col;
        ve_check_cursor ();
        return;
    case 'J': case 'j': {
        size_t last = b.l > a.l ? b.l : a.l + 1;
        if (last > ve->n) { k->fail = 1; return; }
        ve_join (a.l, last, op == 'J');
        ve_check_cursor ();
        return;
    }
    }
}

static void vk_put (const char *s, size_t n, size_t wide, long count, size_t l, size_t col);

static int
vn_put (vn_keys *k, int before, int behind)
{
    size_t n;
    int lines;
    const char *s = ve_reg_get (k->reg, &n, &lines);
    long count = k->count ? k->count : 1;
    if (!s) ve_put_nothing ();
    if (!s) { ve_error ("E353: Nothing in register %c", k->reg ? k->reg : '"'); k->fail = 2; return -1; }
    if (count > 100000 || n * (size_t) count > (size_t) 1 << 30) { k->fail = 1; return -1; }
    size_t had = ve->n;
    if (VE_IS_BLOCK (lines)) {
        size_t l = ve->l, c = ve->c, col, wide = VE_WIDTH (lines), rows = 1;
        if (!before && ve_at (l)->n) c = vn_next (l, c);
        col = vn_vcol (l, c);
        for (size_t i = 0; i < n; i++) rows += s[i] == '\n';
        char *copy = xmalloc (n + 1);
        memcpy (copy, s, n);
        vk_put (copy, n, wide, count, l, col);
        free (copy);
        ve->c = vn_column (l, col);
        if (behind) { ve->l = l + rows - 1; ve->c = vn_column (ve->l, col + wide * (size_t) count); }
        ve_check_cursor ();
        ve_note_lines ((long) (ve->n - had));
        return 0;
    }
    ve_buf o = { NULL, 0, 0 };
    ve_buf_add (&o, "", 0);
    for (long i = 0; i < count; i++) ve_buf_add (&o, s, n);
    if (lines) {
        ve_lines new = { NULL, 0, 0 };
        ve_split_text (o.s, o.n, &new);
        size_t at = before ? ve->l - 1 : ve->l, m = new.n;
        ve_insert_lines (at, &new);
        ve_changed_range (at + 1, at + m);
        ve->l = at + 1;
        ve->c = ve_first_nonblank (ve->l);
        if (behind) { ve->l = at + m < ve->n ? at + m + 1 : ve->n; ve->c = 0; }
    } else if (o.n) {
        ve_pos at = { ve->l, ve->c };
        if (!before && ve_at (at.l)->n) at.c = vn_next (at.l, at.c);
        ve_pos end = vn_insert_text (at, o.s, o.n);
        if (behind) { ve->l = end.l; ve->c = end.c; }
        else if (end.l > at.l) { ve->l = at.l; ve->c = at.c; }
        else { ve->l = end.l; ve->c = end.c ? vn_prev (end.l, end.c) : 0; }
    }
    free (o.s);
    ve_check_cursor ();
    ve_note_lines ((long) (ve->n - had));
    return 0;
}

/* ^A and ^X: add D to the number at or behind the cursor. */
static int
vn_add (long d)
{
    ve_line *p = ve_at (ve->l);
    const char *nf = ve_opt ("nrformats");
    size_t c = ve->c, s, e;
#define VN_D(i) ((i) < p->n && isdigit ((unsigned char) p->s[i]))
#define VN_X(i) ((i) < p->n && isxdigit ((unsigned char) p->s[i]))
    /* Inside 0x..., the whole number. */
    if (strstr (nf, "hex")) {
        size_t h = c;
        while (h && VN_X (h)) h--;
        if (h && (p->s[h] == 'x' || p->s[h] == 'X') && p->s[h - 1] == '0' && VN_X (h + 1)
            && !(h > 1 && VN_X (h - 2))) { c = h - 1; goto have; }
        if (VN_D (c) && p->s[c] == '0' && c + 1 < p->n && (p->s[c + 1] == 'x' || p->s[c + 1] == 'X')
            && VN_X (c + 2)) goto have;
    }
    while (c && VN_D (c) && VN_D (c - 1)) c--;
    if (!VN_D (c)) while (c < p->n && !VN_D (c)) c++;
have:
    if (c >= p->n) return -1;
    s = c;
    int hex = strstr (nf, "hex") && p->s[s] == '0' && s + 1 < p->n
           && (p->s[s + 1] == 'x' || p->s[s + 1] == 'X') && VN_X (s + 2);
    if (strstr (nf, "bin") && p->s[s] == '0' && s + 1 < p->n && (p->s[s + 1] == 'b' || p->s[s + 1] == 'B')
        && s + 2 < p->n && (p->s[s + 2] == '0' || p->s[s + 2] == '1'))
        return -2;
    char out[80];
    if (hex) {
        for (e = s + 2; VN_X (e); e++) ;
        if (e - s > 18) return -2;
        unsigned long long v = strtoull (p->s + s, NULL, 16);
        int upper = 0;
        for (size_t i = e; i > s + 2; i--)
            if (isalpha ((unsigned char) p->s[i - 1])) { upper = isupper ((unsigned char) p->s[i - 1]) != 0; break; }
        v += (unsigned long long) d;
        snprintf (out, sizeof out, upper ? "0%c%0*llX" : "0%c%0*llx", p->s[s + 1], (int) (e - s - 2), v);
    } else {
        for (e = s; VN_D (e); e++) ;
        if (e - s > 18) return -2;
        int octal = strstr (nf, "octal") && p->s[s] == '0' && e - s > 1;
        for (size_t i = s; i < e && octal; i++) if (p->s[i] > '7') octal = 0;
        if (octal) {
            unsigned long long v = strtoull (p->s + s, NULL, 8) + (unsigned long long) d;
            snprintf (out, sizeof out, "0%0*llo", (int) (e - s - 1), v);
        } else {
            int neg = s > 0 && p->s[s - 1] == '-';
            if (neg) s--;
            long long v = strtoll (p->s + s, NULL, 10) + d;
            size_t width = e - s - (size_t) neg;
            int zeros = p->s[s + (size_t) neg] == '0' && width > 1;
            if (zeros) snprintf (out, sizeof out, "%s%0*lld", v < 0 ? "-" : "", (int) width, v < 0 ? -v : v);
            else snprintf (out, sizeof out, "%lld", v);
        }
    }
#undef VN_D
#undef VN_X
    ve_buf o = { NULL, 0, 0 };
    ve_buf_add (&o, p->s, s);
    ve_buf_add (&o, out, strlen (out));
    ve_buf_add (&o, p->s + e, p->n - e);
    ve_set_line (ve->l, o.s, o.n);
    free (o.s);
    ve->c = s + strlen (out) - 1;
    ve_changed_range (ve->l, ve->l);
    return 0;
}

static void vn_run (vn_keys *k, int depth);

static void
vn_run_text (vn_keys *k, const char *s, size_t n, int depth, int map)
{
    vn_keys m = { s, n, 0, 0, 0, 0, map, map, NULL, NULL, 0 };
    if (depth > 100) { k->fail = 1; return; }
    vn_run (&m, depth + 1);
    vn_done (&m);
    if (m.fail) k->fail = m.fail;
}

/* Keep the keys from START on for the "." command. VISUAL: they worked on
   the area A to B, whose column is a number of characters in one line. */
static void
vn_keep (vn_keys *k, size_t start, int visual, ve_pos a, ve_pos b)
{
    if (ve->replaying || k->kept) return;
    free (ve->dot);
    ve->dot_n = k->p - start;
    ve->dot = xmalloc (ve->dot_n + 1);
    memcpy (ve->dot, k->k + start, ve->dot_n);
    ve->dot_visual = visual;
    ve->dot_lines = b.l - a.l + 1;
    ve->dot_col = b.c;
}

#include "vi/vi-block.h"

/* One command. */
static void
vn_command (vn_keys *k, int depth)
{
    size_t start = k->p;
    k->reg = 0;
    k->count = 0;
    k->adjusted = 0;
    int key;
    long count1 = 0;
    size_t body = start;
    /* The view begins at the cursor; it is new when that was moved. */
    k->start = start;
    k->kept = 0;
    if (!ve->screen) {
        if (ve->l != ve->seen && !(ve->stepped && start)) ve->bot_ok = 0;
        ve->stepped = 0;
        ve->seen = ve->top = ve->l;
        ve->bot = ve->top;
    }
    for (;;) {
        if (!(k->count && vn_more (k) && k->k[k->p] == '0')) vn_map (k, ve->visual ? VM_X : VM_N);
        if (k->fail) return;
        key = vn_motion_key (k);
        if (key < 0 || vn_given_up (k, key)) return;
        if (key == '"') {
            int r = vn_key (k);
            if (r < 0) return;
            if (!ve_reg_valid (r, 0)) { k->fail = 1; return; }
            k->reg = r;
            continue;
        }
        if ((key >= '1' && key <= '9') || (key == '0' && k->count)) {
            k->count = k->count * 10 + (key - '0');
            if (k->count > 99999999) k->count = 99999999;
            continue;
        }
        break;
    }
    body = k->p - 1;
    k->last = key;
    count1 = k->count;
    long n = k->count ? k->count : 1;
    int change = 0, op = 0;
    ve_line *p = ve_at (ve->l);
    ve_pos at = { ve->l, ve->c };
    const char *alias = NULL;
    size_t tick = ve->tick;

    if (ve->visual) {
        ve_pos a = ve->vis, b = at;
        if (a.l > b.l || (a.l == b.l && a.c > b.c)) { ve_pos x = a; a = b; b = x; }
        int lines = ve->visual == 'V';
        ve->vis_swap = ve->vis.l > at.l || (ve->vis.l == at.l && ve->vis.c > at.c);
        ve_pos past = b;
        if (ve->visual == 0x16 && vk_command (k, key, start)) return;
        if (!lines) {
            past.c = ve_at (b.l)->n ? vn_next (b.l, b.c) : 0;
            /* Behind the last character stands the line end. */
            if (b.c >= ve_at (b.l)->n) {
                past.c = ve_at (b.l)->n;
                if (b.l < ve->n) { past.l = b.l + 1; past.c = 0; }
            }
        }
        switch (key) {
        case 27: ve->last_visual = ve->visual; ve->visual = 0; ve_check_cursor (); goto end_visual;
        case 0x11: key = 0x16;  /* FALLTHROUGH */
        case 'v': case 'V': case 0x16:
            if (ve->visual == key) { ve->last_visual = key; ve->visual = 0; goto end_visual; }
            ve->visual = key;
            return;
        case 'o': ve->l = ve->vis.l; ve->c = ve->vis.c; ve->vis = at; return;
        case 'd': case 'x': case 'y': case 'c': case 's': case 'X': case 'D': case 'Y':
        case 'C': case 'S': case 'R':
            if (key == 'X' || key == 'D' || key == 'Y' || key == 'C' || key == 'S' || key == 'R') lines = 1;
            op = strchr ("xXD", key) ? 'd' : strchr ("sCSR", key) ? 'c' : key == 'Y' ? 'y' : key;
            break;
        case '<': case '>': case '~': case 'J': op = key; break;
        case 'q':
            if (vs_recording ()) { vs_record (k, 0); return; }
            if (!vn_more (k)) k->fail = 2;
            else vn_unsupported (k, "v_q");
            return;
        case 0x05: case 0x19: case 0x06: case 0x02:
            if (vn_scroll (k, key) < 0) k->fail = 1;
            return;
        case 'u': case 'U': op = key; break;
        case 'r': {
            const char *s;
            size_t len = vn_char (k, &s);
            if (!len) return;
            if (ve->empty) { ve->visual = 0; goto end_visual; }
            if (lines) { a.c = 0; past.l = b.l; past.c = ve_at (b.l)->n; }
            size_t cols = a.l == b.l ? vn_count (a.l, a.c, b.c) : b.c;
            for (size_t l = a.l; l <= b.l; l++) {
                ve_line *q = ve_at (l);
                size_t from = l == a.l ? a.c : 0;
                size_t to = l == past.l ? past.c : q->n;
                ve_buf o = { NULL, 0, 0 };
                ve_buf_add (&o, q->s, from);
                for (size_t i = from; i < to && i < q->n; i = vn_next (l, i)) ve_buf_add (&o, s, len);
                if (to < q->n) ve_buf_add (&o, q->s + to, q->n - to);
                ve_set_line (l, o.s, o.n);
                free (o.s);
            }
            ve->visual = 0;
            ve->l = a.l; ve->c = a.c;
            ve_check_cursor ();
            b.c = cols;
            vn_keep (k, start, lines ? 'V' : 'v', a, b);
            goto end_visual;
        }
        case ':': {
            char *cmd = vn_line (k, ':', "'<,'>");
            ve->mark['<'] = a; ve->mark['>'] = b;
            if (!cmd) { if (!k->fail) ve->visual = 0; return; }
            ve->last_visual = ve->visual;
            ve->visual = 0;
            if (vs_ex (cmd) < 0) k->fail = 2;
            free (cmd);
            return;
        }
        case 'i': case 'a': {
            ve_pos x, y;
            int lw, empty;
            if (vn_more (k) && !strchr ("wWspbB()[]{}<>t\"'`", k->k[k->p])) { vn_key (k); k->fail = 1; return; }
            if (vn_object (k, key == 'a', &x, &y, &lw, &empty) < 0) { if (!k->fail) k->fail = 1; return; }
            if (empty) { k->fail = 1; return; }
            /* Paragraphs added to a selection leave its kind as it is. */
            int more = ve->vis.l != at.l;
            ve->vis = x;
            ve->l = y.l; ve->c = y.c;
            if (lw) { if (!more || ve->visual == 'V') ve->visual = 'V'; }
            else if (ve->visual == 'V' && !vo_sentence_was) ve->visual = 'v';
            return;
        }
        case 'g': {
            int g = vn_more (k) ? (unsigned char) k->k[k->p] : 0;
            if (g > 0 && strchr ("JuU~?qw", g)) {
                k->p++;
                op = g == 'J' ? 'j' : g;
                if (g == 'q' || g == 'w') { lines = 1; ve->vis = at; }
                break;
            }
            if (g == 'n' || g == 'N') {
                ve_pos x, y;
                k->p++;
                if (vn_match_here (g == 'n' ? 1 : -1, &x, &y) < 0) { k->fail = 2; return; }
                ve->l = g == 'n' ? y.l : x.l;
                ve->c = g == 'n' ? y.c : x.c;
                vn_want_set = vn_want_end = 0;
                return;
            }
            if (g == 'v') {
                /* This selection for the last one. */
                k->p++;
                ve_pos x = ve->mark['<'], y = ve->mark['>'];
                if (!x.l || !ve->last_visual || y.l > ve->n) { k->fail = 1; return; }
                int kind = ve->last_visual, back = at.l < ve->vis.l || (at.l == ve->vis.l && at.c < ve->vis.c);
                ve->last_visual = ve->visual;
                ve->visual = kind;
                ve->mark['<'] = a; ve->mark['>'] = b;
                if (ve->vis_swap) { ve_pos z = x; x = y; y = z; }
                ve->vis_swap = back;
                ve->vis = x;
                ve->l = y.l;
                ve->c = y.c;
                if (ve->vis.c > ve_at (x.l)->n) ve->vis.c = ve_at (x.l)->n;
                if (ve->c > ve_at (y.l)->n) ve->c = ve_at (y.l)->n;
                return;
            }
            goto motion;
        }
        case 'p': case 'P': vk_replace (k, key, start); return;
        case 'I': case 'A': {
            /* In front of the text, or behind it. */
            ve_pos to = key == 'I' ? a : b;
            if (!ve_can_change ()) { k->fail = 2; return; }
            if (lines) to.c = key == 'I' ? 0 : ve_at (b.l)->n;
            else if (key == 'A' && to.c < ve_at (to.l)->n) to.c = vn_next (to.l, to.c);
            ve->mark['<'] = a; ve->mark['>'] = b;
            ve->last_visual = ve->visual;
            ve->visual = 0;
            vn_want_set = vn_want_end = 0;
            vn_insert (k, to, 1);
            b.c = a.l == b.l ? vn_count (a.l, a.c, b.c) : b.c;
            vn_keep (k, start, lines ? 'V' : 'v', a, b);
            return;
        }
        case '!': {
            char *cmd = vn_line (k, ':', "'<,'>!");
            ve->mark['<'] = a; ve->mark['>'] = b;
            ve->last_visual = ve->visual;
            ve->visual = 0;
            if (!cmd) return;
            if (vs_ex (cmd) < 0) k->fail = 2;
            free (cmd);
            return;
        }
        case '=': case 'K': case '&': case '@': {
            char w[4] = { 'v', '_', (char) key, 0 };
            if (key == '@' && k->live) vn_key (k);
            vn_unsupported (k, w);
            return;
        }
        default: motion: {
            vn_to t;
            int r = vn_motion (k, key, 0, &t);
            if (r == 1) { char w[4] = { 'v', '_', (char) key, 0 }; if (strchr ("q\\", key)) k->fail = 1; else vn_unsupported (k, w); return; }
            if (r < 0) { if (!k->fail) k->fail = 1; return; }
            ve->l = t.l;
            ve->c = vn_want_set && vn_want_end ? ve_at (t.l)->n : t.c;
            return;
        }
        }
        ve->mark['<'] = a; ve->mark['>'] = b;
        ve->last_visual = ve->visual;
        ve->visual = 0;
        vn_want_set = vn_want_end = 0;
        if (op != 'y' && !ve_can_change ()) { k->fail = 2; return; }
        if (op == 'J' || op == 'j') { a.c = 0; }
        ve->c = a.c;
        if (lines) ve->c = a.c = 0;
        else if (a.l == past.l && a.c == past.c && strchr ("cdyuU~", op) && ve_cpo ('E')) { ve_beep (); return; }
        size_t cols = a.l == b.l ? vn_count (a.l, a.c, b.c) : b.c;
        vn_operate (k, op, a, lines || strchr ("Jj<>", op) ? b : past, lines, op == '<' || op == '>' ? n : 1);
        if (!lines && past.l > a.l && (op == 'd' || op == 'c')) ve->mark['>'] = a;
        b.c = cols;
        if (op != 'y') vn_keep (k, start, lines ? 'V' : 'v', a, b);
        return;
    end_visual:
        ve->mark['<'] = a; ve->mark['>'] = b;
        vn_want_set = vn_want_end = 0;
        return;
    }

    switch (key) {
    case 27: if (!k->count && !k->reg) ve_beep (); return;
    case 0x1a: if (k->live) vs_stop (); return;
    case 7: if (k->live) { char cmd[] = "file"; vs_ex (cmd); } return;
    case 12: case 0x13: return;       /* ^L ^G ^S ^Q ^Z */
    case '\\': case 0x0b: case 0x1c: case 0x1f: k->fail = 1; return;
    case 0x14: case 0x1d:
        ve_error (key == 0x14 ? "E73: Tag stack empty" : "E349: No identifier under cursor");
        k->fail = 2;
        return;
    case 0x05: case 0x19: case 0x06: case 0x02:
        if (vn_scroll (k, key) < 0) k->fail = 1;
        return;
    case 0x0f: case '\t':
        int rc = vn_jump_back (key == '\t' ? -n : n);
        if (rc < 0) k->fail = -rc;
        return;
    case 0x1e: {
        char cmd[32] = "e #";
        if (k->count) snprintf (cmd, sizeof cmd, "e #%ld", k->count);
        if (vs_ex (cmd) < 0) k->fail = 2;
        return;
    }
    case 0x17: {                /* CTRL-W */
        int w = vn_key (k);
        long count = k->count;
        while (w >= '0' + !count && w <= '9' && count < 99999) { count = count * 10 + w - '0'; w = vn_key (k); }
        if (w < 0) return;
        char cmd[16] = "close";
        if (w == 'q' || w == 0x11) strcpy (cmd, "quit");
        if (w == 'c' || w == 'q' || w == 0x11) {
            if (vs_ex (cmd) < 0) k->fail = 2;
            return;
        }
        int bad = vw_command (w, count);
        if (bad > 0) k->fail = 1;
        else if (bad < 0) { char x[8]; snprintf (x, sizeof x, w < 0x20 ? "^W^%c" : "^W%c", w < 0x20 ? w ^ 0x40 : w); vn_unsupported (k, x); }
        else if (ve->abort) k->fail = 2;
        return;
    }
    /* Short forms. */
    case 'x': alias = "dl"; break;
    case 'X': alias = "dh"; break;
    case 'D': alias = "d$"; break;
    case 'C': alias = "c$"; break;
    case 's': alias = "cl"; break;
    case 'S': alias = "cc"; break;
    case 'Y': alias = "yy"; break;
    case 'd': case 'c': case 'y': case '<': case '>': op = key; break;
    case '!': op = key; break;
    case 'U': vn_undo_line (k); return;
    case 'K': vn_manual (k); return;
    case '=': case 'Q': case 'R' + 0x100: {
        char w[2] = { (char) key, 0 };
        if (key == '=') vn_unsupported_motion (k, w);
        else vn_unsupported (k, w);
        return;
    }
    case 'i': case 'I': case 'a': case 'A': case 'o': case 'O': {
        if (!ve_can_change ()) { k->fail = 2; return; }
        if (key == 'I') at.c = strspn (p->s, " \t") < p->n ? strspn (p->s, " \t") : p->n;
        else if (key == 'A') at.c = p->n;
        else if (key == 'a' && p->n) at.c = vn_next (at.l, at.c);
        else if (key == 'o' || key == 'O') {
            size_t end = 0;
            if (ve_on ("autoindent")) ve_indent (ve->l, &end);
            char *in = xmalloc (end + 1);
            memcpy (in, p->s, end);
            size_t to = key == 'o' ? ve->l : ve->l - 1;
            if (n > 1000000) { free (in); vn_unsupported (k, "a count that large"); return; }
            for (long i = 0; i < n; i++) {
                ve_lines new = { NULL, 0, 0 };
                ve_lines_addstr (&new, in, end);
                ve_insert_lines (to, &new);
                ve_pos q = { to + 1, end };
                if (i == 0) {
                    vn_insert (k, q, 1);
                    if (k->fail) break;
                } else if (ve->last_insert) {
                    /* The same text again, whatever its keys were. */
                    ve_pos z = vn_insert_again (q, ve->last_insert);
                    ve->l = z.l;
                    ve->c = z.c ? vn_prev (z.l, z.c) : 0;
                }
                to = ve->l;
            }
            free (in);
            change = 1;
            break;
        }
        vn_insert (k, at, n);
        change = 1;
        break;
    }
    case 'R': {
        if (!ve_can_change ()) { k->fail = 2; return; }
        vn_insert_as (k, at, n, 1);
        change = 1;
        break;
    }
    case 'r': {
        const char *s;
        size_t len = vn_char (k, &s);
        if (!len) return;
        if (!ve_can_change ()) { k->fail = 2; return; }
        if (*s == 27) return;
        size_t e = at.c;
        for (long i = 0; i < n; i++) {
            size_t x = vn_next (at.l, e);
            if (x == e) { k->fail = 1; return; }
            e = x;
        }
        ve_buf o = { NULL, 0, 0 };
        ve_buf_add (&o, p->s, at.c);
        if (*s == '\r' || *s == '\n') {
            /* One line break for all of them. */
            ve_buf_add (&o, p->s + e, p->n - e);
            ve_pos b = { at.l, e };
            vn_cut (at, b);
            vn_insert_text (at, "\n", 1);
            ve->l++;
            ve->c = 0;
        } else {
            for (long i = 0; i < n; i++) ve_buf_add (&o, s, len);
            ve_buf_add (&o, p->s + e, p->n - e);
            ve_set_line (at.l, o.s, o.n);
            ve->c = at.c + (size_t) (n - 1) * len;
        }
        free (o.s);
        ve_changed_range (ve->l, ve->l);
        change = 1;
        break;
    }
    case '~': {
        if (!ve_can_change ()) { k->fail = 2; return; }
        if (!p->n) { k->fail = 1; return; }
        ve_pos b = at;
        for (long i = 0; i < n && b.c < p->n; i++) b.c = vn_next (b.l, b.c);
        ve_open_step ();
        vn_case_range (at, b, '~');
        ve->c = b.c;
        ve_check_cursor ();
        change = 1;
        break;
    }
    case 'J': {
        if (!ve_can_change ()) { k->fail = 2; return; }
        size_t last = ve->l + (size_t) (n > 1 ? n - 1 : 1);
        if (last > ve->n) {
            if (ve->l == ve->n) { if (n <= 2) k->fail = 1; else { ve->empty = 0; ve->c = ve_cpo ('q') ? p->n : 0; ve_check_cursor (); } return; }
            last = ve->n;
        }
        ve_join (ve->l, last, 1);
        ve_check_cursor ();
        change = 1;
        break;
    }
    case 'p': case 'P':
        if (!ve_can_change ()) { k->fail = 2; return; }
        if (vn_put (k, key == 'P', 0) < 0) return;
        change = 1;
        break;
    case 'u':
        if (ve->open_step) ve_sync ();
        if (ve_undo (n)) k->fail = 1;
        vn_want_set = 0;
        return;
    case 0x12:
        while (n-- > 0) if (ve_redo ()) { k->fail = 1; break; }
        return;
    case '.': {
        if (!ve->dot) { k->fail = 1; return; }
        if (ve->replaying) return;
        ve->replaying = 1;
        char *text = xmalloc (ve->dot_n + 24);
        const char *d = ve->dot;
        size_t dn = ve->dot_n, m = 0;
        if (k->count) {
            /* A new count takes the place of the old one. */
            while (dn && isdigit ((unsigned char) *d)) { d++; dn--; }
            m = (size_t) sprintf (text, "%ld", k->count);
        }
        memcpy (text + m, d, dn);
        if (ve->dot_visual) {
            /* As much text as the first time, from here on. */
            ve->visual = ve->dot_visual;
            ve->vis = at;
            ve->l = at.l + ve->dot_lines - 1 < ve->n ? at.l + ve->dot_lines - 1 : ve->n;
            size_t end = ve_at (ve->l)->n, last = end ? vn_prev (ve->l, end) : 0;
            if (ve->dot_lines > 1) ve->c = ve->dot_col;
            else for (size_t i = 0; i < ve->dot_col && ve->c < last; i++) ve->c = vn_next (ve->l, ve->c);
            if (ve->c > last) ve->c = last;
        }
        vn_run_text (k, text, m + dn, depth, 0);
        free (text);
        ve->replaying = 0;
        return;
    }
    case 0x01: case 0x18: {
        if (!ve_can_change ()) { k->fail = 2; return; }
        ve_open_step ();
        int r = vn_add (key == 1 ? n : -n);
        if (r == -2) { vn_unsupported (k, "^A on such a number"); return; }
        if (r < 0) { if (p->n) k->fail = 1; else ve_beep (); return; }
        change = 1;
        break;
    }
    case 'm': {
        int m = vn_key (k);
        if (m < 0) return;
        if (m == '`') m = '\'';
        if (!isalpha (m) && !strchr ("'[]<>", m)) { k->fail = 1; return; }
        ve->mark[m] = at;
        return;
    }
    case 0x11: key = 0x16;      /* FALLTHROUGH */
    case 'v': case 'V': case 0x16:
        vi_status[0] = '\0';
        ve->visual = key;
        ve->vis = at;
        if (k->count) {
            /* As much as the last one had, N times; N of them without one. */
            ve_pos a = ve->mark['<'], b = ve->mark['>'];
            size_t down = 0, on = (size_t) n - 1;
            if (a.l && b.l <= ve->n && ve->last_visual) {
                ve->visual = ve->last_visual;
                down = (b.l - a.l + 1) * (size_t) n - 1;
                on = a.l != b.l && ve->visual == 'v' ? b.c : ((b.c > a.c ? b.c - a.c : a.c - b.c) + 1) * (size_t) n - 1;
                if (b.l > a.l && ve->visual == 'v') { down = b.l - a.l; at.c = 0; }
            } else if (key == 'V') { down = on; on = 0; }
            ve->l = at.l + down > ve->n ? ve->n : at.l + down;
            ve->c = at.c;
            if (ve->visual != 'V') while (on-- > 0 && vn_next (ve->l, ve->c) < ve_at (ve->l)->n) ve->c = vn_next (ve->l, ve->c);
            ve_check_cursor ();
        }
        return;
    case 'q': {
        if (k->live && vs_recording ()) { vs_record (k, 0); return; }
        int r = vn_key (k);
        if (r < 0) return;
        if (r > 255 || (!isalnum (r) && r != '"')) { k->fail = 1; return; }
        if (k->live) { vs_record (k, r); return; }
        /* What is typed up to the next q as a command goes to the register;
           run it from there so that the end is found the same way. */
        size_t from = k->p;
        ve->recording = 1;
        while (k->p < k->n && !k->fail) {
            if (k->k[k->p] == 'q' && !ve->visual) break;
            vn_command (k, depth);
        }
        ve->recording = 0;
        if (k->p < k->n && k->k[k->p] == 'q') {
            /* Only typed keys are recorded, not those of :normal. */
            ve_reg_store (r, k->k + from, ve->typed ? k->p - from : 0, 0, 0);
            k->p++;
        }
        return;
    }
    case '@': {
        int r = vn_key (k), lines;
        size_t m;
        if (r < 0) return;
        if (r == '@') r = ve->last_at;
        if (r == ':') {
            if (!ve->last_ex) { ve_error ("E30: No previous command line"); k->fail = 2; return; }
            char *cmd = savestring (ve->last_ex);
            if (vs_ex (cmd) < 0) k->fail = 2;
            free (cmd);
            return;
        }
        const char *s = r ? ve_reg_get (r, &m, &lines) : NULL;
        if (!s) { if (r) k->fail = 1; else ve_error ("E748: No previously used register"); return; }
        ve->last_at = (char) r;
        char *copy = xmalloc (m + 2);
        memcpy (copy, s, m);
        if (k->live) {
            /* As if it was typed: a command in it may go on with typed keys. */
            if (m * (size_t) n > 1 << 26) k->fail = 1;
            else if (k->n - k->p > 1 << 26) { ve_error ("E169: Command too recursive"); k->fail = 1; }
            else for (long i = 0; i < n; i++) vn_splice (k, k->p, 0, copy, m, VN_STUFFED);
        } else for (long i = 0; i < n && !k->fail && !ve->quit; i++) vn_run_text (k, copy, m, depth, k->map);
        free (copy);
        return;
    }
    case ':': {
        char range[40] = "";
        if (k->count == 1) strcpy (range, ".");
        else if (k->count) sprintf (range, ".,.+%ld", k->count - 1);
        char *cmd = vn_line (k, ':', range);
        if (!cmd) return;
        ve_set_path (&ve->last_ex, cmd);
        if (vs_ex (cmd) < 0) k->fail = 2;
        ve_check_cursor ();
        free (cmd);
        return;
    }
    case 'Z': {
        int z = vn_key (k);
        if (z < 0) return;
        char cmd[8];
        if (z == 'Z') strcpy (cmd, "x");
        else if (z == 'Q') strcpy (cmd, "q!");
        else { k->fail = 1; return; }
        if (vs_ex (cmd) < 0) k->fail = 2;
        return;
    }
    case 'z': {
        int z = vn_key (k);
        if (z < 0) return;
        if (isdigit (z)) {      /* the height of the window */
            while (isdigit (z)) z = vn_key (k);
            if (z != '\r') k->fail = 1;
            return;
        }
        if (z && strchr ("hlHLse", z)) return;
        if (z == 'y') { vn_unsupported_motion (k, "zy"); return; }
        if (z == 'p' || z == 'P') {     /* for blocks they differ from p and P */
            if (!ve_can_change ()) { k->fail = 2; return; }
            if (vn_put (k, z == 'P', 0) < 0) return;
            change = 1;
            break;
        }
        if (!z || !strchr ("zt.b-\r+^", z)) { k->fail = 1; return; }
        if (z == '+' || z == '^') {
            if (k->count) { vn_unsupported (k, "z+ and z^ with a count"); return; }
            vn_view ();
            ve_goto (z == '+' ? ve->bot : ve->l > 1 ? ve->l - 1 : 1);
            ve->bot_ok = 0;
            return;
        }
        int moved = k->count && ve->l != ((size_t) n > ve->n ? ve->n : (size_t) n);
        if (k->count) { ve_jump (); ve->l = (size_t) n > ve->n ? ve->n : (size_t) n; ve_check_cursor (); }
        if (strchr (".-\r", z)) ve->c = ve_first_nonblank (ve->l);
        if (ve->screen) { vs_place (z); return; }
        /* These know the last line that is shown. */
        if (z == '.' || z == 'z') ve->bot_ok = 0;
        if ((z == 'b' || z == '-') && !moved) { ve->bot_ok = 1; ve->seen = ve->l; }
        return;
    }
    case 0x04: case 0x15: {     /* half a screen of 24 lines */
        if (ve->screen) { if (vs_scroll (k, key) < 0) k->fail = 1; return; }
        size_t d = k->count ? (size_t) n : 11;
        if (key == 4) { if (ve->l == ve->n) { k->fail = 1; return; } ve->l = ve->l + d > ve->n ? ve->n : ve->l + d; }
        else { if (ve->l == 1) { k->fail = 1; return; } ve->l = ve->l > d ? ve->l - d : 1; }
        ve->c = ve_first_nonblank (ve->l);
        return;
    }
    case '&': {
        char cmd[4] = "s";
        if (vs_ex (cmd) < 0) k->fail = 2;
        change = 1;
        break;
    }
    case 'g': {
        int g = vn_more (k) ? (unsigned char) k->k[k->p] : -1;
        if (g < 0) { k->fail = 2; return; }
        if (strchr ("uU~?qw", g) && g) { k->p++; op = g; ve->vis = at; break; }
        if (g == 'n' || g == 'N') {
            ve_pos a, b;
            k->p++;
            if (vn_match_here (g == 'n' ? 1 : -1, &a, &b) < 0) { k->fail = 2; return; }
            ve->vis = g == 'n' ? a : b;
            ve->l = g == 'n' ? b.l : a.l;
            ve->c = g == 'n' ? b.c : a.c;
            ve->visual = 'v';
            vn_want_set = vn_want_end = 0;
            return;
        }
        if (g == 'v') {
            k->p++;
            ve_pos a = ve->mark['<'], b = ve->mark['>'];
            if (!a.l || !ve->last_visual || a.l > ve->n) { k->fail = 1; return; }
            if (b.l > ve->n) b.l = ve->n;
            if (b.c > ve_at (b.l)->n) b.c = ve_at (b.l)->n;
            ve->visual = ve->last_visual;
            if (ve->vis_swap) { ve_pos x = a; a = b; b = x; }
            ve->vis = a;
            ve->l = b.l;
            ve->c = b.c;
            return;
        }
        if (g == 'i' || g == 'I') {
            k->p++;
            if (!ve_can_change ()) { k->fail = 2; return; }
            if (g == 'I') at.c = 0;
            else if (ve->mark['^'].l && !ve->replaying) {
                at = ve->mark['^'];
                if (at.l > ve->n) at.l = ve->n;
                if (at.c > ve_at (at.l)->n) at.c = ve_at (at.l)->n;
            }
            vn_insert (k, at, n);
            change = 1;
            break;
        }
        if (g == '&') {
            k->p++;
            char cmd[16] = "%s//~/&";
            if (vs_ex (cmd) < 0) k->fail = 2;
            change = 1;
            break;
        }
        if (g == 'a' || g == '8' || g == 't' || g == 'T') {
            k->p++;
            if ((g == 't' || g == 'T') && ve->nwin > 1)
                vw_tab (g == 'T' ? -n : k->count ? n : 1, g == 'T' || !k->count);
            return;
        }
        if (g == 'o' || g == 'x' || g == 'z' || g == 'c' || g == 'y' || g == '@' || g == 'l'
            || g == 'S' || g == 'X' || g == 'Y' || g == 'Z' || g == 'b' || g == 'B') {
            k->p++;
            if (g == '@' && k->live) vn_skip_motion (k);
            k->fail = 1;
            return;
        }
        if (g == 'J') {
            k->p++;
            if (!ve_can_change ()) { k->fail = 2; return; }
            size_t last = ve->l + (size_t) (n > 1 ? n - 1 : 1);
            if (last > ve->n) { if (ve->l == ve->n) { if (n <= 2) k->fail = 1; else { ve->c = p->n; ve_check_cursor (); } return; } last = ve->n; }
            ve_join (ve->l, last, 0);
            ve_check_cursor ();
            change = 1;
            break;
        }
        if (g == 'p' || g == 'P') {
            k->p++;
            if (!ve_can_change ()) { k->fail = 2; return; }
            if (vn_put (k, g == 'P', 1) < 0) return;
            change = 1;
            break;
        }
        if (!strchr ("geE_jk0^$m'`", g)) {
            char w[3] = { 'g', (char) g, 0 };
            if (k->live) {
                vn_key (k);
                if (g == 'r') vn_key (k);
                if (g == 'R') vn_skip_text (k);
            }
            vn_unsupported (k, w);
            return;
        }
        break;
    }
    default: break;
    }

    if (alias) {
        op = alias[0];
    }
    if (op) {
        if (op != 'y' && !ve_can_change ()) { k->fail = 2; return; }
        int mk = alias ? (unsigned char) alias[1] : 0;
        long count2 = 0;
        if (!alias) {
            for (;;) {
                if (!(count2 && vn_more (k) && k->k[k->p] == '0')) vn_map (k, VM_O);
                if (k->fail) return;
                mk = vn_motion_key (k);
                if (mk < 0 || vn_given_up (k, mk)) return;
                if ((mk >= '1' && mk <= '9') || (mk == '0' && count2)) {
                    count2 = count2 * 10 + (mk - '0');
                    if (count2 > 99999999) count2 = 99999999;
                    continue;
                }
                break;
            }
        }
        if (count2) k->count = count2 * (count1 ? count1 : 1);
        if (k->count > 99999999) k->count = 99999999;
        ve_pos a = at, b = at;
        int lines = 0, forced = 0, whole = 0;
        if (mk == 'v' || mk == 'V' || mk == 0x16) {
            if (mk == 0x16) { vn_unsupported_motion (k, "a block operator"); return; }
            forced = mk;
            mk = vn_key (k);
            if (mk < 0) return;
        }
        if (!alias) ve_jump_check ();
        int same = mk == op && op != 'w';       /* gww is gw with the motion w */
        if (!alias && strchr ("uU~?qw", op) && mk == 'g' && vn_more (k) && k->k[k->p] == op) { k->p++; same = 1; }
        if (same) {
            size_t d = (size_t) (k->count ? k->count : 1) - 1;
            if (ve->l + d > ve->n) {
                if (ve_cpo ('-') || ve->l == ve->n) { k->fail = 1; return; }
                d = ve->n - ve->l;
            }
            b.l = a.l + d;
            lines = 1;
        } else if (!alias && mk == 'g' && vn_more (k) && (k->k[k->p] == 'n' || k->k[k->p] == 'N')) {
            int dir = k->k[k->p++] == 'n' ? 1 : -1;
            if (vn_match_here (dir, &a, &b) < 0) { k->fail = 2; return; }
            if (b.c < ve_at (b.l)->n) b.c = vn_next (b.l, b.c);
            else if (b.l < ve->n && (b.l > a.l || b.c > a.c || strstr (ve->pat_search, "\\n"))) { b.l++; b.c = 0; }
        } else if (!alias && (mk == 'i' || mk == 'a')) {
            int empty;
            if (vn_object (k, mk == 'a', &a, &b, &lines, &empty) < 0) { if (!k->fail) k->fail = 1; return; }
            /* A sentence that ends with its line takes whole lines. */
            if (!lines && vo_at_end) { b.c = ve_at (b.l)->n; if (a.c <= strspn (ve_at (a.l)->s, " \t")) lines = 1; }
            else if (!lines && !empty) {
                b.c = ve_at (b.l)->n ? vn_next (b.l, b.c) : 0;
                if (op == 'd' && !forced && vn_nothing_else (a, b)) lines = 1;
                /* An empty line at the end goes too. */
                else if (vo_words_were && (ve->visual || mk == 'a') && !ve_at (b.l)->n && b.l > a.l && b.l < ve->n
                    && (op == 'd' || ve_at (a.l)->n)) b.l++;
            }
            if (empty && op != 'c') { if (op != 'y') change = 1; ve->l = a.l; ve->c = a.c; ve_check_cursor (); goto done; }
        } else {
            vn_to t;
            int r = vn_motion (k, mk, op, &t);
            if (r == 1) {
                char w[3] = { (char) op, (char) mk, 0 };
                if (mk == 27) { return; }
                if (strchr ("xsoOIAaidcyupPCDSRXYJZQrmgz<>~q", mk)) { k->fail = 1; return; }
                vn_unsupported (k, w);
                return;
            }
            if (r < 0) {
                if (alias && key == 's' && !ve_cpo ('E')) { vn_insert (k, at, 1); change = 1; goto done; }
                if (!k->fail) k->fail = 1;
                return;
            }
            b.l = t.l; b.c = t.c;
            /* A word up to the line end, or a motion that takes its end in. */
            whole = t.ok == 2 || t.inclusive;
            lines = t.linewise;
            if (forced == 'V') lines = 1;
            if (forced == 'v') { if (lines) lines = 0; else t.inclusive = !t.inclusive; }
            int swap = b.l < a.l || (b.l == a.l && b.c < a.c);
            if (swap) { ve_pos x = a; a = b; b = x; }
            if (!lines) {
                if (t.inclusive) b.c = ve_at (b.l)->n ? vn_next (b.l, b.c) : 0;
                else if (b.l > a.l && b.c == 0 && t.ok != 2) {
                    /* An exclusive end in the first column goes back to the
                       end of the line before, or makes it whole lines. */
                    b.l--;
                    k->adjusted = 1;
                    b.c = ve_at (b.l)->n;
                    size_t q = 0;
                    ve_line *f = ve_at (a.l);
                    while (q < f->n && (f->s[q] == ' ' || f->s[q] == '\t')) q++;
                    if (a.c <= q) lines = 1;
                }
                if (op == 'd' && !forced && vn_nothing_else (a, b)) lines = 1;
            }
        }
        if (!lines && !whole && a.l == b.l && a.c >= b.c && strchr ("cdyuU~?", op) && ve_cpo ('E')) {
            /* An empty piece of text is an error for vi. */
            ve_beep ();
            return;
        }
        if (whole && a.l == b.l && !ve_at (a.l)->n && strchr ("dy", op) && ve_cpo ('E')) {
            ve_beep ();
            if (op == 'd') { k->fail = 1; return; }
        }
        if (!lines && op != 'c' && ve->empty) return;
        if (op == 'q' || op == 'w') lines = 1;
        if (op == '!') {
            char range[48];
            if (a.l == b.l) strcpy (range, ".!");
            else if (b.l == ve->n) strcpy (range, ".,$!");
            else snprintf (range, sizeof range, ".,.+%zu!", b.l - a.l);
            ve->l = a.l;
            ve->c = 0;
            char *cmd = vn_line (k, ':', range);
            if (!cmd) return;
            if (vs_ex (cmd) < 0) k->fail = 2;
            free (cmd);
            change = 1;
            goto done;
        }
        vn_operate (k, op, a, b, lines, 1);
        if (same && strchr ("uU~?", op)) ve->c = 0;
        vn_want_set = vn_want_end = 0;
        if (op != 'y' || mk == 'H') ve->bot_ok = 0;
        change = op != 'y' || ve_cpo ('y');
        goto done;
    }
    if (!change) {
        vn_to t;
        int r = vn_motion (k, key, 0, &t);
        if (r == 1) {
            char w[8];
            if (key < 0x20) snprintf (w, sizeof w, "^%c", key ^ 0x40);
            else snprintf (w, sizeof w, "%c", key);
            vn_unsupported (k, w);
            return;
        }
        if (r < 0) { if (!k->fail) k->fail = 1; return; }
        ve->l = t.l;
        ve->c = t.c;
        ve_check_cursor ();
        if (strchr ("jk\n\16\20", key)) ve->stepped = 1;
        return;
    }
    vn_want_set = vn_want_end = 0;
done:
    (void) body; (void) tick;
    if (change) vn_keep (k, start, 0, at, at);
}

static void
vn_run (vn_keys *k, int depth)
{
    while (k->p < k->n && !k->fail && !ve->quit) {
        vn_command (k, depth);
        ve_jump_check ();
    }
}

static int
ve_normal (const char *keys, size_t n, int bang)
{
    vn_keys k = { keys, n, 0, 0, 0, 0, !bang, !bang, NULL, NULL, 0 };
    int abort = ve->abort;
    if (ve->depth >= VE_DEPTH_MAX) return ve_error ("E169: Command too recursive");
    if (++ve->depth <= 2) ve->mapped = 0;
    if (ve->l < 1) ve->l = 1;
    ve_check_cursor ();
    vn_want_set = vn_want_end = 0;
    ve->abort = 0;
    if (ve->visual && ve->vis.l > ve->n) ve->visual = 0;
    if (ve->visual && ve->vis.c > ve_at (ve->vis.l)->n) ve->vis.c = ve_at (ve->vis.l)->n;
    vn_run (&k, 0);
    vn_done (&k);
    if (k.fail == 1) ve_beep ();
    ve->depth--;
    int failed = ve->abort;
    ve->abort = abort || failed;
    return 0;
}

#endif
