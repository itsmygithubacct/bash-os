/* SPDX-License-Identifier: MIT */
/* vi-complete.h: completion in Insert mode, for vi-insert.h.

   CTRL-N and CTRL-P for words, CTRL-X CTRL-L for lines and CTRL-X CTRL-F for
   file names. The matches stand in the order in which the menu shows them; 0
   is the text that was typed. */

typedef struct { char *s; size_t n; } vc_word;

struct vn_comp {
    int kind;                   /* 'n', 'l' or 'f' */
    vc_word *v;
    size_t n, cap;
    size_t *hash, nhash;        /* numbers + 1 of those in V */
    size_t cur;                 /* the one in the text */
    size_t sel;                 /* the one chosen in the menu */
    int arrow;                  /* it was chosen without being put in */
    int menu;
    size_t top;                 /* the first one that the menu shows */
    char *orig, *base, *now;    /* typed at first; what they begin with; in the text */
    int ic, upper;
    size_t key;                 /* where its keys begin */
};

static size_t
vc_chars (const char *s, size_t n)
{
    size_t count = 0;
    for (size_t p = 0; p < n; count++) {
        uint32_t ch;
        p += (size_t) vr_decode (ve->utf8, s + p, n - p, &ch);
    }
    return count;
}

/* How many bytes A and B have in common, in whole characters. */
static size_t
vc_common (const char *a, const char *b)
{
    size_t c = 0;
    while (a[c] && a[c] == b[c]) c++;
    if (ve->utf8) while (c && (((unsigned char) a[c] & 0xc0) == 0x80 || ((unsigned char) b[c] & 0xc0) == 0x80)) c--;
    return c;
}

static int
vc_begins (const char *s, size_t n, const char *base, int ic)
{
    size_t m = strlen (base);
    if (!ic) return n >= m && !memcmp (s, base, m);
    size_t p = 0, q = 0;
    while (q < m) {
        uint32_t a, b;
        if (p >= n) return 0;
        p += (size_t) vr_decode (ve->utf8, s + p, n - p, &a);
        q += (size_t) vr_decode (ve->utf8, base + q, m - q, &b);
        if (vr_lower (ve->utf8, a) != vr_lower (ve->utf8, b)) return 0;
    }
    return 1;
}

static size_t
vc_slot (struct vn_comp *m, const char *s, size_t n)
{
    uint64_t h = 1469598103934665603u;
    for (size_t j = 0; j < n; j++) h = (h ^ (unsigned char) s[j]) * 1099511628211u;
    size_t j = (size_t) h & (m->nhash - 1);
    while (m->hash[j] && (m->v[m->hash[j] - 1].n != n || memcmp (m->v[m->hash[j] - 1].s, s, n))) j = (j + 1) & (m->nhash - 1);
    return j;
}

static void
vc_add (struct vn_comp *m, const char *s, size_t n)
{
    ve_buf up = { NULL, 0, 0 };
    if (m->upper) {
        for (size_t p = 0; p < n; ) {
            uint32_t ch;
            char t[4];
            p += (size_t) vr_decode (ve->utf8, s + p, n - p, &ch);
            ve_buf_add (&up, t, (size_t) vr_encode (ve->utf8, vr_upper (ve->utf8, ch), t));
        }
        s = up.s;
        n = up.n;
    }
    if (m->n * 2 >= m->nhash) {
        m->nhash = m->nhash ? m->nhash * 2 : 256;
        free (m->hash);
        m->hash = xmalloc (m->nhash * sizeof *m->hash);
        memset (m->hash, 0, m->nhash * sizeof *m->hash);
        for (size_t j = 0; j < m->n; j++) m->hash[vc_slot (m, m->v[j].s, m->v[j].n)] = j + 1;
    }
    size_t slot = vc_slot (m, s, n);
    if (!m->hash[slot] && !(m->kind != 'f' && strlen (m->base) == n && !memcmp (s, m->base, n)) && !memchr (s, '\0', n)) {
        if (m->n == m->cap) {
            m->cap = m->cap ? m->cap * 2 : 64;
            m->v = xrealloc (m->v, m->cap * sizeof *m->v);
        }
        m->v[m->n].s = xmalloc (n + 1);
        memcpy (m->v[m->n].s, s, n);
        m->v[m->n].s[n] = '\0';
        m->v[m->n].n = n;
        m->hash[slot] = ++m->n;
    }
    free (up.s);
}

/* What is in the line S. INSIDE: it begins in the middle of a word. */
static void
vc_line (struct vn_comp *m, const char *s, size_t n, int dir, int inside)
{
    if (m->kind == 'l') {
        size_t b = vn_blanks (s, n);
        if (!inside && n > b && vc_begins (s + b, n - b, m->base, m->ic)) vc_add (m, s + b, n - b);
        return;
    }
    size_t few[32], *at = few, cap = 32, count = 0, base = strlen (m->base);
    for (size_t p = 0, from = 0, word = (size_t) inside; ; ) {
        uint32_t ch = ' ';
        size_t len = p < n ? (size_t) vr_decode (ve->utf8, s + p, n - p, &ch) : 1;
        size_t is = p < n && vr_iskeyword (ve->utf8, 1, ch);
        if (is && !word) from = p;
        if (!is && word && !inside && p - from > base && vc_begins (s + from, p - from, m->base, m->ic)
            && (base || vc_chars (s + from, p - from) > 1)) {
            if (dir > 0) vc_add (m, s + from, p - from);
            else {
                if (count + 2 > cap) {
                    size_t *w = xmalloc (cap * 2 * sizeof *w);
                    memcpy (w, at, count * sizeof *w);
                    if (at != few) free (at);
                    at = w;
                    cap *= 2;
                }
                at[count++] = from;
                at[count++] = p - from;
            }
        }
        if (!is) inside = 0;
        if (p >= n) break;
        word = is;
        p += len;
    }
    for (; count; count -= 2) vc_add (m, s + at[count - 2], at[count - 1]);
    if (at != few) free (at);
}

/* The lines A to B of the text in use. */
static void
vc_lines (struct vn_comp *m, size_t a, size_t b, int dir)
{
    if (a > b) return;
    for (size_t l = dir > 0 ? a : b;; l = dir > 0 ? l + 1 : l - 1) {
        ve_line *p = ve_at (l);
        if (!(l & 1023)) QUIT;
        vc_line (m, p->s, p->n, dir, 0);
        if (l == (dir > 0 ? b : a)) break;
    }
}

/* The typed text T from its end to its beginning, or the other way. */
static void
vc_typed (struct vn_comp *m, const char *t, size_t n, int dir)
{
    if (dir > 0)
        for (size_t p = 0;; ) {
            const char *e = memchr (t + p, '\n', n - p);
            vc_line (m, t + p, e ? (size_t) (e - t) - p : n - p, dir, 0);
            if (!e) return;
            p = (size_t) (e - t) + 1;
        }
    for (;;) {
        const char *e = n ? memrchr (t, '\n', n) : NULL;
        size_t p = e ? (size_t) (e - t) + 1 : 0;
        vc_line (m, t + p, n - p, dir, 0);
        if (!e) return;
        n = (size_t) (e - t);
    }
}

static void
vc_files (struct vn_comp *m)
{
    char *slash = strrchr (m->base, '/'), *dir = savestring (slash ? m->base : ".");
    size_t keep = slash ? (size_t) (slash - m->base) + 1 : 0;
    if (slash) dir[keep] = '\0';
    char *real = *dir == '~' ? bash_tilde_expand (dir, 0) : savestring (dir);
    struct dirent **e = NULL;
    int n = scandir (real, &e, NULL, alphasort);
    for (int j = 0; j < n; j++) {
        const char *name = e[j]->d_name;
        if (strcmp (name, ".") && strcmp (name, "..") && (*name != '.' || m->base[keep] == '.')
            && !strncmp (name, m->base + keep, strlen (m->base + keep))) {
            ve_buf b = { NULL, 0, 0 };
            struct stat st;
            ve_buf_add (&b, real, strlen (real));
            ve_buf_add (&b, "/", 1);
            ve_buf_add (&b, name, strlen (name));
            int folder = !stat (b.s, &st) && S_ISDIR (st.st_mode);
            b.n = 0;
            ve_buf_add (&b, m->base, keep);
            ve_buf_add (&b, name, strlen (name));
            if (folder) ve_buf_add (&b, "/", 1);
            vc_add (m, b.s, b.n);
            free (b.s);
        }
        free (e[j]);
    }
    free (e);
    free (real);
    free (dir);
}

/* The other files that 'complete' names. */
static void
vc_buffers (struct vn_comp *m, int dir)
{
    const char *o = ve_opt ("complete");
    int loaded = strpbrk (o, "bw") != NULL, others = strchr (o, 'u') != NULL;
    for (int round = 0; round < 2; round++)
        for (size_t j = 0; j < ve->nbuf; j++) {
            ve_bufrec *b = &ve->buf[j];
            if (j == ve->cur || b->gone || !b->listed || b->loaded != !round) continue;
            if (b->loaded && loaded) {
                ve_part *t = &b->part;
                for (size_t l = 0; l < t->n; l++) {
                    size_t x = dir > 0 ? l : t->n - 1 - l;
                    ve_line *p = &t->v[x < t->gap ? x : x + t->gapn];
                    if (!(l & 1023)) QUIT;
                    vc_line (m, p->s, p->n, dir, 0);
                }
            }
            struct stat st;
            if (b->loaded || !others || !b->part.path || stat (b->part.path, &st) || !S_ISREG (st.st_mode)
                || st.st_size > (off_t) 64 << 20) continue;
            FILE *f = fopen (b->part.path, "re");
            char *line = NULL;
            size_t cap = 0;
            ssize_t n;
            while (f && (n = getline (&line, &cap, f)) >= 0) {
                if (n && line[n - 1] == '\n') n--;
                vc_line (m, line, (size_t) n, dir, 0);
            }
            free (line);
            if (f) fclose (f);
        }
}

static void
vc_end (vn_ins *i)
{
    struct vn_comp *m = i->comp;
    i->comp = NULL;
    if (!m) return;
    for (size_t j = 0; j < m->n; j++) free (m->v[j].s);
    free (m->v);
    free (m->hash);
    free (m->orig);
    free (m->base);
    free (m->now);
    free (m);
}

/* Put S in the place of what stands there. The keys so far become those that
   type the same, for "." and for a count. */
static void
vc_put (vn_ins *i, const char *s)
{
    struct vn_comp *m = i->comp;
    char *new = savestring (s);
    size_t c = vc_common (m->now, new);
    for (size_t d = vc_chars (m->now + c, strlen (m->now + c)); d; d--) {
        if (i->o.n) vn_ins_drop (i); else vn_ins_before (i, 8);
        if (i->over) i->left++;
    }
    size_t more = strlen (new + c), chars = vc_chars (new + c, more);
    ve_buf_add (&i->o, new + c, more);
    ve_buf_add (&i->raw, new + c, more);
    if (i->over) i->left = i->left > chars ? i->left - chars : 0;
    if (i->tw > 0) vn_ins_measure (i);
    free (m->now);
    m->now = new;

    ve_buf keys = { NULL, 0, 0 };
    c = vc_common (m->orig, new);
    ve_buf_add (&keys, "", 0);
    for (size_t d = vc_chars (m->orig + c, strlen (m->orig + c)); d; d--) ve_buf_add (&keys, "\b", 1);
    for (const char *p = new + c; *p; p++) {
        if ((unsigned char) *p < 0x20 || *p == 0x7f) ve_buf_add (&keys, "\026", 1);
        ve_buf_add (&keys, p, 1);
    }
    vn_splice (i->k, m->key, i->k->p - m->key, keys.s, keys.n, 0);
    i->k->p = i->ended = m->key + keys.n;
    free (keys.s);
}

static void
vc_say (vn_ins *i, int kind, const char *what)
{
    snprintf (i->said, sizeof i->said, "-- %s completion (%s^N^P) %s",
              kind == 'l' ? "Whole line" : kind == 'f' ? "File name" : "Keyword",
              kind == 'l' ? "^L" : kind == 'f' ? "^F" : "", what);
}

/* Put number SEL in. */
static void
vc_choose (vn_ins *i, size_t sel)
{
    struct vn_comp *m = i->comp;
    char t[64];
    m->cur = m->sel = sel;
    m->arrow = 0;
    vc_put (i, sel ? m->v[sel - 1].s : m->base);
    if (!sel) strcpy (t, "Back at original");
    else if (m->n == 1) strcpy (t, "The only match");
    else snprintf (t, sizeof t, "match %zu of %zu", sel, m->n);
    vc_say (i, m->kind, t);
}

/* A byte of a file name. */
static int
vc_fname (unsigned char c)
{
    return c >= 0x80 || isalnum (c) || (c && strchr ("/.-_+,#$%~=", c));
}

/* Begin a completion of KIND in the direction DIR; its keys begin at KEY. */
static void
vc_begin (vn_ins *i, int kind, int dir, size_t key)
{
    size_t seg, pre;
    ve_buf s = vn_ins_line (i, &seg, &pre);
    size_t from = s.n;
    if (kind == 'l') from = vn_blanks (s.s, s.n);
    else if (kind == 'f') while (from && vc_fname ((unsigned char) s.s[from - 1])) from--;
    else while (from) {
        size_t p = from - 1;
        uint32_t ch;
        if (ve->utf8) while (p && ((unsigned char) s.s[p] & 0xc0) == 0x80) p--;
        vr_decode (ve->utf8, s.s + p, from - p, &ch);
        if (!vr_iskeyword (ve->utf8, 1, ch)) break;
        from = p;
    }
    struct vn_comp *m = xmalloc (sizeof *m);
    memset (m, 0, sizeof *m);
    m->kind = kind;
    m->key = key;
    m->orig = savestring (s.s + from);
    m->base = savestring (m->orig);
    m->now = savestring (m->orig);
    int upper = 0, lower = 0;
    for (size_t p = 0, n = strlen (m->base); p < n; ) {
        uint32_t ch;
        p += (size_t) vr_decode (ve->utf8, m->base + p, n - p, &ch);
        upper |= vr_lower (ve->utf8, ch) != ch;
        lower |= vr_upper (ve->utf8, ch) != ch;
    }
    m->ic = kind != 'f' && ve_on ("ignorecase") && !(upper && ve_on ("smartcase"));
    m->upper = kind == 'n' && m->ic && upper && !lower && ve_on ("infercase");

    const char *o = ve_opt ("complete");
    if (kind == 'f') vc_files (m);
    else {
        ve_line *p = ve_at (i->at.l);
        size_t at = i->over ? vn_over_end (i) : i->at.c, l = i->at.l;
        if (at > p->n) at = p->n;
        /* What was typed, in front of the word. */
        ve_buf t = { NULL, 0, 0 };
        ve_buf_add (&t, p->s, i->at.c);
        ve_buf_add (&t, i->o.s, i->o.n);
        size_t before = t.n - (s.n - from);
        if (strchr (o, '.')) {
            if (dir > 0) {
                vc_line (m, p->s + at, p->n - at, dir, s.n > from || kind == 'l');
                vc_lines (m, l + 1, ve->n, dir);
                vc_lines (m, 1, l - 1, dir);
                if (kind != 'l' || before) vc_typed (m, t.s, before, dir);
            } else {
                vc_typed (m, t.s, before, dir);
                vc_lines (m, 1, l - 1, dir);
                vc_lines (m, l + 1, ve->n, dir);
                vc_line (m, p->s + at, p->n - at, dir, s.n > from || kind == 'l');
            }
        }
        free (t.s);
        vc_buffers (m, dir);
    }
    free (s.s);
    i->comp = m;
    if (!m->n) {
        vc_put (i, m->orig);
        vc_end (i);
        vc_say (i, kind, "Pattern not found");
        i->nothing = kind == 'l' ? 0x0c : kind == 'f' ? 0x06 : 0;
        ve_beep ();
        return;
    }
    if (dir < 0)
        for (size_t a = 0, b = m->n - 1; a < b; a++, b--) { vc_word w = m->v[a]; m->v[a] = m->v[b]; m->v[b] = w; }
    const char *cot = ve_opt ("completeopt");
    m->menu = i->k->live && strstr (cot, "menu") && (m->n > 1 || strstr (cot, "menuone"));
    size_t first = dir > 0 ? 1 : m->n;
    if (strstr (cot, "longest")) {
        /* As much as all of them have in common. */
        char *all = savestring (m->v[0].s);
        for (size_t j = 1; j < m->n; j++) all[vc_common (all, m->v[j].s)] = '\0';
        if (strlen (all) >= strlen (m->base)) { free (m->base); m->base = savestring (all); }
        free (all);
        vc_choose (i, 0);
    } else if (m->menu && strstr (cot, "noselect")) vc_choose (i, 0);
    else if (m->menu && strstr (cot, "noinsert")) { vc_choose (i, 0); m->sel = first; m->arrow = 1; }
    else vc_choose (i, first);
}

static void
vc_step (vn_ins *i, int dir)
{
    struct vn_comp *m = i->comp;
    vc_choose (i, dir > 0 ? (m->sel == m->n ? 0 : m->sel + 1) : (m->sel ? m->sel - 1 : m->n));
}

/* A backspace: only what begins with the rest is left. */
static void
vc_shorter (vn_ins *i)
{
    struct vn_comp *m = i->comp;
    size_t n = strlen (m->now), left = 0;
    n--;
    if (ve->utf8) while (n && ((unsigned char) m->now[n] & 0xc0) == 0x80) n--;
    char *base = savestring (m->now);
    base[n] = '\0';
    if (n < strlen (m->base)) {
        vc_put (i, base);
        vc_end (i);
        free (base);
        return;
    }
    size_t cur = 0;
    for (size_t j = 0; j < m->n; j++) {
        if (vc_begins (m->v[j].s, m->v[j].n, base, m->ic)) {
            m->v[left++] = m->v[j];
            if (j + 1 <= m->cur) cur = left;
        } else free (m->v[j].s);
    }
    m->n = left;
    m->cur = m->sel = cur;
    m->arrow = 0;
    vc_put (i, base);
    free (m->base);
    m->base = base;
    if (!left) vc_end (i);
}

static int vs_height (void);

/* One of the keys that move in the menu? Then it is done. */
static int
vc_special (vn_ins *i)
{
    struct vn_comp *m = i->comp;
    vn_keys *k = i->k;
    size_t was = k->p;
    char name[24];
    if (!m->menu || !vn_special (k, name)) return 0;
    size_t page = (size_t) vs_height () / 2 < m->n ? (size_t) vs_height () / 2 : m->n;
    page = page > 3 ? page - 2 : 1;
    if (!strcmp (name, "Down")) m->sel = m->sel == m->n ? 0 : m->sel + 1;
    else if (!strcmp (name, "Up")) m->sel = m->sel ? m->sel - 1 : m->n;
    else if (!strcmp (name, "PageDown")) m->sel = m->sel == m->n ? 0 : m->sel + page < m->n ? m->sel + page : m->n;
    else if (!strcmp (name, "PageUp")) m->sel = !m->sel ? m->n : m->sel == 1 ? 0 : m->sel > page ? m->sel - page : 1;
    else { k->p = was; return 0; }
    m->arrow = 1;
    vc_put (i, m->now);
    return 1;
}

/* The key C while a completion is open: 1 when it is done, 0 when it goes its
   usual way, with what stands in the text. */
static int
vc_key (vn_ins *i, int c)
{
    struct vn_comp *m = i->comp;
    if (c == 0x0e || c == 0x10) { vc_step (i, c == 0x0e ? 1 : -1); return 1; }
    if ((m->kind == 'l' && c == 0x0c) || (m->kind == 'f' && c == 0x06)) { vc_step (i, c == 0x06 ? 1 : -1); return 1; }
    if (m->arrow && (c == '\r' || c == '\n' || c == 0x19)) { vc_choose (i, m->sel); vc_end (i); return 1; }
    if (c == 0x05 || (c == 0x19 && m->menu)) { vc_put (i, c == 5 ? m->base : m->now); vc_end (i); return 1; }
    if ((c == 8 || c == 0x7f) && m->menu && *m->now) { vc_shorter (i); return 1; }
    vc_end (i);
    return 0;
}

/* CTRL-X was typed, the key C follows. Returns 0 when that is a key of its own. */
static int
vc_mode (vn_ins *i, int c, size_t key)
{
    int kind = c == 0x0c ? 'l' : c == 0x06 ? 'f' : 'n', dir = c == 0x0e || c == 0x06 ? 1 : -1;
    if (i->comp && i->comp->kind == kind && strchr ("\x0c\x06\x0e\x10", c)) {
        /* Go on with the matches. */
        vc_step (i, c == 0x0e || c == 0x06 ? 1 : -1);
        return 1;
    }
    vc_end (i);
    if (strchr ("\x0c\x06\x0e\x10", c)) { vc_begin (i, kind, dir, key); return 1; }
    vn_splice (i->k, key, i->k->p - key, "", 0, 0);
    i->k->p = i->ended = key;
    if (c < 0x20 && strchr ("\x04\x05\x0b\x0f\x13\x14\x16\x19\x1d", c)) {
        if (c == 0x05 || c == 0x19) return 1;
        vn_ins_refuse (i, "a completion of that kind");
        return 1;
    }
    return 0;
}
