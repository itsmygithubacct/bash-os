/* SPDX-License-Identifier: MIT */
/* The packing methods of zip archives that no library here has: "shrunk" and "imploded" of old programs, and
   Deflate64, which Windows uses for large files. Written for bash-os from PKWARE's APPNOTE.TXT and RFC 1951. */
#ifndef BASHOS_ZIP_OLD_H
#define BASHOS_ZIP_OLD_H

/* The next N (up to 16) bits, the lowest first; zeros after the end. */
static unsigned
zip_bits (struct zip_source *s, int n)
{
    while (s->bits_held < n) {
        if (!s->held && !zip_fill (s)) s->dry = 1;
        uint32_t c = 0;
        if (s->held) {
            c = *s->next++;
            s->held--;
        }
        s->bits |= c << s->bits_held;
        s->bits_held += 8;
    }
    unsigned v = s->bits & ((1u << n) - 1);
    s->bits >>= n;
    s->bits_held -= n;
    return v;
}

/* What was unpacked last, in a ring of 64 KiB, and how much of it SINK has not got. */
struct zip_ring {
    struct zip_source *s;
    zip_sink *sink;
    void *arg;
    uint32_t at, sent;
    uint64_t total;
};

static int
zip_ring_send (struct zip_ring *r)
{
    int rc = r->at > r->sent && r->sink (r->arg, r->s->window + r->sent, r->at - r->sent);
    r->sent = r->at &= 0xffff;
    return rc;
}

static inline int
zip_ring_put (struct zip_ring *r, unsigned char c)
{
    r->s->window[r->at++] = c;
    r->total++;
    return r->at == 0x10000 && zip_ring_send (r);
}

/* LENGTH bytes from BACK bytes ago; zeros from before the start. */
static int
zip_ring_copy (struct zip_ring *r, uint32_t back, uint32_t length)
{
    while (length--)
        if (zip_ring_put (r, back > r->total ? 0 : r->s->window[(r->at - back) & 0xffff])) return 1;
    return 0;
}

/* A prefix code by the lengths of its words: how many there are of each length, and what they mean in order. */
struct zip_code { uint16_t count[17], meaning[320]; };

/* 0, or -1 when there are more words than fit; 1 when some are missing. */
static int
zip_code_make (struct zip_code *c, const unsigned char *length, int n)
{
    int left = 1, at[17];
    memset (c, 0, sizeof *c);
    for (int i = 0; i < n; i++) c->count[length[i]]++;
    c->count[0] = 0;
    at[1] = 0;
    for (int i = 1; i < 17; i++) {
        left = left * 2 - c->count[i];
        if (left < 0) return -1;
        if (i < 16) at[i + 1] = at[i] + c->count[i];
    }
    for (int i = 0; i < n; i++)
        if (length[i]) c->meaning[at[length[i]]++] = (uint16_t) i;
    return left > 0;
}

static int
zip_code_read (struct zip_source *s, const struct zip_code *c)
{
    int word = 0, first = 0, index = 0;
    for (int i = 1; i < 17; i++) {
        word |= (int) zip_bits (s, 1);
        if (word - first < c->count[i]) return c->meaning[index + word - first];
        index += c->count[i];
        first = (first + c->count[i]) << 1;
        word <<= 1;
        if (s->dry) break;
    }
    return -1;
}

static int
zip_inflate64 (struct zip_source *s, zip_sink *sink, void *arg)
{
    static const uint16_t length_base[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
                                              67, 83, 99, 115, 131, 163, 195, 227, 3 };
    static const unsigned char length_more[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
                                                   4, 4, 4, 4, 5, 5, 5, 5, 16 };
    static const unsigned char order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    struct zip_ring r = { s, sink, arg, 0, 0, 0 };
    struct zip_code text, back;
    unsigned char length[320];
    int last;
    do {
        last = (int) zip_bits (s, 1);
        int kind = (int) zip_bits (s, 2);
        if (s->dry) return ZIP_ENDED;
        if (kind == 0) {
            s->bits = 0;
            s->bits_held = 0;
            unsigned n = zip_bits (s, 16);
            if ((n ^ zip_bits (s, 16)) != 0xffff) return s->dry ? ZIP_ENDED : ZIP_WRONG;
            while (n--) {
                unsigned char c = (unsigned char) zip_bits (s, 8);
                if (s->dry) return ZIP_ENDED;
                if (zip_ring_put (&r, c)) return ZIP_STOPPED;
            }
            continue;
        }
        if (kind == 3) return ZIP_WRONG;
        if (kind == 1) {
            memset (length, 8, 144);
            memset (length + 144, 9, 112);
            memset (length + 256, 7, 24);
            memset (length + 280, 8, 8);
            zip_code_make (&text, length, 288);
            memset (length, 5, 32);
            zip_code_make (&back, length, 32);
        } else {
            int texts = (int) zip_bits (s, 5) + 257, backs = (int) zip_bits (s, 5) + 1, n = (int) zip_bits (s, 4) + 4, i;
            memset (length, 0, 19);
            for (i = 0; i < n; i++) length[order[i]] = (unsigned char) zip_bits (s, 3);
            if (texts > 286 || zip_code_make (&text, length, 19)) return s->dry ? ZIP_ENDED : ZIP_WRONG;
            for (i = 0; i < texts + backs;) {
                int c = zip_code_read (s, &text), again = 1, value = c;
                if (c < 0) return s->dry ? ZIP_ENDED : ZIP_WRONG;
                if (c == 16) {
                    if (!i) return ZIP_WRONG;
                    value = length[i - 1];
                    again = 3 + (int) zip_bits (s, 2);
                } else if (c > 16) {
                    value = 0;
                    again = c == 17 ? 3 + (int) zip_bits (s, 3) : 11 + (int) zip_bits (s, 7);
                }
                if (again > texts + backs - i) return ZIP_WRONG;
                while (again--) length[i++] = (unsigned char) value;
            }
            if (!length[256] || zip_code_make (&text, length, texts) < 0 ||
                zip_code_make (&back, length + texts, backs) < 0) return ZIP_WRONG;
        }
        for (;;) {
            int c = zip_code_read (s, &text);
            if (c < 0) return s->dry ? ZIP_ENDED : ZIP_WRONG;
            if (c == 256) break;
            if (c < 256) {
                if (zip_ring_put (&r, (unsigned char) c)) return ZIP_STOPPED;
                continue;
            }
            if (c > 285) return ZIP_WRONG;
            c -= 257;
            uint32_t n = length_base[c] + (length_more[c] ? zip_bits (s, length_more[c]) : 0);
            int d = zip_code_read (s, &back);
            if (d < 0) return s->dry ? ZIP_ENDED : ZIP_WRONG;
            int more = d < 4 ? 0 : d / 2 - 1;
            uint32_t from = d < 4 ? (uint32_t) d + 1 : (uint32_t) ((2 + (d & 1)) << more) + 1 + (more ? zip_bits (s, more) : 0);
            if (from > r.total) return ZIP_WRONG;
            if (zip_ring_copy (&r, from, n)) return ZIP_STOPPED;
        }
    } while (!last);
    return zip_ring_send (&r) ? ZIP_STOPPED : ZIP_FINE;
}

/* LZW with words of 9 to 13 bits; a word 256 announces a longer size or that unused words are given back. */
static int
zip_unshrink (struct zip_source *s, uint64_t size, zip_sink *sink, void *arg)
{
    enum { WORDS = 8192 };
    struct zip_ring r = { s, sink, arg, 0, 0, 0 };
    uint16_t *parent = xmalloc (WORDS * sizeof *parent);
    unsigned char *last = xmalloc (WORDS), *used = xmalloc (WORDS), *text = xmalloc (WORDS + 1);
    int bits = 9, before = -1, next = 257, status = ZIP_FINE;
    unsigned char first = 0;
    for (int i = 0; i < WORDS; i++) {
        parent[i] = 0xffff;
        last[i] = (unsigned char) i;
        used[i] = i < 257;
    }
    while (r.total < size) {
        int word = (int) zip_bits (s, bits);
        if (s->dry && s->bits_held > 7) { status = ZIP_ENDED; break; }
        if (word == 256) {
            int what = (int) zip_bits (s, bits);
            if (what == 1 && bits < 13) bits++;
            else if (what == 2) {
                unsigned char *kept = text;
                memset (kept, 0, WORDS);
                for (int i = 257; i < WORDS; i++)
                    if (used[i] && parent[i] < WORDS) kept[parent[i]] = 1;
                for (int i = 257; i < WORDS; i++)
                    if (!kept[i]) used[i] = 0;
                next = 257;
            } else { status = s->dry ? ZIP_ENDED : ZIP_WRONG; break; }
            continue;
        }
        int at = WORDS, w = word;
        if (!used[w]) {
            /* The word that is being made now: the text before and its first byte. */
            if (before < 0) { status = ZIP_WRONG; break; }
            text[--at] = first;
            w = before;
        }
        while (w > 256 && at > 1 && used[w] && parent[w] < WORDS) {
            text[--at] = last[w];
            w = parent[w];
        }
        if (w > 255) { status = ZIP_WRONG; break; }
        text[--at] = first = (unsigned char) w;
        for (int i = at; i < WORDS && r.total < size; i++)
            if (zip_ring_put (&r, text[i])) { status = ZIP_STOPPED; goto done; }
        if (before >= 0) {
            while (next < WORDS && used[next]) next++;
            if (next < WORDS) {
                used[next] = 1;
                parent[next] = (uint16_t) before;
                last[next] = first;
            }
        }
        before = word;
    }
    if (status == ZIP_FINE && zip_ring_send (&r)) status = ZIP_STOPPED;
    else if (status != ZIP_FINE) zip_ring_send (&r);
done:
    free (parent);
    free (last);
    free (used);
    free (text);
    return status;
}

/* One of the codes in front of imploded data. Its words are counted from the last one down, so they read inverted. */
static int
zip_implode_code (struct zip_source *s, struct zip_code *c, int n)
{
    unsigned char length[256];
    int at = 0;
    for (int bytes = (int) zip_bits (s, 8) + 1; bytes--;) {
        int size = (int) zip_bits (s, 4) + 1, again = (int) zip_bits (s, 4) + 1;
        if (again > n - at) return -1;
        while (again--) length[at++] = (unsigned char) size;
    }
    return at == n && !zip_code_make (c, length, n) ? 0 : -1;
}

static int
zip_implode_read (struct zip_source *s, const struct zip_code *c)
{
    int word = 0, first = 0, index = 0;
    for (int i = 1; i < 17; i++) {
        word |= (int) !zip_bits (s, 1);
        if (word - first < c->count[i]) return c->meaning[index + word - first];
        index += c->count[i];
        first = (first + c->count[i]) << 1;
        word <<= 1;
    }
    return -1;
}

static int
zip_explode (struct zip_source *s, const struct zip_entry *e, zip_sink *sink, void *arg)
{
    struct zip_ring r = { s, sink, arg, 0, 0, 0 };
    struct zip_code text, length, back;
    int near = e->flags & 2 ? 7 : 6, coded = !!(e->flags & 4);
    if ((coded && zip_implode_code (s, &text, 256)) || zip_implode_code (s, &length, 64) || zip_implode_code (s, &back, 64))
        return s->dry ? ZIP_ENDED : ZIP_WRONG;
    while (r.total < e->size) {
        if (zip_bits (s, 1)) {
            int c = coded ? zip_implode_read (s, &text) : (int) zip_bits (s, 8);
            if (c < 0) return ZIP_WRONG;
            if (zip_ring_put (&r, (unsigned char) c)) return ZIP_STOPPED;
        } else {
            uint32_t low = zip_bits (s, near);
            int high = zip_implode_read (s, &back), n = zip_implode_read (s, &length);
            if (high < 0 || n < 0) return ZIP_WRONG;
            uint32_t many = (uint32_t) n + (coded ? 3 : 2) + (n == 63 ? zip_bits (s, 8) : 0);
            if (many > e->size - r.total) many = (uint32_t) (e->size - r.total);
            if (zip_ring_copy (&r, ((uint32_t) high << near | low) + 1, many)) return ZIP_STOPPED;
        }
        if (s->dry && s->bits_held > 7 && r.total < e->size) return ZIP_ENDED;
    }
    return zip_ring_send (&r) ? ZIP_STOPPED : ZIP_FINE;
}

static int
zip_unpack_old (struct zip_source *s, const struct zip_entry *e, zip_sink *sink, void *arg)
{
    return e->method == 9 ? zip_inflate64 (s, sink, arg) :
           e->method == 1 ? zip_unshrink (s, e->size, sink, arg) : zip_explode (s, e, sink, arg);
}
#endif
