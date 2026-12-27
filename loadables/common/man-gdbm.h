/* SPDX-License-Identifier: MIT */
/* Raw records for accessdb and mandb. See mi_visit_gdbm for the disk layout. */
struct mg_item {
    char *key, *value;
    uint32_t hash;
};

struct mg_table {
    struct mg_item *items;
    size_t used, room, bytes;
};

static void
mg_add (struct mg_table *t, char *key, char *value)
{
    if (t->used == t->room) {
        t->room = t->room ? t->room * 2 : 128;
        t->items = xrealloc (t->items, t->room * sizeof *t->items);
    }
    /* Measured with one-letter substitutions in keys of increasing length.
       Both lengths include the trailing zero in man-db. Debian's GDBM
       sign-extends each byte before the unsigned shift, including UTF-8. */
    size_t n = strlen (key) + 1;
    uint32_t h = n * 0x238f13afu;
    for (size_t i = 0; i < n; i++)
        h += (uint32_t) (signed char) key[i] << (i * 5 % 24);
    h = (h * 1103515243u + 12345u) & INT32_MAX;
    t->items[t->used++] = (struct mg_item) { key, value, h };
    t->bytes += n + strlen (value) + 1;
}

static void
mg_collect (void *context, const char *key, size_t n, const char *value, size_t len)
{
    struct mg_table *t = context;
    if (n && n < 65536 && len < BM_MOST && t->bytes + n + len < 256u << 20 && t->used < 1000000)
        mg_add (t, mi_copy (key, n), mi_copy (value, len));
}

static int
mg_compare (const void *a, const void *b)
{
    return strcmp (((const struct mg_item *) a)->key, ((const struct mg_item *) b)->key);
}

static int
mg_dump (const char *path)
{
    struct mg_table t = { 0 };
    errno = 0;
    if (mi_visit_gdbm (&t, path, mg_collect)) {
        int e = errno;
        fprintf (stderr, "accessdb: can't open %s for reading%s%s\n", path,
                 e ? ": " : "", e ? strerror (e) : "");
        return 2;
    }
    if (t.used) qsort (t.items, t.used, sizeof *t.items, mg_compare);
    for (size_t i = 0; i < t.used; i++) {
        struct mg_item *r = &t.items[i];
        for (char *p = r->key; *p; p++) if (*p == '\t') *p = '~';
        for (char *p = r->value; *p; p++) if (*p == '\t') *p = ' ';
        printf ("%s -> \"%s\"\n", r->key, r->value);
    }
    return 0;
}

/* One directory entry per bucket. Increase depth until every bucket can
   hold all its records. No overflow pages or recycled blocks are needed
   when writing a fresh snapshot. */
enum { MG_BLOCK = 4096, MG_SLOTS = 166 };
struct mg_slot {
    uint32_t hash;
    char prefix[4];
    uint64_t offset;
    uint32_t key, value;
};
struct mg_bucket {
    uint64_t unused[13];
    uint32_t depth, count;
    struct mg_slot slots[MG_SLOTS];
};
_Static_assert (sizeof (struct mg_bucket) == MG_BLOCK, "gdbm bucket size");

static int
mg_write (FILE *out, struct mg_table *t)
{
    unsigned bits = 0, width = 1;
    unsigned *counts;
    for (;;) {
        counts = calloc (width, sizeof *counts);
        if (!counts) return -1;
        size_t i = 0;
        for (; i < t->used; i++)
            if (++counts[t->items[i].hash >> (31 - bits)] > MG_SLOTS) break;
        free (counts);
        if (i == t->used) break;
        if (++bits > 15) { errno = EFBIG; return -1; }
        width *= 2;
    }
    unsigned depth = bits < 9 ? 9 : bits, entries = 1u << depth;
    uint64_t base = MG_BLOCK + entries * 8, pos = base + (uint64_t) width * MG_BLOCK;
    uint64_t end = (pos + t->bytes + MG_BLOCK - 1) & ~(uint64_t) (MG_BLOCK - 1);
    uint32_t header[MG_BLOCK / 4] = { 0x13579acf, MG_BLOCK, 0, 0, entries * 8, depth,
                                     MG_BLOCK, MG_SLOTS, 0, 0, 252 };
    uint64_t directory = MG_BLOCK;
    memcpy (header + 2, &directory, 8);
    memcpy (header + 8, &end, 8);
    if (!fwrite (header, sizeof header, 1, out)) return -1;
    for (unsigned i = 0; i < entries; i++) {
        uint64_t b = base + (i >> (depth - bits)) * MG_BLOCK;
        if (!fwrite (&b, 8, 1, out)) return -1;
    }
    struct mg_bucket *buckets = calloc (width, MG_BLOCK);
    if (!buckets) return -1;
    for (unsigned i = 0; i < width; i++) {
        buckets[i].depth = bits;
        for (int j = 0; j < MG_SLOTS; j++) buckets[i].slots[j].hash = UINT32_MAX;
    }
    for (size_t i = 0; i < t->used; i++) {
        struct mg_item *r = &t->items[i];
        struct mg_bucket *b = buckets + (r->hash >> (31 - bits));
        unsigned j = r->hash % MG_SLOTS;
        while (b->slots[j].hash != UINT32_MAX) j = (j + 1) % MG_SLOTS;
        struct mg_slot *s = b->slots + j;
        b->count++;
        s->hash = r->hash;
        s->offset = pos;
        s->key = strlen (r->key) + 1;
        s->value = strlen (r->value) + 1;
        memcpy (s->prefix, r->key, s->key < 4 ? s->key : 4);
        pos += s->key + s->value;
    }
    size_t written = fwrite (buckets, MG_BLOCK, width, out);
    free (buckets);
    if (written != width) return -1;
    for (size_t i = 0; i < t->used; i++) {
        struct mg_item *r = &t->items[i];
        if (!fwrite (r->key, strlen (r->key) + 1, 1, out) ||
            !fwrite (r->value, strlen (r->value) + 1, 1, out)) return -1;
    }
    while (pos++ < end) if (putc (0, out) == EOF) return -1;
    return 0;
}
