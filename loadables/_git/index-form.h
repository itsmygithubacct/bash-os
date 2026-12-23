/* SPDX-License-Identifier: MIT */
/* _git/index-form.h — the forms an index can have in its file. Part of index.c.
 *
 * Written from gitformat-index(5), git-config(1) and what Git writes.
 *
 * All that works with an index knows one form, the plain one: version 2 or 3,
 * all entries in it, a checksum behind them. bgit_form_plain makes that, in
 * memory, of a file of version 4, or of one that has most of its entries in a
 * shared index. bgit_form_shape puts a plain one into the form the file had and
 * the settings ask for, before it is written.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

struct bgit_form_entry {
    const unsigned char *disk;          /* its 62 bytes, and two more if extended */
    const char *name;
    size_t name_at, name_len;
};

struct bgit_form_file {
    uint32_t version;
    struct bgit_form_entry *entries;
    size_t n;
    char *names;                        /* those of version 4, written out */
    const unsigned char *ext;           /* the extensions, up to the checksum */
    size_t ext_len;
    const unsigned char *link, *untracked;
    size_t link_len, untracked_len;
};

struct bgit_form_out {
    unsigned char *data;
    size_t len, cap;
    int bad;
};

const struct bgit_index_form *(*bgit_index_form_ask) (void);
int (*bgit_index_folder_ask) (const char *tree, bgit_index_entry **out, size_t *n);

static unsigned char *
bgit_form_room (struct bgit_form_out *out, size_t more)
{
    if (out->bad) return NULL;
    if (more > out->cap - out->len) {
        size_t cap = out->cap ? out->cap : 4096;
        while (cap - out->len < more) {
            if (cap > SIZE_MAX / 2) { out->bad = 1; return NULL; }
            cap *= 2;
        }
        unsigned char *grown = realloc (out->data, cap);
        if (!grown) { out->bad = 1; return NULL; }
        out->data = grown;
        out->cap = cap;
    }
    unsigned char *at = out->data + out->len;
    out->len += more;
    return at;
}

static void
bgit_form_add (struct bgit_form_out *out, const void *data, size_t len)
{
    unsigned char *at = bgit_form_room (out, len);
    if (at && len) memcpy (at, data, len);
}

static void
bgit_form_add32 (struct bgit_form_out *out, uint32_t value)
{
    unsigned char *at = bgit_form_room (out, 4);
    if (at) bgit_put_be32 (at, value);
}

static void
bgit_form_release (struct bgit_form_file *file)
{
    free (file->entries);
    free (file->names);
    memset (file, 0, sizeof *file);
}

static int
bgit_form_stage (const struct bgit_form_entry *e)
{
    return (e->disk[60] >> 4) & 3;
}

static int
bgit_form_extended (const struct bgit_form_entry *e)
{
    return (e->disk[60] & 0x40) != 0;
}

static int
bgit_form_cmp (const struct bgit_form_entry *a, const struct bgit_form_entry *b)
{
    int r = strcmp (a->name, b->name);
    return r ? r : bgit_form_stage (a) - bgit_form_stage (b);
}

/* The number version 4 has in front of a name. Moves *AT behind it. */
static int
bgit_form_number (const unsigned char *buf, size_t end, size_t *at, size_t *value)
{
    size_t v;
    if (*at >= end) return -1;
    unsigned c = buf[(*at)++];
    v = c & 0x7f;
    while (c & 0x80) {
        if (v >= (SIZE_MAX >> 8) || *at >= end) return -1;
        c = buf[(*at)++];
        v = ((v + 1) << 7) + (c & 0x7f);
    }
    *value = v;
    return 0;
}

static void
bgit_form_add_number (struct bgit_form_out *out, size_t value)
{
    unsigned char text[16];
    int at = sizeof text;
    text[--at] = value & 0x7f;
    while (value >>= 7) text[--at] = 0x80 | (--value & 0x7f);
    bgit_form_add (out, text + at, sizeof text - at);
}

/* Take the file BUF of LEN bytes apart. FILE borrows from it. */
static int
bgit_form_parse (const unsigned char *buf, size_t len, struct bgit_form_file *file)
{
    memset (file, 0, sizeof *file);
    if (len < 32 || memcmp (buf, "DIRC", 4)) return -1;
    size_t end = len - 20, at = 12, n = bgit_be32 (buf, 8), used = 0, cap = 0;
    size_t before = 0;
    file->version = bgit_be32 (buf, 4);
    if (file->version < 2 || file->version > 4 || n > (end - 12) / 63) return -1;
    if (!(file->entries = calloc (n ? n : 1, sizeof *file->entries))) return -1;
    for (; file->n < n; file->n++) {
        struct bgit_form_entry *e = &file->entries[file->n];
        size_t start = at;
        if (end - at < 63) goto bad;
        e->disk = buf + at;
        size_t said = bgit_be16 (buf, at + 60) & 0xfff, strip = 0, keep = 0;
        at += 62;
        if (bgit_form_extended (e)) {
            if (file->version < 3 || end - at < 3) goto bad;
            at += 2;
        }
        if (file->version == 4) {
            if (bgit_form_number (buf, end, &at, &strip) < 0 || strip > before) goto bad;
            keep = before - strip;
        }
        const unsigned char *nul = at < end ? memchr (buf + at, 0, end - at) : NULL;
        if (!nul) goto bad;
        size_t tail = (size_t) (nul - buf) - at;
        e->name = (const char *) buf + at;
        e->name_len = keep + tail;
        if (said != (e->name_len < 0xfff ? e->name_len : 0xfff)) goto bad;
        at += tail + 1;
        if (file->version == 4) {
            /* A few bytes can stand for a long name: not without a limit. */
            if (e->name_len >= len * 80 + 1048576 - used) goto bad;
            if (used + e->name_len + 1 > cap) {
                size_t more = cap ? cap * 2 : len + 4096;
                while (more < used + e->name_len + 1) more *= 2;
                char *grown = realloc (file->names, more);
                if (!grown) goto bad;
                file->names = grown;
                cap = more;
            }
            if (keep)
                memmove (file->names + used,
                         file->names + file->entries[file->n - 1].name_at, keep);
            memcpy (file->names + used + keep, e->name, tail + 1);
            e->name_at = used;
            used += e->name_len + 1;
            before = e->name_len;
        } else {
            size_t whole = ((at - start) + 7) & ~(size_t) 7;
            if (whole > end - start) goto bad;
            for (; at < start + whole; at++) if (buf[at]) goto bad;
        }
    }
    if (file->version == 4)
        for (size_t i = 0; i < n; i++)
            file->entries[i].name = file->names + file->entries[i].name_at;
    file->ext = buf + at;
    file->ext_len = end - at;
    while (end - at >= 8) {
        size_t size = bgit_be32 (buf, at + 4);
        if (size > end - at - 8) goto bad;
        if (!memcmp (buf + at, "link", 4)) {
            if (file->link || size < 20) goto bad;
            file->link = buf + at + 8;
            file->link_len = size;
        } else if (!memcmp (buf + at, "UNTR", 4)) {
            file->untracked = buf + at + 8;
            file->untracked_len = size;
        }
        at += 8 + size;
    }
    if (at == end) return 0;
bad:
    bgit_form_release (file);
    return -1;
}

/* Is the checksum of BUF right, or not there? An index may go without. */
static int
bgit_form_sound (const unsigned char *buf, size_t len, int need)
{
    static const unsigned char none[20];
    unsigned char sum[20];
    if (!need && !memcmp (buf + len - 20, none, 20)) return 1;
    if (bgit_index_checksum_cached (buf, len)) return 1;
    bgit_index_sha1 (buf, len - 20, sum);
    return !memcmp (sum, buf + len - 20, 20);
}

/* Mark in MAP the ones among N bits, packed as at *AT. */
static int
bgit_form_bits (const unsigned char *data, size_t len, size_t *at,
                unsigned char *map, size_t n)
{
    if (len - *at < 12) return -1;
    size_t bits = bgit_be32 (data, *at), words = bgit_be32 (data, *at + 4);
    const unsigned char *word = data + *at + 8;
    if (words > (len - *at - 12) / 8 || bits > n) return -1;
    *at += 12 + words * 8;
    size_t pos = 0;
    for (size_t i = 0; i < words; ) {
        uint64_t head = (uint64_t) bgit_be32 (word, i * 8) << 32 | bgit_be32 (word, i * 8 + 4);
        size_t run = (size_t) ((head >> 1) & 0xffffffffu) * 64, plain = (size_t) (head >> 33);
        i++;
        if (plain > words - i) return -1;
        if (head & 1) for (size_t k = 0; k < run && pos + k < bits; k++) map[pos + k] = 1;
        pos += run;
        for (; plain; plain--, i++, pos += 64)
            for (int k = 0; k < 64; k++) {
                if (!(word[i * 8 + 7 - k / 8] >> (k % 8) & 1)) continue;
                if (pos + k >= bits) return -1;
                map[pos + k] = 1;
            }
    }
    return 0;
}

/* Pack the N bits of MAP: runs of empty and of full words, and words as they
   are between them. */
static void
bgit_form_add_bits (struct bgit_form_out *out, const unsigned char *map, size_t n)
{
    size_t bits = n, words = 0, start = out->len, head_at = 0;
    while (bits && !map[bits - 1]) bits--;
    size_t all = (bits + 63) / 64;
    bgit_form_add32 (out, (uint32_t) bits);
    bgit_form_add32 (out, 0);
    for (size_t w = 0; w < all || !words; ) {
        uint64_t run = 0, plain = 0;
        int full = 0;
        head_at = words++;
        size_t head = out->len;
        bgit_form_add32 (out, 0);
        bgit_form_add32 (out, 0);
        for (; w < all; w++) {
            size_t ones = 0;
            for (size_t k = w * 64; k < w * 64 + 64 && k < bits; k++) ones += map[k];
            int kind = ones == 64 ? 1 : ones ? 2 : 0;
            if (!plain && kind < 2 && (!run || kind == full)) {
                full = kind;
                run++;
                continue;
            }
            if (kind < 2) break;
            unsigned char *at = bgit_form_room (out, 8);
            if (at) memset (at, 0, 8);
            for (size_t k = 0; at && k < 64 && w * 64 + k < bits; k++)
                if (map[w * 64 + k]) at[7 - k / 8] |= (unsigned char) (1 << (k % 8));
            plain++;
            words++;
        }
        if (out->bad) return;
        uint64_t value = plain << 33 | run << 1 | (uint64_t) full;
        bgit_put_be32 (out->data + head, (uint32_t) (value >> 32));
        bgit_put_be32 (out->data + head + 4, (uint32_t) value);
    }
    bgit_form_add32 (out, (uint32_t) head_at);
    if (!out->bad) bgit_put_be32 (out->data + start + 4, (uint32_t) words);
}

/* The folder in which the shared index of the index PATH is: the one it is in
   itself, or that of the repository when GIT_INDEX_FILE names it. */
static int
bgit_form_shared (const char *path, const unsigned char *id, int own, char *out, size_t outsz)
{
    char hex[41];
    const char *slash = strrchr (path, '/'), *given = getenv ("GIT_INDEX_FILE");
    const struct bgit_index_form *form =
        bgit_index_form_ask && given && !strcmp (given, path) ? bgit_index_form_ask () : NULL;
    bgit_sha_to_hex (id, hex);
    if (form && form->git_dir && !own)
        return snprintf (out, outsz, "%s/sharedindex.%s", form->git_dir, hex) < (int) outsz
               ? 0 : -1;
    return snprintf (out, outsz, "%.*ssharedindex.%s", slash ? (int) (slash + 1 - path) : 0,
                     path, hex) < (int) outsz ? 0 : -1;
}

/* Say what is wrong, with git as it says it. */
static void __attribute__ ((format (printf, 1, 2)))
bgit_form_wrong (const char *format, ...)
{
    char text[8400];
    va_list args;
    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    if (!bgit_index_form_ask) { builtin_error ("%s", text); return; }
    fflush (stdout);
    fprintf (stderr, "fatal: %s\n", text);
}

/* Read the shared index ID of PATH. With LOUD, say what is wrong with it. */
static int
bgit_form_base (const char *path, const unsigned char *id, int loud,
                unsigned char **buf, struct bgit_form_file *base)
{
    char name[4096], first[4096] = "";
    size_t len = 0;
    *buf = NULL;
    for (int own = 0; own < 2 && !*buf; own++) {
        if (bgit_form_shared (path, id, own, name, sizeof name) < 0) return -1;
        if (!own) strcpy (first, name);
        *buf = bgit_index_slurp (name, &len);
        if (!*buf && errno != ENOENT) break;
    }
    if (!*buf) {
        if (loud) bgit_form_wrong ("%s: index file open failed: %s", first, strerror (errno));
        return -1;
    }
    /* Its name is its checksum. */
    if (len < 32 || memcmp (*buf + len - 20, id, 20) || !bgit_form_sound (*buf, len, 1) ||
        bgit_form_parse (*buf, len, base) < 0 || base->link) {
        char hex[41] = "", got[41] = "no checksum";
        bgit_sha_to_hex (id, hex);
        if (len >= 32) bgit_sha_to_hex (*buf + len - 20, got);
        if (loud && strcmp (hex, got))
            bgit_form_wrong ("broken index, expect %s in %s, got %s", hex, name, got);
        else if (loud) bgit_form_wrong ("broken index, %s is damaged", name);
        if (base->entries) bgit_form_release (base);
        free (*buf);
        *buf = NULL;
        return -1;
    }
    /* Git removes shared indexes that nobody has used for some time. */
    utimensat (AT_FDCWD, name, NULL, 0);
    return 0;
}

/* Write E as a plain index has it, under the name of NAMED. */
static void
bgit_form_add_plain (struct bgit_form_out *out, const struct bgit_form_entry *e,
                     const char *name, size_t name_len)
{
    size_t head = bgit_form_extended (e) ? 64 : 62, whole = (head + name_len + 8) & ~(size_t) 7;
    unsigned char *at = bgit_form_room (out, whole);
    if (!at) return;
    memcpy (at, e->disk, head);
    bgit_put_be16 (at + 60, (uint16_t) ((bgit_be16 (e->disk, 60) & 0xf000) |
                                        (name_len < 0xfff ? name_len : 0xfff)));
    memcpy (at + head, name, name_len);
    memset (at + head + name_len, 0, whole - head - name_len);
}

static void
bgit_form_add_checksum (struct bgit_form_out *out, int leave_out)
{
    unsigned char *at = bgit_form_room (out, 20);
    if (!at) return;
    if (leave_out) memset (at, 0, 20);
    else bgit_index_sha1 (out->data, out->len - 20, at);
}

/* All extensions but NOT. Those that count positions in the file or among the
   entries do not outlive a change of form. */
static void
bgit_form_add_extensions (struct bgit_form_out *out, const struct bgit_form_file *file,
                          const char *not)
{
    for (size_t at = 0; at + 8 <= file->ext_len; ) {
        const unsigned char *one = file->ext + at;
        size_t size = 8 + (size_t) bgit_be32 (one, 4);
        if (memcmp (one, "link", 4) && memcmp (one, "EOIE", 4) && memcmp (one, "IEOT", 4) &&
            memcmp (one, "FSMN", 4) && memcmp (one, "sdir", 4) && (!not || memcmp (one, not, 4)))
            bgit_form_add (out, one, size);
        at += size;
    }
}

/* What FILE, whose entries are the replaced ones and the new ones, and its
   shared index BASE make together. */
static int
bgit_form_join (struct bgit_form_out *out, const struct bgit_form_file *file,
                const struct bgit_form_file *base, uint32_t *count)
{
    size_t at = 20, next = 0, total = 0;
    unsigned char *gone = calloc (base->n * 2 + 1, 1), *other = gone + base->n;
    struct bgit_form_entry *kept = calloc (base->n + 1, sizeof *kept), *last = NULL;
    size_t n_kept = 0;
    int rc = -1;
    if (!gone || !kept) goto done;
    if (file->link_len > 20 &&
        (bgit_form_bits (file->link, file->link_len, &at, gone, base->n) < 0 ||
         bgit_form_bits (file->link, file->link_len, &at, other, base->n) < 0 ||
         at != file->link_len))
        goto done;
    for (size_t i = 0; i < base->n; i++) {
        struct bgit_form_entry e = base->entries[i];
        if (other[i]) {
            if (next == file->n) goto done;
            e.disk = file->entries[next].disk;
            if (file->entries[next++].name_len) goto done;
        }
        if (!gone[i]) kept[n_kept++] = e;
    }
    for (size_t i = 0; i < n_kept || next < file->n; total++) {
        struct bgit_form_entry *e;
        if (i == n_kept) e = &file->entries[next++];
        else if (next == file->n) e = &kept[i++];
        else e = bgit_form_cmp (&file->entries[next], &kept[i]) < 0 ? &file->entries[next++]
                 : &kept[i++];
        if (!e->name_len || (last && bgit_form_cmp (last, e) >= 0)) goto done;
        bgit_form_add_plain (out, e, e->name, e->name_len);
        last = e;
    }
    *count = (uint32_t) total;
    rc = out->bad || total > UINT32_MAX ? -1 : 0;
done:
    free (gone);
    free (kept);
    return rc;
}

/* A sparse index has one entry for a whole folder outside the sparse checkout,
   named "folder/", with the id of its tree. Put the files of each such folder
   of the plain index OUT in its place, marked as skipped. The tree cache
   counted the folders and is left out then. */
static int
bgit_form_open_folders (struct bgit_form_out *out, uint32_t *count, int loud)
{
    struct bgit_form_file file;
    struct bgit_form_out whole = { 0 };
    size_t folders = 0, total = 0;
    if (out->bad) return -1;
    bgit_put_be32 (out->data + 8, *count);
    if (bgit_form_parse (out->data, out->len, &file) < 0) return -1;
    for (size_t i = 0; i < file.n; i++)
        folders += bgit_be32 (file.entries[i].disk, 24) == 040000;
    if (!folders) { bgit_form_release (&file); return 0; }
    int rc = -1;
    bgit_form_add (&whole, "DIRC", 4);
    bgit_form_add32 (&whole, 3);
    bgit_form_add32 (&whole, 0);
    for (size_t i = 0; i < file.n; i++) {
        const struct bgit_form_entry *e = &file.entries[i];
        bgit_index_entry *in = NULL;
        size_t n = 0;
        if (bgit_be32 (e->disk, 24) != 040000) {
            bgit_form_add_plain (&whole, e, e->name, e->name_len);
            total++;
            continue;
        }
        if (e->name_len < 2 || e->name[e->name_len - 1] != '/' || bgit_form_stage (e)) goto done;
        char hex[41];
        bgit_sha_to_hex (e->disk + 40, hex);
        if (!bgit_index_folder_ask || bgit_index_folder_ask (hex, &in, &n) < 0) {
            if (loud)
                bgit_form_wrong ("the tree %s of '%s' in the sparse index cannot be read",
                                 hex, e->name);
            bgit_form_release (&file);
            free (whole.data);
            return -2;
        }
        for (size_t k = 0; k < n; k++) {
            size_t tail = strlen (in[k].path), len = e->name_len + tail;
            unsigned char disk[64] = { 0 };
            struct bgit_form_entry one = { .disk = disk };
            char *name = malloc (len + 1);
            if (!name) { whole.bad = 1; break; }
            memcpy (name, e->name, e->name_len);
            memcpy (name + e->name_len, in[k].path, tail + 1);
            bgit_put_be32 (disk + 24, in[k].mode);
            memcpy (disk + 40, in[k].sha, 20);
            bgit_put_be16 (disk + 60, 0x4000);
            bgit_put_be16 (disk + 62, BGIT_SKIP_WORKTREE);
            bgit_form_add_plain (&whole, &one, name, len);
            free (name);
        }
        total += n;
        bgit_index_free_entries (in, n);
    }
    bgit_form_add_extensions (&whole, &file, "TREE");
    bgit_form_add_checksum (&whole, 1);
    if (whole.bad || total > UINT32_MAX) goto done;
    *count = (uint32_t) total;
    free (out->data);
    *out = whole;
    whole.data = NULL;
    rc = 0;
done:
    bgit_form_release (&file);
    free (whole.data);
    return rc;
}

/* Replace the index *BUF, which PATH holds, by a plain one with the same in it.
   Its new checksum is left out. Returns 0, or -1; says so with LOUD. */
static int
bgit_form_plain (const char *path, unsigned char **buf, size_t *len, int loud)
{
    static const unsigned char none[20];
    struct bgit_form_file file, base;
    struct bgit_form_out out = { 0 };
    unsigned char *shared = NULL;
    uint32_t count;
    memset (&base, 0, sizeof base);
    if (!bgit_form_sound (*buf, *len, 0)) {
        if (loud) bgit_form_wrong ("index checksum mismatch");
        return -1;
    }
    if (bgit_form_parse (*buf, *len, &file) < 0) {
        if (loud) bgit_form_wrong ("%s: damaged index", path);
        return -1;
    }
    int joined = file.link && memcmp (file.link, none, 20);
    if (joined && bgit_form_base (path, file.link, loud, &shared, &base) < 0) {
        bgit_form_release (&file);
        return -1;
    }
    bgit_form_add (&out, "DIRC", 4);
    bgit_form_add32 (&out, 3);
    bgit_form_add32 (&out, 0);
    count = (uint32_t) file.n;
    int rc = 0;
    if (joined) rc = bgit_form_join (&out, &file, &base, &count);
    else
        for (size_t i = 0; !rc && i < file.n; i++) {
            const struct bgit_form_entry *e = &file.entries[i];
            /* Without a shared index there is none an empty name could be in. */
            if (!e->name_len) rc = -1;
            else bgit_form_add_plain (&out, e, e->name, e->name_len);
        }
    bgit_form_add_extensions (&out, &file, NULL);
    bgit_form_add_checksum (&out, 1);
    if (out.bad) rc = -1;
    if (!rc) rc = bgit_form_open_folders (&out, &count, loud);
    if (!rc) {
        bgit_put_be32 (out.data + 8, count);
        free (*buf);
        *buf = out.data;
        *len = out.len;
    } else {
        if (loud && rc != -2) bgit_form_wrong ("%s: damaged index", path);
        rc = -1;
        free (out.data);
    }
    bgit_form_release (&file);
    if (joined) bgit_form_release (&base);
    free (shared);
    return rc;
}

/* A file of its own in the folder of NAME, then under that name. */
static int
bgit_form_put_shared (const char *name, const struct bgit_form_out *out)
{
    char tmp[4096];
    const char *slash = strrchr (name, '/');
    if (snprintf (tmp, sizeof tmp, "%.*ssharedindex_XXXXXX",
                  slash ? (int) (slash + 1 - name) : 0, name) >= (int) sizeof tmp)
        return -1;
    int fd = mkstemp (tmp);
    if (fd < 0) return -1;
    fchmod (fd, bgit_file_mode (0666));
    bgit_share (tmp);
    int bad = 0;
    for (size_t at = 0; !bad && at < out->len; ) {
        ssize_t w = write (fd, out->data + at, out->len - at);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) bad = 1;
        else at += (size_t) w;
    }
    if (!bad && bgit_loose_settle_with (fd, tmp, BGIT_SYNC_INDEX) < 0) bad = 1;
    if (close (fd) < 0) bad = 1;
    if (bad || rename (tmp, name) < 0) {
        int why = errno;
        unlink (tmp);
        errno = why;
        return -1;
    }
    return 0;
}

/* Remove the shared indexes beside NAME that were not used since WHEN. */
static void
bgit_form_expire (const char *name, time_t when)
{
    char full[4096];
    const char *slash = strrchr (name, '/');
    int len = slash ? (int) (slash - name) : 1;
    snprintf (full, sizeof full, "%.*s", len, slash ? name : ".");
    DIR *dir = opendir (full);
    if (!dir) return;
    for (struct dirent *e; (e = readdir (dir)); ) {
        struct stat st;
        if (strncmp (e->d_name, "sharedindex.", 12) || strlen (e->d_name) != 52 ||
            (slash && !strcmp (e->d_name, slash + 1)) ||
            snprintf (full, sizeof full, "%.*s/%s", len, slash ? name : ".", e->d_name) >=
                (int) sizeof full)
            continue;
        if (lstat (full, &st) == 0 && S_ISREG (st.st_mode) && st.st_mtim.tv_sec <= when)
            unlink (full);
    }
    closedir (dir);
}

static void
bgit_form_add_entries (struct bgit_form_out *out, uint32_t version,
                       const struct bgit_form_entry *entries, size_t n)
{
    uint32_t least = 2;
    for (size_t i = 0; i < n; i++) if (bgit_form_extended (&entries[i])) least = 3;
    bgit_form_add (out, "DIRC", 4);
    bgit_form_add32 (out, version == 4 ? 4 : least);
    bgit_form_add32 (out, (uint32_t) n);
    const char *before = "";
    size_t before_len = 0;
    for (size_t i = 0; i < n; i++) {
        const struct bgit_form_entry *e = &entries[i];
        if (version != 4) {
            bgit_form_add_plain (out, e, e->name, e->name_len);
            continue;
        }
        size_t same = 0, head = bgit_form_extended (e) ? 64 : 62;
        while (same < before_len && same < e->name_len && before[same] == e->name[same]) same++;
        unsigned char *at = bgit_form_room (out, head);
        if (!at) return;
        memcpy (at, e->disk, head);
        bgit_put_be16 (at + 60, (uint16_t) ((bgit_be16 (e->disk, 60) & 0xf000) |
                                            (e->name_len < 0xfff ? e->name_len : 0xfff)));
        bgit_form_add_number (out, before_len - same);
        bgit_form_add (out, e->name + same, e->name_len - same);
        bgit_form_add (out, "", 1);
        before = e->name;
        before_len = e->name_len;
    }
}

/* Do two entries of one name say the same? */
static int
bgit_form_same (const struct bgit_form_entry *a, const struct bgit_form_entry *b)
{
    return !memcmp (a->disk, b->disk, 60) &&
           !((bgit_be16 (a->disk, 60) ^ bgit_be16 (b->disk, 60)) & 0xf000) &&
           (!bgit_form_extended (a) || !memcmp (a->disk + 62, b->disk + 62, 2));
}

/* An untracked cache that has nothing in it yet, for Git to fill: that of OLD
   without its folders. What was in it can be out of date, after a change of
   which entries there are. */
static void
bgit_form_add_untracked (struct bgit_form_out *out, const struct bgit_index_form *form,
                         const unsigned char *old, size_t old_len)
{
    size_t at = 0, who = 0;
    if (old && bgit_form_number (old, old_len, &at, &who) == 0 && who <= old_len - at &&
        old_len - at - who > 116) {
        at += who + 116;
        const unsigned char *nul = memchr (old + at, 0, old_len - at);
        if (nul) {
            at = (size_t) (nul - old) + 1;
            bgit_form_add (out, "UNTR", 4);
            bgit_form_add32 (out, (uint32_t) at + 1);
            bgit_form_add (out, old, at);
            bgit_form_add (out, "", 1);
            return;
        }
    }
    if (!form || !form->place) return;
    struct bgit_form_out body = { 0 };
    bgit_form_add_number (&body, strlen (form->place) + 1);
    bgit_form_add (&body, form->place, strlen (form->place) + 1);
    unsigned char *zero = bgit_form_room (&body, 116);
    if (zero) {
        memset (zero, 0, 116);
        zero[75] = 6;           /* folders and empty ones as Git asks for them */
    }
    bgit_form_add (&body, ".gitignore\0", 12);
    if (!body.bad) {
        bgit_form_add (out, "UNTR", 4);
        bgit_form_add32 (out, (uint32_t) body.len);
        bgit_form_add (out, body.data, body.len);
    }
    free (body.data);
}

/* Give the plain index *BUF the form in which PATH is to have it, with its
   checksum. Returns 0, or -1. */
static int
bgit_form_shape (const char *path, unsigned char **buf, size_t *len, int loud)
{
    static const unsigned char none[20];
    const struct bgit_index_form *form = bgit_index_form_ask ? bgit_index_form_ask () : NULL;
    const char *base_name = strrchr (path, '/'), *given = getenv ("GIT_INDEX_FILE");
    if (form && form->refused) return -1;
    struct bgit_form_file old, now, shared;
    size_t old_len = 0, shared_len = 0;
    unsigned char *old_buf = form ? bgit_index_slurp (path, &old_len) : NULL, *shared_buf = NULL;
    int rc = 0;
    memset (&shared, 0, sizeof shared);
    if (!old_buf || bgit_form_parse (old_buf, old_len, &old) < 0) memset (&old, 0, sizeof old);
    uint32_t version = form && form->version ? (uint32_t) form->version
                       : old.version ? old.version : form ? (uint32_t) form->new_version : 2;
    int untracked = !form || form->untracked == 0 ? 0
                    : form->untracked > 0 || old.untracked != NULL;
    /* An index that is made for a hook or for one commit stays in one piece. */
    base_name = base_name ? base_name + 1 : path;
    int split = form && (!strcmp (base_name, "index") || (given && !strcmp (given, path))) &&
                (form->split < 0 ? old.link != NULL : form->split);
    memset (&now, 0, sizeof now);
    if (form && (version == 4 || split || untracked || old.untracked) &&
        bgit_form_parse (*buf, *len, &now) < 0) {
        rc = -1;
        goto done;
    }
    if (version != 4 && !split && (now.untracked != NULL) == untracked) {
        /* It has that form. */
        if (form && form->skip_hash) memset (*buf + *len - 20, 0, 20);
        else bgit_index_sha1 (*buf, *len - 20, *buf + *len - 20);
        goto done;
    }

    struct bgit_form_out out = { 0 };
    if (split) {
        unsigned char *map = NULL, id[20];
        struct bgit_form_entry *own = calloc (now.n + 1, sizeof *own);
        size_t n_own = 0;
        int have = old.link && memcmp (old.link, none, 20) && !form->rebase &&
                   bgit_form_base (path, old.link, 0, &shared_buf, &shared) == 0;
        if (have) memcpy (id, old.link, 20);
        for (int again = 0; own && again < 2; again++) {
            if (!have) {
                /* All that is in the index now goes into a new one. It always
                   has a checksum: it is named by it. */
                struct bgit_form_out all = { 0 };
                char name[4096];
                bgit_form_add_entries (&all, version, now.entries, now.n);
                bgit_form_add_checksum (&all, 0);
                if (shared_buf) bgit_form_release (&shared);
                free (shared_buf);
                shared_buf = all.data;
                shared_len = all.len;
                if (!all.bad) memcpy (id, all.data + all.len - 20, 20);
                if (all.bad || bgit_form_shared (path, id, 0, name, sizeof name) < 0 ||
                    bgit_form_parse (shared_buf, shared_len, &shared) < 0 ||
                    bgit_form_put_shared (name, &all) < 0) {
                    if (loud)
                        bgit_form_wrong ("cannot write the shared index: %s", strerror (errno));
                    rc = -1;
                    break;
                }
                /* The one of a hook or of a script does not know what the index of
                   the repository still needs. */
                if (form->expires && !given) bgit_form_expire (name, form->expire);
            }
            free (map);
            if (!(map = calloc (shared.n * 2 + 1, 1))) { rc = -1; break; }
            size_t i = 0, k = 0;
            n_own = 0;
            /* First those that stand in for one of the shared index ... */
            while (i < shared.n || k < now.n) {
                int r = i == shared.n ? 1 : k == now.n ? -1
                        : bgit_form_cmp (&shared.entries[i], &now.entries[k]);
                if (r < 0) map[i++] = 1;
                else if (r > 0) k++;
                else {
                    if (!bgit_form_same (&shared.entries[i], &now.entries[k])) {
                        map[shared.n + i] = 1;
                        own[n_own] = now.entries[k];
                        own[n_own].name = "";
                        own[n_own++].name_len = 0;
                    }
                    i++, k++;
                }
            }
            /* ... then the new ones. */
            for (i = k = 0; k < now.n; ) {
                int r = i == shared.n ? 1
                        : bgit_form_cmp (&shared.entries[i], &now.entries[k]);
                if (r <= 0) i++;
                if (r >= 0) {
                    if (r > 0) own[n_own++] = now.entries[k];
                    k++;
                }
            }
            if (!have || form->percent >= 100 ||
                (form->percent && n_own * 100 <= (size_t) form->percent * now.n))
                break;
            have = 0;
        }
        if (!own) rc = -1;
        if (!rc) {
            bgit_form_add_entries (&out, version, own, n_own);
            bgit_form_add (&out, "link", 4);
            size_t size_at = out.len;
            bgit_form_add32 (&out, 0);
            bgit_form_add (&out, id, 20);
            bgit_form_add_bits (&out, map, shared.n);
            bgit_form_add_bits (&out, map + shared.n, shared.n);
            if (!out.bad) bgit_put_be32 (out.data + size_at, (uint32_t) (out.len - size_at - 4));
        }
        free (own);
        free (map);
    } else bgit_form_add_entries (&out, version, now.entries, now.n);
    if (!rc) {
        bgit_form_add_extensions (&out, &now, untracked ? NULL : "UNTR");
        if (untracked && !now.untracked)
            bgit_form_add_untracked (&out, form, old.untracked, old.untracked_len);
        bgit_form_add_checksum (&out, form->skip_hash);
        if (out.bad) rc = -1;
    }
    if (rc) free (out.data);
    else {
        free (*buf);
        *buf = out.data;
        *len = out.len;
    }
done:
    if (now.entries) bgit_form_release (&now);
    if (shared.entries) bgit_form_release (&shared);
    if (old.entries) bgit_form_release (&old);
    free (shared_buf);
    free (old_buf);
    return rc;
}
