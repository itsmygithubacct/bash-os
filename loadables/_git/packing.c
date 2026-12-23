/* SPDX-License-Identifier: MIT */
/* _git/packing.c — making a pack out of objects a store holds. See
 * packing.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "idset.h"
#include "odb.h"
#include "pack.h"
#include "packing.h"

/* How an object goes into the pack. */
enum {
    BGIT_PUT_NEW,                /* compressed here */
    BGIT_PUT_WHOLE,              /* the bytes an older pack has it in */
    BGIT_PUT_DELTA,              /* and its delta, whose base comes too */
    BGIT_PUT_MADE                /* a delta made here */
};

struct bgit_put {
    unsigned char sha[20];
    int how;
    int type;                    /* as a pack numbers the four kinds */
    size_t size;
    uint32_t name;
    int packed;                  /* AT says where in an older pack */
    bgit_packed at;
    uint64_t data;               /* where its compressed bytes begin there */
    uint64_t raw;                /* the size its header gives: a delta's own */
    size_t base;                 /* what the delta is against */
    int depth;                   /* how many deltas it stands on */
    int above;                   /* and how many may stand on it */
    unsigned char *made;         /* a delta made here, compressed */
    size_t made_len, delta_len;
    uint64_t off;                /* where it went; 0 until then */
};

struct bgit_put_work {
    bgit_packing *packing;
    struct bgit_put *puts;
    size_t cap;
};

static int
bgit_put_type (enum bgit_type type)
{
    return type == BGIT_COMMIT ? BGIT_PACK_COMMIT
         : type == BGIT_TREE ? BGIT_PACK_TREE
         : type == BGIT_BLOB ? BGIT_PACK_BLOB : BGIT_PACK_TAG;
}

/* An object's content, whichever way it is kept. */
static int
bgit_put_read (struct bgit_put_work *work, struct bgit_put *put,
               unsigned char **data, size_t *len)
{
    enum bgit_type type;
    char hex[41];
    bgit_sha_to_hex (put->sha, hex);
    if (bgit_odb_read (work->packing->odb, hex, &type, data, len) < 0) {
        memcpy (work->packing->failed, hex, 41);
        return -1;
    }
    /* A pack that is damaged can give another object than the one asked for,
       whole in itself. What it is called says so. */
    char real[41];
    if (bgit_write_object (NULL, bgit_type_name (type), *data, *len, 0,
                           real) < 0 || strcmp (real, hex)) {
        free (*data);
        *data = NULL;
        memcpy (work->packing->failed, hex, 41);
        return -1;
    }
    put->type = bgit_put_type (type);
    put->size = *len;
    return 0;
}

/* Find an object in the older packs, and see whether it can go as it is. */
static void
bgit_put_locate (struct bgit_put_work *work, const bgit_idset *set,
                 struct bgit_put *put)
{
    bgit_odb *odb = work->packing->odb;
    int type;
    uint64_t base_off;
    unsigned char base[20];
    put->how = BGIT_PUT_NEW;
    if (bgit_odb_locate (odb, put->sha, &put->at) < 0 ||
        bgit_pack_read_obj_header (put->at.pack, put->at.end, put->at.off,
                                   &type, &put->raw, &put->data) < 0)
        return;
    put->packed = 1;
    if (type != BGIT_PACK_OFS_DELTA && type != BGIT_PACK_REF_DELTA) {
        put->how = BGIT_PUT_WHOLE;
        put->type = type;
        put->size = (size_t) put->raw;
        return;
    }
    if (type == BGIT_PACK_REF_DELTA) {
        if (put->at.end - put->data < 20) return;
        memcpy (base, put->at.pack + put->data, 20);
        put->data += 20;
    } else if (bgit_pack_base_at (put->at.pack, put->at.end, put->at.off,
                                  &put->data, &base_off) < 0 ||
               bgit_odb_id_at (odb, &put->at, base_off, base) < 0)
        return;
    long which = bgit_idset_find (set, base);
    if (which < 0) return;
    put->base = (size_t) which;
    put->how = BGIT_PUT_DELTA;
}

/* How long the chains are that came along. One that is too long, or goes
   round because two packs each hold the other's base, is cut here. */
static int
bgit_put_chains (struct bgit_put *puts, size_t n)
{
    enum { NOT_YET = -1, UNDER_WAY = -2 };
    size_t *way = malloc ((n ? n : 1) * sizeof *way);
    if (!way) return -1;
    for (size_t i = 0; i < n; i++)
        puts[i].depth = puts[i].how == BGIT_PUT_DELTA ? NOT_YET : 0;
    for (size_t i = 0; i < n; i++) {
        /* Down to one that is settled, and count from there back up. */
        size_t at = i, n_way = 0;
        for (; puts[at].depth == NOT_YET; at = puts[at].base) {
            puts[at].depth = UNDER_WAY;
            way[n_way++] = at;
        }
        if (puts[at].depth == UNDER_WAY) {
            puts[at].how = BGIT_PUT_NEW;
            puts[at].depth = 0;
        }
        while (n_way) {
            struct bgit_put *put = &puts[way[--n_way]];
            if (put->depth != UNDER_WAY) continue;
            put->depth = puts[put->base].depth + 1;
            if (put->depth <= BGIT_PACK_DEPTH) continue;
            put->how = BGIT_PUT_NEW;
            put->depth = 0;
        }
    }
    free (way);
    for (size_t i = 0; i < n; i++) {
        int height = 1;
        for (size_t at = i; puts[at].how == BGIT_PUT_DELTA; height++) {
            at = puts[at].base;
            if (puts[at].above >= height) break;
            puts[at].above = height;
        }
    }
    return 0;
}

/* One of the objects gone by, kept to hold the next ones against. The index
   over its bytes is made once and asked many times. */
struct bgit_put_held {
    struct bgit_put *put;
    int state;                   /* 0 not read yet, 1 read, -1 unreadable */
    unsigned char *content;
    size_t len;
    bgit_delta_index *index;
};

static int
bgit_put_have (struct bgit_put_work *work, struct bgit_put_held *held)
{
    if (!held->state)
        held->state = bgit_put_read (work, held->put, &held->content,
                                     &held->len) < 0 ? -1 : 1;
    return held->state;
}

/* Like with like, then by name, then the larger first: two objects of a kind
   that are nearly the same are then near each other, which is what gives a
   window of ten anything to find. git orders a pack this way for the same
   reason. Everything else equal, the order they were named in, which walks a
   history from its tip. */
static int
bgit_put_order (const void *one, const void *two)
{
    const struct bgit_put *a = *(struct bgit_put *const *) one;
    const struct bgit_put *b = *(struct bgit_put *const *) two;
    if (a->type != b->type) return a->type > b->type ? -1 : 1;
    if (a->name != b->name) return a->name > b->name ? -1 : 1;
    if (a->size != b->size) return a->size > b->size ? -1 : 1;
    return a < b ? -1 : a > b;
}

/* The smallest delta for one object against those held, newest first. A delta
   has to be half the object or better to be worth the base it drags along. */
static int
bgit_put_search (struct bgit_put_work *work, struct bgit_put_held *window,
                 size_t n_window, struct bgit_put_held *now)
{
    struct bgit_put *put = now->put;
    unsigned char *delta = NULL;
    size_t delta_len = 0, against = 0;
    for (size_t j = n_window; j-- > 0;) {
        struct bgit_put *other = window[j].put;
        if (other->type != put->type) break;
        /* Two that one pack has whole were held against each other when that
           pack was made. */
        if (other->how == BGIT_PUT_WHOLE && put->how == BGIT_PUT_WHOLE &&
            other->at.pack == put->at.pack)
            continue;
        if (other->depth + 1 + put->above > BGIT_PACK_DEPTH) continue;
        /* What a delta has to beat: half the object, less the twenty bytes a
           base costs to name, and less again for a base that already stands
           deep in a chain — which is how git keeps the chains from growing
           without end. A base far smaller than the object cannot get there,
           and is not tried. */
        size_t max = delta ? delta_len - 1
                           : (put->size > 40 ? put->size / 2 - 20 : 0);
        max = max * (size_t) (BGIT_PACK_DEPTH - other->depth) / BGIT_PACK_DEPTH;
        if (!max) continue;
        if (other->size < put->size && put->size - other->size >= max) continue;
        if (bgit_put_have (work, now) < 0) return -1;
        if (bgit_put_have (work, &window[j]) < 0) return -1;
        if (!window[j].index) {
            window[j].index = bgit_delta_index_create (window[j].content,
                                                       window[j].len);
            if (!window[j].index) continue;    /* too small to be a base */
        }
        unsigned char *tried = NULL;
        size_t tried_len = 0;
        if (bgit_delta_create (window[j].index, now->content, now->len, max,
                               &tried, &tried_len) < 0)
            continue;
        free (delta);
        delta = tried;
        delta_len = tried_len;
        against = j;
    }
    if (!delta) return 0;
    int rc = bgit_deflate (delta, delta_len, Z_DEFAULT_COMPRESSION, &put->made, &put->made_len);
    free (delta);
    if (rc < 0) return -1;
    put->how = BGIT_PUT_MADE;
    put->delta_len = delta_len;
    put->base = (size_t) (window[against].put - work->puts);
    put->depth = window[against].put->depth + 1;
    return 0;
}

/* Work out deltas for what has none. */
static int
bgit_put_window (struct bgit_put_work *work)
{
    size_t n = work->packing->n, n_list = 0, n_window = 0;
    int rc = 0, any = 0;
    struct bgit_put **list = malloc ((n ? n : 1) * sizeof *list);
    if (!list) return -1;
    const unsigned char *pack = NULL;
    for (size_t i = 0; i < n; i++) {
        struct bgit_put *put = &work->puts[i];
        if (put->how == BGIT_PUT_DELTA) continue;
        /* One pack on its own has nothing more to give. */
        if (put->how == BGIT_PUT_NEW) any = 1;
        else if (!pack) pack = put->at.pack;
        else if (pack != put->at.pack) any = 1;
        list[n_list++] = put;
    }
    if (!any) n_list = 0;
    for (size_t i = 0; i < n_list && !rc; i++) {
        struct bgit_put *put = list[i];
        if (put->how != BGIT_PUT_NEW) continue;
        unsigned char *content = NULL;
        size_t len = 0;
        rc = bgit_put_read (work, put, &content, &len);
        free (content);
    }
    if (n_list > 1) qsort (list, n_list, sizeof *list, bgit_put_order);

    struct bgit_put_held window[BGIT_PACK_WINDOW + 1];
    memset (window, 0, sizeof window);
    for (size_t i = 0; i < n_list && !rc; i++) {
        struct bgit_put_held *now = &window[n_window];
        now->put = list[i];
        rc = bgit_put_search (work, window, n_window, now);
        if (n_window < BGIT_PACK_WINDOW) { n_window++; continue; }
        free (window[0].content);
        bgit_delta_index_free (window[0].index);
        memmove (window, window + 1, BGIT_PACK_WINDOW * sizeof *window);
        memset (&window[BGIT_PACK_WINDOW], 0, sizeof *window);
    }
    for (size_t i = 0; i <= BGIT_PACK_WINDOW; i++) {
        free (window[i].content);
        bgit_delta_index_free (window[i].index);
    }
    free (list);
    return rc;
}

static int
bgit_put_bytes (struct bgit_put_work *work, const void *bytes, size_t n)
{
    return bgit_pack_buf_append (&work->packing->body, &work->packing->len,
                                 &work->cap, bytes, n);
}

/* The front of an object: its header, and for a delta what it is against. */
static int
bgit_put_header (struct bgit_put_work *work, const struct bgit_put *put,
                 int delta, size_t size)
{
    const struct bgit_put *base = delta ? &work->puts[put->base] : NULL;
    int ofs = work->packing->ofs_ok;
    unsigned char header[16];
    size_t len = 0;
    bgit_pack_encode_obj_header (!delta ? put->type : ofs ? BGIT_PACK_OFS_DELTA
                                                          : BGIT_PACK_REF_DELTA,
                                 size, header, &len);
    if (bgit_put_bytes (work, header, len) < 0) return -1;
    if (!delta) return 0;
    if (!ofs) return bgit_put_bytes (work, base->sha, 20);
    /* How far back the base is, seven bits to a byte, high bits first, each
       byte after the first standing for one more. */
    unsigned char back[16];
    size_t at = sizeof back - 1;
    uint64_t distance = put->off - base->off;
    back[at] = (unsigned char) (distance & 127);
    while ((distance >>= 7))
        back[--at] = (unsigned char) (128 | (--distance & 127));
    return bgit_put_bytes (work, back + at, sizeof back - at);
}

/* Put one object into the pack, after the one it leans on. */
static int
bgit_put_write (struct bgit_put_work *work, struct bgit_put *put)
{
    if (put->off) return 0;
    int delta = put->how == BGIT_PUT_DELTA || put->how == BGIT_PUT_MADE;
    if (delta && bgit_put_write (work, &work->puts[put->base]) < 0) return -1;
    bgit_packing *packing = work->packing;
    int rc = 0;
    /* What an older pack holds goes over only as that pack's index vouches
       for it. A copy that is damaged is left, and the object read again: from
       another pack or a loose file, or not at all, and then nothing is made. */
    if ((put->how == BGIT_PUT_DELTA || put->how == BGIT_PUT_WHOLE) &&
        bgit_pack_crc32 (put->at.pack + put->at.off,
                         (size_t) (put->at.end - put->at.off)) != put->at.crc)
        put->how = BGIT_PUT_NEW;
    put->off = packing->len;
    if (put->how == BGIT_PUT_WHOLE)
        rc = bgit_put_bytes (work, put->at.pack + put->at.off,
                             (size_t) (put->at.end - put->at.off));
    else if (put->how == BGIT_PUT_DELTA) {
        rc = bgit_put_header (work, put, 1, (size_t) put->raw);
        if (!rc)
            rc = bgit_put_bytes (work, put->at.pack + put->data,
                                 (size_t) (put->at.end - put->data));
    } else if (put->how == BGIT_PUT_MADE) {
        rc = bgit_put_header (work, put, 1, put->delta_len);
        if (!rc) rc = bgit_put_bytes (work, put->made, put->made_len);
    } else {
        unsigned char *content = NULL, *deflated = NULL;
        size_t len = 0, deflated_len = 0;
        rc = bgit_put_read (work, put, &content, &len);
        if (!rc) rc = bgit_deflate (content, len, Z_DEFAULT_COMPRESSION, &deflated, &deflated_len);
        if (!rc) rc = bgit_put_header (work, put, 0, len);
        if (!rc) rc = bgit_put_bytes (work, deflated, deflated_len);
        free (content);
        free (deflated);
    }
    if (rc < 0) return -1;
    struct bgit_pack_idx_entry *entry = &packing->entries[put - work->puts];
    memcpy (entry->sha, put->sha, 20);
    entry->off = put->off;
    entry->crc = bgit_pack_crc32 (packing->body + put->off,
                                  (size_t) (packing->len - put->off));
    return 0;
}

/* Where things go in the pack: what is new first, in the order it was named,
   then each older pack's in the order that has them. A pack is laid out so
   that what is read together stands together, and this keeps it so. */
static int
bgit_put_place (const void *one, const void *two)
{
    const struct bgit_put *a = *(struct bgit_put *const *) one;
    const struct bgit_put *b = *(struct bgit_put *const *) two;
    if (a->packed != b->packed) return a->packed - b->packed;
    if (a->packed && a->at.which != b->at.which)
        return a->at.which < b->at.which ? -1 : 1;
    if (a->packed && a->at.off != b->at.off)
        return a->at.off < b->at.off ? -1 : 1;
    return a < b ? -1 : a > b;
}

int
bgit_pack_make (bgit_packing *packing)
{
    size_t n = packing->n;
    struct bgit_put_work work = { packing, NULL, 0 };
    struct bgit_put **order = NULL;
    bgit_idset set;
    int rc = -1;
    memset (&set, 0, sizeof set);
    packing->body = NULL;
    packing->len = 0;
    packing->failed[0] = '\0';
    packing->entries = calloc (n ? n : 1, sizeof *packing->entries);
    work.puts = calloc (n ? n : 1, sizeof *work.puts);
    order = malloc ((n ? n : 1) * sizeof *order);
    if (!packing->entries || !work.puts || !order || n > UINT32_MAX) goto done;

    for (size_t i = 0; i < n; i++) {
        int is_new = 0;
        if (bgit_hex_to_sha (packing->ids[i], work.puts[i].sha) < 0 ||
            bgit_idset_add (&set, work.puts[i].sha, &is_new) < 0 || !is_new)
            goto done;
        work.puts[i].name = packing->names ? packing->names[i] : 0;
    }
    size_t room = 32;
    for (size_t i = 0; i < n; i++) {
        bgit_put_locate (&work, &set, &work.puts[i]);
        if (work.puts[i].packed)
            room += (size_t) (work.puts[i].at.end - work.puts[i].at.off) + 24;
        order[i] = &work.puts[i];
    }
    if (bgit_put_chains (work.puts, n) < 0 || bgit_put_window (&work) < 0)
        goto done;

    packing->body = malloc (room);
    if (!packing->body) goto done;
    work.cap = room;
    unsigned char header[12] = { 'P', 'A', 'C', 'K', 0, 0, 0, 2,
                                 (unsigned char) (n >> 24),
                                 (unsigned char) (n >> 16),
                                 (unsigned char) (n >> 8), (unsigned char) n };
    if (bgit_put_bytes (&work, header, sizeof header) < 0) goto done;
    if (n > 1) qsort (order, n, sizeof *order, bgit_put_place);
    for (size_t i = 0; i < n; i++)
        if (bgit_put_write (&work, order[i]) < 0) goto done;
    if (bgit_sha1 (packing->body, packing->len, packing->checksum) < 0 ||
        bgit_put_bytes (&work, packing->checksum, 20) < 0)
        goto done;
    bgit_sha_to_hex (packing->checksum, packing->checksum_hex);
    rc = 0;

done:
    for (size_t i = 0; work.puts && i < n; i++) free (work.puts[i].made);
    free (work.puts);
    free (order);
    bgit_idset_release (&set);
    if (rc < 0) {
        free (packing->body);
        free (packing->entries);
        packing->body = NULL;
        packing->entries = NULL;
    }
    return rc;
}
