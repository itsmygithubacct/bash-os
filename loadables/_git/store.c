/* SPDX-License-Identifier: MIT */
/* _git/store.c — one object lookup over loose objects, packs and alternates.
 *
 * obj could only read loose objects in the repository it was pointed at, so a
 * repository that had run `git gc` looked empty. This is the lookup the
 * porcelain needs: the repository's own objects directory, every alternate it
 * names, and every pack in each of them, with packs memory-mapped.
 *
 * A pack's SHA-1 trailer is not re-checked on every read — like git, which
 * verifies a pack when it is received or when asked to (`pack verify-idx`),
 * not once per object. The idx header is checked when the pack is indexed,
 * and every offset read stays inside the mapping.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include "loadables.h"

#include "odb.h"
#include "pack.h"
#include "repo.h"
#include "revision.h"
#include "tree.h"

struct bgit_pack_file {
    int promisor;             /* a far end keeps what this one leads to */
    char *pack_path;
    unsigned char *idx;      /* mapped .idx */
    size_t idx_len;
    unsigned char *pack;     /* mapped .pack, on first use */
    size_t pack_len;
    struct bgit_pack_place { /* its objects by where they stand, when asked */
        uint64_t off;
        uint32_t i;          /* the index entry */
        uint32_t sound;      /* these bytes and all below them were checked */
    } *places;
    uint32_t n_places;
    int unsound;             /* the index is not what it was written as */
};

static void *
bgit_map_file (const char *path, size_t *len)
{
    int fd = open (path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat (fd, &st) < 0 || st.st_size <= 0) { close (fd); return NULL; }
    void *base = mmap (NULL, (size_t) st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close (fd);
    if (base == MAP_FAILED) return NULL;
    *len = (size_t) st.st_size;
    return base;
}

int
bgit_odb_open (const bgit_repo *repo, bgit_odb *odb)
{
    memset (odb, 0, sizeof *odb);
    if (bgit_repo_object_dirs (repo, &odb->object_dirs, &odb->n_object_dirs) < 0)
        return -1;
    size_t room = strlen (repo->common_dir) + sizeof "/shallow";
    if ((odb->shallow = malloc (room)))
        snprintf (odb->shallow, room, "%s/shallow", repo->common_dir);
    odb->common = strdup (repo->common_dir);
    return 0;
}

struct bgit_lent {
    char sha[41];
    unsigned char *data;
    size_t len;
};

void
bgit_odb_release (bgit_odb *odb)
{
    if (!odb) return;
    for (size_t i = 0; i < odb->n_packs; i++) {
        struct bgit_pack_file *p = &odb->packs[i];
        if (p->idx) munmap (p->idx, p->idx_len);
        if (p->pack) {
            bgit_pack_forget (p->pack);
            munmap (p->pack, p->pack_len);
        }
        free (p->places);
        free (p->pack_path);
    }
    free (odb->packs);
    for (size_t i = 0; i < odb->n_listed; i++) free (odb->listed[i].names);
    free (odb->listed);
    bgit_commits_forget (odb);
    free (odb->shallow);
    free (odb->common);
    if (odb->promised) bgit_idset_release (odb->promised);
    free (odb->promised);
    for (size_t i = 0; i < odb->n_lent; i++) free (odb->lent[i].data);
    free (odb->lent);
    bgit_repo_free_object_dirs (odb->object_dirs, odb->n_object_dirs);
    memset (odb, 0, sizeof *odb);
}

/* Index every pack in every object directory, once per store. A pack whose
   idx is not v2, or whose .pack is missing, is skipped: the object may still
   be loose or in another pack. */
static void
bgit_odb_add_packs (bgit_odb *odb)
{
    size_t cap = odb->n_packs, known = odb->n_packs;
    for (size_t d = 0; d < odb->n_object_dirs; d++) {
        char dir[4096];
        if (snprintf (dir, sizeof dir, "%s/pack", odb->object_dirs[d]) >=
            (int) sizeof dir)
            continue;
        DIR *handle = bgit_opendir (dir);
        if (!handle) continue;
        struct dirent *entry;
        while ((entry = bgit_readdir (handle)) != NULL) {
            size_t len = strlen (entry->d_name);
            if (len < 5 || strcmp (entry->d_name + len - 4, ".idx") != 0)
                continue;
            char idx_path[4096], pack_path[4096];
            if (snprintf (idx_path, sizeof idx_path, "%s/%s", dir,
                          entry->d_name) >= (int) sizeof idx_path)
                continue;
            if (snprintf (pack_path, sizeof pack_path, "%.*s.pack",
                          (int) (strlen (idx_path) - 4), idx_path) >=
                (int) sizeof pack_path)
                continue;
            size_t same = 0;
            while (same < known && strcmp (odb->packs[same].pack_path, pack_path))
                same++;
            if (same < known) continue;
            struct stat st;
            if (stat (pack_path, &st) != 0 || !S_ISREG (st.st_mode))
                continue;
            size_t idx_len = 0;
            unsigned char *idx = bgit_map_file (idx_path, &idx_len);
            if (!idx) continue;
            if (idx_len < 1032 || memcmp (idx, "\377tOc", 4) != 0 ||
                bgit_pack_be32 (idx + 4) != 2) {
                munmap (idx, idx_len);
                continue;
            }
            if (odb->n_packs == cap) {
                size_t next = cap ? cap * 2 : 4;
                struct bgit_pack_file *grown =
                    realloc (odb->packs, next * sizeof *grown);
                if (!grown) { munmap (idx, idx_len); continue; }
                odb->packs = grown;
                cap = next;
            }
            struct bgit_pack_file *p = &odb->packs[odb->n_packs];
            memset (p, 0, sizeof *p);
            p->pack_path = strdup (pack_path);
            p->idx = idx;
            p->idx_len = idx_len;
            if (!p->pack_path) { munmap (idx, idx_len); continue; }
            char beside[4100];
            snprintf (beside, sizeof beside, "%.*s.promisor", (int) strlen (idx_path) - 4, idx_path);
            p->promisor = access (beside, F_OK) == 0;
            odb->n_packs++;
        }
        closedir (handle);
    }
}

/* A number that changes when a pack comes or goes. 0 when it could miss that:
   the time of a folder moves in steps of some thousandths of a second, and a
   change so young can have another after it that looks the same. */
static uint64_t
bgit_odb_packs_stamp (const bgit_odb *odb)
{
    uint64_t stamp = 1;
    struct timespec now;
    if (clock_gettime (CLOCK_REALTIME, &now) < 0) return 0;
    for (size_t d = 0; d < odb->n_object_dirs; d++) {
        char dir[4096];
        struct stat st;
        if (snprintf (dir, sizeof dir, "%s/pack", odb->object_dirs[d]) >=
                (int) sizeof dir || stat (dir, &st) < 0)
            continue;
        long long age = (long long) (now.tv_sec - st.st_mtim.tv_sec) *
                        1000000000 + now.tv_nsec - st.st_mtim.tv_nsec;
        if (age > -1000000000 && age < 20000000) return 0;
        stamp = stamp * 31 + (uint64_t) st.st_ino;
        stamp = stamp * 31 + (uint64_t) st.st_mtim.tv_sec;
        stamp = stamp * 31 + (uint64_t) st.st_mtim.tv_nsec;
    }
    return stamp ? stamp : 1;
}

static void
bgit_odb_scan_packs (bgit_odb *odb)
{
    if (odb->packs_scanned) return;
    odb->packs_scanned = 1;
    odb->packs_stamp = bgit_odb_packs_stamp (odb);
    bgit_odb_add_packs (odb);
}

/* Something is not here. Another git may just have moved it into a new pack:
   1 when there are packs that were not known yet. The others stay, and with
   them every place in their memory. */
static int
bgit_odb_packs_again (bgit_odb *odb)
{
    size_t before = odb->n_packs;
    uint64_t stamp = bgit_odb_packs_stamp (odb);
    if (!odb->packs_scanned || (stamp && stamp == odb->packs_stamp))
        return 0;
    odb->packs_stamp = stamp;
    bgit_odb_add_packs (odb);
    return odb->n_packs > before;
}

static unsigned char *
bgit_pack_mapping (struct bgit_pack_file *p, size_t *len)
{
    if (!p->pack) {
        p->pack = bgit_map_file (p->pack_path, &p->pack_len);
        if (!p->pack) return NULL;
        if (p->pack_len < 32 || memcmp (p->pack, "PACK", 4) != 0) {
            munmap (p->pack, p->pack_len);
            p->pack = NULL;
            p->pack_len = 0;
            return NULL;
        }
    }
    *len = p->pack_len;
    return p->pack;
}

/* Every object id in a pack, for prefix matching: the idx holds them sorted,
   with a fanout by first byte. */
static int
bgit_pack_match_prefix (const struct bgit_pack_file *p, const char *prefix,
                        char full[41], int *matches)
{
    uint32_t total = bgit_pack_be32 (p->idx + 8 + 255 * 4);
    size_t sha_bytes = (size_t) total * 20;
    if (total != 0 && sha_bytes / 20 != (size_t) total) return 0;
    if (sha_bytes > p->idx_len - 1032) return 0;
    size_t plen = strlen (prefix);
    uint32_t first = 0, last = total;
    if (plen >= 2) {
        char byte[3] = { prefix[0], prefix[1], 0 };
        unsigned long value = strtoul (byte, NULL, 16);
        first = value == 0 ? 0 : bgit_pack_be32 (p->idx + 8 + (value - 1) * 4);
        last = bgit_pack_be32 (p->idx + 8 + value * 4);
        if (first > last || last > total) return 0;
    }
    for (uint32_t i = first; i < last; i++) {
        char hex[41];
        bgit_sha_to_hex (p->idx + 1032 + (size_t) i * 20, hex);
        if (strncmp (hex, prefix, plen) == 0) {
            /* The same object may be in several packs. */
            if (*matches && !strcmp (full, hex)) continue;
            if (*matches == 0) memcpy (full, hex, 41);
            if (++*matches > 1) return 1;
        }
    }
    return 0;
}

static int
bgit_name_cmp (const void *a, const void *b)
{
    return strcmp ((const char *) a, (const char *) b);
}

/* The listing of one objects/xx directory, read the first time it is
   asked for and kept for the rest of the command. NULL when there is no
   such directory, or no memory to remember it by. */
static const bgit_loose_dir *
bgit_loose_listing (bgit_odb *odb, size_t dir, const char *prefix)
{
    for (size_t i = 0; i < odb->n_listed; i++)
        if (odb->listed[i].dir == dir &&
            odb->listed[i].prefix[0] == prefix[0] &&
            odb->listed[i].prefix[1] == prefix[1])
            return &odb->listed[i];

    char path[4096];
    if (snprintf (path, sizeof path, "%s/%c%c", odb->object_dirs[dir],
                  prefix[0], prefix[1]) >= (int) sizeof path)
        return NULL;
    char (*names)[39] = NULL;
    size_t n = 0, cap = 0;
    DIR *handle = bgit_opendir (path);
    if (handle) {
        struct dirent *entry;
        while ((entry = bgit_readdir (handle)) != NULL) {
            if (strlen (entry->d_name) != 38) continue;
            if (n == cap) {
                size_t next = cap ? cap * 2 : 64;
                char (*grown)[39] = realloc (names, next * sizeof *grown);
                if (!grown) break;
                names = grown;
                cap = next;
            }
            memcpy (names[n], entry->d_name, 38);
            names[n][38] = '\0';
            n++;
        }
        closedir (handle);
    }
    if (n > 1) qsort (names, n, sizeof *names, bgit_name_cmp);

    if (odb->n_listed == odb->cap_listed) {
        size_t next = odb->cap_listed ? odb->cap_listed * 2 : 32;
        bgit_loose_dir *grown = realloc (odb->listed, next * sizeof *grown);
        if (!grown) { free (names); return NULL; }
        odb->listed = grown;
        odb->cap_listed = next;
    }
    bgit_loose_dir *kept = &odb->listed[odb->n_listed++];
    kept->prefix[0] = prefix[0];
    kept->prefix[1] = prefix[1];
    kept->prefix[2] = '\0';
    kept->dir = dir;
    kept->names = names;
    kept->n = n;
    return kept;
}

/* Forget the listings of a prefix, so that they are read again: an object
   may have been written since. Says whether there were any. */
static int
bgit_loose_forget (bgit_odb *odb, const char *prefix)
{
    size_t kept = 0, had = odb->n_listed;
    for (size_t i = 0; i < odb->n_listed; i++)
        if (!strncmp (odb->listed[i].prefix, prefix, 2)) free (odb->listed[i].names);
        else odb->listed[kept++] = odb->listed[i];
    odb->n_listed = kept;
    return kept < had;
}

static void
bgit_loose_match_prefix (bgit_odb *odb, size_t dir, const char *prefix,
                         char full[41], int *matches)
{
    size_t plen = strlen (prefix);
    if (plen < 2) return;
    const bgit_loose_dir *listing = bgit_loose_listing (odb, dir, prefix);
    if (!listing) return;
    /* The listing is in order, so the ones that carry on from the prefix
       stand together: find where they start and walk while they last. */
    size_t low = 0, high = listing->n;
    size_t rest = plen - 2;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strncmp (listing->names[mid], prefix + 2, rest) < 0) low = mid + 1;
        else high = mid;
    }
    for (size_t i = low; i < listing->n && *matches < 2; i++) {
        if (strncmp (listing->names[i], prefix + 2, rest)) break;
        char hex[41];
        hex[0] = prefix[0];
        hex[1] = prefix[1];
        memcpy (hex + 2, listing->names[i], 38);
        hex[40] = '\0';
        if (*matches && !strcmp (full, hex)) continue;
        if (*matches == 0) memcpy (full, hex, 41);
        ++*matches;
    }
}

/* How many objects begin with PREFIX, up to two; CANDIDATE is the first. */
static int
bgit_odb_match (bgit_odb *odb, const char *prefix, char candidate[41])
{
    int matches = 0;
    for (size_t i = 0; i < odb->n_object_dirs && matches < 2; i++)
        bgit_loose_match_prefix (odb, i, prefix, candidate, &matches);
    bgit_odb_scan_packs (odb);
    for (size_t i = 0; i < odb->n_packs && matches < 2; i++)
        bgit_pack_match_prefix (&odb->packs[i], prefix, candidate, &matches);
    return matches;
}

int
bgit_odb_abbrev_auto (bgit_odb *odb)
{
    /* Half as many digits' worth of bits again as it takes to count them
       leaves two of them hardly ever the same. */
    uint64_t packed = 0;
    int bits = 0;
    bgit_odb_scan_packs (odb);
    for (size_t i = 0; i < odb->n_packs; i++)
        packed += bgit_pack_be32 (odb->packs[i].idx + 8 + 255 * 4);
    for (; packed; packed >>= 1) bits++;
    return (bits + 1) / 2 > 7 ? (bits + 1) / 2 : 7;
}

void
bgit_odb_abbrev (bgit_odb *odb, const char *full, int len, char out[41])
{
    char other[41];
    if (len < 0) len = bgit_odb_abbrev_auto (odb);
    if (len < 4) len = 4;
    for (; len < 40; len++) {
        memcpy (out, full, (size_t) len);
        out[len] = '\0';
        int matches = bgit_odb_match (odb, out, other);
        if (!matches || (matches == 1 && !strcmp (other, full))) return;
    }
    memcpy (out, full, 40);
    out[40] = '\0';
}

int
bgit_odb_resolve (bgit_odb *odb, const char *name, char full[41])
{
    if (!bgit_all_hex (name) || strlen (name) > 40) {
        if (!odb->quiet) builtin_error ("Not a valid object name %s", name ? name : "");
        return -1;
    }
    size_t len = strlen (name);
    if (len == 40) {
        memcpy (full, name, 40);
        full[40] = '\0';
        if (!bgit_odb_has (odb, full)) {
            if (!odb->quiet) builtin_error ("Not a valid object name %s", name);
            return -1;
        }
        return 0;
    }
    /* git's minimum abbreviation is 4 hex; shorter is rejected. */
    if (len < 4) {
        if (!odb->quiet) builtin_error ("Not a valid object name %s", name);
        return -1;
    }
    char candidate[41] = "";
    int matches = bgit_odb_match (odb, name, candidate);
    if (matches == 0 && bgit_loose_forget (odb, name))
        for (size_t i = 0; i < odb->n_object_dirs && matches < 2; i++)
            bgit_loose_match_prefix (odb, i, name, candidate, &matches);
    if (matches == 0) {
        if (!odb->quiet) builtin_error ("Not a valid object name %s", name);
        return -1;
    }
    if (matches > 1) {
        if (!odb->quiet)
            builtin_error ("ambiguous argument '%s': unknown revision or object name",
                           name);
        return -1;
    }
    memcpy (full, candidate, 41);
    return 0;
}

/* The K-th pack to ask: the one that answered last comes first, since what
   is asked for together was mostly packed together. */
static size_t
bgit_odb_pack_turn (size_t k, size_t last)
{
    return k == 0 ? last : k <= last ? k - 1 : k;
}

static int
bgit_lent_cmp (const void *a, const void *b)
{
    return strcmp (((const struct bgit_lent *) a)->sha, ((const struct bgit_lent *) b)->sha);
}

static const struct bgit_lent *
bgit_odb_lent (bgit_odb *odb, const char *sha)
{
    struct bgit_lent key;
    if (!odb->n_lent) return NULL;
    if (odb->lent_sorted != odb->n_lent) {
        qsort (odb->lent, odb->n_lent, sizeof *odb->lent, bgit_lent_cmp);
        odb->lent_sorted = odb->n_lent;
    }
    memcpy (key.sha, sha, 41);
    return bsearch (&key, odb->lent, odb->n_lent, sizeof *odb->lent, bgit_lent_cmp);
}

int
bgit_odb_lend (bgit_odb *odb, const unsigned char *data, size_t len, char sha[41], int named)
{
    static const unsigned char nothing[1];
    if (!named && bgit_write_object (NULL, "blob", data ? data : nothing, len, 0, sha) < 0) return -1;
    if (!(odb->n_lent & (odb->n_lent - 1)) || !odb->n_lent) {
        size_t room = odb->n_lent ? odb->n_lent * 2 : 1;
        struct bgit_lent *grown = realloc (odb->lent, room * sizeof *grown);
        if (!grown) return -1;
        odb->lent = grown;
    }
    struct bgit_lent *lent = &odb->lent[odb->n_lent];
    memcpy (lent->sha, sha, 41);
    lent->len = len;
    if (!(lent->data = malloc (len + 1))) return -1;
    if (len) memcpy (lent->data, data, len);
    lent->data[len] = '\0';
    odb->n_lent++;
    odb->lent_sorted = 0;
    return 0;
}

int
bgit_odb_built_in (const char *sha)
{
    return !strcmp (sha, "4b825dc642cb6eb9a060e54bf8d69288fbee4904");
}

int
bgit_odb_has (bgit_odb *odb, const char *sha)
{
    return bgit_odb_stored (odb, sha) || (sha && bgit_odb_built_in (sha));
}

int
bgit_odb_stored (bgit_odb *odb, const char *sha)
{
    if (!sha || strlen (sha) != 40) return 0;
    if (bgit_odb_lent (odb, sha)) return 1;
    /* The packs first: they are in memory, and hold nearly everything. */
    if (bgit_odb_packed (odb, sha)) return 1;
    for (size_t i = 0; i < odb->n_object_dirs; i++) {
        char path[4096];
        if (snprintf (path, sizeof path, "%s/%c%c/%s", odb->object_dirs[i],
                      sha[0], sha[1], sha + 2) < (int) sizeof path &&
            access (path, R_OK) == 0)
            return 1;
    }
    return bgit_odb_packs_again (odb) && bgit_odb_packed (odb, sha);
}

static int
bgit_pack_place_cmp (const void *a, const void *b)
{
    const struct bgit_pack_place *one = a, *two = b;
    return one->off < two->off ? -1 : one->off > two->off;
}

/* Which place in a pack an object has, by its offset; -1 when none begins
   there. The first question puts them all in order. An index that has changed
   since it was written is not believed: it could give one object the bytes and
   the checksum of another. */
static long
bgit_pack_place_of (struct bgit_pack_file *p, uint64_t off)
{
    if (p->unsound) return -1;
    if (!p->places) {
        uint32_t total = bgit_pack_be32 (p->idx + 8 + 255 * 4);
        unsigned char digest[20];
        if (p->idx_len < 1072 || (p->idx_len - 1072) / 28 < total || !total ||
            bgit_sha1 (p->idx, p->idx_len - 20, digest) < 0 ||
            memcmp (digest, p->idx + p->idx_len - 20, 20)) {
            p->unsound = 1;
            return -1;
        }
        p->places = malloc (total * sizeof *p->places);
        if (!p->places) return -1;
        p->n_places = total;
        for (uint32_t i = 0; i < total; i++)
            p->places[i] = (struct bgit_pack_place)
                { bgit_pack_offset_at (p->idx, p->idx_len, i), i, 0 };
        qsort (p->places, total, sizeof *p->places, bgit_pack_place_cmp);
        for (uint32_t i = 1; i < total; i++)
            if (p->places[i].off == p->places[i - 1].off) p->unsound = 1;
        if (p->unsound) return -1;
    }
    size_t low = 0, high = p->n_places;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (p->places[mid].off < off) low = mid + 1;
        else if (p->places[mid].off > off) high = mid;
        else return (long) mid;
    }
    return -1;
}

/* What bgit_odb_locate says of the object at PLACE in one pack. */
static int
bgit_packed_at (const bgit_odb *odb, size_t which, const unsigned char *pack,
                size_t plen, long place, bgit_packed *at)
{
    const struct bgit_pack_file *p = &odb->packs[which];
    uint64_t end = (size_t) place + 1 < p->n_places ? p->places[place + 1].off
                                                    : plen - 20;
    at->which = which;
    at->pack = pack;
    at->off = p->places[place].off;
    at->end = end;
    if (at->off >= end || end > plen - 20) return -1;
    at->crc = bgit_pack_be32 (p->idx + 1032 + (size_t) p->n_places * 20 +
                              (size_t) p->places[place].i * 4);
    return 0;
}

int
bgit_odb_packed_sound (bgit_odb *odb, const unsigned char sha[20])
{
    bgit_packed at;
    if (bgit_odb_locate (odb, sha, &at) < 0) return 0;
    struct bgit_pack_file *p = &odb->packs[at.which];
    for (int depth = 0; depth <= BGIT_PACK_MAX_DELTA_DEPTH; depth++) {
        size_t place = (size_t) bgit_pack_place_of (p, at.off);
        /* What many are a delta of is looked at once. */
        if (p->places[place].sound) return 1;
        int type;
        uint64_t size, data, base;
        if (bgit_pack_crc32 (at.pack + at.off, (size_t) (at.end - at.off)) != at.crc ||
            bgit_pack_read_obj_header (at.pack, at.end, at.off, &type, &size, &data) < 0)
            return 0;
        if (type == BGIT_PACK_OFS_DELTA) {
            if (bgit_pack_base_at (at.pack, at.end, at.off, &data, &base) < 0) return 0;
        } else if (type == BGIT_PACK_REF_DELTA) {
            if (at.end - data < 20) return 0;
            base = bgit_pack_lookup_offset (p->idx, p->idx_len, at.pack + data);
            if (base == (uint64_t) -1) return 0;
        } else {
            p->places[place].sound = 1;
            return 1;
        }
        long next = bgit_pack_place_of (p, base);
        if (next < 0 || bgit_packed_at (odb, at.which, at.pack, p->pack_len, next, &at) < 0)
            return 0;
    }
    return 0;
}

int
bgit_odb_locate (bgit_odb *odb, const unsigned char sha[20], bgit_packed *at)
{
    bgit_odb_scan_packs (odb);
    size_t last = odb->last_pack;
    for (size_t k = 0; k < odb->n_packs; k++) {
        size_t which = bgit_odb_pack_turn (k, last), plen = 0;
        struct bgit_pack_file *p = &odb->packs[which];
        uint64_t off = bgit_pack_lookup_offset (p->idx, p->idx_len, sha);
        if (off == (uint64_t) -1) continue;
        const unsigned char *pack = bgit_pack_mapping (p, &plen);
        long place = pack ? bgit_pack_place_of (p, off) : -1;
        if (place < 0) continue;
        if (bgit_packed_at (odb, which, pack, plen, place, at) < 0) continue;
        odb->last_pack = which;
        return 0;
    }
    return -1;
}

int
bgit_odb_id_at (bgit_odb *odb, const bgit_packed *next_to, uint64_t off,
                unsigned char sha[20])
{
    struct bgit_pack_file *p = &odb->packs[next_to->which];
    long place = bgit_pack_place_of (p, off);
    if (place < 0) return -1;
    memcpy (sha, p->idx + 1032 + (size_t) p->places[place].i * 20, 20);
    return 0;
}

static enum bgit_type
bgit_type_from_pack (int pack_type)
{
    switch (pack_type) {
    case BGIT_PACK_COMMIT: return BGIT_COMMIT;
    case BGIT_PACK_TREE:   return BGIT_TREE;
    case BGIT_PACK_BLOB:   return BGIT_BLOB;
    case BGIT_PACK_TAG:    return BGIT_TAG;
    default:               return BGIT_UNKNOWN;
    }
}

void
bgit_odb_check_packs (bgit_odb *odb, const struct bgit_pack_check *check)
{
    bgit_odb_scan_packs (odb);
    for (size_t k = 0; k < odb->n_packs; k++) {
        struct bgit_pack_file *p = &odb->packs[k];
        const char *path = p->pack_path;
        unsigned char digest[20];
        char hex[41];
        size_t plen = 0;
        if (p->idx_len < 1072 ||
            bgit_sha1 (p->idx, p->idx_len - 20, digest) < 0 ||
            memcmp (digest, p->idx + p->idx_len - 20, 20))
            check->fault (check->arg, BGIT_FAULT_INDEX, path, NULL, 0);
        const unsigned char *pack = bgit_pack_mapping (p, &plen);
        if (!pack || p->idx_len < 1072 ||
            memcmp (pack + plen - 20, p->idx + p->idx_len - 40, 20) ||
            bgit_pack_be32 (pack + 8) != bgit_pack_be32 (p->idx + 8 + 255 * 4)) {
            check->fault (check->arg, BGIT_FAULT_FOREIGN, path, NULL, 0);
            continue;
        }
        if (bgit_sha1 (pack, plen - 20, digest) < 0 ||
            memcmp (digest, pack + plen - 20, 20))
            check->fault (check->arg, BGIT_FAULT_PACK, path, NULL, 0);
        bgit_pack_place_of (p, 0);             /* puts them in order */
        for (uint32_t i = 0; i < p->n_places; i++) {
            const unsigned char *sha = p->idx + 1032 + (size_t) p->places[i].i * 20;
            uint64_t off = p->places[i].off;
            bgit_packed at;
            unsigned char *data = NULL;
            size_t len = 0;
            int kind;
            bgit_sha_to_hex (sha, hex);
            if (bgit_packed_at (odb, k, pack, plen, (long) i, &at) < 0 ||
                bgit_pack_crc32 (pack + at.off, (size_t) (at.end - at.off)) != at.crc)
                check->fault (check->arg, BGIT_FAULT_CRC, path, hex, off);
            enum bgit_type type = BGIT_UNKNOWN;
            if (off < plen - 20 &&
                bgit_pack_read_object_at (pack, plen, p->idx, p->idx_len, NULL, off,
                                          &kind, &data, &len, 0) == 0)
                type = bgit_type_from_pack (kind);
            if (type == BGIT_UNKNOWN)
                check->fault (check->arg, BGIT_FAULT_UNREADABLE, path, hex, off);
            else if (bgit_object_id (type, data, len, digest) < 0 ||
                     memcmp (digest, sha, 20))
                check->fault (check->arg, BGIT_FAULT_OTHER, path, hex, off);
            else check->object (check->arg, hex, type, data, len);
            free (data);
        }
    }
}

int
bgit_odb_packs_sound (bgit_odb *odb)
{
    bgit_odb_scan_packs (odb);
    for (size_t i = 0; i < odb->n_packs; i++) {
        struct bgit_pack_file *p = &odb->packs[i];
        unsigned char digest[20];
        size_t plen = 0;
        const unsigned char *pack = bgit_pack_mapping (p, &plen);
        if (!pack || plen < 32 || p->idx_len < 1072 ||
            bgit_sha1 (p->idx, p->idx_len - 20, digest) < 0 ||
            memcmp (digest, p->idx + p->idx_len - 20, 20) ||
            memcmp (pack + plen - 20, p->idx + p->idx_len - 40, 20) ||
            bgit_sha1 (pack, plen - 20, digest) < 0 ||
            memcmp (digest, pack + plen - 20, 20))
            return 0;
    }
    return 1;
}

int
bgit_odb_type (bgit_odb *odb, const unsigned char sha[20])
{
    bgit_odb_scan_packs (odb);
    for (size_t k = 0, last = odb->last_pack; k < odb->n_packs; k++) {
        struct bgit_pack_file *p = &odb->packs[bgit_odb_pack_turn (k, last)];
        uint64_t off = bgit_pack_lookup_offset (p->idx, p->idx_len, sha);
        size_t plen = 0;
        unsigned char *pack = off == (uint64_t) -1 ? NULL
                                                   : bgit_pack_mapping (p, &plen);
        int type = pack ? bgit_pack_type_at (pack, plen, p->idx, p->idx_len, off)
                        : -1;
        if (type >= 0) return (int) bgit_type_from_pack (type);
    }
    char hex[41];
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    int was_quiet = odb->quiet;
    bgit_sha_to_hex (sha, hex);
    odb->quiet = 1;
    int rc = bgit_odb_read (odb, hex, &type, &data, &len);
    odb->quiet = was_quiet;
    free (data);
    return rc < 0 ? -1 : (int) type;
}

/* Read a loose object from whichever objects directory holds it. */
static int
bgit_odb_read_loose (bgit_odb *odb, const char *sha, enum bgit_type *type,
                     unsigned char **data, size_t *len)
{
    for (size_t i = 0; i < odb->n_object_dirs; i++) {
        unsigned char *raw = NULL;
        size_t raw_len = 0;
        if (bgit_read_loose_at (odb->object_dirs[i], sha, &raw, &raw_len) < 0)
            continue;
        size_t payload = 0;
        long off = bgit_parse_header (raw, raw_len, type, &payload);
        if (off < 0 || (size_t) off > raw_len || payload != raw_len - (size_t) off) {
            free (raw);
            if (!odb->quiet) builtin_error ("malformed object header for %s", sha);
            return -1;
        }
        unsigned char *content = malloc (payload ? payload : 1);
        if (!content) { free (raw); return -1; }
        memcpy (content, raw + off, payload);
        free (raw);
        *data = content;
        *len = payload;
        return 0;
    }
    return 1;   /* not loose here */
}

/* Read a packed object, resolving its delta chain. Every pack that has it
   is tried before it is given up: a damaged copy in one is no loss while
   another is good. *BAD is a pack whose copy could not be read. */
static int
bgit_odb_read_packed (bgit_odb *odb, const char *sha, enum bgit_type *type,
                      unsigned char **data, size_t *len, const char **bad)
{
    unsigned char binary[20];
    if (bgit_hex_to_sha (sha, binary) < 0) return 1;
    bgit_odb_scan_packs (odb);
    size_t last = odb->last_pack;
    for (size_t k = 0; k < odb->n_packs; k++) {
        size_t at = bgit_odb_pack_turn (k, last);
        struct bgit_pack_file *p = &odb->packs[at];
        uint64_t off = bgit_pack_lookup_offset (p->idx, p->idx_len, binary);
        if (off == (uint64_t) -1) continue;
        size_t plen = 0;
        unsigned char *pack = bgit_pack_mapping (p, &plen);
        if (!pack) continue;
        int pack_type = 0;
        if (bgit_pack_read_object_at (pack, plen, p->idx, p->idx_len, NULL, off,
                                      &pack_type, data, len, 0) < 0) {
            *bad = p->pack_path;
            continue;
        }
        *type = bgit_type_from_pack (pack_type);
        odb->last_pack = at;
        return 0;
    }
    return 1;   /* not packed here, or not in one piece */
}

static int
bgit_odb_fetch (bgit_odb *odb, const char *name, enum bgit_type *type,
                unsigned char **data, size_t *len)
{
    char sha[41];
    const char *bad = NULL;
    if (!name) return -1;
    /* A whole id is looked up by reading it; anything shorter has to be
       made whole first. */
    if (strlen (name) == 40 && bgit_all_hex (name)) memcpy (sha, name, 41);
    else if (bgit_odb_resolve (odb, name, sha) < 0) return -1;
    const struct bgit_lent *lent = bgit_odb_lent (odb, sha);
    if (lent) {
        *type = BGIT_BLOB;
        if (!(*data = malloc (lent->len + 1))) return -1;
        memcpy (*data, lent->data, lent->len + 1);
        *len = lent->len;
        return 0;
    }
    int rc = bgit_odb_read_packed (odb, sha, type, data, len, &bad);
    if (rc) rc = bgit_odb_read_loose (odb, sha, type, data, len);
    if (rc > 0 && bgit_odb_packs_again (odb))
        rc = bgit_odb_read_packed (odb, sha, type, data, len, &bad);
    if (rc <= 0) return rc;
    if (!bad && bgit_odb_built_in (sha)) {
        if (!(*data = calloc (1, 1))) return -1;
        *type = BGIT_TREE;
        *len = 0;
        return 0;
    }
    if (odb->quiet) return -1;
    if (bad) builtin_error ("cannot read %s from %s", sha, bad);
    else builtin_error ("Not a valid object name %s", name);
    return -1;
}

int
bgit_odb_read (bgit_odb *odb, const char *name, enum bgit_type *type,
               unsigned char **data, size_t *len)
{
    int rc = bgit_odb_fetch (odb, name, type, data, len);
    unsigned char raw[1][20];
    if (rc < 0 && bgit_odb_ask && !bgit_odb_still && !odb->far && name && strlen (name) == 40 &&
        bgit_hex_to_sha (name, raw[0]) == 0 && bgit_odb_partial (odb) &&
        !bgit_odb_stored (odb, name) && bgit_odb_ask (odb, raw, 1) == 0 && bgit_odb_packs_again (odb))
        rc = bgit_odb_fetch (odb, name, type, data, len);
    if (rc < 0 && !*odb->lost && name && strlen (name) == 40 && bgit_all_hex (name))
        memcpy (odb->lost, name, 41);
    return rc;
}

/* ---- partial clones ------------------------------------------------------ */

int (*bgit_odb_ask) (bgit_odb *odb, const unsigned char (*ids)[20], size_t n);
int bgit_odb_still;

int
bgit_odb_partial (bgit_odb *odb)
{
    bgit_odb_scan_packs (odb);
    for (size_t i = 0; i < odb->n_packs; i++)
        if (odb->packs[i].promisor) return 1;
    return 0;
}

int
bgit_odb_from_promisor (bgit_odb *odb, const unsigned char sha[20])
{
    bgit_odb_scan_packs (odb);
    for (size_t i = 0; i < odb->n_packs; i++)
        if (odb->packs[i].promisor &&
            bgit_pack_lookup_offset (odb->packs[i].idx, odb->packs[i].idx_len, sha) != (uint64_t) -1)
            return 1;
    return 0;
}

/* Everything the object SHA names. */
static int
bgit_odb_promises (bgit_odb *odb, bgit_idset *set, const unsigned char sha[20])
{
    int type = bgit_odb_type (odb, sha), rc = 0;
    if (type < 0 || type == BGIT_BLOB) return 0;
    char hex[41];
    enum bgit_type is;
    unsigned char *data = NULL, id[20];
    size_t len = 0;
    bgit_sha_to_hex (sha, hex);
    if (bgit_odb_fetch (odb, hex, &is, &data, &len) < 0) return 0;
    if (is == BGIT_TREE) {
        bgit_tree_scan scan;
        memset (&scan, 0, sizeof scan);
        scan.data = data;
        scan.len = len;
        scan.any_name = 1;
        while (!rc && bgit_tree_next (&scan) == 1)
            if ((scan.mode & 0170000) != 0160000 && bgit_idset_add (set, scan.sha, NULL) < 0) rc = -1;
    } else {
        /* "tree", then each "parent"; or the "object" of a tag. */
        const char *at = (const char *) data, *end = at + len;
        while (!rc && end - at >= 41) {
            size_t word = !strncmp (at, "tree ", 5) ? 5 : !strncmp (at, "parent ", 7) ||
                                                          !strncmp (at, "object ", 7) ? 7 : 0;
            if (!word || (size_t) (end - at) < word + 41 || at[word + 40] != '\n') break;
            memcpy (hex, at + word, 40);
            hex[40] = '\0';
            if (bgit_hex_to_sha (hex, id) < 0) break;
            if (bgit_idset_add (set, id, NULL) < 0) rc = -1;
            at += word + 41;
        }
    }
    free (data);
    return rc;
}

int
bgit_odb_promised (bgit_odb *odb, const unsigned char sha[20])
{
    if (!bgit_odb_partial (odb)) return 0;
    if (bgit_odb_from_promisor (odb, sha)) return 1;
    size_t by = 0;
    for (size_t i = 0; i < odb->n_packs; i++) by += odb->packs[i].promisor;
    if (!odb->promised || by != odb->promised_by) {
        int still = bgit_odb_still, rc = 0;
        if (!odb->promised && !(odb->promised = calloc (1, sizeof *odb->promised))) return 0;
        bgit_odb_still = 1;
        for (size_t i = 0; !rc && i < odb->n_packs; i++) {
            if (!odb->packs[i].promisor) continue;
            uint32_t n = bgit_pack_be32 (odb->packs[i].idx + 8 + 255 * 4);
            if (n > (odb->packs[i].idx_len - 1032) / 24) continue;
            for (uint32_t k = 0; !rc && k < n; k++)
                rc = bgit_odb_promises (odb, odb->promised, odb->packs[i].idx + 1032 + 20 * (size_t) k);
        }
        bgit_odb_still = still;
        odb->promised_by = by;
    }
    return bgit_idset_find (odb->promised, sha) >= 0;
}

void
bgit_odb_gather (bgit_odb *odb, const unsigned char (*ids)[20], size_t n)
{
    if (!n || !bgit_odb_ask || bgit_odb_still || odb->far || !bgit_odb_partial (odb)) return;
    bgit_idset wanted;
    memset (&wanted, 0, sizeof wanted);
    int rc = 0;
    for (size_t i = 0; !rc && i < n; i++) {
        char hex[41];
        bgit_sha_to_hex (ids[i], hex);
        if (strspn (hex, "0") < 40 && !bgit_odb_has (odb, hex) &&
            bgit_idset_add (&wanted, ids[i], NULL) < 0)
            rc = -1;
    }
    if (!rc && wanted.n && bgit_odb_ask (odb, (const unsigned char (*)[20]) wanted.ids, wanted.n) == 0)
        bgit_odb_packs_again (odb);
    bgit_idset_release (&wanted);
}

/* ---- every object at once ---------------------------------------------- */

/* Sorted, so a caller can look one up and so repeats stand together: the
   same object can be loose in one directory and packed in another. */
static int
bgit_sha_cmp (const void *a, const void *b)
{
    return strcmp ((const char *) a, (const char *) b);
}

int
bgit_odb_list (bgit_odb *odb, char (**out)[41], size_t *n_out)
{
    *out = NULL;
    *n_out = 0;
    bgit_odb_scan_packs (odb);

    char (*names)[41] = NULL;
    size_t n = 0, cap = 0;
    /* Room for what is there already keeps the doubling down to a few
       steps on a repository with a pack of any size. */
    for (size_t i = 0; i < odb->n_packs; i++)
        cap += bgit_pack_be32 (odb->packs[i].idx + 8 + 255 * 4);
    cap += 256;
    names = malloc (cap * sizeof *names);
    if (!names) return -1;

    for (size_t d = 0; d < odb->n_object_dirs; d++) {
        for (unsigned value = 0; value < 256; value++) {
            char prefix[3];
            snprintf (prefix, sizeof prefix, "%02x", value);
            const bgit_loose_dir *listing = bgit_loose_listing (odb, d, prefix);
            if (!listing) continue;
            for (size_t i = 0; i < listing->n; i++) {
                if (n == cap) {
                    size_t next = cap ? cap * 2 : 256;
                    char (*grown)[41] = realloc (names, next * sizeof *grown);
                    if (!grown) { free (names); return -1; }
                    names = grown;
                    cap = next;
                }
                names[n][0] = prefix[0];
                names[n][1] = prefix[1];
                memcpy (names[n] + 2, listing->names[i], 38);
                names[n][40] = '\0';
                /* A name that is not 40 hexadecimal digits is not an object,
                   whatever it is doing in there. */
                if (bgit_all_hex (names[n])) n++;
            }
        }
    }

    for (size_t i = 0; i < odb->n_packs; i++) {
        const struct bgit_pack_file *p = &odb->packs[i];
        uint32_t total = bgit_pack_be32 (p->idx + 8 + 255 * 4);
        size_t sha_bytes = (size_t) total * 20;
        if (total != 0 && sha_bytes / 20 != (size_t) total) continue;
        if (sha_bytes > p->idx_len - 1032) continue;
        for (uint32_t k = 0; k < total; k++) {
            if (n == cap) {
                size_t next = cap ? cap * 2 : 256;
                char (*grown)[41] = realloc (names, next * sizeof *grown);
                if (!grown) { free (names); return -1; }
                names = grown;
                cap = next;
            }
            bgit_sha_to_hex (p->idx + 1032 + (size_t) k * 20, names[n]);
            n++;
        }
    }

    if (n > 1) {
        qsort (names, n, sizeof *names, bgit_sha_cmp);
        size_t kept = 1;
        for (size_t i = 1; i < n; i++)
            if (strcmp (names[i], names[kept - 1]) != 0)
                memcpy (names[kept++], names[i], 41);
        n = kept;
    }
    *out = names;
    *n_out = n;
    return 0;
}

int
bgit_odb_packed (bgit_odb *odb, const char *sha)
{
    unsigned char raw[20];
    if (bgit_hex_to_sha (sha, raw) < 0) return 0;
    bgit_odb_scan_packs (odb);
    size_t last = odb->last_pack;
    for (size_t k = 0; k < odb->n_packs; k++) {
        size_t at = bgit_odb_pack_turn (k, last);
        if (bgit_pack_lookup_offset (odb->packs[at].idx, odb->packs[at].idx_len,
                                     raw) == (uint64_t) -1)
            continue;
        odb->last_pack = at;
        return 1;
    }
    return 0;
}

int
bgit_odb_loose_path (bgit_odb *odb, const char *sha, char *out, size_t outsz)
{
    if (!sha || strlen (sha) != 40) return -1;
    for (size_t d = 0; d < odb->n_object_dirs; d++) {
        char path[4096];
        if (snprintf (path, sizeof path, "%s/%c%c/%s", odb->object_dirs[d],
                      sha[0], sha[1], sha + 2) >= (int) sizeof path)
            continue;
        struct stat st;
        if (stat (path, &st) != 0 || !S_ISREG (st.st_mode)) continue;
        if (snprintf (out, outsz, "%s", path) >= (int) outsz) return -1;
        return 0;
    }
    return -1;
}
