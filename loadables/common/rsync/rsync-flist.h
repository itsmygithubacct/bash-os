/* SPDX-License-Identifier: MIT */
/* rsync: the list of files: made by the sender, read by the receiver, in one
   piece or folder by folder; owners, groups, and hard links. */
#ifndef BASHOS_RSYNC_FLIST_H
#define BASHOS_RSYNC_FLIST_H

#include "rsync/rsync-options.h"
#include "rsync/rsync-iconv.h"

/* Flags of an entry on the wire. */
enum {
    XM_TOP_DIR = 1, XM_SAME_MODE = 2, XM_EXTENDED = 4, XM_SAME_UID = 8, XM_SAME_GID = 0x10,
    XM_SAME_NAME = 0x20, XM_LONG_NAME = 0x40, XM_SAME_TIME = 0x80, XM_SAME_RDEV = 0x100,
    XM_NO_CONTENT = 0x100, XM_HLINKED = 0x200, XM_USER_NAME = 0x400, XM_GROUP_NAME = 0x800,
    XM_HLINK_FIRST = 0x1000, XM_END_ERROR = 0x1000, XM_NSEC = 0x2000, XM_SAME_ATIME = 0x4000
};

enum {
    FF_TOP = 1, FF_CONTENT = 2, FF_HLINKED = 4, FF_HFIRST = 8, FF_IMPLIED = 0x10, FF_GONE = 0x20,
    FF_MOUNT = 0x40, FF_SENT = 0x80, FF_SKIP_GROUP = 0x100, FF_MISSING = 0x200, FF_FAILED = 0x400,
    FF_HDONE = 0x800, FF_LATE = 0x1000, FF_TOUCH = 0x2000, FF_PENDING = 0x4000, FF_BAD_DIR = 0x8000,
    FF_SKIP_OWNER = 0x10000
};

#define RS_MUNGED "/rsyncd-munged/"      /* before the target of a link that is to lead nowhere */

typedef struct rs_file {
    char *name;                 /* within the transfer; "." is its top */
    char *link;
    const char *root;           /* sender: the folder that NAME starts in */
    unsigned char *sum;         /* -c */
    int64_t size, mtime, atime;
    uint32_t nsec;
    mode_t mode;
    uint32_t uid, gid;
    unsigned major, minor;
    unsigned flags;
    int32_t index;              /* transfer index, independent of local sort order */
    int32_t group;              /* hard links: number of the first of them */
    int32_t dir;                /* folders: number in the list of folders */
    int32_t acl, dacl, xattr;   /* numbers in those lists, or -1 */
} rs_file;

typedef struct rs_chunk { struct rs_chunk *next; size_t n, cap; } rs_chunk;

typedef struct rs_list {
    struct rs_list *next;
    rs_file **wire;             /* in the order sent */
    rs_file **f;                /* sorted; what is dropped has FF_GONE */
    int n, cap;
    int32_t start;              /* number of the first file */
    int32_t dir;                /* folder that this piece holds, or -1 */
    int busy;                   /* receiver side: files still under way */
    int redo;
    rs_chunk *mem;
} rs_list;

typedef struct { rs_file *f; rs_list *in; int32_t parent, child, sibling, same; char *path; const char *root; unsigned flags; } rs_dir;

static rs_list *rs_first, *rs_last;     /* the pieces that are still needed */
static rs_dir *rs_dirs;
static int rs_dirs_n, rs_dirs_cap;
static int rs_flist_eof;                /* no more pieces will come */
static int64_t rs_file_total;           /* entries of all pieces so far */
static int64_t rs_total_size;
static struct { int64_t reg, dir, link, dev, special; } rs_count, rs_made, rs_deleted;
static uint64_t rs_flist_bytes;
static int64_t rs_flist_make_ms, rs_flist_send_ms;

static int64_t
rs_ms (void)
{
    struct timeval t;
    gettimeofday (&t, NULL);
    return t.tv_sec * 1000LL + t.tv_usec / 1000;
}

static void *
rs_list_alloc (rs_list *l, size_t n)
{
    n = (n + 15) & ~(size_t) 15;
    if (!l->mem || l->mem->cap - l->mem->n < n) {
        size_t cap = n > 60000 ? n : 65000;
        rs_chunk *c = rs_need (malloc (sizeof *c + 16 + cap));
        c->next = l->mem;
        c->n = 0;
        c->cap = cap;
        l->mem = c;
    }
    char *base = (char *) (((uintptr_t) (l->mem + 1) + 15) & ~(uintptr_t) 15);
    void *p = base + l->mem->n;
    l->mem->n += n;
    memset (p, 0, n);
    return p;
}

static char *
rs_list_dup (rs_list *l, const char *s)
{
    size_t n = strlen (s) + 1;
    return memcpy (rs_list_alloc (l, n), s, n);
}

static int rs_lists_n;                  /* pieces so far */

static rs_list *
rs_list_new (int32_t dir)
{
    rs_list *l = rs_alloc (sizeof *l);
    l->dir = dir;
    rs_lists_n++;
    l->start = rs_last ? rs_last->start + rs_last->n + 1 : rs_inc ? 1 : 0;
    if (rs_last)
        rs_last->next = l;
    if (!rs_first)
        rs_first = l;
    rs_last = l;
    return l;
}

static void
rs_list_free (rs_list *l)
{
    while (l->mem) {
        rs_chunk *c = l->mem;
        l->mem = c->next;
        free (c);
    }
    if (l->f != l->wire)
        free (l->f);
    free (l->wire);
    free (l);
}

static void
rs_list_add (rs_list *l, rs_file *f)
{
    if (l->n == l->cap) {
        l->cap = l->cap ? 2 * l->cap : 64;
        l->wire = rs_need (realloc (l->wire, (size_t) l->cap * sizeof *l->wire));
    }
    l->wire[l->n++] = f;
}

/* The piece that holds file number NDX (or, one below its first file, the
   folder that it is about). */
static rs_list *
rs_list_of (int32_t ndx)
{
    for (rs_list *l = rs_first; l; l = l->next)
        if (ndx < l->start + l->n)
            return ndx >= l->start - (rs_inc ? 1 : 0) ? l : NULL;
    return NULL;
}

static rs_file *
rs_file_of (int32_t ndx, rs_list **in)
{
    rs_list *l = rs_list_of (ndx);
    if (in)
        *in = l;
    if (!l)
        return NULL;
    if (ndx < l->start)
        /* the first piece is about its own "." */
        return l->dir >= 0 ? rs_dirs[l->dir].f : l->n && !strcmp (l->f[0]->name, ".") ? l->f[0] : NULL;
    return (o.iconv ? l->wire : l->f)[ndx - l->start];
}

static void
rs_count_file (const rs_file *f, int64_t by)
{
    if (S_ISREG (f->mode)) rs_count.reg += by;
    else if (S_ISDIR (f->mode)) rs_count.dir += by;
    else if (S_ISLNK (f->mode)) rs_count.link += by;
    else if (S_ISCHR (f->mode) || S_ISBLK (f->mode)) rs_count.dev += by;
    else rs_count.special += by;
}

/* ----- order ----- */

/* In each folder, files come before folders; "." is the first of all.
   A folder's name counts with its slash. */
static int
rs_name_cmp (const char *a, int adir, const char *b, int bdir)
{
    if (a[0] == '.' && !a[1])
        return b[0] == '.' && !b[1] ? 0 : -1;
    if (b[0] == '.' && !b[1])
        return 1;
    size_t i = 0, part = 0;
    while (a[i] && a[i] == b[i]) {
        if (a[i] == '/')
            part = i + 1;
        i++;
    }
    if (!a[i] && !b[i])
        return adir == bdir ? 0 : adir ? 1 : -1;
    (void) part;
    int as = strchr (a + i, '/') || (adir && 1), bs = strchr (b + i, '/') || (bdir && 1);
    /* one name ends where the other goes into a folder of that name */
    if (as != bs)
        return as ? 1 : -1;
    unsigned char ca = a[i] ? (unsigned char) a[i] : as ? '/' : 0;
    unsigned char cb = b[i] ? (unsigned char) b[i] : bs ? '/' : 0;
    if (ca == cb)               /* "a" as a folder, and "a/x" */
        return a[i] ? 1 : -1;
    return ca < cb ? -1 : 1;
}

static int
rs_file_cmp (const void *x, const void *y)
{
    const rs_file *a = *(rs_file *const *) x, *b = *(rs_file *const *) y;
    return rs_name_cmp (a->name, S_ISDIR (a->mode), b->name, S_ISDIR (b->mode));
}

/* qsort may use much memory or be uneven; this keeps equal names in order. */
static void
rs_sort (rs_file **v, int n)
{
    rs_file **tmp = rs_need (malloc ((size_t) (n ? n : 1) * sizeof *tmp)), **a = v, **b = tmp;
    for (int w = 1; w < n; w *= 2) {
        for (int i = 0; i < n; i += 2 * w) {
            int l = i, m = i + w < n ? i + w : n, r = m, e = i + 2 * w < n ? i + 2 * w : n;
            for (int k = i; k < e; k++)
                b[k] = l < m && (r >= e || rs_file_cmp (&a[l], &a[r]) <= 0) ? a[l++] : a[r++];
        }
        rs_file **t = a;
        a = b;
        b = t;
        if (w > n / 2)
            break;
    }
    if (a != v)
        memcpy (v, a, (size_t) n * sizeof *v);
    free (tmp);
}

/* Sort a piece, and drop names that come twice. */
static void
rs_list_finish (rs_list *l, int prune)
{
    l->f = rs_need (malloc ((size_t) (l->n ? l->n : 1) * sizeof *l->f));
    if (l->n)
        memcpy (l->f, l->wire, (size_t) l->n * sizeof *l->f);
    rs_sort (l->f, l->n);
    /* With iconv the two sides can sort differently. Use the unsorted
       list for protocol indexes, while walking the local list in order. */
    for (int i = 0; i < l->n; i++)
        (o.iconv ? l->wire : l->f)[i]->index = l->start + i;
    rs_file *prev = NULL;
    int at = -1;
    for (int i = 0; i < l->n; i++) {
        rs_file *f = l->f[i];
        if (prev && !strcmp (prev->name, f->name) && !S_ISDIR (prev->mode) && S_ISDIR (f->mode)) {
            /* the folder wins over a file, for what is in it */
            prev->flags |= FF_GONE;
            prev = f;
            continue;
        }
        if (prev && !strcmp (prev->name, f->name)) {
            if (S_ISDIR (prev->mode) && S_ISDIR (f->mode)) {
                /* the first one stays, as on the other side, and stands for both */
                if (!(f->flags & FF_IMPLIED))
                    prev->flags &= ~(unsigned) FF_IMPLIED;
                prev->flags |= f->flags & (FF_CONTENT | FF_TOP);
            }
            f->flags |= FF_GONE;
            if (o.verbose > 1 && !o.server)
                rs_msg (M_INFO, "removing duplicate name %s from file list (%d)\n", f->name, (int) l->start + i);
            continue;
        }
        prev = f;
        (void) at;
    }
    /* the same when other names are between the two */
    for (int i = 0; i < l->n; i++) {
        rs_file *f = l->f[i];
        if (f->flags & FF_GONE || S_ISDIR (f->mode) || !l->n)
            continue;
        int lo = i + 1, hi = l->n;
        while (lo < hi) {
            int m = (lo + hi) / 2, c = rs_name_cmp (l->f[m]->name, S_ISDIR (l->f[m]->mode), f->name, 1);
            if (c < 0) lo = m + 1;
            else hi = m;
        }
        if (lo < l->n && S_ISDIR (l->f[lo]->mode) && !strcmp (l->f[lo]->name, f->name))
            f->flags |= FF_GONE;
    }
    if (prune) {
        /* from the end: a folder with nothing kept below it goes. A name that
           came twice counts as something: that folder stays, and those above;
           but not at the end of the list, which rsync cuts off. */
        char *twice = rs_need (malloc (l->n > 0 ? (size_t) l->n : 1));
        for (int i = l->n - 1, more = 0; i >= 0; i--) {
            twice[i] = more && l->f[i]->flags & FF_GONE;
            more |= !(l->f[i]->flags & FF_GONE);
        }
        for (int i = l->n - 1; i >= 0; i--) {
            rs_file *f = l->f[i];
            if (f->flags & FF_GONE || !S_ISDIR (f->mode) || !strcmp (f->name, "."))
                continue;
            size_t n = strlen (f->name);
            int keep = 0;
            for (int k = i + 1; k < l->n && !keep; k++) {
                if (strncmp (l->f[k]->name, f->name, n) || (l->f[k]->name[n] && l->f[k]->name[n] != '/'))
                    break;
                keep = twice[k] || !(l->f[k]->flags & FF_GONE);
            }
            if (!keep)
                f->flags |= FF_GONE;
        }
        free (twice);
    }
}

/* Keep the folders of a piece by number, in its order, as both sides do. One
   that is dropped as a double keeps its number, and the one that stays knows
   of it: what is in both goes into one piece. */
static void
rs_list_dirs (rs_list *l)
{
    int32_t last = -1, from = rs_dirs_n;
    if (!rs_inc)
        return;
    for (int i = 0; i < l->n; i++) {
        rs_file *f = (o.iconv ? l->wire : l->f)[i];
        if (!S_ISDIR (f->mode))
            continue;
        if (rs_dirs_n == rs_dirs_cap) {
            rs_dirs_cap = rs_dirs_cap ? 2 * rs_dirs_cap : 256;
            rs_dirs = rs_need (realloc (rs_dirs, (size_t) rs_dirs_cap * sizeof *rs_dirs));
        }
        /* it is needed for longer than the piece it came in */
        rs_file *copy = rs_alloc (sizeof *copy);
        *copy = *f;
        copy->name = rs_dup (f->name);
        copy->root = f->root ? rs_dup (f->root) : NULL;
        copy->dir = f->dir = rs_dirs_n;
        rs_dirs[rs_dirs_n] = (rs_dir) { copy, NULL, l->dir, -1, -1, -1, copy->name, copy->root, f->flags };
        if (!(f->flags & FF_GONE)) {
            if (last >= 0)
                rs_dirs[last].sibling = rs_dirs_n;
            else if (l->dir >= 0)
                rs_dirs[l->dir].child = rs_dirs_n;
            last = rs_dirs_n;
        }
        rs_dirs_n++;
    }
    for (int32_t d = from; d < rs_dirs_n; d++) {
        if (!(rs_dirs[d].flags & FF_GONE))
            continue;
        int32_t k = d;
        while (k > from && !strcmp (rs_dirs[k - 1].path, rs_dirs[d].path))
            k--;
        while (k < rs_dirs_n && rs_dirs[k].flags & FF_GONE)
            k++;
        if (k == rs_dirs_n || strcmp (rs_dirs[k].path, rs_dirs[d].path))
            continue;
        while (rs_dirs[k].same >= 0)
            k = rs_dirs[k].same;
        rs_dirs[k].same = d;
    }
}

/* ----- owners and groups ----- */

typedef struct rs_id { struct rs_id *next; uint32_t id, local; int skip; char *name; } rs_id;
static rs_id *rs_ids[2];                /* users, groups */
static int rs_id0_names;                /* the name of number 0 is sent, too */

static const char *
rs_id_name (int group, uint32_t id)
{
    if (group) {
        struct group *g = getgrgid (id);
        return g ? g->gr_name : NULL;
    }
    struct passwd *p = getpwuid (id);
    return p ? p->pw_name : NULL;
}

static int
rs_id_find (int group, const char *name, uint32_t *id)
{
    if (group) {
        struct group *g = getgrnam (name);
        if (g) *id = g->gr_gid;
        return g != NULL;
    }
    struct passwd *p = getpwnam (name);
    if (p) *id = p->pw_uid;
    return p != NULL;
}

/* Sender: the name of ID if it was not sent before, or NULL. */
static const char *
rs_id_send (int group, uint32_t id)
{
    for (rs_id *i = rs_ids[group]; i; i = i->next)
        if (i->id == id)
            return NULL;
    rs_id *n = rs_alloc (sizeof *n);
    const char *name = id || group ? rs_id_name (group, id) : NULL;
    if (!id)
        name = NULL;
    n->id = id;
    n->name = rs_dup (name ? name : "");
    if (strlen (n->name) > 255)
        n->name[0] = 0;
    n->next = rs_ids[group];
    rs_ids[group] = n;
    return *n->name ? n->name : NULL;
}

static int
rs_in_group (uint32_t gid)
{
    static gid_t *list;
    static int n = -1;
    if (n < 0) {
        n = getgroups (0, NULL);
        list = rs_alloc ((size_t) (n > 0 ? n : 1) * sizeof *list);
        n = getgroups (n, list);
    }
    if (gid == getegid ())
        return 1;
    for (int i = 0; i < n; i++)
        if (list[i] == gid)
            return 1;
    return 0;
}

/* --usermap and --groupmap: FROM:TO,... where FROM is a name with
   wildcards, a number or a range of numbers, or empty for "no name". */
static void
rs_map_parse (int group)
{
    rs_map **at = group ? &o.groupmap : &o.usermap;
    if (!*at)
        return;
    const char *opt = group ? "groupmap" : "usermap";
    char *s = rs_dup ((*at)->pattern), *save = NULL;
    free (*at);
    *at = NULL;
    for (char *w = strtok_r (s, ",", &save); w; w = strtok_r (NULL, ",", &save)) {
        char *colon = strchr (w, ':');
        rs_map m = { .kind = 0 };
        if (!colon) {
            rs_msg (M_ERROR, "No colon found in --%s: %s\n", opt, w);
            rs_exit (RX_SYNTAX, "uidlist.c(514)");
        }
        *colon++ = 0;
        if (!*colon) {
            rs_msg (M_ERROR, "No name found after colon --%s: %s\n", opt, w);
            rs_exit (RX_SYNTAX, "uidlist.c(519)");
        }
        if (isdigit ((unsigned char) *w) && strspn (w, "0123456789-") == strlen (w)) {
            char *dash = strchr (w, '-');
            m.kind = 1;
            m.lo = (uint32_t) strtoul (w, NULL, 10);
            m.hi = dash ? (uint32_t) strtoul (dash + 1, NULL, 10) : m.lo;
        } else if (!*w)
            m.kind = 2;
        else
            m.pattern = rs_dup (w);
        if (isdigit ((unsigned char) *colon) && strspn (colon, "0123456789") == strlen (colon))
            m.to = (uint32_t) strtoul (colon, NULL, 10);
        else if (!rs_id_find (group, colon, &m.to)) {
            rs_msg (M_ERROR, "Unknown --%s name on receiver: %s\n", opt, colon);
            free (m.pattern);
            continue;
        }
        *at = rs_alloc (sizeof **at);
        **at = m;
        at = &(*at)->next;
    }
    free (s);
}

/* Receiver: what number ID with this NAME (or NULL) has here. */
static uint32_t
rs_id_map (int group, uint32_t id, const char *name, int *skip)
{
    for (rs_id *i = rs_ids[group]; i; i = i->next)
        if (i->id == id) {
            *skip = i->skip;
            return i->local;
        }
    rs_id *n = rs_alloc (sizeof *n);
    const char *own = name;
    rs_map *m;
    n->id = n->local = id;
    if ((!own || !*own) && (!name) && !o.numeric_ids)
        own = rs_id_name (group, id);
    for (m = group ? o.groupmap : o.usermap; m; m = m->next) {
        if (m->kind == 1 ? id >= m->lo && id <= m->hi
            : m->kind == 2 ? !(own && *own)
            : (own && *own && rs_glob_at (m->pattern, own) == 1) || !strcmp (m->pattern, "*"))
            break;
    }
    if (m)
        n->local = m->to;
    else if (name && *name && id && !o.numeric_ids)
        rs_id_find (group, name, &n->local);
    if (group && !rs_am_root && !rs_in_group (n->local))
        n->skip = 1;
    n->next = rs_ids[group];
    rs_ids[group] = n;
    *skip = n->skip;
    return n->local;
}

/* ----- links ----- */

/* Would this link lead out of the tree, or is it absolute? */
static int
rs_link_unsafe (const char *to, const char *from)
{
    int depth = 0;
    if (!*to || *to == '/')
        return 1;
    /* ".." is fine at the start only; "a/../.." could go anywhere */
    const char *p = to;
    while (!strncmp (p, "../", 3)) {
        p += 3;
        while (*p == '/')
            p++;
    }
    size_t n = strlen (p);
    if (strstr (p, "/../") || (n >= 3 && !strcmp (p + n - 3, "/..")))
        return 1;
    for (p = from; (p = strchr (p, '/')); ) {
        while (*p == '/')
            p++;
        depth++;
    }
    /* folders of FROM itself that are ".." or "." do not count */
    for (p = from; *p; ) {
        size_t k = strcspn (p, "/");
        if (p[k] && k == 1 && *p == '.')
            depth--;
        else if (p[k] && k == 2 && p[0] == '.' && p[1] == '.')
            depth = 0;
        p += k;
        while (*p == '/')
            p++;
    }
    for (p = to; *p; ) {
        size_t k = strcspn (p, "/");
        if (k == 2 && p[0] == '.' && p[1] == '.') {
            if (--depth < 0)
                return 1;
        } else if (k && !(k == 1 && *p == '.'))
            depth++;
        p += k;
        while (*p == '/')
            p++;
    }
    return 0;
}

/* ----- making the list ----- */

typedef struct { dev_t dev; ino_t ino; int32_t ndx; } rs_inode;
static rs_inode *rs_inodes;
static size_t rs_inodes_n, rs_inodes_cap;

/* The number of the first name of this inode; NDX is remembered if it is new. */
static int32_t
rs_inode_first (dev_t dev, ino_t ino, int32_t ndx)
{
    if (rs_inodes_n * 2 >= rs_inodes_cap) {
        size_t cap = rs_inodes_cap ? 2 * rs_inodes_cap : 1024;
        rs_inode *t = rs_alloc (cap * sizeof *t);
        for (size_t i = 0; i < rs_inodes_cap; i++)
            if (rs_inodes[i].ndx) {
                size_t h = (size_t) (rs_inodes[i].ino * 0x9E3779B97F4A7C15ULL + rs_inodes[i].dev) & (cap - 1);
                while (t[h].ndx)
                    h = (h + 1) & (cap - 1);
                t[h] = rs_inodes[i];
            }
        free (rs_inodes);
        rs_inodes = t;
        rs_inodes_cap = cap;
    }
    size_t h = (size_t) (ino * 0x9E3779B97F4A7C15ULL + dev) & (rs_inodes_cap - 1);
    for (; rs_inodes[h].ndx; h = (h + 1) & (rs_inodes_cap - 1))
        if (rs_inodes[h].ino == ino && rs_inodes[h].dev == dev)
            return rs_inodes[h].ndx - 1;
    rs_inodes[h] = (rs_inode) { dev, ino, ndx + 1 };
    rs_inodes_n++;
    return ndx;
}

static void rs_acl_send (rs_file *f, const char *path);         /* rsync-attrs.h */
static void rs_xattr_send (rs_file *f, const char *path);
static void rs_acl_receive (rs_file *f);
static void rs_xattr_receive (rs_file *f);

/* What the next entry is written or read against. */
static struct {
    char name[PATH_MAX];
    mode_t mode;
    int64_t mtime, atime;
    uint32_t nsec, uid, gid;
    unsigned major;
} rs_was;

/* Put one entry on the wire. FIRST is the number of the piece's first file. */
static int
rs_entry_send (rs_list *l, rs_file *f, const struct stat *st, const char *path)
{
    unsigned x = 0;
    int32_t first = -1;
    const char *user = NULL, *grp = NULL;
    char utf_name[PATH_MAX], utf_link[PATH_MAX];
    const char *name = f->name, *link = f->link;
    if (o.iconv) {
        if (!rs_convert (rs_to_utf8, name, utf_name, "filename"))
            return 0;
        name = utf_name;
        if (link && o.links) {
            if (!rs_convert (rs_to_utf8, link, utf_link, "symlink data"))
                return 0;
            link = utf_link;
        }
    }
    size_t n = strlen (name), same = 0;
    if (S_ISDIR (f->mode)) {
        if (!(f->flags & FF_CONTENT)) x |= XM_NO_CONTENT;
        if (f->flags & FF_IMPLIED) x |= XM_TOP_DIR;
        if (f->flags & FF_CONTENT && f->flags & FF_TOP) x |= XM_TOP_DIR;
    }
    if (f->mode == rs_was.mode) x |= XM_SAME_MODE;
    rs_was.mode = f->mode;
    int dev = (o.devices && (S_ISCHR (f->mode) || S_ISBLK (f->mode)))
              || (o.specials && (S_ISFIFO (f->mode) || S_ISSOCK (f->mode)) && rs_proto < 31);
    if (dev) {
        if (f->major == rs_was.major) x |= XM_SAME_RDEV;
        rs_was.major = f->major;
    }
    if (!o.owner || (*rs_was.name && f->uid == rs_was.uid))
        x |= XM_SAME_UID;
    else {
        rs_was.uid = f->uid;
        if (!o.numeric_ids && (user = rs_id_send (0, f->uid)) && rs_inc)
            x |= XM_USER_NAME;
    }
    if (!o.group || (*rs_was.name && f->gid == rs_was.gid))
        x |= XM_SAME_GID;
    else {
        rs_was.gid = f->gid;
        if (!o.numeric_ids && (grp = rs_id_send (1, f->gid)) && rs_inc)
            x |= XM_GROUP_NAME;
    }
    if (f->mtime == rs_was.mtime) x |= XM_SAME_TIME;
    rs_was.mtime = f->mtime;
    if (f->nsec && rs_proto >= 31) x |= XM_NSEC;
    if (o.atimes && !S_ISDIR (f->mode)) {
        if (f->atime == rs_was.atime) x |= XM_SAME_ATIME;
        rs_was.atime = f->atime;
    }
    if (o.hard_links && st && !S_ISDIR (f->mode) && st->st_nlink > 1) {
        int32_t me = l->start + l->n;
        first = rs_inode_first (st->st_dev, st->st_ino, me);
        x |= XM_HLINKED;
        if (first == me) {
            x |= XM_HLINK_FIRST;
            first = -1;
        }
    }
    while (same < 255 && name[same] && name[same] == rs_was.name[same])
        same++;
    if (same) x |= XM_SAME_NAME;
    if (n - same > 255) x |= XM_LONG_NAME;
    if (rs_wide_flags)
        rs_wvar (x ? x : XM_EXTENDED);
    else {
        if (!x && !S_ISDIR (f->mode))
            x = XM_TOP_DIR;
        if (!x || x & 0xff00)
            rs_w16 ((int) (x | XM_EXTENDED));
        else
            rs_w8 ((int) x);
    }
    if (same) rs_w8 ((int) same);
    if (x & XM_LONG_NAME) rs_wvar ((uint32_t) (n - same));
    else rs_w8 ((int) (n - same));
    rs_write (name + same, n - same);
    memcpy (rs_was.name, name, n + 1);
    if (first >= 0) {
        rs_wvar ((uint32_t) first);
        if (first >= l->start)
            goto done;          /* all the rest is the same */
    }
    rs_wlong ((uint64_t) f->size, 3);
    if (!(x & XM_SAME_TIME)) rs_wlong ((uint64_t) f->mtime, 4);
    if (x & XM_NSEC) rs_wvar (f->nsec);
    if (!(x & XM_SAME_MODE)) rs_w32 (f->mode);
    if (o.atimes && !S_ISDIR (f->mode) && !(x & XM_SAME_ATIME)) rs_wlong ((uint64_t) f->atime, 4);
    if (!(x & XM_SAME_UID)) {
        rs_wvar (f->uid);
        if (x & XM_USER_NAME) {
            rs_w8 ((int) strlen (user));
            rs_write (user, strlen (user));
        }
    }
    if (!(x & XM_SAME_GID)) {
        rs_wvar (f->gid);
        if (x & XM_GROUP_NAME) {
            rs_w8 ((int) strlen (grp));
            rs_write (grp, strlen (grp));
        }
    }
    if (dev) {
        if (!(x & XM_SAME_RDEV)) rs_wvar (f->major);
        rs_wvar (f->minor);
    }
    if (o.links && S_ISLNK (f->mode)) {
        rs_wvar ((uint32_t) strlen (link));
        rs_write (link, strlen (link));
    }
    if (o.checksum && S_ISREG (f->mode)) {
        int k = rs_hash_len (o.sum_flist);
        rs_write (f->sum, (size_t) k);
    }
done:
    if (o.acls && !S_ISLNK (f->mode)) rs_acl_send (f, path);
    if (o.xattrs) rs_xattr_send (f, path);
    return 1;
}

enum { MK_ARG = 1, MK_NO_FILTER = 2, MK_IMPLIED = 4, MK_INSIDE = 8 };

static dev_t rs_fs_dev;

static int rs_list_shown;                /* the list is counted as it grows */

static void
rs_list_count (const rs_list *l)
{
    if (rs_list_shown && l->n % 100 == 0) {
        rs_msg (M_CLIENT, " %d files...\r", l->n);
        rs_line_open = 1;
        fflush (stdout);
    }
}

/* Add NAME, found at PATH, to L and send it. Returns the entry or NULL. */
static rs_file *
rs_list_file (rs_list *l, const char *root, const char *name, int how, int recurse)
{
    struct stat st, target;
    char *path = rs_join (root, name);
    char to[PATH_MAX + 1];
    ssize_t k = 0;
    rs_file *f = NULL;
    int copied = 0;
    if (strlen (name) >= PATH_MAX - 1) {
        rs_msg (M_ERROR_XFER, "skipping overly long name: %s\n", name);
        rs_io_error |= IOERR_GENERAL;
        goto out;
    }
    if (lstat (path, &st) < 0) {
        int e = errno;
        /* no message for what the rules leave out in any case */
        if (!(how & MK_NO_FILTER) && rs_filtered (name, 0, F_SENDER, 0))
            goto out;
        errno = e;
        if (e == ENOENT) {
            char *full = rs_full (path);
            rs_msg (M_WARNING, "file has vanished: \"%s\"\n", full);
            free (full);
            rs_io_error |= IOERR_VANISHED;
        } else {
            rs_fail (M_ERROR_XFER, "readlink_stat", path);
            rs_io_error |= IOERR_GENERAL;
        }
        goto out;
    }
    if (S_ISLNK (st.st_mode)) {
        k = readlink (path, to, PATH_MAX);
        if (k < 0) {
            rs_fail (M_ERROR_XFER, "readlink_stat", path);
            rs_io_error |= IOERR_GENERAL;
            goto out;
        }
        to[k] = 0;
        if (o.munge && !strncmp (to, RS_MUNGED, sizeof RS_MUNGED - 1))
            memmove (to, to + sizeof RS_MUNGED - 1, (size_t) k - (sizeof RS_MUNGED - 1) + 1);
        int unsafe = (o.copy_unsafe || o.safe_links) && rs_link_unsafe (to, name);
        if (o.copy_links || (o.copy_unsafe && unsafe)) {
            if (!o.copy_links && o.info[I_SYMSAFE])
                rs_msg (M_INFO, "copying unsafe symlink \"%s\" -> \"%s\"\n", name, to);
            if (stat (path, &target) < 0) {
                char *full = rs_full (path);
                if (!(how & MK_NO_FILTER) && rs_filtered (name, 0, F_SENDER, 0))
                    ;
                else if (errno == ENOENT) {
                    rs_msg (M_ERROR_XFER, "symlink has no referent: \"%s\"\n", full);
                    rs_io_error |= IOERR_GENERAL;
                } else {
                    rs_fail (M_ERROR_XFER, "readlink_stat", path);
                    rs_io_error |= IOERR_GENERAL;
                }
                free (full);
                goto out;
            }
            st = target;
            copied = 1;
        } else if (o.copy_dirlinks && stat (path, &target) == 0 && S_ISDIR (target.st_mode)) {
            st = target;
            copied = 1;
        }
    }
    (void) copied;
    int is_dir = S_ISDIR (st.st_mode);
    if (!(how & MK_NO_FILTER) && rs_filtered_say (name, is_dir, F_SENDER, 0))
        goto out;
    if (is_dir && !o.dirs && !o.recurse) {
        rs_msg (M_INFO, "skipping directory %s\n", name);
        goto out;
    }
    unsigned flags = 0;
    if (is_dir && recurse && o.one_fs && !(how & MK_ARG) && st.st_dev != rs_fs_dev) {
        if (o.one_fs > 1) {
            if (o.info[I_MOUNT])
                rs_msg (M_INFO, "[%s] skipping mount-point dir %s\n", rs_whoami (), name);
            goto out;
        }
        flags |= FF_MOUNT;
    }
    f = rs_list_alloc (l, sizeof *f);
    f->name = rs_list_dup (l, name);
    f->root = root;
    f->mode = st.st_mode;
    f->mtime = st.st_mtim.tv_sec;
    f->nsec = (uint32_t) st.st_mtim.tv_nsec;
    f->atime = st.st_atim.tv_sec;
    f->uid = st.st_uid;
    f->gid = st.st_gid;
    f->size = S_ISREG (st.st_mode) || S_ISLNK (st.st_mode) || is_dir ? st.st_size : 0;
    f->acl = f->dacl = f->xattr = -1;
    f->dir = -1;
    if (S_ISCHR (st.st_mode) || S_ISBLK (st.st_mode)) {
        f->major = major (st.st_rdev);
        f->minor = minor (st.st_rdev);
    }
    if (how & MK_ARG)
        flags |= FF_TOP;
    if (how & MK_IMPLIED)
        flags |= FF_IMPLIED;
    else if (is_dir && recurse && !(flags & FF_MOUNT))
        flags |= FF_CONTENT;
    if (is_dir && !recurse && !(how & MK_IMPLIED) && o.dirs && (how & MK_INSIDE || (name[0] == '.' && !name[1])))
        flags |= FF_CONTENT;
    f->flags = flags;
    if (S_ISLNK (st.st_mode))
        f->link = rs_list_dup (l, to);
    if (o.chmod && !S_ISLNK (f->mode) && rs_role == ROLE_SENDER)
        f->mode = rs_chmod_do (o.chmod, f->mode);
    if (o.checksum && S_ISREG (st.st_mode)) {
        f->sum = rs_list_alloc (l, RS_SUM_MAX);
        int fd = open (path, O_RDONLY | O_CLOEXEC | (o.open_noatime ? O_NOATIME : 0));
        if (fd >= 0) {
            rs_file_sum (fd, o.sum_flist, f->sum);
            close (fd);
        }
    }
    if (!rs_entry_send (l, f, &st, path)) {
        f = NULL;
        goto out;
    }
    rs_list_count (l);
    rs_list_add (l, f);
    if (!is_dir)
        rs_total_size += f->size;
    rs_count_file (f, 1);
    rs_file_total++;
out:
    free (path);
    return f;
}

static void rs_list_folder (rs_list *l, const char *root, const char *dir, int recurse);

/* All that is in folder DIR of the transfer; with RECURSE, below it too. */
static void
rs_list_folder (rs_list *l, const char *root, const char *dir, int recurse)
{
    char *path = rs_join (root, dir);
    char *in = rs_fmt ("%s/.", path);    /* being let in is asked, too */
    DIR *d = opendir (in);
    int why = errno;
    free (in);
    errno = why;
    struct dirent *e;
    int from = l->n;
    if (!d) {
        rs_io_error |= IOERR_GENERAL;
        rs_fail (M_ERROR_XFER, "opendir", path);
        free (path);
        return;
    }
    if (o.one_fs) {
        struct stat st;
        if (fstat (dirfd (d), &st) == 0)
            rs_fs_dev = st.st_dev;
    }
    rs_filter_at (root);
    while (errno = 0, (e = readdir (d))) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        char *name = rs_join (dir, e->d_name);
        rs_list_file (l, root, name, 0, o.recurse);
        free (name);
    }
    if (errno) {
        rs_io_error |= IOERR_GENERAL;
        rs_fail (M_ERROR_XFER, "readdir", path);
    }
    closedir (d);
    free (path);
    if (!recurse)
        return;
    int to = l->n;
    for (int i = from; i < to; i++) {
        rs_file *f = l->wire[i];
        if (S_ISDIR (f->mode) && f->flags & FF_CONTENT) {
            dev_t was = rs_fs_dev;
            rs_list_folder (l, root, f->name, 1);
            rs_fs_dev = was;
        }
    }
}

/* The end of a piece, with what went wrong while it was made. */
static void
rs_list_end (int say_error)
{
    if (rs_wide_flags) {
        rs_wvar (0);
        rs_wvar (say_error ? (uint32_t) rs_io_error : 0);
    } else if (say_error && rs_io_error && rs_proto >= 31) {
        rs_w16 (XM_EXTENDED | XM_END_ERROR);
        rs_wvar ((uint32_t) rs_io_error);
    } else
        rs_w8 (0);
}

static int32_t rs_send_dir = -1;        /* the next folder whose piece is due */

/* Names of -R below the top. When the list goes in pieces, each one waits for
   the piece of the folder that it is in. */
typedef struct { const char *root; char *name; int how, recurse, links, dirlinks, no; size_t dir; } rs_waiter;
static rs_waiter *rs_waiting;
static int rs_waiting_n, rs_waiting_cap;

static int
rs_waiting_order (const char *a, size_t n, const char *b, size_t m)
{
    int c = memcmp (a, b, n < m ? n : m);
    return c ? c : n < m ? -1 : n > m;
}

static int
rs_waiting_cmp (const void *a, const void *b)
{
    const rs_waiter *x = a, *y = b;
    int c = rs_waiting_order (x->name, x->dir, y->name, y->dir);
    return c ? c : x->no - y->no;
}

/* An entry for a name of -R: now, or with the piece it belongs to. */
static rs_file *
rs_list_named (rs_list *l, const char *root, const char *name, int how, int recurse)
{
    const char *cut = strrchr (name, '/');
    if (!rs_inc || !o.relative || !cut)
        return rs_list_file (l, root, name, how, recurse);
    if (rs_waiting_n == rs_waiting_cap) {
        rs_waiting_cap = rs_waiting_cap ? 2 * rs_waiting_cap : 64;
        rs_waiting = rs_need (realloc (rs_waiting, (size_t) rs_waiting_cap * sizeof *rs_waiting));
    }
    rs_waiting[rs_waiting_n] = (rs_waiter) { root, rs_dup (name), how, recurse, o.copy_links, o.copy_dirlinks, rs_waiting_n,
                                            (size_t) (cut - name) };
    rs_waiting_n++;
    return NULL;
}

/* Those that waited for the piece of DIR. */
static void
rs_list_waiting (rs_list *l, const char *dir)
{
    size_t n = strlen (dir);
    int lo = 0, hi = rs_waiting_n;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (rs_waiting_order (rs_waiting[mid].name, rs_waiting[mid].dir, dir, n) < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    for (; lo < rs_waiting_n && !rs_waiting_order (rs_waiting[lo].name, rs_waiting[lo].dir, dir, n); lo++) {
        const rs_waiter *w = &rs_waiting[lo];
        int links = o.copy_links, dirlinks = o.copy_dirlinks;
        o.copy_links = w->links;
        o.copy_dirlinks = w->dirlinks;
        rs_filter_at (w->root);
        rs_list_file (l, w->root, w->name, w->how, w->recurse);
        o.copy_links = links;
        o.copy_dirlinks = dirlinks;
    }
}

/* Send pieces of the list until AHEAD entries wait to be dealt with. */
static void
rs_list_more (int64_t ahead, int64_t *dealt)
{
    if (!rs_inc || rs_flist_eof)
        return;
    while (rs_send_dir >= 0 && rs_file_total - *dealt < ahead) {
        int32_t d = rs_send_dir;
        int was = rs_io_error;
        rs_dir *dir = &rs_dirs[d];
        /* what is in "." came with the first piece */
        if (dir->flags & (FF_CONTENT | FF_TOP | FF_IMPLIED) && strcmp (dir->path, ".")) {
            /* Let the receiver start on the top level while we scan below. */
            if (rs_lists_n == 1)
                rs_flush ();
            rs_wndx (NDX_FLIST - d);
            rs_list *l = rs_list_new (d);
            rs_dirs[d].in = l;
            uint64_t before = io.sent + io.data.n;
            for (int32_t k = d; k >= 0; k = rs_dirs[k].same)
                if (rs_dirs[k].flags & FF_CONTENT)
                    rs_list_folder (l, rs_dirs[k].root, rs_dirs[k].path, 0);
            rs_list_waiting (l, dir->path);
            rs_list_end (rs_io_error & ~was);
            rs_flist_bytes += io.sent + io.data.n - before;
            rs_list_finish (l, 0);
            rs_list_dirs (l);
        }
        /* down first, then on, then up and on */
        d = rs_dirs[d].child >= 0 ? rs_dirs[d].child : rs_send_dir;
        if (d == rs_send_dir) {
            while (d >= 0 && rs_dirs[d].sibling < 0)
                d = rs_dirs[d].parent;
            d = d >= 0 ? rs_dirs[d].sibling : -1;
        }
        rs_send_dir = d;
    }
    if (rs_send_dir < 0) {
        rs_wndx (NDX_FLIST_EOF);
        rs_flist_eof = 1;
    }
}

/* The names of owners and groups, when the list came in one piece. */
static void
rs_ids_send (void)
{
    for (int g = 0; g < 2; g++) {
        if (g ? !(o.group || o.acls) : !(o.owner || o.acls))
            continue;
        for (rs_id *i = rs_ids[g]; i; i = i->next)
            if (*i->name) {
                rs_wvar (i->id);
                rs_w8 ((int) strlen (i->name));
                rs_write (i->name, strlen (i->name));
            }
        rs_wvar (0);
        if (!rs_id0_names)
            continue;
        const char *root = o.numeric_ids ? NULL : rs_id_name (g, 0);
        rs_w8 (root ? (int) strlen (root) : 0);
        if (root)
            rs_write (root, strlen (root));
    }
}

/* Folders above NAME, for -R. */
static void
rs_list_implied (rs_list *l, const char *root, const char *name)
{
    static char *last;
    static const char *last_root;
    const char *slash = strrchr (name, '/');
    size_t n = slash ? (size_t) (slash - name) : 0;
    if (!n)
        return;
    for (size_t at = 0; at < n; ) {
        size_t end = at + strcspn (name + at, "/");
        if (end > n)
            end = n;
        if (!(last && !strcmp (last_root, root) && strlen (last) >= end && !strncmp (last, name, end)
              && (last[end] == '/' || !last[end]))) {
            char *dir = rs_fmt ("%.*s", (int) end, name);
            int links = o.copy_links, dirlinks = o.copy_dirlinks, dirs = o.dirs;
            /* a link on the way is a link only if links are copied */
            if (!o.links && !o.copy_unsafe && !o.safe_links) o.copy_links = 1;
            o.copy_dirlinks = o.dirs = 1;
            rs_list_named (l, root, dir, MK_NO_FILTER | MK_IMPLIED, 0);
            o.copy_links = links;
            o.copy_dirlinks = dirlinks;
            o.dirs = dirs;
            free (dir);
        }
        at = end + 1;
    }
    free (last);
    last = rs_fmt ("%.*s", (int) n, name);
    last_root = root;
}

static int rs_files_fd = -1;            /* --files-from */
static int rs_files_wire;               /* its lines come in the protocol */

static int rs_files_pass;               /* the names only pass through here */

/* The next name of --files-from, or NULL. */
static char *
rs_files_next (void)
{
    rs_buf b = { 0 };
    for (;;) {
        char c;
        if (rs_files_wire)
            rs_read (&c, 1);
        else {
            static char in[8192];
            static ssize_t n, at;
            if (at == n) {
                at = 0;
                do
                    n = read (rs_files_fd, in, sizeof in);
                while (n < 0 && errno == EINTR);
                if (n <= 0) {
                    n = 0;
                    if (!b.n) {
                        free (b.d);
                        return NULL;
                    }
                    return b.d;
                }
            }
            c = in[at++];
        }
        int zero = o.from0 || rs_files_wire;
        if (zero ? !c : c == '\n' || c == '\r') {
            if (!b.n) {
                if (rs_files_wire)      /* an empty name ends them */
                    return NULL;
                continue;
            }
            if (!zero && !rs_files_pass && (*b.d == '#' || *b.d == ';')) {
                b.n = 0;
                continue;
            }
            return b.d;
        }
        if (b.n >= PATH_MAX * 2)
            rs_protocol_error ("name in --files-from is too long");
        rs_add (&b, &c, 1);
    }
}

static int rs_abs_names;                /* -R /x: shown with the "/" */

/* The folders of the arguments as they were typed, for %f. */
static struct { char *root, *given; } *rs_given;
static int rs_given_n;

static void
rs_given_add (const char *root, const char *given)
{
    rs_given = rs_need (realloc (rs_given, (size_t) (rs_given_n + 1) * sizeof *rs_given));
    rs_given[rs_given_n].root = rs_dup (root);
    char *s = rs_given[rs_given_n++].given = rs_dup (given);
    if (*s)
        rs_clean_path (s, 0);
}

/* Name F as its sender knows it. */
static char *
rs_given_name (const rs_file *f)
{
    const char *given = f->root;
    if (!given)
        return rs_dup (f->name);        /* one that is deleted */
    for (int i = 0; i < rs_given_n; i++)
        if (!strcmp (rs_given[i].root, f->root)) {
            given = rs_given[i].given;
            break;
        }
    given += *given == '/';
    if (!*given || !strcmp (given, "."))
        return rs_dup (f->name);
    return rs_fmt ("%s/%s", given, f->name);
}

/* "./x" with -R: the folder where one is goes along. */
static void
rs_list_top (rs_list *l, const char *root, const char *name, int top)
{
    int dirs = o.dirs;
    if (!o.relative || !top)
        return;
    if (!o.dirs && !o.recurse) {
        rs_msg (M_INFO, "skipping directory .\n");
        return;
    }
    if (!o.implied_dirs || !strcmp (name, "."))
        return;
    o.dirs = 1;
    rs_list_file (l, root, ".", MK_IMPLIED, 0);
    o.dirs = dirs;
}

/* One SRC. */
static void
rs_list_arg (rs_list *l, const char *arg, const char *base)
{
    char *root, *name;
    struct stat st;
    int slash_end = 0, how = MK_ARG, top = 0;
    size_t n = strlen (arg);
    char *w = rs_dup (arg);
    int listed = o.files_from != NULL;
    if (listed) {
        /* names there are relative to SRC, whatever they look like */
        char *p = w;
        while (*p == '/')
            p++;
        memmove (w, p, strlen (p) + 1);
        top = !strncmp (w, "./", 2);
        slash_end = n && (arg[n - 1] == '/' || (n > 1 && !strcmp (arg + n - 2, "/.")));
        /* ".." stops at SRC */
        char *t = rs_fmt ("/%s", w);
        rs_clean_path (t, 1);
        free (w);
        w = rs_dup (t[1] ? t + 1 : ".");
        free (t);
        if (slash_end && strcmp (w, ".")) {
            struct stat a;
            char *p2 = rs_join (base, w);
            slash_end = stat (p2, &a) < 0 || S_ISDIR (a.st_mode);
            free (p2);
        }
        n = strlen (w);
    }
    if (o.relative) {
        top |= !strncmp (w, "./", 2) && w[2];
        /* "/./" divides what is kept from what is not */
        char *dot = strstr (w, "/./");
        slash_end |= n && (arg[strlen (arg) - 1] == '/' || (n >= 2 && !strcmp (w + n - 2, "/.")) || !strcmp (w, "."));
        if (dot) {
            root = rs_fmt ("%.*s", (int) (dot - w), w);
            if (!*root) {
                free (root);
                root = rs_dup ("/");
            }
            name = rs_dup (dot + 3);
            top = 0;
        } else if (*w == '/') {
            root = rs_dup ("/");
            name = rs_dup (w + strspn (w, "/"));
            rs_abs_names = 1;
        } else {
            root = rs_dup (base);
            name = rs_dup (w);
        }
        if (dot && *base) {
            char *t = *root == '/' ? rs_dup (root) : rs_join (base, root);
            free (root);
            root = t;
        }
        rs_clean_path (name, 0);
        if (!*name)
            strcpy (name = rs_alloc (2), ".");
        if (strstr (name, "../") || !strcmp (name, "..") || (strlen (name) > 2 && !strcmp (name + strlen (name) - 3, "/.."))) {
            rs_msg (M_ERROR, "found \"..\" dir in relative path: %s\n", top ? arg + 2 : arg);
            rs_exit (RX_SYNTAX, "flist.c(2905)");
        }
    } else {
        char *cut;
        if (!n)
            strcpy (w = rs_alloc (2), ".");
        n = strlen (w);
        if (w[n - 1] == '/' || !strcmp (w, ".") || !strcmp (w, "..")
            || (n >= 2 && !strcmp (w + n - 2, "/.")) || (n >= 3 && !strcmp (w + n - 3, "/.."))) {
            root = rs_join (base, w);
            name = rs_dup (".");
            slash_end = 1;
        } else if ((cut = strrchr (w, '/'))) {
            name = rs_dup (cut + 1);
            char *t = rs_fmt ("%.*s", (int) (cut - w ? cut - w : 1), w);
            root = *t == '/' ? t : rs_join (base, t);
        } else {
            root = rs_dup (base);
            name = rs_dup (w);
        }
        if (listed && slash_end && strcmp (name, ".")) {
            char *t = rs_join (root, name);
            free (root);
            root = t;
            strcpy (name, ".");
        }
    }
    free (w);
    char *full = rs_full (*root ? root : ".");
    rs_given_add (full, listed ? "" : root);
    free (root);
    root = full;
    rs_filter_at (root);
    char *path = rs_join (root, name);
    /* a folder that has to be entered on the way */
    if (!o.relative) {
        struct stat rst;
        if (stat (root, &rst) < 0 || !S_ISDIR (rst.st_mode)) {
            int e = rst.st_mode && errno == 0 ? ENOTDIR : errno;
            if (stat (root, &rst) == 0 && !S_ISDIR (rst.st_mode))
                e = ENOTDIR;
            if (o.ignore_missing && e == ENOENT) {
                if (o.del_missing) goto missing;
                return;
            }
            errno = e;
            rs_io_error |= IOERR_GENERAL;
            rs_fail (M_ERROR_XFER, "change_dir", root);
            return;
        }
    }
    int links = o.copy_links || (slash_end && !o.relative);
    /* -k follows a link only if it leads to a folder */
    if (!links && (o.copy_dirlinks || slash_end) && !stat (path, &st) && S_ISDIR (st.st_mode))
        links = 1;
    if ((links ? stat (path, &st) : lstat (path, &st)) < 0) {
        if (o.ignore_missing && errno == ENOENT) {
            if (!o.del_missing)
                return;
missing:;
            /* mode 0 tells the other side to delete it */
            rs_file *f = rs_list_alloc (l, sizeof *f);
            f->name = rs_list_dup (l, name);
            f->root = root;
            f->flags = FF_TOP;
            f->acl = f->dacl = f->xattr = f->dir = -1;
            int acls = o.acls, xattrs = o.xattrs;
            o.acls = o.xattrs = 0;
            int sent = rs_entry_send (l, f, NULL, path);
            o.acls = acls;
            o.xattrs = xattrs;
            if (!sent) return;
            rs_list_add (l, f);
            rs_file_total++;
            return;
        }
        rs_fail (M_ERROR_XFER, "link_stat", path);
        rs_list_top (l, root, name, top);
        return;
    }
    if (S_ISDIR (st.st_mode) && !o.dirs && !o.recurse) {
        rs_msg (M_INFO, "skipping directory %s%s\n", o.relative && !strcmp (root, "/") ? "/" : "", name);
        return;
    }
    if (o.relative) {
        rs_list_top (l, root, name, top);
        if (strcmp (name, ".") && rs_filtered_say (name, S_ISDIR (st.st_mode), F_SENDER, 0))
            return;                     /* and nothing for the way there */
        rs_list_implied (l, root, name);
    }
    if (o.one_fs)
        rs_fs_dev = st.st_dev;
    /* "x/" names what is in x, even when x is a link */
    int was = o.copy_dirlinks;
    if (slash_end)
        o.copy_dirlinks = 1;
    if (!strcmp (name, "."))
        how |= MK_NO_FILTER;
    if (slash_end)
        how |= MK_INSIDE;
    rs_file *f = rs_list_named (l, root, name, how, o.recurse && S_ISDIR (st.st_mode));
    o.copy_dirlinks = was;
    if (!f || !S_ISDIR (f->mode))
        return;
    int inside = o.recurse || (o.dirs && slash_end);
    if (inside && (!rs_inc || !strcmp (f->name, ".")))
        rs_list_folder (l, root, f->name, o.recurse && !rs_inc);
}

/* The sender's list: all of it, or its first piece. */
static rs_list *
rs_list_send (char **argv, int argc)
{
    int64_t t = rs_ms ();
    uint64_t before = io.sent + io.data.n;
    rs_list *l = rs_list_new (-1);
    if (o.files_from) {
        char *name, *base = argc ? rs_dup (argv[0]) : rs_dup (".");
        struct stat st;
        errno = 0;
        if (stat (base, &st) < 0 || !S_ISDIR (st.st_mode)) {
            errno = errno ? errno : ENOTDIR;
            rs_io_error |= IOERR_GENERAL;
            rs_fail (M_ERROR_XFER, "change_dir", base);
            rs_exit (RX_FILESELECT, "flist.c(2791)");
        }
        while ((name = rs_files_next ())) {
            if (rs_files_wire && o.secluded > 0 && o.iconv) {
                char local[PATH_MAX];
                if (rs_convert (rs_from_utf8, name, local, "filename"))
                    rs_list_arg (l, local, base);
            } else
                rs_list_arg (l, name, base);
            free (name);
        }
    } else
        for (int i = 0; i < argc; i++)
            rs_list_arg (l, argv[i], "");
    if (rs_waiting_n)
        qsort (rs_waiting, (size_t) rs_waiting_n, sizeof *rs_waiting, rs_waiting_cmp);
    rs_flist_make_ms = rs_ms () - t;
    if (!rs_flist_make_ms && l->n)
        rs_flist_make_ms = 1;
    if (rs_inc || 1)
        rs_list_end (rs_io_error);
    if (!rs_inc && !o.numeric_ids)
        rs_ids_send ();
    rs_list_finish (l, 0);
    rs_list_dirs (l);
    rs_flist_bytes = io.sent + io.data.n - before;
    if (rs_inc) {
        /* the first folder that is not dropped as a double */
        rs_send_dir = 0;
        while (rs_send_dir < rs_dirs_n && rs_dirs[rs_send_dir].flags & FF_GONE)
            rs_send_dir++;
        if (rs_send_dir == rs_dirs_n)
            rs_send_dir = -1;
    }
    else
        rs_flist_eof = 1;
    if (!rs_inc)
        rs_flush ();
    return l;
}

/* ----- reading the list ----- */

static void
rs_bad_name (const char *name, const char *why)
{
    rs_msg (M_ERROR, "ABORTING due to unsafe pathname from sender: %s%s\n", name, why);
    rs_exit (RX_UNSUPPORTED, "flist.c(1079)");
}

/* Names from the other side stay below the destination: no "..", no "/" in
   front, no empty parts. */
static void
rs_check_name (const char *name)
{
    if (!*name || *name == '/')
        rs_bad_name (name, "");
    for (const char *p = name; *p; ) {
        size_t n = strcspn (p, "/");
        if (!n || (n == 2 && p[0] == '.' && p[1] == '.') || (n == 1 && *p == '.' && name[1]))
            rs_bad_name (name, "");
        p += n;
        if (*p == '/' && !p[1])
            rs_bad_name (name, "");
        p += *p == '/';
    }
}

static int rs_ask_known;                /* the names that were asked for are known */
static rs_words rs_asked;

/* Did this side ask for NAME? A server may not add files of its own. */
static void
rs_check_asked (const char *name, int is_dir)
{
    if (!rs_ask_known || o.trust_sender || o.server)
        return;
    if (!strcmp (name, "."))
        return;
    size_t n = strcspn (name, "/");
    for (int i = 0; i < rs_asked.n; i++) {
        const char *a = rs_asked.v[i];
        if (!strcmp (a, "."))
            return;                     /* everything in a folder */
        if (o.relative) {
            while (!strncmp (a, "./", 2))
                a += 2;
            /* the way there, the thing itself, or what is below it */
            const char *p = a, *q = name;
            for (;;) {
                size_t pn = strcspn (p, "/"), qn = strcspn (q, "/");
                char *pp = rs_fmt ("%.*s", (int) pn, p), *qq = rs_fmt ("%.*s", (int) qn, q);
                int hit = !strcmp (pp, ".") || !strcmp (pp, qq)
                          || (o.old_args <= 0 && strpbrk (pp, "*?[") && rs_glob_at (pp, qq) == 1) || strpbrk (pp, "$`{\\'\"") != NULL;
                free (pp);
                free (qq);
                if (!hit)
                    break;
                p += pn;
                q += qn;
                if (!*p)
                    return;
                if (!*q) {
                    if (is_dir || !p[1])
                        return;
                    break;
                }
                p++;
                q++;
                if (!*p || !strcmp (p, "."))
                    return;             /* "x/": what is in it */
            }
        } else {
            char *first = rs_fmt ("%.*s", (int) n, name);
            /* the remote shell may expand a name in ways not known here */
            int hit = !strcmp (a, first) || rs_glob_at (a, first) == 1 || strpbrk (a, "$`{\\'\" ") != NULL || *a == '~';
            free (first);
            if (hit)
                return;
        }
    }
    rs_msg (M_ERROR, "ERROR: rejecting unrequested file-list name: %s\n", name);
    rs_exit (RX_UNSUPPORTED, "flist.c(1039)");
}

/* What the other side will call a name of --files-from. */
static char *
rs_listed_name (const char *name)
{
    size_t n = strlen (name);
    int all = n && (name[n - 1] == '/' || (n > 1 && !strcmp (name + n - 2, "/.")));
    const char *dot = o.relative ? strstr (name, "/./") : NULL;
    char *w = rs_fmt ("/%s", dot ? dot + 3 : name), *s = w;
    rs_clean_path (w, 1);
    s++;
    if (!o.relative) {
        if (all)
            return rs_dup (".");
        char *cut = strrchr (s, '/');
        s = cut ? cut + 1 : s;
    }
    s = rs_fmt ("%s%s", *s ? s : ".", *s && all ? "/" : "");
    free (w);
    return s;
}

static uint64_t rs_list_seen;

static rs_file *
rs_entry_receive (rs_list *l, unsigned x)
{
    size_t same = 0, n;
    int32_t first = -1;
    int skip = 0;
    rs_file *f = NULL;
    if (x & XM_SAME_NAME) same = (size_t) rs_r8 ();
    n = x & XM_LONG_NAME ? (size_t) rs_rlen (PATH_MAX, "name length") : (size_t) rs_r8 ();
    if (same > strlen (rs_was.name) || n + same >= PATH_MAX - 1) {
        rs_msg (M_ERROR, "overflow: xflags=0x%x l1=%d l2=%d lastname=%s [%s]\n", x, (int) same, (int) n, rs_was.name, rs_whoami ());
        rs_exit (RX_PROTOCOL, "flist.c(764)");
    }
    char name[PATH_MAX];
    memcpy (name, rs_was.name, same);
    rs_read (name + same, n);
    name[same + n] = 0;
    if (strlen (name) != same + n)
        rs_bad_name (name, " (zero byte)");
    strcpy (rs_was.name, name);
    int invalid = o.iconv && !rs_convert (rs_from_utf8, rs_was.name, name, "filename");
    if (invalid)
        strcpy (name, rs_was.name);
    if (o.relative && *name == '/') {
        /* -R /x: it goes below the destination like x */
        size_t k = strspn (name, "/");
        if (!name[k])
            strcpy (name, ".");
        else
            memmove (name, name + k, strlen (name + k) + 1);
    }
    rs_check_name (name);
    f = rs_list_alloc (l, sizeof *f);
    f->name = rs_list_dup (l, name);
    f->acl = f->dacl = f->xattr = f->dir = -1;
    if (x & XM_HLINKED && !(x & XM_HLINK_FIRST)) {
        first = (int32_t) rs_rvar ();
        if (first < 0 || first >= l->start + l->n) {
            rs_msg (M_ERROR, "hard-link reference out of range: %d (%d)\n", (int) first, (int) (l->start + l->n));
            rs_exit (RX_PROTOCOL, "flist.c(792)");
        }
        if (first >= l->start) {
            rs_file *g = l->wire[first - l->start];
            f->size = g->size; f->mtime = g->mtime; f->nsec = g->nsec; f->atime = g->atime;
            f->mode = g->mode; f->uid = g->uid; f->gid = g->gid; f->link = g->link; f->sum = g->sum;
            f->major = g->major; f->minor = g->minor;
            f->flags = (g->flags & (FF_SKIP_GROUP | FF_SKIP_OWNER)) | FF_HLINKED;
            f->group = g->flags & FF_HLINKED ? g->group : first;
            rs_was.mtime = f->mtime;
            rs_was.mode = f->mode;
            if (o.atimes) rs_was.atime = f->atime;
            goto done;
        }
    }
    f->size = rs_rlong (3);
    if (f->size < 0)
        rs_protocol_error ("negative file size in the list");
    if (!(x & XM_SAME_TIME)) rs_was.mtime = rs_rlong (4);
    f->mtime = rs_was.mtime;
    if (x & XM_NSEC) {
        f->nsec = rs_rvar ();
        if (f->nsec > 999999999)
            rs_protocol_error ("nanoseconds are out of range");
    }
    if (!(x & XM_SAME_MODE)) rs_was.mode = (mode_t) rs_r32 ();
    f->mode = rs_was.mode;
    if (o.atimes && !S_ISDIR (f->mode)) {
        if (!(x & XM_SAME_ATIME)) rs_was.atime = rs_rlong (4);
        f->atime = rs_was.atime;
    }
    for (int g = 0; g < 2; g++) {
        if (g ? !o.group : !o.owner)
            continue;
        static uint32_t local[2];
        static int skips[2];
        static int known[2];
        if (!known[g] && x & (g ? XM_SAME_GID : XM_SAME_UID))
            local[g] = rs_inc ? rs_id_map (g, 0, NULL, &skips[g]) : 0;
        known[g] = 1;
        if (!(x & (g ? XM_SAME_GID : XM_SAME_UID))) {
            uint32_t id = rs_rvar ();
            char who[256] = "";
            int named = x & (g ? XM_GROUP_NAME : XM_USER_NAME);
            if (named) {
                size_t k = (size_t) rs_r8 ();
                rs_read (who, k);
                who[k] = 0;
            }
            local[g] = rs_inc ? rs_id_map (g, id, named ? who : NULL, &skips[g]) : id;
        }
        skip = skips[g];
        if (g) f->gid = local[g];
        else f->uid = local[g];
        if (skip)
            f->flags |= g ? FF_SKIP_GROUP : FF_SKIP_OWNER;
    }
    if ((o.devices && (S_ISCHR (f->mode) || S_ISBLK (f->mode)))
        || (o.specials && (S_ISFIFO (f->mode) || S_ISSOCK (f->mode)) && rs_proto < 31)) {
        if (!(x & XM_SAME_RDEV)) rs_was.major = rs_rvar ();
        f->major = rs_was.major;
        f->minor = rs_rvar ();
    }
    if (o.links && S_ISLNK (f->mode)) {
        int k = rs_rlen (PATH_MAX - 1, "symlink length");
        if (!k)
            rs_protocol_error ("empty symlink in the list");
        char *t = rs_list_alloc (l, (size_t) k + sizeof RS_MUNGED);
        size_t pre = o.munge ? sizeof RS_MUNGED - 1 : 0;
        memcpy (t, RS_MUNGED, pre);
        rs_read (t + pre, (size_t) k);
        t[pre + (size_t) k] = 0;
        if (strlen (t) != pre + (size_t) k)
            rs_protocol_error ("symlink with a zero byte");
        if (o.iconv) {
            char local[PATH_MAX];
            if (!rs_convert (rs_from_utf8, t + pre, local, "symlink data"))
                invalid = 1;
            else {
                t = rs_list_alloc (l, pre + strlen (local) + 1);
                memcpy (t, RS_MUNGED, pre);
                strcpy (t + pre, local);
            }
        }
        f->link = t;
    }
    if (o.checksum && S_ISREG (f->mode)) {
        f->sum = rs_list_alloc (l, RS_SUM_MAX);
        rs_read (f->sum, (size_t) rs_hash_len (o.sum_flist));
    }
    if (x & XM_HLINKED && o.hard_links) {
        f->flags |= FF_HLINKED;
        if (first >= 0)
            f->group = first;
        else {
            f->group = l->start + l->n;
            f->flags |= FF_HFIRST;
        }
    }
    if (S_ISDIR (f->mode)) {
        if (!(x & XM_NO_CONTENT)) f->flags |= FF_CONTENT;
        if (x & XM_TOP_DIR) f->flags |= x & XM_NO_CONTENT ? FF_IMPLIED : FF_TOP;
    } else if (!S_ISREG (f->mode) && !S_ISLNK (f->mode) && !S_ISCHR (f->mode) && !S_ISBLK (f->mode)
               && !S_ISFIFO (f->mode) && !S_ISSOCK (f->mode) && f->mode) {
        rs_msg (M_ERROR, "invalid file mode 0%o for %s [%s]\n", (unsigned) f->mode, name, rs_whoami ());
        rs_exit (RX_PROTOCOL, "flist.c(927)");
    }
done:
    if (o.acls && !S_ISLNK (f->mode) && f->mode) rs_acl_receive (f);
    if (o.xattrs && f->mode) rs_xattr_receive (f);
    if (invalid) f->flags |= FF_GONE;
    rs_list_seen++;
    return f;
}

/* Read a piece of the list. DIR is the folder that it is about, or -1. */
static rs_list *
rs_list_receive (int32_t dir)
{
    rs_list *l = rs_list_new (dir);
    size_t under = 0;
    const char *folder = NULL;
    if (dir >= 0) {
        folder = rs_dirs[dir].path;
        under = strcmp (folder, ".") ? strlen (folder) : 0;
        if (rs_dirs[dir].in)
            rs_protocol_error ("a folder was sent twice");
        rs_dirs[dir].in = l;
    }
    for (;;) {
        unsigned x = rs_wide_flags ? rs_rvar () : (unsigned) rs_r8 ();
        if (!rs_wide_flags && x & XM_EXTENDED)
            x |= (unsigned) rs_r8 () << 8;
        if (!x || (!rs_wide_flags && x == (XM_EXTENDED | XM_END_ERROR))) {
            int err = rs_wide_flags || x ? (int) rs_rvar () : 0;
            if (err && !o.ignore_errors)
                rs_io_error |= err & 7;
            break;
        }
        rs_file *f = rs_entry_receive (l, x);
        if (dir >= 0) {
            /* a piece holds the entries of its folder and nothing else */
            const char *rest = f->name + (under ? under + 1 : 0);
            if ((under && (strncmp (f->name, folder, under) || f->name[under] != '/'))
                || strchr (rest, '/') || !strcmp (rest, "."))
                rs_bad_name (f->name, " (not in the folder that was announced)");
        } else
            rs_check_asked (f->name, S_ISDIR (f->mode));
        if (!o.trust_sender && !o.server && strcmp (f->name, ".") && !(o.relative && S_ISDIR (f->mode))) {
            /* the rules were sent; what they leave out may not come back */
            if (!rs_filter_merges && !o.cvs && rs_filtered (f->name, S_ISDIR (f->mode), F_SENDER, 0)) {
                rs_msg (M_ERROR, "ERROR: rejecting excluded file-list name: %s\n", f->name);
                rs_exit (RX_UNSUPPORTED, "flist.c(1047)");
            }
        }
        if (o.chmod && !S_ISLNK (f->mode) && !o.server && f->mode)
            f->mode = rs_chmod_do (o.chmod, f->mode);
        if (l->n >= 200000000)
            rs_protocol_error ("too many files in the list");
        rs_list_add (l, f);
        rs_list_count (l);
        if (S_ISREG (f->mode) || S_ISLNK (f->mode)) {
            if (f->size > INT64_MAX - rs_total_size)
                rs_protocol_error ("file sizes are out of range");
            rs_total_size += f->size;
        }
        rs_count_file (f, 1);
        rs_file_total++;
        if ((l->n & 255) == 0)
            rs_keepalive ();
    }
    if (!rs_inc && !o.numeric_ids)
        for (int g = 0; g < 2; g++) {
            uint32_t id;
            if (g ? !(o.group || o.acls) : !(o.owner || o.acls))
                continue;
            do {
                char who[256];
                int skip;
                id = rs_rvar ();
                if (!id && !rs_id0_names)
                    break;
                size_t k = (size_t) rs_r8 ();
                rs_read (who, k);
                who[k] = 0;
                if (id || *who)
                    rs_id_map (g, id, who, &skip);
            } while (id);
        }
    if (!rs_inc)
        for (int i = 0; i < l->n; i++) {
            rs_file *f = l->wire[i];
            int skip = 0;
            if (o.owner) {
                f->uid = rs_id_map (0, f->uid, NULL, &skip);
                if (skip) f->flags |= FF_SKIP_OWNER;
            }
            if (o.group) {
                skip = 0;
                f->gid = rs_id_map (1, f->gid, NULL, &skip);
                if (skip) f->flags |= FF_SKIP_GROUP;
            }
        }
    rs_list_finish (l, o.prune);
    rs_list_dirs (l);
    return l;
}

#endif
