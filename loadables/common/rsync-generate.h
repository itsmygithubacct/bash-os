/* SPDX-License-Identifier: MIT */
/* rsync: the generator. It goes through the list, makes folders, links and
   devices, deletes, and asks the sender for the files that differ. */
#ifndef BASHOS_RSYNC_GENERATE_H
#define BASHOS_RSYNC_GENERATE_H

#include "rsync-receive.h"

static int rs_want_items;               /* the client shows %i: 1; %i%I or -ii: 2 */
static int rs_receiver_done;            /* phases that the receiver is through with */
static int rs_can_link_lnk = 1, rs_can_link_dev = 1;

/* ----- hard links: what is known of each group ----- */

enum { HL_NEW, HL_BUSY, HL_DONE };
typedef struct rs_group { struct rs_group *next; int32_t id, last; int state; char *leader; int32_t *wait; int n, cap, ahead; } rs_group;
static rs_group *rs_groups[4096];

static rs_group *
rs_group_of (int32_t id)
{
    rs_group **at = &rs_groups[(uint32_t) id & 4095];
    for (rs_group *g = *at; g; g = g->next)
        if (g->id == id)
            return g;
    rs_group *g = rs_alloc (sizeof *g);
    g->id = id;
    g->next = *at;
    return *at = g;
}

/* A new piece is here. */
static void
rs_groups_note (const rs_list *l)
{
    if (o.hard_links)
        for (int i = 0; i < l->n; i++)
            if (l->f[i]->flags & FF_HLINKED && !(l->f[i]->flags & FF_GONE))
                rs_group_of (l->f[i]->group)->last = l->f[i]->index;
}

/* ----- messages from the receiver ----- */

typedef struct { int32_t *v; int n, cap, at; } rs_queue;
static rs_queue rs_linked, rs_again;    /* leaders that are here; files to ask for again */

static void
rs_queue_add (rs_queue *q, int32_t v)
{
    if (q->n == q->cap) {
        q->cap = q->cap ? 2 * q->cap : 64;
        q->v = rs_need (realloc (q->v, (size_t) q->cap * sizeof *q->v));
    }
    q->v[q->n++] = v;
}

static rs_buf rs_part;

/* A piece of the list that the receiver passed on. */
static void
rs_own_list (const char *text, size_t n)
{
    if (rs_part.n) {
        rs_add (&rs_part, text, n);
        text = rs_part.d;
        n = rs_part.n;
    }
    io.mem = (const unsigned char *) text + 4;
    io.mem_left = n - 4;
    rs_list *l = rs_list_receive ((int32_t) bos_le32 (text));
    io.mem = NULL;
    rs_part.n = 0;
    rs_groups_note (l);
}

/* The file is in place, its source can go. In a local copy the sender also
   hears which file is there now: it may be the source itself, by the same
   name, a link to the folder, or a hard link. */
static void
rs_tell_done (const rs_file *f, int32_t ndx)
{
    unsigned char b[20];
    struct stat st;
    if (!rs_local || lstat (rs_dest_name (f), &st) < 0) {
        rs_tell (M_SUCCESS, ndx);
        return;
    }
    uint64_t dev = st.st_dev, ino = st.st_ino;
    bos_put_le32 (b, (uint32_t) ndx);
    memcpy (b + 4, &dev, 8);
    memcpy (b + 12, &ino, 8);
    rs_frame (M_SUCCESS, b, sizeof b);
}

static int64_t rs_flying;               /* files asked for and not here yet */

/* --delay-updates: the file is here and waits to be put in its place. Until
   then its source stays, and what is to be linked to it waits as well. */
static void
rs_file_late (int32_t ndx)
{
    rs_file *f = rs_file_of (ndx, NULL);
    if (f) {
        f->flags |= FF_LATE;
        rs_flying--;
    }
}

static void
rs_file_done (int32_t ndx, int ok)
{
    rs_list *l;
    rs_file *f = rs_file_of (ndx, &l);
    if (!f)
        return;
    int late = (f->flags & FF_LATE) != 0;
    l->busy--;
    if (!late)
        rs_flying--;
    if (ok) {
        f->flags |= FF_HDONE;
        if (o.remove_source)
            rs_tell_done (f, ndx);
    } else
        f->flags |= FF_FAILED;
    /* when a late one fails, it is too late to ask for another */
    if (f->flags & FF_HLINKED && (ok || !late)) {
        l->busy++;
        rs_queue_add (&rs_linked, ndx);
    }
}

/* ----- telling the sender about a file ----- */

static void
rs_itemize (const char *path, rs_file *f, int32_t ndx, int have, const struct stat *st, unsigned it, int type, const char *name2)
{
    if (have) {
        int times = rs_times_kept (f);
        if (S_ISREG (f->mode) && f->size != st->st_size)
            it |= IT_SIZE;
        if (times ? !rs_same_time (f->mtime, f->nsec, st->st_mtim.tv_sec, (uint32_t) st->st_mtim.tv_nsec)
            : !S_ISDIR (f->mode) && it & (IT_TRANSFER | IT_LOCAL) && !(it & IT_NAME && !*name2))
            it |= IT_TIME;
        if (o.atimes && !S_ISDIR (f->mode) && !S_ISLNK (f->mode) && f->atime != st->st_atim.tv_sec)
            it |= IT_ATIME;
        if (S_ISLNK (f->mode))
            ;
        else if (o.perms ? (f->mode & 07777) != (st->st_mode & 07777)
                 : o.executability && S_ISREG (f->mode) && !(f->mode & 0111) != !(st->st_mode & 0111))
            it |= IT_PERMS;
        if (o.owner && rs_am_root && f->uid != st->st_uid)
            it |= IT_OWNER;
        if (o.group && !(f->flags & FF_SKIP_GROUP) && f->gid != st->st_gid)
            it |= IT_GROUP;
        if (o.acls && !S_ISLNK (f->mode) && rs_acl_differs (path, f, st->st_mode, 1))
            it |= IT_ACL;
        if (o.xattrs && rs_xattr_differs (path, f))
            it |= IT_XATTR;
    } else {
        if (o.xattrs && rs_xattr_differs (NULL, f))
            it |= IT_XATTR;
        it |= IT_NEW;
    }
    if (it & (IT_SHOWN & 0xffff) || rs_want_items > 1 || o.info[I_NAME] > 1 || (name2 && *name2)) {
        if (ndx < 0)
            return;
        rs_item_write (ndx, it, type, name2);
        if (it & IT_NEW)
            rs_count_made (f);
        if (rs_item_xattrs (it))
            rs_xattr_request (have ? path : NULL, f);
    }
}

static int
rs_same_content (const char *path, const rs_file *f, const struct stat *st)
{
    if (st->st_size != f->size)
        return 0;
    if (o.checksum && f->sum) {
        unsigned char sum[RS_SUM_MAX];
        int fd = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | (o.open_noatime ? O_NOATIME : 0));
        if (fd < 0)
            return 0;
        rs_file_sum (fd, o.sum_flist, sum);
        close (fd);
        return !memcmp (sum, f->sum, (size_t) rs_hash_len (o.sum_flist));
    }
    if (o.size_only)
        return 1;
    if (o.ignore_times)
        return 0;
    return rs_same_time (st->st_mtim.tv_sec, (uint32_t) st->st_mtim.tv_nsec, f->mtime, f->nsec);
}

static int
rs_same_attrs (const char *path, const rs_file *f, const struct stat *st)
{
    if (rs_times_kept (f) && !rs_same_time (st->st_mtim.tv_sec, (uint32_t) st->st_mtim.tv_nsec, f->mtime, f->nsec))
        return 0;
    if (!S_ISLNK (f->mode) && o.perms && (st->st_mode & 07777) != (f->mode & 07777))
        return 0;
    if (o.owner && rs_am_root && st->st_uid != f->uid)
        return 0;
    if (o.group && !(f->flags & FF_SKIP_GROUP) && st->st_gid != f->gid)
        return 0;
    if (o.acls && !S_ISLNK (f->mode) && rs_acl_differs (path, f, st->st_mode, 0))
        return 0;
    return !(o.xattrs && rs_xattr_differs (path, f));
}

/* ----- making things that are no regular files ----- */

/* A name for something new beside PATH that is then renamed over it. */
static char *
rs_near_name (const char *path)
{
    static unsigned n;
    const char *slash = strrchr (path, '/');
    int base = (int) strlen (slash ? slash + 1 : path);
    return rs_fmt ("%.*s.%.*s.%06x", slash ? (int) (slash + 1 - path) : 0, path, base > 240 ? 240 : base,
                   slash ? slash + 1 : path, ((unsigned) getpid () * 4099u + n++) & 0xffffff);
}

/* Make PATH as F, or as a hard link to LINK; HAVE says what is there now. */
static int
rs_make (const char *path, const rs_file *f, const char *link_to, const struct stat *have)
{
    static const char *const kinds[] = { "hard link", "symlink", "device file", "special file" };
    int kind = link_to ? 0 : S_ISLNK (f->mode) ? 1 : S_ISCHR (f->mode) || S_ISBLK (f->mode) ? 2 : 3, r;
    if (!o.dry_run && !rs_way_ok (path, 1))
        return 0;
    if (have && S_ISDIR (have->st_mode))
        if (!rs_clear_way (path, have->st_mode, kinds[kind]))
            return 0;
    if (o.dry_run)
        return 1;
    int over = have && !S_ISDIR (have->st_mode);
    if (over && o.backup && !(rs_backup (path, 0)))
        return 0;
    char *t = over ? rs_near_name (path) : rs_dup (path);
    if (kind == 0)
        r = link (link_to, t);
    else if (kind == 1)
        r = symlink (f->link, t);
    else if (S_ISSOCK (f->mode) || S_ISFIFO (f->mode))
        r = mknod (t, (f->mode & S_IFMT) | 0600, 0);
    else
        r = mknod (t, (f->mode & S_IFMT) | 0600, makedev (f->major, f->minor));
    if (r < 0) {
        int e = errno;
        char *full = rs_full (path);
        if (kind == 0)
            rs_msg (M_ERROR_XFER, "rsync: [%s] link \"%s\" => %s failed: %s (%d)\n", rs_whoami (), full, link_to, strerror (e), e);
        else if (kind == 1)
            rs_msg (M_ERROR_XFER, "rsync: [%s] symlink \"%s\" -> \"%s\" failed: %s (%d)\n", rs_whoami (), full, f->link, strerror (e), e);
        else
            rs_msg (M_ERROR_XFER, "rsync: [%s] mknod \"%s\" failed: %s (%d)\n", rs_whoami (), full, strerror (e), e);
        free (full);
        free (t);
        return 0;
    }
    if (kind == 1)
        rs_links_add (path);
    if (!link_to)
        rs_set_attrs (t, f, NULL, SA_NEW, NULL);
    if (over && rename (t, path) < 0) {
        rs_fail (M_ERROR_XFER, "rename", t);
        unlink (t);
        free (t);
        return 0;
    }
    if (over && link_to)
        unlink (t);                     /* rename does nothing between two names of one file */
    free (t);
    return 1;
}

static void rs_generate (rs_list *l, int32_t ndx, rs_file *f, int again);

static int
rs_stat_dest (const char *path, struct stat *st)
{
    if (rs_flist_dry > 1) {
        errno = ENOENT;
        return -1;
    }
    return rs_leads_out (path) ? -1 : lstat (path, st);
}

/* NAME in one of the other places, best one with all as it is in F. */
static int
rs_in_dests (const char *name, const rs_file *f, char **from, struct stat *fst)
{
    int found = 0;
    for (int j = 0; j < o.dests.n && found < 2; j++) {
        struct stat t;
        char *p = rs_join (o.dests.v[j], name);
        if (lstat (p, &t) || (t.st_mode & S_IFMT) != (f->mode & S_IFMT) || (found && !rs_same_attrs (p, f, &t))) {
            free (p);
            continue;
        }
        if (found)
            free (*from);
        *from = p;
        *fst = t;
        found = rs_same_attrs (p, f, &t) ? 2 : 1;
    }
    return found;
}

/* Link F to the first of its group, which is here. */
static void
rs_link_to (rs_group *g, rs_file *f, int32_t ndx)
{
    const char *path = rs_dest_name (f);
    struct stat st, lead;
    int have = rs_stat_dest (path, &st) == 0;
    if (have && lstat (g->leader, &lead) == 0 && st.st_dev == lead.st_dev && st.st_ino == lead.st_ino) {
        rs_itemize (path, f, ndx, 1, &st, IT_LOCAL | IT_NAME, 0, "");
        if (o.info[I_NAME] > 1 && !rs_want_items)
            rs_msg (M_INFO, "%s is uptodate\n", f->name);
        if (o.remove_source)
            rs_tell_done (f, ndx);
        return;
    }
    if (rs_make (path, f, g->leader, have ? &st : NULL)) {
        char *from;
        if (!have && o.dests.n && !(o.dest_kind == DEST_COPY && !S_ISREG (f->mode)) && rs_in_dests (path, f, &from, &st) == 2 && (!S_ISREG (f->mode) || rs_same_content (from, f, &st))) {
            rs_itemize (from, f, ndx, 1, &st, IT_LOCAL | IT_NAME, 0,
                        o.dest_kind == DEST_COPY || rs_want_items > 1 || o.info[I_NAME] > 1 ? g->leader : "");
            free (from);
        } else
            rs_itemize (path, f, ndx, have, &st, IT_LOCAL | IT_NAME, 0, g->leader);
        if (o.remove_source)
            rs_tell_done (f, ndx);
    }
}

/* The leader of a group is in place: link those that wait. First come those
   that began to wait during its transfer, then the ones AHEAD of it, last one
   first. */
static void
rs_group_done (rs_group *g, const char *leader)
{
    int ahead = g->state == HL_BUSY ? g->ahead : g->n;
    g->state = HL_DONE;
    free (g->leader);
    g->leader = rs_dup (leader);
    for (int k = 0, n = g->n; k < n; k++) {
        int32_t ndx = g->wait[k < n - ahead ? ahead + k : n - 1 - k];
        rs_list *l;
        rs_file *f = rs_file_of (ndx, &l);
        if (f) {
            rs_link_to (g, f, ndx);
            l->busy--;
        }
    }
    g->n = 0;
}

/* 1: nothing more to do for this one now. */
static int
rs_group_check (rs_list *l, rs_file *f, int32_t ndx, int have)
{
    rs_group *g = rs_group_of (f->group);
    if (g->state == HL_DONE) {
        rs_link_to (g, f, ndx);
        return 1;
    }
    if (g->state == HL_NEW && (have || ndx == g->last || !S_ISREG (f->mode)))
        return 0;
    if (g->n == g->cap) {
        g->cap = g->cap ? 2 * g->cap : 8;
        g->wait = rs_need (realloc (g->wait, (size_t) g->cap * sizeof *g->wait));
    }
    g->wait[g->n++] = ndx;
    l->busy++;
    return 1;
}

static void
rs_finish_link (rs_file *f)
{
    if (f->flags & FF_HLINKED)
        rs_group_done (rs_group_of (f->group), rs_dest_name (f));
}

/* None of the group leads yet: let those that wait try. */
static void
rs_group_next (rs_group *g)
{
    g->state = HL_NEW;
    while (g->n && g->state == HL_NEW) {
        rs_list *k;
        int32_t next = g->wait[--g->n];
        rs_file *w = rs_file_of (next, &k);
        g->last = next;
        k->busy--;
        rs_generate (k, next, w, 0);
    }
}

/* F needs nothing here: it is in a folder of --compare-dest. */
static void
rs_leave_link (rs_file *f, int32_t ndx)
{
    if (f->flags & FF_HLINKED) {
        rs_group *g = rs_group_of (f->group);
        if (g->state == HL_NEW && ndx == g->last)
            rs_group_next (g);
    }
}

/* What the receiver said about leaders of groups. */
static void
rs_links_work (void)
{
    while (rs_linked.at < rs_linked.n) {
        int32_t ndx = rs_linked.v[rs_linked.at++];
        rs_list *l;
        rs_file *f = rs_file_of (ndx, &l);
        if (!f)
            continue;
        rs_group *g = rs_group_of (f->group);
        if (f->flags & FF_HDONE)
            rs_group_done (g, rs_dest_name (f));
        else {
            /* it did not come; let another one of them lead */
            rs_group_next (g);
        }
        l->busy--;
    }
    if (rs_linked.at == rs_linked.n)
        rs_linked.at = rs_linked.n = 0;
}

/* ----- another folder to compare with ----- */

/* Look for F in the folders of --compare-dest and its like. Returns 2 if it
   is dealt with, 1 if FROM names something to start from, else 0. */
static int
rs_try_dests (const char *name, rs_file *f, int32_t ndx, int have, struct stat *st, char **from, struct stat *fst, int *type)
{
    int best = -1, level = 0;
    char *path = NULL;
    struct stat t;
    for (int j = 0; j < o.dests.n && level < 3; j++) {
        char *p = rs_join (o.dests.v[j], name);
        int now = 0;
        if (lstat (p, &t) == 0 && (t.st_mode & S_IFMT) == (f->mode & S_IFMT)) {
            if (S_ISREG (f->mode)) {
                now = 1;
                if (rs_same_content (p, f, &t))
                    now = rs_same_attrs (p, f, &t) ? 3 : 2;
            } else {
                char to[PATH_MAX + 1];
                ssize_t n = S_ISLNK (f->mode) ? readlink (p, to, PATH_MAX) : 0;
                to[n > 0 ? n : 0] = 0;
                now = 1;
                if (S_ISLNK (f->mode) ? !strcmp (to, f->link)
                    : !(S_ISCHR (f->mode) || S_ISBLK (f->mode)) || t.st_rdev == makedev (f->major, f->minor))
                    now = rs_same_attrs (p, f, &t) ? 3 : 2;
            }
        }
        if (now > level) {
            level = now;
            best = j;
            free (path);
            path = p;
            *fst = t;
        } else
            free (p);
    }
    if (!level || (have && (level < 3 || (o.dest_kind == DEST_LINK && st->st_ino == fst->st_ino && st->st_dev == fst->st_dev)))) {
        /* what is here is as good a start */
        free (path);
        return 0;
    }
    int quiet = level == 3 && rs_want_items <= 1 && o.info[I_NAME] <= 1, regular = S_ISREG (f->mode);
    int linked = level == 3 && o.dest_kind == DEST_LINK
                 && (regular || (S_ISLNK (f->mode) ? rs_can_link_lnk : rs_can_link_dev));
    if (level == 3 && o.dest_kind == DEST_COMPARE) {
        /* what is here may go: the other folder has it */
        if (have && !o.dry_run && unlink (name) < 0)
            rs_fail (M_ERROR_XFER, "unlink", name);
        if (!quiet)
            rs_itemize (path, f, ndx, 1, fst, 0, 0, NULL);
    } else if (linked) {
        int backup = o.backup;
        o.backup = 0;                   /* it is the same file */
        if (!rs_make (name, f, path, have ? st : NULL))
            level = 0;
        else if (!quiet)
            rs_itemize (path, f, ndx, 1, fst, IT_LOCAL | IT_NAME, 0, "");
        o.backup = backup;
    } else if (level == 3 && !regular) {
        if (!rs_make (name, f, NULL, have ? st : NULL))
            level = 0;
        else if (!quiet)
            rs_itemize (path, f, ndx, 1, fst, IT_LOCAL, 0, NULL);
    } else if (level >= 2 && regular) {
        /* the content is there: copy it from there */
        char *tmp = NULL;
        if (have && !S_ISREG (st->st_mode) && !rs_clear_way (name, st->st_mode, "regular file")) {
            free (path);
            return 2;
        }
        if (!o.dry_run) {
            int fd = rs_way_ok (name, 1) ? rs_temp_file (name, &tmp) : -1;
            if (fd >= 0)
                close (fd);
            if (fd < 0 || rs_copy_file (path, tmp, 0600, 1) < 0) {
                free (tmp);
                *from = path;
                *type = best;
                return 1;
            }
        }
        if (!quiet)
            rs_itemize (path, f, ndx, 1, fst, IT_LOCAL, 0, NULL);
        if (tmp)
            rs_into_place (tmp, name, f, 1);
        free (tmp);
    } else {
        *from = path;
        *type = best;
        return 1;
    }
    if (level == 3 && o.info[I_NAME] > 1 && !rs_want_items)
        rs_msg (M_INFO, "%s is uptodate\n", f->name);
    free (path);
    return 2;
}

/* -y: another file here that looks like an older one of this name. */

#define RS_STEP 0x10000u

/* How far two names are from each other: steps, and how much the characters
   of each step weigh. */
static uint32_t
rs_distance (const char *a, size_t n, const char *b, size_t m)
{
    uint32_t row[NAME_MAX + 2];
    if (n > NAME_MAX || m > NAME_MAX)
        return UINT32_MAX;
    if (!n || !m) {
        uint32_t sum = 0;
        for (size_t i = 0; i < n + m; i++)
            sum += RS_STEP + (unsigned char) (n ? a : b)[i];
        return sum;
    }
    for (size_t j = 0; j <= m; j++)
        row[j] = (uint32_t) j * RS_STEP;
    for (size_t i = 1; i <= n; i++) {
        uint32_t left = row[0], up;
        unsigned char x = (unsigned char) a[i - 1];
        row[0] = (uint32_t) i * RS_STEP;
        for (size_t j = 1; j <= m; j++) {
            unsigned char y = (unsigned char) b[j - 1];
            up = row[j];
            uint32_t cost = left + (x != y ? RS_STEP + (uint32_t) abs (x - y) : 0);
            if (up + RS_STEP + x < cost) cost = up + RS_STEP + x;
            if (row[j - 1] + RS_STEP + y < cost) cost = row[j - 1] + RS_STEP + y;
            left = up;
            row[j] = cost;
        }
    }
    return row[m];
}

/* The ending that tells the kind of a file. Marks of old copies and numbers
   at the end do not count: "x.c.old", "x.c.1" and "x.c~" have ".c". */
static const char *
rs_name_end (const char *name, size_t *len)
{
    size_t dots = strspn (name, "."), n = strlen (name), keep = 0, keep_n = 0;
    int tilde = n > dots && name[n - 1] == '~', first = !tilde;
    n -= (size_t) tilde;
    for (;; first = 0) {
        size_t i = n;
        while (i && name[i - 1] != '.')
            i--;
        if (i < 2 || i - 1 < dots) {
            *len = keep_n;
            return name + keep;
        }
        const char *s = name + --i;
        size_t k = n - i, d = 1 + (tilde && s[1] == '~');
        if (first && ((k == 4 && (!memcmp (s, ".old", 4) || !memcmp (s, ".bak", 4))) || (k == 5 && !memcmp (s, ".orig", 5)))) {
            n = i;
            continue;
        }
        size_t digits = strspn (s + d, "0123456789");
        if (digits && d + digits >= k) {
            keep = i;
            keep_n = k;
            n = i;
            continue;
        }
        *len = k;
        return s;
    }
}

typedef struct { char *name; int64_t size, mtime; } rs_near;

static int
rs_near_order (const void *a, const void *b)
{
    return strcmp (((const rs_near *) a)->name, ((const rs_near *) b)->name);
}

static char *
rs_find_fuzzy (const char *name, const rs_file *f, struct stat *st)
{
    const char *slash = strrchr (name, '/'), *base = slash ? slash + 1 : name;
    static char *known_dir;
    static rs_near *known;
    static int known_n;
    char *dir = slash ? rs_fmt ("%.*s", (int) (slash - name), name) : rs_dup (".");
    if (!known_dir || strcmp (known_dir, dir)) {
        for (int i = 0; i < known_n; i++)
            free (known[i].name);
        known_n = 0;
        free (known_dir);
        known_dir = rs_dup (dir);
        DIR *d = opendir (dir);
        struct dirent *e;
        int cap = 0;
        free (known);
        known = NULL;
        while (d && (e = readdir (d))) {
            struct stat s;
            if (fstatat (dirfd (d), e->d_name, &s, AT_SYMLINK_NOFOLLOW) < 0 || !S_ISREG (s.st_mode) || !s.st_size)
                continue;
            if (known_n == cap)
                known = rs_need (realloc (known, (size_t) (cap = cap ? 2 * cap : 64) * sizeof *known));
            known[known_n++] = (rs_near) { rs_dup (e->d_name), s.st_size, s.st_mtim.tv_sec };
        }
        if (d)
            closedir (d);
        if (known_n)
            qsort (known, (size_t) known_n, sizeof *known, rs_near_order);
    }
    int best = -1;
    uint32_t least = 25 * RS_STEP;
    for (int i = 0; i < known_n && best < 0; i++)
        if (known[i].size == f->size && known[i].mtime == f->mtime)
            best = i;
    if (best < 0) {
        size_t n = strlen (base), en, kn;
        const char *end = rs_name_end (base, &en);
        for (int i = 0; i < known_n; i++) {
            const char *k = known[i].name;
            uint32_t dist = rs_distance (base, n, k, strlen (k));
            if (dist > least)
                continue;
            const char *kend = rs_name_end (k, &kn);
            dist += rs_distance (end, en, kend, kn) * 10;
            if (dist <= least) {
                least = dist;
                best = i;
            }
        }
    }
    char *r = NULL;
    if (best >= 0) {
        char *p = rs_join (dir, known[best].name);
        if (lstat (p, st) == 0 && S_ISREG (st->st_mode))
            r = p;
        else
            free (p);
    }
    free (dir);
    return r;
}

/* ----- asking for a file ----- */

/* How to cut a file of SIZE bytes into blocks. */
static void
rs_sums_plan (rs_sums *s, int64_t size, int again)
{
    int32_t b;
    memset (s, 0, sizeof *s);
    if (o.block_size)
        b = o.block_size;
    else if (size <= 700 * 700)
        b = 700;
    else {
        /* about the square root, in steps of 8 */
        int64_t bit = 1;
        while (bit * bit <= size)
            bit *= 2;
        b = 0;
        for (; bit >= 8; bit /= 2)
            if ((b + bit) * (b + bit) <= size)
                b += (int32_t) bit;
        if (b < 700) b = 700;
        if (b > RS_BLOCK_MAX) b = RS_BLOCK_MAX;
    }
    s->size = b;
    s->rest = (int32_t) (size % b);
    s->count = (int32_t) (size / b + (s->rest != 0));
    if (again)
        s->len = 16;
    else {
        /* longer files need more bits against chance */
        int bits = 10;
        for (int64_t k = size; k >>= 1; )
            bits += 2;
        for (int32_t k = b; (k >>= 1) && bits; )
            bits--;
        s->len = (bits + 1 - 32 + 7) / 8;
        if (s->len < 2) s->len = 2;
        if (s->len > 16) s->len = 16;
    }
    if (s->len > rs_hash_len (o.sum_file))
        s->len = rs_hash_len (o.sum_file);
}

static void
rs_sums_send (int fd, int64_t size, int again)
{
    rs_sums s;
    rs_window w = { .fd = fd, .size = size };
    rs_sums_plan (&s, size, again);
    if (o.append && !again)
        s.len = 0;
    rs_sums_write (&s);
    if (o.append && !again)
        return;
    for (int32_t i = 0; i < s.count; i++) {
        size_t n = i == s.count - 1 && s.rest ? (size_t) s.rest : (size_t) s.size;
        const unsigned char *p = rs_window_at (&w, (int64_t) i * s.size, n);
        unsigned char strong[RS_SUM_MAX];
        rs_block_sum (o.sum_file, p, n, strong);
        rs_w32 (rs_roll_sum (p, n));
        rs_write (strong, (size_t) s.len);
        if ((i & 255) == 0)
            rs_poll_messages ();
    }
    free (w.buf);
}

/* ----- one entry of the list ----- */

static const char *
rs_kind_name (mode_t m)
{
    return S_ISREG (m) ? "regular file" : S_ISDIR (m) ? "directory" : S_ISLNK (m) ? "symlink"
           : S_ISCHR (m) || S_ISBLK (m) ? "device file" : "special file";
}

/* Below a folder that could not be made (or was not to be)? */
static int
rs_under_bad (const char *name)
{
    static char *bad;
    if (name[0] == '\1') {
        free (bad);
        bad = rs_dup (name + 1);
        return 0;
    }
    size_t n = bad ? strlen (bad) : 0;
    return bad && !strncmp (name, bad, n) && name[n] == '/';
}

static char *rs_not_made;               /* the last folder that -n did not make */
static int rs_no_look;                  /* nothing to delete in the folder just done */

static void
rs_mark_bad (rs_file *f)
{
    char *s = rs_fmt ("\1%s", f->name);
    rs_under_bad (s);
    free (s);
    f->flags |= FF_BAD_DIR;
    if (f->dir >= 0 && f->dir < rs_dirs_n)
        rs_dirs[f->dir].f->flags |= FF_BAD_DIR;
}

static void
rs_uptodate (const char *path, rs_file *f, int32_t ndx, const struct stat *st, unsigned it)
{
    int say = o.info[I_NAME] > 1 && !rs_want_items;
    int same = say && rs_same_attrs (path, f, st);
    rs_itemize (path, f, ndx, 1, st, it, 0, NULL);
    if (!o.dry_run)
        rs_set_attrs (path, f, st, o.checksum && S_ISREG (f->mode) ? SA_ACCURATE : 0, NULL);
    if (say)
        rs_msg (M_INFO, same ? "%s is uptodate\n" : "%s\n", f->name);
    if (f->flags & FF_HLINKED)
        rs_finish_link (f);
    if (o.remove_source && !S_ISDIR (f->mode))
        rs_tell_done (f, ndx);
}

static void
rs_generate_dir (rs_file *f, int32_t ndx, const char *path, int have, int missing, struct stat *st)
{
    if (have && S_ISLNK (st->st_mode) && (o.keep_dirlinks || !strcmp (path, "."))) {
        struct stat t;
        if (stat (path, &t) == 0 && S_ISDIR (t.st_mode))
            *st = t;
    }
    int fresh = rs_dest_new && !strcmp (path, ".");
    if (fresh)
        have = 0;                       /* it was made for this */
    if (o.existing && missing && !fresh) {
        if (o.info[I_SKIP])
            rs_msg (M_INFO, "not creating new directory \"%s\"\n", f->name);
        rs_mark_bad (f);
        return;
    }
    if (have && !S_ISDIR (st->st_mode)) {
        if (o.ignore_existing) {
            /* what is there stays, so nothing can go below it */
            if (o.info[I_SKIP])
                rs_msg (M_INFO, "%s exists\n", f->name);
            /* only its time is set, as rsync does */
            (rs_inc && f->dir >= 0 ? rs_dirs[f->dir].f : f)->flags |= FF_TOUCH;
            rs_no_look = !rs_inc;
            return;
        }
        if (!rs_clear_way (path, st->st_mode, "directory")) {
            rs_mark_bad (f);
            return;
        }
        have = 0;
    }
    /* what the options do not copy stays as it is */
    if (!o.perms)
        rs_settle_mode (f, path, have ? st : NULL);
    struct stat other;
    char *from = NULL;
    if (!have && rs_in_dests (path, f, &from, &other)) {
        rs_itemize (from, f, ndx, 1, &other, IT_LOCAL, 0, NULL);
        if (o.info[I_NAME] > 1 && !rs_want_items && rs_same_attrs (from, f, &other))
            rs_msg (M_INFO, "%s%s is uptodate\n", f->name, "/");
        free (from);
    } else
        rs_itemize (path, f, ndx, have, st, have ? 0 : IT_LOCAL, 0, NULL);
    if (o.dry_run) {
        if (!have && !fresh) {
            free (rs_not_made);
            rs_not_made = rs_dup (path);
            rs_no_look = 1;
        }
        return;
    }
    if (!have && !fresh) {
        mode_t m = (f->mode & 07777) | 0700;
        int r = rs_leads_out (path) ? -1 : rs_way_ok (path, 1) ? mkdir (path, m) : -2;
        if (r == -1 && errno == ENOENT && o.relative) {
            rs_make_way (path, 0777);
            r = mkdir (path, m);
        }
        if (r < 0) {
            if (r == -1)
                rs_fail (M_ERROR_XFER, "recv_generator: mkdir", path);
            rs_msg (M_ERROR, "*** Skipping any contents from this failed directory ***\n");
            rs_mark_bad (f);
            return;
        }
    }
    /* write access is needed until all is there; the rest is for the end */
    mode_t mode = f->mode;
    if (!(mode & S_IWUSR) || !(mode & S_IXUSR))
        if (!rs_am_root)
            f->mode |= 0700;
    rs_set_attrs (path, f, have ? st : NULL, have ? 0 : SA_NEW, NULL);
    f->mode = mode;
    rs_file *keep = rs_inc && f->dir >= 0 ? rs_dirs[f->dir].f : f;
    keep->flags |= FF_TOUCH;
    keep->mode = mode;
}

/* Times and permissions of the folders, when nothing more goes into them. */
static void
rs_touch_dirs (void)
{
    int n = rs_inc ? rs_dirs_n : rs_last ? rs_last->n : 0;
    if (o.dry_run)
        return;
    for (int i = n - 1; i >= 0; i--) {
        rs_file *f = rs_inc ? rs_dirs[i].f : rs_last->f[i];
        struct stat st;
        if (!(f->flags & FF_TOUCH) || f->flags & (FF_BAD_DIR | FF_GONE))
            continue;
        const char *path = f->name;
        int dir = stat (path, &st) == 0 && S_ISDIR (st.st_mode);
        if (dir && !o.keep_dirlinks && strcmp (path, "."))
            dir = lstat (path, &st) == 0 && S_ISDIR (st.st_mode);
        if ((!dir && (!o.ignore_existing || lstat (path, &st) < 0)) || !rs_way_ok (path, 0))
            continue;
        if (rs_times_kept (f) && (st.st_mtim.tv_sec != f->mtime || (uint32_t) st.st_mtim.tv_nsec != f->nsec)
            && !rs_same_time (st.st_mtim.tv_sec, (uint32_t) st.st_mtim.tv_nsec, f->mtime, f->nsec)) {
            struct timespec t[2] = { { 0, UTIME_OMIT }, { (time_t) f->mtime, (long) f->nsec } };
            if (utimensat (AT_FDCWD, path, t, AT_SYMLINK_NOFOLLOW) < 0)
                rs_fail (M_ERROR_XFER, "failed to set times on", path);
        }
        if (dir && !((f->mode & S_IWUSR) && (f->mode & S_IXUSR)) && (st.st_mode & 07777) != (f->mode & 07777) && !rs_am_root)
            if (rs_set_mode (path, f->mode & 07777) < 0)
                rs_fail (M_ERROR_XFER, "failed to set permissions on", path);
    }
}

static void
rs_ask (rs_list *l, int32_t ndx, unsigned it, int type, const char *path, rs_file *f, int have, const struct stat *st,
        const char *from, const struct stat *fst, int again)
{
    int fd = -1;
    const char *name2 = NULL;
    if (type != 0x80)
        it |= IT_BASIS;
    if (type == BASIS_FUZZY) {
        const char *s = strrchr (from, '/');
        name2 = s ? s + 1 : from;
        it |= IT_NAME;
    }
    if (from && (!o.dry_run || o.only_batch) && !o.read_batch && o.whole_file <= 0) {
        fd = open (from, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
            rs_fail (M_ERROR_XFER, "failed to open", from);
    }
    if (o.inplace && o.backup && have && !o.dry_run && !again)
        if (!rs_backup (path, 1)) {
            if (fd >= 0)
                close (fd);
            return;
        }
    if (f->flags & FF_HLINKED) {
        rs_group *g = rs_group_of (f->group);
        g->state = HL_BUSY;
        g->ahead = g->n;
    }
    rs_itemize (type < 0x80 ? from : path, f, ndx, have || type < 0x80, have || type >= 0x80 ? st : fst, it | IT_TRANSFER | (o.checksum ? IT_CHANGE : 0), type, name2);
    if (o.read_batch) {
        rs_add (&io.data, &ndx, sizeof ndx);
        if (io.data.n >= RS_OUT_MAX)
            rs_flush ();
    }
    if (o.dry_run && !o.only_batch) {
        if (f->flags & FF_HLINKED)
            rs_group_done (rs_group_of (f->group), path);
        if (fd >= 0)
            close (fd);
        return;
    }
    l->busy++;
    rs_flying++;
    if (fd < 0) {
        rs_sums none = { 0 };
        rs_sums_write (&none);
    } else {
        rs_sums_send (fd, fst->st_size, again);
        close (fd);
    }
}

static void
rs_generate (rs_list *l, int32_t ndx, rs_file *f, int again)
{
    const char *path = rs_dest_name (f);
    struct stat st, fst;
    int have, alike = 0;                /* FST is one like it elsewhere */
    memset (&st, 0, sizeof st);
    if (rs_under_bad (f->name)) {
        if (S_ISDIR (f->mode))
            f->flags |= FF_BAD_DIR;
        return;
    }
    if (f->flags & FF_IMPLIED && o.relative && !o.implied_dirs && S_ISDIR (f->mode))
        return;                         /* only the way to something */
    size_t gone = rs_not_made ? strlen (rs_not_made) : 0;
    if (gone && !strncmp (path, rs_not_made, gone) && path[gone] == '/') {
        have = 0;                       /* -n: that folder would be new */
        errno = ENOENT;
    } else
        have = rs_stat_dest (path, &st) == 0;
    int missing = !have && errno == ENOENT;     /* and not below a file */
    if (!have && errno != ENOENT && S_ISREG (f->mode)) {
        rs_fail (M_ERROR_XFER, "recv_generator: failed to stat", path);
        return;
    }
    if (!have && f->mode && o.relative && !o.implied_dirs && !o.dry_run && !o.existing && strchr (path, '/'))
        rs_make_way (path, 0777);
    if (!f->mode) {
        /* --delete-missing-args */
        if (have)
            rs_delete_item (path, st.st_mode, DL_INSIDE);
        return;
    }
    if (S_ISDIR (f->mode)) {
        rs_generate_dir (f, ndx, path, have, missing, &st);
        return;
    }
    if (o.existing && missing) {
        if (o.info[I_SKIP])
            rs_msg (M_INFO, "not creating new file \"%s\"\n", f->name);
        return;
    }
    if (o.ignore_existing && have) {
        if (o.info[I_SKIP])
            rs_msg (M_INFO, "%s exists\n", f->name);
        if (f->flags & FF_HLINKED)
            rs_finish_link (f);
        return;
    }
    if (o.max_size >= 0 && f->size > o.max_size && S_ISREG (f->mode)) {
        if (o.info[I_SKIP])
            rs_msg (M_INFO, "%s is over max-size\n", f->name);
        return;
    }
    if (o.min_size >= 0 && f->size < o.min_size && S_ISREG (f->mode)) {
        if (o.info[I_SKIP])
            rs_msg (M_INFO, "%s is under min-size\n", f->name);
        return;
    }
    if (!o.perms && !S_ISLNK (f->mode))
        rs_settle_mode (f, path, have && !S_ISDIR (st.st_mode) ? &st : NULL);
    if (o.hard_links && f->flags & FF_HLINKED && !again) {
        /* one that is there, here or in another place, leads */
        int there = have;
        char *from;
        if (!there && o.dests.n && rs_in_dests (path, f, &from, &fst)) {
            there = 1;
            free (from);
        }
        if (rs_group_check (l, f, ndx, there))
            return;
    }
    if (S_ISLNK (f->mode)) {
        char to[PATH_MAX + 1];
        if (!o.links || !f->link)
            goto odd;
        if (o.safe_links && rs_link_unsafe (f->link, f->name)) {
            if (o.info[I_SYMSAFE] || (o.server && o.verbose))
                rs_msg (M_INFO, "ignoring unsafe symlink \"%s\" -> \"%s\"\n", f->name, f->link);
            return;
        }
        if (have && S_ISLNK (st.st_mode)) {
            ssize_t n = readlink (path, to, PATH_MAX);
            to[n > 0 ? n : 0] = 0;
            if (!strcmp (to, f->link)) {
                rs_uptodate (path, f, ndx, &st, 0);
                return;
            }
        } else if (!have && o.dests.n) {
            char *from = NULL;
            int type, r = rs_try_dests (path, f, ndx, 0, &st, &from, &fst, &type);
            free (from);
            if (r == 2) {
                if (o.dest_kind == DEST_LINK)
                    rs_links_add (path);
                rs_finish_link (f);
                return;
            }
            alike = r;
        }
        int kept = have && S_ISLNK (st.st_mode);
        if (rs_make (path, f, NULL, have ? &st : NULL)) {
            rs_itemize (path, f, ndx, kept || alike, alike ? &fst : &st, IT_LOCAL | IT_CHANGE, 0, NULL);
            rs_finish_link (f);
            if (o.remove_source)
                rs_tell_done (f, ndx);
        }
        return;
    }
    if (S_ISCHR (f->mode) || S_ISBLK (f->mode) || S_ISFIFO (f->mode) || S_ISSOCK (f->mode)) {
        int dev = S_ISCHR (f->mode) || S_ISBLK (f->mode);
        if (dev ? !(o.devices && (rs_am_root || o.super > 0)) : !o.specials)
            goto odd;
        int same = have && (st.st_mode & S_IFMT) == (f->mode & S_IFMT) && (!dev || st.st_rdev == makedev (f->major, f->minor));
        if (same) {
            rs_uptodate (path, f, ndx, &st, 0);
            return;
        }
        if (!have && o.dests.n) {
            char *from = NULL;
            int type, r = rs_try_dests (path, f, ndx, 0, &st, &from, &fst, &type);
            free (from);
            if (r == 2) {
                rs_finish_link (f);
                return;
            }
            alike = r;
        }
        int kept = have && (st.st_mode & S_IFMT) == (f->mode & S_IFMT);
        if (rs_make (path, f, NULL, have ? &st : NULL)) {
            rs_itemize (path, f, ndx, kept || alike, alike ? &fst : &st, IT_LOCAL | IT_CHANGE, 0, NULL);
            rs_finish_link (f);
            if (o.remove_source)
                rs_tell_done (f, ndx);
        }
        return;
    }
    if (!S_ISREG (f->mode)) {
odd:
        if (o.info[I_NONREG])
            rs_msg (M_INFO, "skipping non-regular file \"%s\"\n", f->name);
        return;
    }
    if (o.update && have && S_ISREG (st.st_mode) && st.st_mtim.tv_sec - (o.modify_window > 0 ? o.modify_window : 0) > f->mtime) {
        if (o.info[I_SKIP])
            rs_msg (M_INFO, "%s is newer\n", f->name);
        if (f->flags & FF_HLINKED)
            rs_finish_link (f);
        return;
    }
    if (have && !S_ISREG (st.st_mode)) {
        if (!rs_clear_way (path, st.st_mode, "regular file"))
            return;
        have = 0;
    }
    char *from = have ? rs_dup (path) : NULL;
    int type = 0x80;
    fst = st;
    /* What is here goes only for the very same file elsewhere. */
    int dests = o.dests.n && !again && (!have || o.dest_kind != DEST_COPY);
    if (have && !again && !dests && rs_same_content (path, f, &st)) {
same:
        if (o.partial_dir && !o.dry_run) {
            /* an old part of it is of no use now */
            char *p = rs_partial_name (path);
            if (unlink (p) == 0)
                rs_partial_way (p, 0);
            free (p);
        }
        rs_uptodate (path, f, ndx, &st, 0);
        free (from);
        return;
    }
    if (dests) {
        char *other = NULL;
        int r = rs_try_dests (path, f, ndx, have, &st, &other, &fst, &type);
        if (r == 2) {
            struct stat t;
            if (o.dest_kind == DEST_COMPARE && !o.dry_run && rs_stat_dest (path, &t))
                rs_leave_link (f, ndx);
            else
                rs_finish_link (f);
            if (o.remove_source)
                rs_tell_done (f, ndx);
            free (from);
            return;
        }
        if (r == 1) {
            free (from);
            from = other;
        } else if (have) {
            type = 0x80;
            fst = st;
            if (rs_same_content (path, f, &st))
                goto same;
        }
    }
    if (!from && o.fuzzy && !o.dry_run) {
        from = rs_find_fuzzy (path, f, &fst);
        if (from) {
            type = BASIS_FUZZY;
            if (o.verbose > 2)
                rs_msg (M_INFO, "fuzzy basis selected for %s: %s\n", path, from);
        }
    }
    if (from && o.append && !again && fst.st_size >= f->size) {
        free (from);
        return;
    }
    if (o.partial_dir && !o.dry_run) {
        char *p = rs_partial_name (path);
        struct stat t;
        if (lstat (p, &t) == 0 && S_ISREG (t.st_mode)) {
            free (from);
            from = p;
            type = 0x81;
            fst = t;
        } else
            free (p);
    }
    rs_ask (l, ndx, 0, type, path, f, have, &st, from, &fst, again);
    free (from);
}

/* ----- the whole list ----- */

static void
rs_list_line (const rs_file *f)
{
    char mode[11], t[40];
    time_t m = (time_t) f->mtime;
    static const char bits[] = "rwxrwxrwx";
    mode[0] = S_ISDIR (f->mode) ? 'd' : S_ISLNK (f->mode) ? 'l' : S_ISCHR (f->mode) ? 'c' : S_ISBLK (f->mode) ? 'b'
              : S_ISFIFO (f->mode) ? 'p' : S_ISSOCK (f->mode) ? 's' : '-';
    for (int i = 0; i < 9; i++)
        mode[i + 1] = f->mode & (0400 >> i) ? bits[i] : '-';
    if (f->mode & S_ISUID) mode[3] = f->mode & 0100 ? 's' : 'S';
    if (f->mode & S_ISGID) mode[6] = f->mode & 010 ? 's' : 'S';
    if (f->mode & S_ISVTX) mode[9] = f->mode & 01 ? 't' : 'T';
    mode[10] = 0;
    strftime (t, sizeof t, "%Y/%m/%d %H:%M:%S", localtime (&m));
    rs_msg (M_INFO, "%s %*s %s %s%s%s\n", mode, o.human ? 14 : 11, rs_n (f->size), t, f->name,
            o.links && S_ISLNK (f->mode) && f->link ? " -> " : "", o.links && S_ISLNK (f->mode) && f->link ? f->link : "");
}

/* Wait until the receiver, or the other side, has something to say. */
static void
rs_generator_wait (void)
{
    if (io.raw.n == io.pos)
        rs_fill ();
    rs_poll_messages ();
}

/* What came damaged is asked for once more. */
static void
rs_ask_again (void)
{
    while (rs_again.at < rs_again.n) {
        int32_t ndx = rs_again.v[rs_again.at++];
        rs_list *l;
        rs_file *f = rs_file_of (ndx, &l);
        if (!f)
            continue;
        int append = o.append;
        o.append = 0;
        rs_generate (l, ndx, f, 1);
        o.append = append;
        l->busy--;
        rs_flying--;
    }
    rs_again.at = rs_again.n = 0;
}

/* Pieces of the list that are through leave. */
static void
rs_pieces_done (const rs_list *now)
{
    rs_links_work ();
    if (!rs_inc)
        return;
    rs_ask_again ();
    while (rs_first && rs_first != now && !rs_first->busy && (rs_first->next || rs_flist_eof)) {
        rs_wndx (NDX_DONE);
        rs_drop_first ();
    }
}

/* Is F a folder that has a piece of the list of its own? */
static int
rs_own_piece (const rs_file *f)
{
    return rs_inc && S_ISDIR (f->mode) && f->flags & FF_CONTENT;
}

static void
rs_one (rs_list *l, int32_t ndx, rs_file *f)
{
    if (o.list_only) {
        if (f->mode)
            rs_list_line (f);
        return;
    }
    rs_no_look = 0;
    rs_generate (l, ndx, f, 0);
    if (!rs_no_look && S_ISDIR (f->mode) && (o.del == DEL_DURING || o.del == DEL_DELAY) && f->flags & FF_CONTENT
        && !(f->flags & (FF_BAD_DIR | FF_MOUNT)))
        rs_delete_in (rs_dest_name (f), l);
}

/* Entries after the oldest piece. A sender stops at a thousand or so of them
   until that piece is done. */
static int64_t
rs_known_ahead (void)
{
    int64_t n = 0;
    for (const rs_list *l = rs_first ? rs_first->next : NULL; l; l = l->next)
        n += l->n;
    return n;
}

static void
rs_wait_for_piece (rs_list *l)
{
    rs_generator_wait ();
    rs_links_work ();
    rs_pieces_done (l);
}

static void
rs_generate_files (void)
{
    if (o.del == DEL_BEFORE && !o.list_only)
        rs_delete_all (rs_first);
    if (RS_DEBUG (D_FLIST))
        rs_msg (M_INFO, "delta-transmission %s\n", o.whole_file > 0 ? "disabled for local transfer or --whole-file" : "enabled");
    for (rs_list *l = rs_first; l; ) {
        /* the next piece tells more about hard links; and the last one that
           is here must not be finished */
        while (rs_inc && !o.read_batch && !l->next && !rs_flist_eof && rs_known_ahead () < 1000)
            rs_wait_for_piece (l);
        rs_poll_messages ();
        if (rs_inc) {
            rs_file *top = rs_file_of (l->start - 1, NULL);
            /* one that is only on the way was dealt with in the list it is in */
            if (top && !(top->flags & FF_GONE) && (l->dir < 0 || top->flags & FF_CONTENT))
                rs_one (l, l->start - 1, top);
        }
        for (int i = 0; i < l->n; i++) {
            rs_file *f = l->f[i];
            /* With the whole list or hard links, the first entry starts
               the transfer. Otherwise start after the first directory. */
            if (!i && rs_inc && o.hard_links && l->dir < 0 && !strcmp (f->name, "."))
                rs_flush ();
            if (f->flags & FF_GONE || rs_own_piece (f) || (rs_inc && l->dir < 0 && !i && !strcmp (f->name, ".")))
                continue;
            rs_one (l, f->index, f);
            if (!i && l->dir < 0 && (!rs_inc || o.hard_links))
                rs_flush ();
            rs_keepalive ();
            if ((i & 15) == 0) {
                rs_poll_messages ();
                rs_pieces_done (l);
            }
        }
        if (o.read_batch) {
            int32_t end = -1 - (l->start + l->n);
            rs_add (&io.data, &end, sizeof end);
            rs_flush ();
        } else if (rs_inc && !o.hard_links && l->dir < 0)
            rs_flush ();
        while (rs_inc && !l->next && !rs_flist_eof)
            rs_wait_for_piece (l);
        rs_poll_messages ();
        rs_list *next = l->next;
        rs_pieces_done (next);
        l = next;
    }
    while (rs_inc && rs_first) {
        rs_generator_wait ();
        rs_pieces_done (NULL);
    }
    if (!rs_inc)
        rs_wndx (NDX_DONE);
    while (rs_receiver_done < 1)
        rs_generator_wait ();
    rs_links_work ();
    rs_ask_again ();
    while (rs_last && rs_last->busy > 0 && (!o.delay_updates || rs_flying > 0)) {
        rs_generator_wait ();
        rs_links_work ();
    }
    rs_wndx (NDX_DONE);
    if (o.delay_updates) {
        while (rs_receiver_done < 2)
            rs_generator_wait ();
        rs_links_work ();
    }
    /* Late deletions happen after transfer totals have been collected.
       Their messages and counts travel with the final acknowledgement. */
    int late_delete = rs_local && (o.del == DEL_AFTER || o.del == DEL_DELAY);
    if (late_delete) {
        rs_wndx (NDX_DONE);
        while (rs_receiver_done < 3)
            rs_generator_wait ();
    }
    if (o.del == DEL_AFTER && !o.list_only)
        rs_delete_all (rs_first ? rs_first : rs_last);
    for (int i = 0; i < rs_laters_n; i++) {
        struct stat st;
        if (rs_way_ok (rs_laters[i].name, 0) && lstat (rs_laters[i].name, &st) == 0)
            rs_delete_item (rs_laters[i].name, st.st_mode, DL_INSIDE);
    }
    if (rs_del_skipped)
        rs_msg (M_WARNING, "Deletions stopped due to --max-delete limit (%d skipped)\n", rs_del_skipped);
    rs_touch_dirs ();
    if ((o.info[I_STATS] || o.stats) && (o.del || o.force || o.del_missing)) {
        rs_wndx (NDX_DEL_STATS);
        rs_wvar ((uint32_t) rs_deleted.reg); rs_wvar ((uint32_t) rs_deleted.dir);
        rs_wvar ((uint32_t) rs_deleted.link); rs_wvar ((uint32_t) rs_deleted.dev);
        rs_wvar ((uint32_t) rs_deleted.special);
    }
    if (!late_delete)
        rs_wndx (NDX_DONE);
}

#endif
