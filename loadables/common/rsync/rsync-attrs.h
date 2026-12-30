/* SPDX-License-Identifier: MIT */
/* rsync: ACLs and extended attributes on the wire and on the disk, and giving
   a file its owner, times and permissions. */
#ifndef BASHOS_RSYNC_ATTRS_H
#define BASHOS_RSYNC_ATTRS_H

#include "rsync/rsync-flist.h"

/* ----- ACLs ----- */

/* The kernel's form: version 2, then (tag, permissions, id) for each entry. */
enum { AT_USER_OBJ = 1, AT_USER = 2, AT_GROUP_OBJ = 4, AT_GROUP = 8, AT_MASK = 16, AT_OTHER = 32 };
#define ACL_NONE 0x80
#define ACL_ACCESS_NAME "system.posix_acl_access"
#define ACL_DEFAULT_NAME "system.posix_acl_default"

typedef struct { uint32_t id; unsigned char perm, user; } rs_ace;
typedef struct { unsigned char owner, group, mask, other; int n; rs_ace *v; int raw; } rs_acl;
static rs_acl *rs_acls[2];              /* of files, default ones of folders */
static int rs_acls_n[2];

static int
rs_acl_same (const rs_acl *a, const rs_acl *b)
{
    if (a->owner != b->owner || a->group != b->group || a->mask != b->mask || a->other != b->other || a->n != b->n)
        return 0;
    for (int i = 0; i < a->n; i++)
        if (a->v[i].id != b->v[i].id || a->v[i].perm != b->v[i].perm || a->v[i].user != b->v[i].user)
            return 0;
    return 1;
}

static int
rs_acl_keep (int kind, rs_acl *a)
{
    rs_acls[kind] = rs_need (realloc (rs_acls[kind], (size_t) (rs_acls_n[kind] + 1) * sizeof *rs_acls[kind]));
    rs_acls[kind][rs_acls_n[kind]] = *a;
    return rs_acls_n[kind]++;
}

/* The ACL of a file; one that only says what the mode says gives entries
   for the three classes. 0 if there is none at all (default ACLs). */
static int
rs_acl_read (const char *path, int kind, mode_t mode, rs_acl *a)
{
    unsigned char fixed[4096], *b = fixed;
    memset (a, 0, sizeof *a);
    a->owner = a->group = a->mask = a->other = ACL_NONE;
    ssize_t n = getxattr (path, kind ? ACL_DEFAULT_NAME : ACL_ACCESS_NAME, fixed, sizeof fixed);
    if (n < 0 && errno == ERANGE) {
        b = rs_alloc (65536);
        n = getxattr (path, kind ? ACL_DEFAULT_NAME : ACL_ACCESS_NAME, b, 65536);
    }
    if (n < 4 || bos_le32 (b) != 2) {
        if (b != fixed)
            free (b);
        if (kind)
            return 0;
        a->owner = mode >> 6 & 7;
        a->group = mode >> 3 & 7;
        a->other = mode & 7;
        return 1;
    }
    int count = (int) ((n - 4) / 8);
    a->v = rs_alloc ((size_t) (count ? count : 1) * sizeof *a->v);
    for (int i = 0; i < count; i++) {
        const unsigned char *e = b + 4 + 8 * i;
        unsigned tag = e[0] | (unsigned) e[1] << 8;
        unsigned char perm = e[2] & 7;
        uint32_t id = bos_le32 (e + 4);
        switch (tag) {
            case AT_USER_OBJ: a->owner = perm; break;
            case AT_GROUP_OBJ: a->group = perm; break;
            case AT_MASK: a->mask = perm; break;
            case AT_OTHER: a->other = perm; break;
            case AT_USER: a->v[a->n++] = (rs_ace) { id, perm, 1 }; break;
            case AT_GROUP: a->v[a->n++] = (rs_ace) { id, perm, 0 }; break;
        }
    }
    if (b != fixed)
        free (b);
    return 1;
}

/* Leave out of an access ACL what the mode says anyway. */
static void
rs_acl_strip (rs_acl *a, mode_t mode)
{
    unsigned char g = mode >> 3 & 7;
    a->owner = a->other = ACL_NONE;
    if (a->mask == ACL_NONE)
        a->group = ACL_NONE;
    else {
        if (a->group == g) a->group = ACL_NONE;
        if (a->n && a->mask == g) a->mask = ACL_NONE;
    }
}

static void
rs_acl_put (int kind, rs_acl *a)
{
    for (int i = 0; i < rs_acls_n[kind]; i++)
        if (rs_acl_same (&rs_acls[kind][i], a)) {
            rs_wvar ((uint32_t) i + 1);
            free (a->v);
            return;
        }
    rs_wvar (0);
    rs_w8 ((a->owner != ACL_NONE) | (a->group != ACL_NONE) << 1 | (a->mask != ACL_NONE) << 2
           | (a->other != ACL_NONE) << 3 | (a->n != 0) << 4);
    if (a->owner != ACL_NONE) rs_wvar (a->owner);
    if (a->group != ACL_NONE) rs_wvar (a->group);
    if (a->mask != ACL_NONE) rs_wvar (a->mask);
    if (a->other != ACL_NONE) rs_wvar (a->other);
    if (a->n) {
        rs_wvar ((uint32_t) a->n);
        for (int i = 0; i < a->n; i++) {
            const char *name = o.numeric_ids ? NULL : rs_id_send (!a->v[i].user, a->v[i].id);
            if (!rs_inc)
                name = NULL;
            rs_wvar (a->v[i].id);
            rs_wvar ((uint32_t) a->v[i].perm << 2 | (a->v[i].user ? 2 : 0) | (name ? 1 : 0));
            if (name) {
                rs_w8 ((int) strlen (name));
                rs_write (name, strlen (name));
            }
        }
    }
    rs_acl_keep (kind, a);
}

static void
rs_acl_send (rs_file *f, const char *path)
{
    rs_acl a;
    if (!rs_acl_read (path, 0, f->mode, &a))
        return;
    rs_acl_strip (&a, f->mode);
    rs_acl_put (0, &a);
    if (S_ISDIR (f->mode)) {
        rs_acl_read (path, 1, f->mode, &a);
        rs_acl_put (1, &a);
    }
}

static int
rs_acl_get (int kind)
{
    int have = rs_rlen (INT_MAX - 1, "ACL index");
    if (have) {
        if (have > rs_acls_n[kind]) {
            rs_msg (M_ERROR, "receive_acl_index: %s ACL index %d > %d\n", kind ? "default" : "access", have, rs_acls_n[kind]);
            rs_exit (RX_STREAMIO, "acls.c(813)");
        }
        return have - 1;
    }
    rs_acl a;
    memset (&a, 0, sizeof a);
    a.owner = a.group = a.mask = a.other = ACL_NONE;
    int flags = rs_r8 ();
    unsigned char *part[4] = { &a.owner, &a.group, &a.mask, &a.other };
    for (int i = 0; i < 4; i++)
        if (flags & 1 << i)
            *part[i] = (unsigned char) rs_rlen (7, "ACL permissions");
    if (flags & 16) {
        a.n = rs_rlen (8191, "ACL entries");
        a.v = rs_alloc ((size_t) (a.n ? a.n : 1) * sizeof *a.v);
        for (int i = 0; i < a.n; i++) {
            uint32_t id = rs_rvar ();
            uint32_t v = rs_rvar ();
            char who[256];
            int skip;
            if (v & ~31u)
                rs_protocol_error ("ACL entry is out of range");
            a.v[i].user = v >> 1 & 1;
            a.v[i].perm = (unsigned char) (v >> 2 & 7);
            if (v & 1) {
                size_t k = (size_t) rs_r8 ();
                rs_read (who, k);
                who[k] = 0;
            }
            a.v[i].id = rs_inc ? rs_id_map (!a.v[i].user, id, v & 1 ? who : NULL, &skip) : id;
        }
        a.raw = !rs_inc;
    }
    return rs_acl_keep (kind, &a);
}

static void
rs_acl_receive (rs_file *f)
{
    f->acl = rs_acl_get (0);
    if (S_ISDIR (f->mode))
        f->dacl = rs_acl_get (1);
}

/* The wanted ACL as a whole: with what the mode says, and with own ids. */
static rs_acl
rs_acl_wanted (int kind, int32_t ndx, mode_t mode)
{
    rs_acl *a = &rs_acls[kind][ndx], w;
    if (a->raw) {
        for (int i = 0; i < a->n; i++) {
            int skip;
            a->v[i].id = rs_id_map (!a->v[i].user, a->v[i].id, NULL, &skip);
        }
        a->raw = 0;
    }
    w = *a;
    if (!kind) {
        if (w.owner == ACL_NONE) w.owner = mode >> 6 & 7;
        if (w.group == ACL_NONE) w.group = mode >> 3 & 7;
        if (w.other == ACL_NONE) w.other = mode & 7;
        if (w.n && w.mask == ACL_NONE) w.mask = mode >> 3 & 7;
    }
    return w;
}

/* SHOW: for the list of changes, where the mode has a mark of its own. */
static int
rs_acl_differs (const char *path, const rs_file *f, mode_t mode, int show)
{
    if (f->acl < 0 || S_ISLNK (f->mode))
        return 0;
    for (int kind = 0; kind < (S_ISDIR (f->mode) ? 2 : 1); kind++) {
        rs_acl have, want = rs_acl_wanted (kind, kind ? f->dacl : f->acl, f->mode);
        rs_acl_read (path, kind, mode, &have);
        if (!kind && show) {
            const rs_acl *sent = &rs_acls[0][f->acl];
            if (sent->owner == ACL_NONE) have.owner = want.owner;
            if (sent->group == ACL_NONE) have.group = want.group;
            if (sent->other == ACL_NONE) have.other = want.other;
        }
        int same = rs_acl_same (&have, &want);
        free (have.v);
        if (!same)
            return 1;
    }
    return 0;
}

static int
rs_ace_order (const void *x, const void *y)
{
    const rs_ace *a = x, *b = y;
    if (a->user != b->user)
        return a->user ? -1 : 1;
    return a->id < b->id ? -1 : a->id > b->id;
}

/* Give PATH the wanted ACLs. Returns -1 on failure, with a message. */
static int
rs_acl_set (const char *path, const rs_file *f, mode_t mode)
{
    int bad = 0;
    if (f->acl < 0 || S_ISLNK (f->mode))
        return 0;
    for (int kind = 0; kind < (S_ISDIR (f->mode) ? 2 : 1); kind++) {
        rs_acl have, w = rs_acl_wanted (kind, kind ? f->dacl : f->acl, f->mode);
        const char *name = kind ? ACL_DEFAULT_NAME : ACL_ACCESS_NAME;
        rs_acl_read (path, kind, mode, &have);
        int same = rs_acl_same (&have, &w);
        free (have.v);
        if (same)
            continue;
        if (!w.n && w.mask == ACL_NONE && (!kind || w.owner == ACL_NONE)) {
            /* the mode is all of it */
            if (removexattr (path, name) < 0 && errno != ENODATA && errno != EOPNOTSUPP) {
                rs_fail (M_ERROR_XFER, "set_acl: removexattr", path);
                bad = -1;
            } else if (!kind)
                chmod (path, f->mode & 07777);
            continue;
        }
        rs_ace *v = rs_alloc ((size_t) (w.n ? w.n : 1) * sizeof *v);
        if (w.n)
            memcpy (v, w.v, (size_t) w.n * sizeof *v);
        qsort (v, (size_t) w.n, sizeof *v, rs_ace_order);
        unsigned char *b = rs_alloc (4 + 8 * (size_t) (w.n + 4)), *e = b + 4;
        bos_put_le32 (b, 2);
#define ENTRY(tag, perm, id) do { e[0] = (tag); e[1] = 0; e[2] = (perm); e[3] = 0; bos_put_le32 (e + 4, (id)); e += 8; } while (0)
        ENTRY (AT_USER_OBJ, w.owner == ACL_NONE ? 7 : w.owner, UINT32_MAX);
        int i = 0;
        for (; i < w.n && v[i].user; i++) ENTRY (AT_USER, v[i].perm, v[i].id);
        ENTRY (AT_GROUP_OBJ, w.group == ACL_NONE ? 0 : w.group, UINT32_MAX);
        for (; i < w.n; i++) ENTRY (AT_GROUP, v[i].perm, v[i].id);
        if (w.mask != ACL_NONE || w.n) ENTRY (AT_MASK, w.mask == ACL_NONE ? 7 : w.mask, UINT32_MAX);
        ENTRY (AT_OTHER, w.other == ACL_NONE ? 0 : w.other, UINT32_MAX);
#undef ENTRY
        if (setxattr (path, name, b, (size_t) (e - b), 0) < 0) {
            rs_fail (M_ERROR_XFER, "set_acl: sys_acl_set_file", path);
            bad = -1;
        }
        free (b);
        free (v);
    }
    return bad;
}

/* The permissions that a new file in DIR gets when none are copied. */
static mode_t
rs_default_perms (const char *dir)
{
    static mode_t mask = 01000;
    rs_acl a;
    if (mask == 01000) {
        mask = umask (0);
        umask (mask);
    }
    if (o.acls && rs_acl_read (dir, 1, 0, &a)) {
        mode_t m = (mode_t) ((a.owner == ACL_NONE ? 7 : a.owner) << 6
                             | (a.mask != ACL_NONE ? a.mask : a.group == ACL_NONE ? 0 : a.group) << 3
                             | (a.other == ACL_NONE ? 0 : a.other));
        free (a.v);
        return m;
    }
    return 0777 & ~mask;
}

/* ----- extended attributes ----- */

#define XA_FULL 32                      /* longer values travel as a digest first */

typedef struct { char *name; size_t len; unsigned char *data; int digest; } rs_xa;
typedef struct { int n; rs_xa *v; uint64_t key; int32_t next; } rs_xset;
static rs_xset *rs_xsets;
static int32_t rs_xsets_n, rs_xsets_cap;
static int32_t rs_xset_bucket[4096];

static int
rs_xa_order (const void *a, const void *b)
{
    return strcmp (((const rs_xa *) a)->name, ((const rs_xa *) b)->name);
}

static void
rs_xset_free (rs_xset *x)
{
    for (int i = 0; i < x->n; i++) {
        free (x->v[i].name);
        free (x->v[i].data);
    }
    free (x->v);
    x->v = NULL;
    x->n = 0;
}

/* The attributes of PATH that are copied. */
static int
rs_xset_read (const char *path, rs_xset *x, unsigned side)
{
    memset (x, 0, sizeof *x);
    char *names = NULL;
    ssize_t n = llistxattr (path, NULL, 0);
    if (n <= 0) {
        if (n < 0 && errno != EOPNOTSUPP && errno != ENOENT && errno != EPERM) {
            rs_fail (M_ERROR_XFER, "get_xattr_names: llistxattr", path);
            return -1;
        }
        return 0;
    }
    names = rs_alloc ((size_t) n + 1025);
    n = llistxattr (path, names, (size_t) n + 1024);
    for (char *p = names; n > 0 && p < names + n; p += strlen (p) + 1) {
        if (rs_am_root ? !strncmp (p, "system.", 7) : strncmp (p, "user.", 5))
            continue;
        if (!strncmp (p, "user.rsync.%", 12))
            continue;
        if (rs_filter_xattr && rs_xattr_filtered (p, side))
            continue;
        ssize_t k = lgetxattr (path, p, NULL, 0);
        if (k < 0)
            continue;
        unsigned char *data = rs_alloc ((size_t) k + 1);
        k = lgetxattr (path, p, data, (size_t) k);
        if (k < 0) {
            rs_fail (M_ERROR_XFER, "get_xattr_data: lgetxattr", path);
            free (data);
            continue;
        }
        x->v = rs_need (realloc (x->v, (size_t) (x->n + 1) * sizeof *x->v));
        x->v[x->n++] = (rs_xa) { rs_dup (p), (size_t) k, data, 0 };
    }
    free (names);
    if (x->n > 1)
        qsort (x->v, (size_t) x->n, sizeof *x->v, rs_xa_order);
    return 0;
}

static void
rs_xa_digest (const rs_xa *a, unsigned char *out)
{
    if (a->digest & 1) {
        memcpy (out, a->data, 16);
        return;
    }
    rs_hash h;
    rs_hash_init (&h, CS_MD5);
    rs_hash_add (&h, a->data, a->len);
    rs_hash_end (&h, out);
}

static int
rs_xa_same (const rs_xa *a, const rs_xa *b)
{
    if (strcmp (a->name, b->name) || a->len != b->len)
        return 0;
    if (!((a->digest | b->digest) & 1))
        return !a->len || !memcmp (a->data, b->data, a->len);
    unsigned char x[16], y[16];
    rs_xa_digest (a, x);
    rs_xa_digest (b, y);
    return !memcmp (x, y, 16);
}

static uint64_t
rs_xset_key (const rs_xset *x)
{
    uint64_t k = 0x9e37 + (uint64_t) x->n;
    for (int i = 0; i < x->n; i++) {
        k = xh3_sum64 (x->v[i].name, strlen (x->v[i].name), k);
        k = xh3_sum64 (x->v[i].data, x->v[i].digest & 1 ? 16 : x->v[i].len, k);
    }
    return k;
}

static int32_t
rs_xset_keep (rs_xset *x)
{
    if (rs_xsets_n == rs_xsets_cap) {
        rs_xsets_cap = rs_xsets_cap ? 2 * rs_xsets_cap : 64;
        rs_xsets = rs_need (realloc (rs_xsets, (size_t) rs_xsets_cap * sizeof *rs_xsets));
    }
    x->key = rs_xset_key (x);
    x->next = rs_xset_bucket[x->key & 4095];
    rs_xsets[rs_xsets_n] = *x;
    rs_xset_bucket[x->key & 4095] = ++rs_xsets_n;
    return rs_xsets_n - 1;
}

static void
rs_xattr_send (rs_file *f, const char *path)
{
    rs_xset x;
    if (S_ISLNK (f->mode) && !rs_am_root)
        memset (&x, 0, sizeof x);
    else if (rs_xset_read (path, &x, F_SENDER) < 0)
        rs_io_error |= IOERR_GENERAL;
    uint64_t key = rs_xset_key (&x);
    for (int32_t i = rs_xset_bucket[key & 4095]; i; i = rs_xsets[i - 1].next) {
        rs_xset *y = &rs_xsets[i - 1];
        int same = y->key == key && y->n == x.n;
        for (int k = 0; k < x.n && same; k++)
            same = rs_xa_same (&x.v[k], &y->v[k]);
        if (same) {
            f->xattr = i - 1;
            rs_wvar ((uint32_t) i);
            rs_xset_free (&x);
            return;
        }
    }
    rs_wvar (0);
    rs_wvar ((uint32_t) x.n);
    for (int i = 0; i < x.n; i++) {
        size_t n = strlen (x.v[i].name) + 1;
        rs_wvar ((uint32_t) n);
        rs_wvar ((uint32_t) x.v[i].len);
        rs_write (x.v[i].name, n);
        if (x.v[i].len > XA_FULL) {
            unsigned char d[16];
            rs_xa_digest (&x.v[i], d);
            rs_write (d, 16);
        } else
            rs_write (x.v[i].data, x.v[i].len);
    }
    f->xattr = rs_xset_keep (&x);
}

static void
rs_xattr_receive (rs_file *f)
{
    int have = rs_rlen (INT_MAX - 1, "xattr index");
    if (have) {
        if (have > rs_xsets_n) {
            rs_msg (M_ERROR, "receive_xattr: xa index %d out of range for %s\n", have, f->name);
            rs_exit (RX_STREAMIO, "xattrs.c(757)");
        }
        f->xattr = have - 1;
        return;
    }
    rs_xset x = { 0 };
    x.n = rs_rlen (65536, "xattr count");
    x.v = rs_alloc ((size_t) (x.n ? x.n : 1) * sizeof *x.v);
    for (int i = 0; i < x.n; i++) {
        int nn = rs_rlen (1024, "xattr name length");
        int dn = rs_rlen (16 * 1024 * 1024, "xattr value length");
        char *name = rs_alloc ((size_t) nn + 1);
        rs_read (name, (size_t) nn);
        if (nn < 1 || name[nn - 1] || strlen (name) != (size_t) nn - 1) {
            rs_msg (M_ERROR, "Invalid xattr name received (missing trailing \\0).\n");
            rs_exit (RX_STREAMIO, "xattrs.c(785)");
        }
        x.v[i].name = name;
        x.v[i].len = (size_t) dn;
        x.v[i].digest = dn > XA_FULL;
        x.v[i].data = rs_alloc (dn > XA_FULL ? 16 : (size_t) dn + 1);
        rs_read (x.v[i].data, dn > XA_FULL ? 16 : (size_t) dn);
    }
    /* what may not be set here is no difference either */
    int k = 0;
    for (int i = 0; i < x.n; i++) {
        rs_xa *a = &x.v[i];
        int drop = rs_am_root ? !strncmp (a->name, "system.", 7) : strncmp (a->name, "user.", 5);
        if (rs_filter_xattr && rs_xattr_filtered (a->name, F_RECEIVER))
            drop = 1;
        a->digest |= drop ? 2 : 0;      /* keeps its number, but is not used */
        k += !drop;
    }
    f->xattr = rs_xset_keep (&x);
}

static int
rs_xattr_differs (const char *path, const rs_file *f)
{
    if (f->xattr < 0)
        return 0;
    rs_xset have, *want = &rs_xsets[f->xattr];
    if (path)
        rs_xset_read (path, &have, F_RECEIVER);
    else
        memset (&have, 0, sizeof have);
    int i = 0, differs = 0;
    for (int k = 0; k < want->n && !differs; k++) {
        if (want->v[k].digest & 2)
            continue;
        if (i >= have.n || !rs_xa_same (&have.v[i], &want->v[k]))
            differs = 1;
        i++;
    }
    if (i != have.n)
        differs = 1;
    rs_xset_free (&have);
    return differs;
}

/* Ask for (or, on the sender, answer with) the long values that PATH does not
   have. The list has steps from one number to the next, and ends with 0. */
static int
rs_xattr_request (const char *path, const rs_file *f)
{
    rs_xset have = { 0 }, *want = &rs_xsets[f->xattr];
    int last = 0, asked = 0;
    if (path)
        rs_xset_read (path, &have, F_RECEIVER);
    for (int k = 0; k < want->n; k++) {
        if (want->v[k].digest != 1)
            continue;
        int found = 0;
        for (int i = 0; i < have.n && !found; i++)
            found = rs_xa_same (&have.v[i], &want->v[k]);
        if (found)
            continue;
        rs_wvar ((uint32_t) (k + 1 - last));
        last = k + 1;
        asked++;
    }
    rs_wvar (0);
    rs_xset_free (&have);
    return asked;
}

static int *rs_xa_asked;                /* numbers that the other side wants, from 1 */
static int rs_xa_asked_n;

static void
rs_xattr_asked (const rs_file *f)
{
    const rs_xset *set = f->xattr >= 0 ? &rs_xsets[f->xattr] : NULL;
    int at = 0, step;
    rs_xa_asked_n = 0;
    while ((step = rs_rlen (65536, "xattr request"))) {
        at += step;
        if (!set || at > set->n || set->v[at - 1].len <= XA_FULL) {
            rs_msg (M_ERROR, "invalid xattr request [%s]\n", rs_whoami ());
            rs_exit (RX_STREAMIO, "xattrs.c(690)");
        }
        rs_xa_asked = rs_need (realloc (rs_xa_asked, (size_t) (rs_xa_asked_n + 1) * sizeof *rs_xa_asked));
        rs_xa_asked[rs_xa_asked_n++] = at;
    }
}

static void
rs_xattr_answer (const char *path, const rs_file *f)
{
    rs_xset have = { 0 };
    int last = 0;
    if (rs_xa_asked_n)
        rs_xset_read (path, &have, F_SENDER);
    for (int i = 0; i < rs_xa_asked_n; i++) {
        const rs_xa *a = &rs_xsets[f->xattr].v[rs_xa_asked[i] - 1], *src = a;
        for (int k = 0; k < have.n; k++)
            if (!strcmp (have.v[k].name, a->name))
                src = &have.v[k];
        rs_wvar ((uint32_t) (rs_xa_asked[i] - last));
        last = rs_xa_asked[i];
        rs_wvar ((uint32_t) src->len);
        rs_write (src->data, src->len);
    }
    rs_wvar (0);
    rs_xset_free (&have);
}

/* The receiver takes the values it asked for. */
static void
rs_xattr_take (const rs_file *f)
{
    rs_xset *set = f->xattr >= 0 ? &rs_xsets[f->xattr] : NULL;
    int at = 0, step;
    while ((step = rs_rlen (65536, "xattr answer"))) {
        at += step;
        int len = rs_rlen (16 * 1024 * 1024, "xattr value length");
        if (!set || at > set->n) {
            rs_msg (M_ERROR, "invalid xattr answer for %s [%s]\n", f->name, rs_whoami ());
            rs_exit (RX_STREAMIO, "xattrs.c(720)");
        }
        rs_xa *a = &set->v[at - 1];
        unsigned char *data = rs_alloc ((size_t) len + 1);
        rs_read (data, (size_t) len);
        free (a->data);
        a->data = data;
        a->len = (size_t) len;
        a->digest &= ~1;
    }
}

/* Give PATH the attributes; long ones that did not travel come from OLD. */
static int
rs_xattr_set (const char *path, const rs_file *f, const char *old)
{
    rs_xset have, from = { 0 }, *want;
    int bad = 0;
    if (f->xattr < 0 || (S_ISLNK (f->mode) && !rs_am_root))
        return 0;
    want = &rs_xsets[f->xattr];
    if (rs_xset_read (path, &have, F_RECEIVER) < 0)
        return -1;
    if (old && strcmp (old, path))
        rs_xset_read (old, &from, F_RECEIVER);
    for (int k = 0; k < want->n; k++) {
        const rs_xa *w = &want->v[k];
        int same = 0;
        if (w->digest & 2)
            continue;
        for (int i = 0; i < have.n && !same; i++)
            same = rs_xa_same (&have.v[i], w);
        if (same)
            continue;
        const rs_xa *src = w;
        if (w->digest) {
            src = NULL;
            for (int i = 0; i < from.n; i++)
                if (rs_xa_same (&from.v[i], w))
                    src = &from.v[i];
            if (!src)
                continue;               /* the receiver will set it when it is here */
        }
        if (lsetxattr (path, src->name, src->data, src->len, 0) < 0) {
            int e = errno;
            char *what = rs_fmt ("rsync_xal_set: lsetxattr(\"%s\",\"%s\")", path, src->name);
            rs_msg (M_ERROR_XFER, "rsync: [%s] %s failed: %s (%d)\n", rs_whoami (), what, strerror (e), e);
            free (what);
            bad = -1;
        }
    }
    for (int i = 0; i < have.n; i++) {
        int wanted = 0;
        for (int k = 0; k < want->n; k++)
            wanted |= !strcmp (want->v[k].name, have.v[i].name) && !(want->v[k].digest & 2);
        if (!wanted && lremovexattr (path, have.v[i].name) < 0) {
            rs_fail (M_ERROR_XFER, "rsync_xal_clear: lremovexattr", path);
            bad = -1;
        }
    }
    rs_xset_free (&have);
    rs_xset_free (&from);
    return bad;
}

/* ----- owner, times, permissions ----- */

static int
rs_same_time (int64_t a, uint32_t an, int64_t b, uint32_t bn)
{
    if (o.modify_window > 0)
        return a > b ? a - b <= o.modify_window : b - a <= o.modify_window;
    return a == b && (!o.modify_window || an == bn);
}

/* The mode that a file gets here. MODE is the sender's, HAVE that of the
   file as it is, or 0. */
static mode_t
rs_new_mode (mode_t mode, mode_t have, mode_t dflt)
{
    if (o.perms)
        return mode;
    if (!have)
        return (mode & ~(mode_t) 07777) | (mode & dflt & 0777);
    mode_t m = (mode & ~(mode_t) 07777) | (have & 07777);
    if (o.executability && S_ISREG (mode)) {
        if (!(mode & 0111))
            m &= ~(mode_t) 0111;
        else if (!(have & 0111))
            m |= (m & 0444) >> 2;
    }
    return m;
}

enum { SA_KEEP_TIME = 1, SA_NEW = 2, SA_ACCURATE = 4 };

static int
rs_times_kept (const rs_file *f)
{
    return o.times && !(S_ISDIR (f->mode) && o.omit_dir_times) && !(S_ISLNK (f->mode) && o.omit_link_times);
}

/* Make PATH look as F says. OLD is where attributes that did not travel can
   be found. Returns 1 if something changed. */
/* As fchmodat, but not through a link: -K puts files into the folder that a
   link leads to and leaves that folder as it is. */
static int
rs_set_mode (const char *path, mode_t mode)
{
    struct stat st;
    if (strcmp (path, ".") && lstat (path, &st) == 0 && S_ISLNK (st.st_mode)) {
        errno = ELOOP;
        return -1;
    }
    return fchmodat (AT_FDCWD, path, mode, 0);
}

static int
rs_set_attrs (const char *path, const rs_file *f, const struct stat *now, int how, const char *old)
{
    struct stat st;
    int changed = 0, link = S_ISLNK (f->mode);
    if (o.dry_run)
        return 1;
    if (now)
        st = *now;
    else if (lstat (path, &st) < 0) {
        rs_fail (M_ERROR_XFER, "stat", path);
        return 0;
    }
    if (link != S_ISLNK (st.st_mode))
        return 0;                       /* something else came in between */
    uid_t uid = (uid_t) -1;
    gid_t gid = (gid_t) -1;
    if (o.owner && (rs_am_root || o.super > 0) && st.st_uid != f->uid)
        uid = f->uid;
    if (o.group && !(f->flags & FF_SKIP_GROUP) && st.st_gid != f->gid)
        gid = f->gid;
    if (uid != (uid_t) -1 || gid != (gid_t) -1) {
        if (lchown (path, uid, gid) < 0) {
            rs_fail (M_ERROR_XFER, uid != (uid_t) -1 ? "chown" : "chgrp", path);
            return 0;                   /* the wrong owner gets no more rights */
        }
        changed = 1;
        if (lstat (path, &st) < 0)
            return 1;
    }
    if (o.xattrs)
        rs_xattr_set (path, f, old);
    if (!(how & SA_KEEP_TIME) && (rs_times_kept (f) || (o.atimes && !S_ISDIR (f->mode)))) {
        struct timespec t[2] = { { 0, UTIME_OMIT }, { 0, UTIME_OMIT } };
        int need = 0;
        if (rs_times_kept (f) && !(st.st_mtim.tv_sec == f->mtime && (uint32_t) st.st_mtim.tv_nsec == f->nsec)
            && ((how & SA_ACCURATE) || !rs_same_time (st.st_mtim.tv_sec, (uint32_t) st.st_mtim.tv_nsec, f->mtime, f->nsec))) {
            t[1].tv_sec = (time_t) f->mtime;
            t[1].tv_nsec = (long) f->nsec;
            need = 1;
        }
        if (o.atimes && !S_ISDIR (f->mode) && st.st_atim.tv_sec != f->atime) {
            t[0].tv_sec = (time_t) f->atime;
            t[0].tv_nsec = 0;
            need = 1;
        }
        if (need) {
            if (utimensat (AT_FDCWD, path, t, AT_SYMLINK_NOFOLLOW) < 0)
                rs_fail (M_ERROR_XFER, "failed to set times on", path);
            else
                changed = 1;
        }
    }
    if (!link) {
        if (o.acls && rs_acl_differs (path, f, st.st_mode, 0)) {
            if (rs_acl_set (path, f, st.st_mode) == 0)
                changed = 1;
            if (stat (path, &st) < 0)
                return 1;
        }
        if ((st.st_mode & 07777) != (f->mode & 07777)) {
            if (rs_set_mode (path, f->mode & 07777) < 0)
                rs_fail (M_ERROR_XFER, "failed to set permissions on", path);
            else
                changed = 1;
        }
    }
    return changed;
}

#endif
