/* SPDX-License-Identifier: MIT */
/* dpkg-unpack.h: put the files of a package archive into place, and take that
   back if something goes wrong on the way. With dpkg-change.h. Written for
   bash-os from the manual pages, deb(5), the Debian policy and the observed
   behaviour of dpkg 1.22. */
#ifndef BASHOS_DPKG_UNPACK_H
#define BASHOS_DPKG_UNPACK_H

#include <sys/sysmacros.h>
#include <sys/time.h>
#include "dpkg/dpkg-change.h"

static struct { char **patterns; size_t n; } dk_paths;     /* "+PATTERN" takes files, "-PATTERN" leaves them out */

/* Whether --path-exclude leaves the file PATH out. */
static int
dk_left_out (const char *path, int is_dir)
{
    int out = 0;

    for (size_t i = 0; i < dk_paths.n; i++)
        if (!fnmatch (dk_paths.patterns[i] + 1, path, 0))
            out = *dk_paths.patterns[i] == '-';
    if (out && is_dir) {
        for (size_t i = 0; i < dk_paths.n; i++) {
            const char *s = dk_paths.patterns[i];
            size_t plain = strcspn (s + 1, "*?[\\");
            while (plain && s[plain] == '/')
                plain--;
            /* files that are wanted may be in it */
            if (*s == '+' && !strncmp (path, s + 1, plain))
                return 0;
        }
    }
    return out;
}

/* ---- the tar archive with the files ---- */

struct dk_member {
    char *name, *link, type;
    unsigned int uid, gid, mode;
    unsigned long long size;
    long long time;
    dev_t device;
};

struct dk_tar { int fd; unsigned long long left; unsigned int fill; const char *deb; };

static void
dk_tar_read (struct dk_tar *t, void *to, size_t size)
{
    for (size_t done = 0; done < size;) {
        ssize_t n = read (t->fd, (char *) to + done, size - done);
        if (n < 0 && errno != EINTR)
            dp_error ("error reading from dpkg-deb pipe: %s", strerror (errno));
        if (!n)
            dp_error ("unexpected end of file in the files of the package archive");
        done += n > 0 ? (size_t) n : 0;
    }
}

static unsigned long long
dk_number (const char *s, size_t n)
{
    unsigned long long value = 0;

    if (*s & 0x80) {
        for (size_t i = 0; i < n; i++)
            value = value << 8 | (unsigned char) (i ? s[i] : s[i] & 0x7f);
        return value;
    }
    while (n && *s == ' ')
        s++, n--;
    for (; n && *s >= '0' && *s <= '7'; s++, n--)
        value = value * 8 + (unsigned long long) (*s - '0');
    if (n && *s && *s != ' ')
        dp_error ("corrupted filesystem tarfile in package archive: %s", "invalid tar header number field");
    return value;
}

/* What follows a header of SIZE bytes as one string. */
static char *
dk_tar_text (struct dk_tar *t, unsigned long long size)
{
    if (size > 1 << 20)
        dp_error ("corrupted filesystem tarfile in package archive: %s", "too long name");
    size_t whole = (size_t) ((size + 511) & ~511ULL);
    char *text = xmalloc (whole + 1);
    dk_tar_read (t, text, whole);
    text[size] = '\0';
    return text;
}

/* The next member; 0 at the end. The data of the one before was read. */
static int
dk_tar_next (struct dk_tar *t, struct dk_member *m)
{
    char block[512], *name = NULL, *link = NULL, *pax = NULL;

    for (;;) {
        dk_tar_read (t, block, sizeof block);
        unsigned long sum = 0;
        int empty = 1;
        for (int i = 0; i < 512; i++) {
            sum += i >= 148 && i < 156 ? ' ' : (unsigned char) block[i];
            empty &= !block[i];
        }
        if (empty)
            return 0;
        if (sum != dk_number (block + 148, 8))
            dp_error ("corrupted filesystem tarfile in package archive: %s", "invalid tar header checksum");
        unsigned long long size = dk_number (block + 124, 12);
        char type = block[156] ? block[156] : '0';
        if (type == 'L' || type == 'K' || type == 'x') {
            *(type == 'L' ? &name : type == 'K' ? &link : &pax) = dk_tar_text (t, size);
            continue;
        }
        if (type == 'g') {
            dk_tar_text (t, size);
            continue;
        }
        int ustar = !memcmp (block + 257, "ustar", 5);
        const char *before = ustar && !block[262] && block[345] ? dp_text ("%.155s/", block + 345) : "";
        *m = (struct dk_member) { .name = name ? name : dp_text ("%s%.100s", before, block),
            .link = link ? link : dp_text ("%.100s", block + 157), .type = type == '7' ? '0' : type,
            .mode = (unsigned int) dk_number (block + 100, 8) & 07777, .uid = (unsigned int) dk_number (block + 108, 8),
            .gid = (unsigned int) dk_number (block + 116, 8), .size = size, .time = (long long) dk_number (block + 136, 12) };
        if (ustar) {
            char *user = dp_text ("%.32s", block + 265), *group = dp_text ("%.32s", block + 297);
            unsigned int id;
            if (*user && (id = dk_id (user, 0)) != (unsigned int) -1)
                m->uid = id;
            if (*group && (id = dk_id (group, 1)) != (unsigned int) -1)
                m->gid = id;
            m->device = makedev (dk_number (block + 329, 8), dk_number (block + 337, 8));
        }
        while (pax && *pax) {           /* LENGTH KEY=VALUE\n */
            char *end, *key, *value;
            size_t length = strtoul (pax, &end, 10);
            if (!length || length > strlen (pax) || *end != ' ' || !(value = strchr (key = end + 1, '=')))
                break;
            char *next = pax + length;
            next[-1] = '\0';
            *value++ = '\0';
            if (!strcmp (key, "path"))
                m->name = value;
            else if (!strcmp (key, "linkpath"))
                m->link = value;
            else if (!strcmp (key, "size"))
                m->size = strtoull (value, NULL, 10);
            else if (!strcmp (key, "mtime"))
                m->time = strtoll (value, NULL, 10);
            pax = next;
        }
        if (m->type != '0')
            m->size = 0;
        size_t n = strlen (m->name);
        if (n > 1 && m->name[n - 1] == '/' && m->type == '0' && !m->size)
            m->type = '5';              /* as in the first archives */
        t->left = m->size;
        t->fill = (unsigned int) (-m->size & 511);
        return 1;
    }
}

/* ---- one archive ---- */

/* All about the package that is unpacked. */
static struct {
    unsigned long number;
    const char *archive, *old_text;     /* its file; the version that was there */
    struct dp_pkg *p, *new;             /* the entry in the database, and that of the archive */
    int old_state, old_want, old_eflag;
    struct dk_file **files;             /* in the order of the archive */
    size_t nfiles;
    struct dk_conf *confs;              /* of the new package */
    size_t nconfs;
    struct dp_pkg **leaving, **losing;  /* packages to remove, and to configure again */
    struct dp_pkg **because;            /* for each of the latter the one that is removed, or NULL */
    size_t nleaving, nlosing;
    pid_t child;
    int pipe;
} dj;

static const char *
dk_new_name (void)
{
    return dp_name (dj.new);
}

/* Where the file F is until all is done. */
static char *
dk_place_new (struct dk_file *f)
{
    return dk_disk (dk_real (f, dj.p), ".dpkg-new");
}

static void
dk_restore_files (void *arg)
{
    (void) arg;
    for (size_t i = dj.nfiles; i--;) {
        struct dk_file *f = dj.files[i];
        char *at = dk_disk (dk_real (f, dj.p), ""), *tmp = dp_text ("%s.dpkg-tmp", at);
        if (!f->skipped && !f->is_dir)
            dk_wipe (dk_place_new (f));
        if (f->saved && (!f->placed || !dk_wipe (at)) && rename (tmp, at) && errno != ENOENT)
            dp_error ("unable to restore backup version of '%s': %s", at, strerror (errno));
        if (f->placed && !f->saved && dk_unlink (at) && errno != ENOENT && errno != ENOTEMPTY && errno != EEXIST)
            dp_error ("unable to remove newly-installed version of '%s': %s", at, strerror (errno));
        f->saved = f->placed = 0;
        f->archive = 0;
    }
}

/* Keep what is at the place of F until the whole package is there. */
static void
dk_save_old (struct dk_file *f, const char *at, int new_is_dir)
{
    char *tmp = dp_text ("%s.dpkg-tmp", at);
    struct stat st;

    if (dk_wipe (tmp))
        dp_error ("unable to clean up mess surrounding '%s' before installing another version: %s", at, strerror (errno));
    if (lstat (at, &st))
        return;
    if (S_ISLNK (st.st_mode) && !new_is_dir) {
        char to[PATH_MAX];
        ssize_t n = readlink (at, to, sizeof to - 1);
        to[n < 0 ? 0 : n] = '\0';
        if (n < 0 || symlink (to, tmp) || (lchown (tmp, st.st_uid, st.st_gid) && errno != EPERM && errno != EINVAL))
            dp_error ("unable to make backup symlink for '%s': %s", at, strerror (errno));
    } else if (S_ISDIR (st.st_mode) || new_is_dir) {
        if (rename (at, tmp))
            dp_error ("unable to move aside '%s' to install new version: %s", at, strerror (errno));
    } else if (link (at, tmp))
        dp_error ("unable to make backup link of '%s' before installing new version: %s", at, strerror (errno));
    f->saved = 1;
}

static void
dk_put (struct dk_file *f, const char *new, const char *at)
{
    dk_save_old (f, at, 0);
    if (rename (new, at))
        dp_error ("unable to install new version of '%s': %s", at, strerror (errno));
    f->placed = 1;
}

/* The owner, the mode and the time of a file from the archive. */
static void
dk_dress (const struct dk_file *f, const struct dk_member *m, const char *at, int follows)
{
    const struct dk_override *o = f->override;
    struct timespec times[2] = { { .tv_nsec = UTIME_NOW }, { .tv_sec = m->time } };

    /* EINVAL: a number that does not exist in this user namespace */
    if (lchown (at, o ? o->uid : m->uid, o ? o->gid : m->gid)
        && !((errno == EPERM || errno == EINVAL) && dk_forces[FO_NOT_ROOT].on))
        dp_error ("error setting ownership of '%s': %s", at, strerror (errno));
    if (follows && chmod (at, o ? o->mode : m->mode))
        dp_error ("error setting permissions of '%s': %s", at, strerror (errno));
    if (utimensat (AT_FDCWD, at, times, AT_SYMLINK_NOFOLLOW))
        dp_error ("error setting timestamps of '%s': %s", at, strerror (errno));
}

/* Whether the entry P has a field Replaces for the package Q. */
static int
dk_replaces (struct dp_pkg *p, struct dp_pkg *q)
{
    size_t n;
    struct dk_dep *list = dk_deps (p, DF_REPLACES, &n);

    for (size_t i = 0; i < n; i++)
        if (dk_fits (list[i].alts, p, q, 1) >= FIT_NAME)
            return 1;
    return 0;
}

/* Look at who else has the file F, the place of which is REAL. 1 if the other
   one keeps it. */
static int
dk_contest (struct dk_file *f, struct dk_file *real, int is_dir)
{
    struct dk_file *both[] = { f, real == f ? NULL : real };

    for (int k = 0; k < 2 && both[k]; k++)
        for (struct dk_owner *o = both[k]->owners; o; o = o->next) {
            struct dp_pkg *q = o->p;
            size_t n;
            if (q == dj.p || dk_own (q)->leaving || dk_real (both[k], q) != real)
                continue;
            if (q->set == dj.p->set && dp_same (dj.new) && dp_same (q)) {
                f->shared = 1;
                continue;
            }
            struct dk_conf *list = dk_confs (q, &n);
            const struct dk_conf *c = dk_find_conf (list, n, both[k]->path);
            if (c && c->kind == CONF_OBSOLETE)
                continue;
            if (dk_replaces (dj.new, q)) {
                if (!(dk_own (q)->said & 1))
                    printf ("Replacing files in old package %s (%s) ...\n", dp_name (q), dk_version (q));
                dk_own (q)->said |= 1;
                continue;
            }
            if (dk_replaces (q, dj.new)) {
                if (!(dk_own (q)->said & 2))
                    printf ("Replaced by files in installed package %s (%s) ...\n", dp_name (q), dk_version (q));
                dk_own (q)->said |= 2;
                return 1;
            }
            if (is_dir)
                dk_problem (FO_OVERWRITE_DIR, "trying to overwrite directory '%s' in package %s (%s) with nondirectory",
                            both[k]->path, dp_name (q), dk_version (q));
            else
                dk_problem (FO_OVERWRITE, "trying to overwrite '%s', which is also in package %s (%s)", both[k]->path,
                            dp_name (q), dk_version (q));
        }
    const struct dp_diversion *d = f->here;
    if (d && real == f && strcmp (d->pkg, ":") && strcmp (d->pkg, dj.p->set->name))
        dk_problem (FO_DIVERTED, "trying to overwrite '%s', which is the diverted version of '%s'", f->path, d->from);
    return 0;
}

static void
dk_copy_data (struct dk_tar *t, struct dk_file *f, const struct dk_member *m, const char *new)
{
    static char block[1 << 16];
    bos_md5 sum;
    int fd = open (new, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0);

    if (fd < 0)
        dp_error ("unable to create '%s' (while processing '%s'): %s", new, m->name, strerror (errno));
    bos_md5_init (&sum);
    if (m->size)
        posix_fallocate (fd, 0, (off_t) m->size);
    while (t->left) {
        size_t n = t->left < sizeof block ? (size_t) t->left : sizeof block;
        dk_tar_read (t, block, n);
        t->left -= n;
        bos_md5_add (&sum, block, n);
        for (size_t done = 0; done < n;) {
            ssize_t now = write (fd, block + done, n - done);
            if (now < 0 && errno != EINTR)
                dp_error ("cannot copy extracted data for '%s' to '%s': failed to write (%s)", m->name, new,
                          strerror (errno));
            done += now > 0 ? (size_t) now : 0;
        }
    }
    bos_md5_end_text (&sum, f->hash);
    if (close (fd))
        dp_error ("error closing/writing '%s': %s", new, strerror (errno));
}

/* Take one member of the archive. */
static void
dk_take_member (struct dk_tar *t, const struct dk_member *m)
{
    const char *path = dp_path (m->name);
    size_t size = strlen (path);
    struct stat st;
    int is_dir = m->type == '5';

    while (size > 1 && path[size - 1] == '/')
        path = dp_text ("%.*s", (int) --size, path);
    if (!strcmp (path, "/"))
        path = "/.";
    for (const char *s = path; (s = strstr (s, "/..")); s += 3)
        if (!s[3] || s[3] == '/')
            dp_error ("the package archive has the file '%s', which could lead outside of its folder", m->name);
    struct dk_file *f = dk_file (path, 1);
    if (f->archive == dj.number) {
        if (is_dir && f->is_dir)
            return;
        dp_error ("the package archive has the file '%s' twice", m->name);
    }
    *f = (struct dk_file) { .path = f->path, .next = f->next, .owners = f->owners, .away = f->away, .here = f->here,
        .override = f->override, .archive = dj.number, .is_dir = is_dir };
    f->conffile = !is_dir && dk_find_conf (dj.confs, dj.nconfs, path) != NULL;
    dj.files = xrealloc (dj.files, (dj.nfiles + 1) * sizeof *dj.files);
    dj.files[dj.nfiles++] = f;

    struct dk_file *real = dk_real (f, dj.p);
    char *at = dk_disk (real, "");
    int there = !lstat (at, &st), there_dir = there && S_ISDIR (st.st_mode);
    if (!there && errno != ENOENT && errno != ENOTDIR)
        dp_error ("unable to stat '%s' (which was about to be installed): %s", at, strerror (errno));
    if (there && is_dir && S_ISLNK (st.st_mode)) {
        struct stat target;             /* a link to a folder stays */
        there_dir = !stat (at, &target) && S_ISDIR (target.st_mode);
    }
    /* What is there stays, and belongs to more than one package: a folder, also
       if the archive has a link in its place, or a link to the same folder. */
    f->stays = there_dir && (is_dir || m->type == '2');
    if (m->type == '2' && there && S_ISLNK (st.st_mode)) {
        struct stat old, target;
        const char *to = *m->link == '/' ? dp_text ("%s%s", dp_instdir, m->link)
            : dp_text ("%.*s%s", (int) (strrchr (at, '/') + 1 - at), at, m->link);
        f->stays = !stat (at, &old) && S_ISDIR (old.st_mode) && !stat (to, &target) && old.st_dev == target.st_dev
            && old.st_ino == target.st_ino;
    }
    f->left_out = dk_left_out (path, is_dir);
    f->skipped = f->left_out || (!f->stays && !(is_dir && !there) && dk_contest (f, real, there_dir));
    if (f->skipped)
        return;
    dk_touch (path, dj.p);
    if (f->conffile)
        dk_conf_place (dj.p, path);     /* for its warnings */
    if (f->stays)
        return;

    char *new = dk_place_new (f);
    if (dk_wipe (new))
        dp_error ("unable to clean up mess surrounding '%s' before installing another version: %s", m->name,
                  strerror (errno));
    switch (m->type) {
    case '0':
        dk_copy_data (t, f, m, new);
        dk_dress (f, m, new, 1);
        if (f->shared) {
            char now[33];
            if (!dk_md5 (at, now) && strcmp (now, f->hash))
                dk_problem (FO_OVERWRITE, "trying to overwrite shared '%s', which is different from other instances of "
                            "package %s", path, dk_new_name ());
        }
        f->later = 1;
        return;
    case '1': {
        const char *name = dp_path (m->link);
        struct dk_file *to = dk_file (name, 1);
        char *from = to->later || to->conffile ? dk_place_new (to) : dk_disk (dk_real (to, dj.p), "");
        if (link (from, new))
            dp_error ("error creating hard link '%s': %s", m->name, strerror (errno));
        memcpy (f->hash, to->hash, sizeof f->hash);
        f->linked = f->later = 1;
        return;
    }
    case '2':
        if (symlink (m->link, new))
            dp_error ("error creating symbolic link '%s': %s", m->name, strerror (errno));
        dk_dress (f, m, new, 0);
        break;
    case '3': case '4': case '6':
        if (mknod (new, m->type == '6' ? S_IFIFO : m->type == '3' ? S_IFCHR : S_IFBLK, m->device))
            dp_error (m->type == '6' ? "error creating pipe '%s': %s" : "error creating device '%s': %s", m->name,
                      strerror (errno));
        dk_dress (f, m, new, 1);
        break;
    case '5':
        if (there)
            dk_save_old (f, at, 1);
        if (mkdir (at, 0))
            dp_error ("error creating directory '%s': %s", m->name, strerror (errno));
        f->placed = 1;
        dk_dress (f, m, at, 1);
        return;
    default:
        dp_error ("archive contained object '%s' of unknown type 0x%x", m->name, m->type);
    }
    if (f->conffile)
        dp_error ("conffile '%s' is not a plain file", path);
    dk_put (f, new, at);
}

static void
dk_stop_child (void *arg)
{
    (void) arg;
    if (dj.pipe >= 0)
        close (dj.pipe);
    dj.pipe = -1;
    if (dj.child > 0) {
        kill (dj.child, SIGTERM);
        while (waitpid (dj.child, NULL, 0) < 0 && errno == EINTR)
            ;
    }
    dj.child = 0;
}

/* Unpack all files next to their places, and then move them there. */
static void
dk_extract (void)
{
    struct dk_tar t = { .deb = dj.archive };
    struct dk_member m;
    int ends[2];
    char skip[512];

    if (pipe2 (ends, O_CLOEXEC))
        dp_error ("failed to create pipe: %s", strerror (errno));
    pid_t pid = dk_fork ();
    if (!pid) {
        dup2 (ends[1], 1);
        dk_become ("dpkg-deb", (char *[]) { "dpkg-deb", "--fsys-tarfile", "--", (char *) dj.archive, NULL },
                   (char *[]) { NULL });
    }
    close (ends[1]);
    t.fd = dj.pipe = ends[0];
    dj.child = pid;
    dk_on_failure (dk_stop_child, NULL);
    while (dk_tar_next (&t, &m)) {
        dk_take_member (&t, &m);
        for (t.left += t.fill; t.left;) {
            size_t n = t.left < sizeof skip ? (size_t) t.left : sizeof skip;
            dk_tar_read (&t, skip, n);
            t.left -= n;
        }
    }
    while (read (t.fd, skip, sizeof skip) > 0)
        ;
    close (t.fd);
    dj.pipe = -1;
    dj.child = 0;
    char *why = dk_wait (pid, "dpkg-deb --fsys-tarfile");
    if (why)
        dp_error ("%s", why);
    dk_nundos--;
    for (size_t i = 0; i < dj.nfiles; i++) {
        struct dk_file *f = dj.files[i];
        if (!f->later)
            continue;
        char *new = dk_place_new (f);
        if (!dk_forces[FO_UNSAFE_IO].on && !f->linked) {
            int fd = open (new, O_WRONLY | O_CLOEXEC);
            if (fd >= 0 && fsync (fd))
                dp_error ("unable to sync file '%s': %s", new, strerror (errno));
            if (fd >= 0)
                close (fd);
        }
        if (!f->conffile)
            dk_put (f, new, dk_disk (dk_real (f, dj.p), ""));
    }
}

/* ---- what stands in the way of the package ---- */

static const char *
dk_presence (const struct dp_pkg *q)
{
    return q->state == DP_UNPACKED ? "unpacked but not configured" : q->state == DP_HALF_CONFIGURED ? "half configured"
        : q->state == DP_HALF_INSTALLED ? "half installed" : "installed";
}

/* Whether the packages that depend on Q find what they need without it, with
   the new package. With --auto-deconfigure those that do not are put on the
   list of packages to configure again. */
static int
dk_can_leave (struct dp_pkg *q)
{
    static const int fields[] = { DF_DEPENDS, DF_PRE_DEPENDS };
    struct dp_buffer text = { NULL, 0, 0 };
    size_t n, before = dj.nlosing;
    struct dk_dep *provides = dk_deps (q, DF_PROVIDES, &n);

    for (size_t i = 0; i < n; i++) {
        int some = 0;
        for (size_t j = 0; j < dk.nall && !some; j++)
            for (int k = 0; k < 2 && !some; k++) {
                size_t count;
                struct dp_pkg *d = dk.all[j];
                struct dk_dep *list = d != q && d->state >= DP_UNPACKED && d->value[fields[k]]
                    ? dk_deps (d, fields[k], &count) : (count = 0, NULL);
                for (size_t m = 0; m < count; m++)
                    for (size_t a = 0; a < list[m].n; a++)
                        some |= !strcmp (list[m].alts[a].name, provides[i].alts->name);
            }
        if (some)
            dp_notice ("may have trouble removing %s, as it provides %s ...", dp_name (q), provides[i].alts->name);
    }
    for (size_t j = 0; j < dk.nall; j++) {
        struct dp_pkg *d = dk.all[j];
        if (d == q || d == dj.p || d->state < DP_UNPACKED || dk_own (d)->leaving)
            continue;
        for (int k = 0; k < 2; k++) {
            size_t count;
            struct dk_dep *list = d->value[fields[k]] ? dk_deps (d, fields[k], &count) : (count = 0, NULL);
            for (size_t m = 0; m < count; m++) {
                int needs = FIT_NOT, other = 0;
                for (size_t a = 0; a < list[m].n; a++) {
                    int fit = dk_fits (list[m].alts + a, d, q, 0);
                    needs = fit > needs ? fit : needs;
                    other |= dk_fits (list[m].alts + a, d, dj.new, 0) >= FIT_NAME;
                }
                if (needs < FIT_NAME)
                    continue;
                for (size_t a = 0; a < list[m].n && !other; a++)
                    for (size_t i = 0; i < dk.nall && !other; i++)
                        other = dk.all[i] != q && dk.all[i]->state >= DP_UNPACKED && !dk_own (dk.all[i])->leaving
                            && dk_fits (list[m].alts + a, d, dk.all[i], 0) >= FIT_NAME;
                if (other)
                    continue;
                if (dk.deconfigure) {
                    dj.losing = xrealloc (dj.losing, (dj.nlosing + 1) * sizeof *dj.losing);
                    dj.because = xrealloc (dj.because, (dj.nlosing + 1) * sizeof *dj.because);
                    dj.losing[dj.nlosing] = d;
                    dj.because[dj.nlosing++] = q;
                    break;
                }
                dp_adds (&text, dp_text (" %s %s %s\n", dp_name (d), k ? "pre-depends on" : "depends on", list[m].text));
                dp_adds (&text, needs == FIT_PROVIDES
                         ? dp_text ("  %s provides %s but is to be removed.\n", dp_name (q), list[m].alts->name)
                         : dp_text ("  %s is to be removed.\n", dp_name (q)));
            }
        }
    }
    if (!text.text)
        return 1;
    dj.nlosing = before;
    dp_notice ("no, cannot proceed with removal of %s (--auto-deconfigure will help):\n%s", dp_name (q), text.text);
    return 0;
}

/* The new package cannot be together with Q: see if Q may leave. */
static int
dk_leaves (struct dp_pkg *q)
{
    if (!dk_replaces (dj.new, q))
        return 0;
    dp_notice ("considering removing %s in favour of %s ...", dp_name (q), dk_new_name ());
    if (q->state < DP_TRIGGERS_AWAITED)
        dp_notice ("%s is not properly installed; ignoring any dependencies on it", dp_name (q));
    else if (!dk_can_leave (q))
        return 0;
    dp_notice ("yes, will remove %s in favour of %s", dp_name (q), dk_new_name ());
    dj.leaving = xrealloc (dj.leaving, (dj.nleaving + 1) * sizeof *dj.leaving);
    dj.leaving[dj.nleaving++] = q;
    dk_own (q)->leaving = 1;
    return 1;
}

/* OWNER has "Conflicts" or "Breaks" with the text TEXT, which OTHER fits. */
static void
dk_clash (struct dp_pkg *owner, const struct dk_dep *d, struct dp_pkg *other, int fit, int breaks)
{
    struct dp_pkg *q = owner == dj.new ? other : owner;
    const char *through = fit == FIT_PROVIDES ? dp_text ("provides %s and ", d->alts->name) : "";

    if (!breaks && dk_leaves (q))
        return;
    if (breaks && dk.deconfigure) {
        dp_notice ("considering deconfiguration of %s, which would be broken by installation of %s ...", dp_name (q),
                   dk_new_name ());
        if (q->value[DF_ESSENTIAL] && !dk_forces[FO_ESSENTIAL].on)
            dp_notice ("no, %s is essential, will not deconfigure\n it in order to enable %s", dp_name (q), dk_new_name ());
        else {
            dp_notice ("yes, will deconfigure %s (broken by %s)", dp_name (q), dk_new_name ());
            dj.losing = xrealloc (dj.losing, (dj.nlosing + 1) * sizeof *dj.losing);
            dj.because = xrealloc (dj.because, (dj.nlosing + 1) * sizeof *dj.because);
            dj.losing[dj.nlosing] = q;
            dj.because[dj.nlosing++] = NULL;
            return;
        }
    }
    char *how = owner == dj.new ? dp_text ("(version %s) is present and %s", dk_version (other), dk_presence (other))
        : dp_text ("(version %s) is to be installed", dk_version (other));
    if (*through)
        how = dp_text ("%s%s", through, strstr (how, "is "));
    dp_notice ("regarding %s containing %s:\n %s %s %s\n  %s %s.\n", dj.archive, dk_new_name (), dp_name (owner),
               breaks ? "breaks" : "conflicts with", d->text, dp_name (other), how);
    if (dk_forces[breaks ? FO_BREAKS : FO_CONFLICTS].on)
        dp_warning (breaks ? "ignoring breakage, may proceed anyway!" : "ignoring conflict, may proceed anyway!");
    else if (breaks)
        dp_error ("installing %s would break %s, and\n deconfiguration is not permitted (--auto-deconfigure might help)",
                  dk_new_name (), dp_name (q));
    else
        dp_error ("conflicting packages - not installing %s", dk_new_name ());
}

/* Look for conflicts between the new package and those that are there. */
static void
dk_check_conflicts (void)
{
    static const int fields[] = { DF_CONFLICTS, DF_BREAKS };
    size_t n;

    for (int k = 0; k < 2; k++) {
        struct dk_dep *list = dk_deps (dj.new, fields[k], &n);
        for (size_t i = 0; i < n; i++)
            for (size_t j = 0; j < dk.nall; j++) {
                struct dp_pkg *q = dk.all[j];
                if (q == dj.p || q->state < (k ? DP_HALF_CONFIGURED : DP_HALF_INSTALLED) || dk_own (q)->leaving
                    || !strcmp (q->set->name, dj.new->set->name))
                    continue;
                int fit = dk_fits (list[i].alts, dj.new, q, 1);
                if (fit >= FIT_NAME)
                    dk_clash (dj.new, list + i, q, fit, k);
            }
    }
    for (size_t j = 0; j < dk.nall; j++) {
        struct dp_pkg *q = dk.all[j];
        if (q == dj.p || q->state < DP_HALF_INSTALLED || !q->value[DF_CONFLICTS]
            || !strcmp (q->set->name, dj.new->set->name))
            continue;
        struct dk_dep *list = dk_deps (q, DF_CONFLICTS, &n);
        for (size_t i = 0; i < n && !dk_own (q)->leaving; i++) {
            int fit = dk_fits (list[i].alts, q, dj.new, 1);
            if (fit >= FIT_NAME)
                dk_clash (q, list + i, dj.new, fit, 0);
        }
    }
}

/* What keeps Q from being enough for a field Pre-Depends; NULL if it is. */
static char *
dk_short (const struct dk_alt *a, struct dp_pkg *q, int fit)
{
    const char *name = dp_name (q);
    struct dp_version v;
    int hard;

    switch (q->state) {
    case DP_NOT_INSTALLED: return dp_text ("  %s is not installed.\n", name);
    case DP_CONFIG_FILES: return dp_text ("  %s is not installed but configs remain.\n", name);
    case DP_HALF_INSTALLED: return dp_text ("  %s is broken due to failed removal or installation.\n", name);
    case DP_UNPACKED: case DP_HALF_CONFIGURED:
        if (!q->value[DF_CONFIG_VERSION])
            return dp_text ("  %s is unpacked, but has never been configured.\n", name);
        if (fit == FIT_VERSION)
            return dp_text ("  %s is unpacked, but is version %s.\n", name, dk_version (q));
        dp_parse_version (savestring (q->value[DF_CONFIG_VERSION]), &v, &hard);
        if (fit == FIT_NAME && a->op != OP_NONE && !dk_op_holds (&v, a->op, &a->version))
            return dp_text ("  %s latest configured version is %s.\n", name, q->value[DF_CONFIG_VERSION]);
        return NULL;
    default:
        return fit == FIT_VERSION ? dp_text ("  %s is installed, but is version %s.\n", name, dk_version (q)) : NULL;
    }
}

static void
dk_check_before (void)
{
    size_t n;
    struct dk_dep *list = dk_deps (dj.new, DF_PRE_DEPENDS, &n);

    for (size_t i = 0; i < n; i++) {
        struct dp_buffer why = { NULL, 0, 0 };
        int met = 0;
        for (size_t m = 0; m < list[i].n && !met; m++) {
            const struct dk_alt *a = list[i].alts + m;
            int named = 0;
            met = dk_ignored (dj.new, a);
            for (size_t j = 0; j < dk.nall && !met; j++) {
                struct dp_pkg *q = dk.all[j];
                int fit = q == dj.p || dk_own (q)->leaving ? FIT_NOT : dk_fits (a, dj.new, q, 0);
                if (fit == FIT_VERSION && dk_forces[FO_DEPENDS_VERSION].on)
                    fit = FIT_NAME;
                if (fit == FIT_NOT || (q->state == DP_NOT_INSTALLED && !q->value[DF_VERSION]))
                    continue;
                named |= fit != FIT_PROVIDES;
                char *text = dk_short (a, q, fit);
                if (!text)
                    met = 1;
                else
                    dp_adds (&why, text);
            }
            if (!met && !named)
                dp_adds (&why, dp_text ("  %s is not installed.\n", a->name));
        }
        if (met)
            continue;
        dp_notice ("regarding %s containing %s, pre-dependency problem:\n %s pre-depends on %s\n%s", dj.archive,
                   dk_new_name (), dk_new_name (), list[i].text, why.text);
        if (!dk_forces[FO_DEPENDS].on)
            dp_error ("pre-dependency problem - not installing %s", dk_new_name ());
        dp_warning ("ignoring pre-dependency problem!");
    }
}

/* ---- the steps that are taken back if the package cannot be installed ---- */

static const char *
dk_new_version (void)
{
    return dk_version (dj.new);
}

static void
dk_undo_prerm (void *arg)
{
    (void) arg;
    dk_script (dj.p, "postinst", DK_LIST ("abort-upgrade", dk_new_version ()));
    dj.p->eflag = dj.old_eflag;
    dk_state (dj.p, dj.old_state == DP_HALF_CONFIGURED ? DP_HALF_CONFIGURED : dk_ready_state (dj.p));
}

static void
dk_undo_preinst (void *arg)
{
    (void) arg;
    if (dj.old_state <= DP_CONFIG_FILES)
        dk_new_script (dj.p, dj.new, "postrm", dj.old_state == DP_NOT_INSTALLED ? DK_LIST ("abort-install")
                       : DK_LIST ("abort-install", dj.old_text, dk_new_version ()));
    else
        dk_new_script (dj.p, dj.new, "postrm", DK_LIST ("abort-upgrade", dj.old_text, dk_new_version ()));
    dj.p->eflag = dj.old_eflag;
    if (dj.old_state == DP_NOT_INSTALLED) {
        int want = dj.p->want;
        dk_blank (dj.p);
        dj.p->want = want;
        dj.p->value[DF_ARCH] = dj.new->value[DF_ARCH];
        dk_note (dj.p);
    } else
        dk_state (dj.p, dj.old_state > DP_UNPACKED ? DP_UNPACKED : dj.old_state);
}

static void
dk_undo_postrm (void *arg)
{
    (void) arg;
    char *why = dk_run_script (dj.p, dj.p, "old", "preinst", dp_info_path (dk.db, dj.p, "preinst"),
                               DK_LIST ("abort-upgrade", dk_new_version ()));
    if (why)
        dp_error ("%s", why);
}

static void
dk_undo_losing (void *arg)
{
    size_t i = (size_t) ((struct dp_pkg **) arg - dj.losing);
    struct dp_pkg *d = dj.losing[i], *q = dj.because[i];

    dk_script (d, "postinst", q ? DK_LIST ("abort-deconfigure", "in-favour", dj.new->set->name, dk_new_version (),
                                           "removing", q->set->name, dk_version (q))
               : DK_LIST ("abort-deconfigure", "in-favour", dj.new->set->name, dk_new_version ()));
    d->value[DF_CONFIG_VERSION] = NULL;
    dk_state (d, dk_ready_state (d));
}

static void
dk_undo_leaving (void *arg)
{
    struct dp_pkg *q = arg;

    dk_script (q, "postinst", DK_LIST ("abort-remove", "in-favour", dj.new->set->name, dk_new_version ()));
    q->value[DF_CONFIG_VERSION] = NULL;
    dk_state (q, dk_ready_state (q));
}

/* ---- the database after it ---- */

/* The configuration files that the archive names, with the sums known of
   them. */
static void
dk_read_confs (void)
{
    const char *path = dp_text ("%s/conffiles", dk.folder);
    char *text = dp_read_file (path, NULL);
    size_t n;
    const struct dk_conf *old = dk_confs (dj.p, &n);

    if (!text && errno != ENOENT)
        dp_error ("cannot open %s: %s", path, strerror (errno));
    for (char *line; text && (line = strsep (&text, "\n"));) {
        struct dk_conf c = { .kind = CONF_USUAL };
        for (size_t k = strlen (line); k && isspace ((unsigned char) line[k - 1]);)
            line[--k] = '\0';
        if (!*line)
            continue;
        if (*line != '/') {
            char *space = strchr (line, ' ');
            if (!space)
                dp_error ("conffile name '%s' is not an absolute pathname", line);
            *space = '\0';
            if (strcmp (line, "remove-on-upgrade"))
                dp_error ("unknown conffile flag '%s'", line);
            c.kind = CONF_REMOVE;
            line = dp_skip (space + 1);
        }
        c.path = (char *) dp_path (line);
        const struct dk_conf *before = dk_find_conf (old, n, c.path);
        if (!before) {
            /* it may come from a package that this one replaces */
            struct dk_file *f = dk_file (c.path, 0);
            for (struct dk_owner *o = f ? f->owners : NULL; o && !before; o = o->next) {
                size_t count;
                if (o->p == dj.p || !dk_replaces (dj.new, o->p))
                    continue;
                const struct dk_conf *theirs = dk_confs (o->p, &count);
                before = dk_find_conf (theirs, count, c.path);
            }
        }
        c.hash = before ? before->hash : "newconffile";
        dj.confs = xrealloc (dj.confs, (dj.nconfs + 1) * sizeof *dj.confs);
        dj.confs[dj.nconfs++] = c;
    }
}

struct dk_inode { dev_t device; ino_t inode; };

static int
dk_cmp_inodes (const void *a, const void *b)
{
    const struct dk_inode *x = a, *y = b;

    return x->device != y->device ? x->device < y->device ? -1 : 1 : x->inode < y->inode ? -1 : x->inode > y->inode;
}

/* Delete a configuration file that the new version wants gone. */
static void
dk_drop_conf (const struct dk_conf *c)
{
    char *at = dk_conf_place (dj.p, c->path), now[33];

    if (!at || dk_md5 (at, now))
        return;
    if (!strcmp (now, c->hash)) {
        printf ("Removing obsolete conffile %s ...\n", c->path);
        if (unlink (at) && errno != ENOENT)
            dp_warning ("%s: failed to remove '%s': %s", dp_name (dj.p), at, strerror (errno));
        return;
    }
    dp_notice ("Obsolete conffile '%s' has been modified by you.", c->path);
    printf ("Saving as %s.dpkg-old ...\n", c->path);
    if (rename (at, dp_text ("%s.dpkg-old", at)))
        dp_warning ("%s: cannot rename obsolete conffile '%s' to '%s.dpkg-old': %s", dp_name (dj.p), at, at, strerror (errno));
}

/* Delete the files of the version before that are not in this one, and note
   what stays. */
static void
dk_drop_old_files (struct dp_pkg *p, struct dk_conf *old, size_t nold)
{
    struct dk_inode *inodes = NULL;
    char **kept = NULL;
    size_t nkept = 0;

    for (size_t i = p->nfiles; i--;) {
        struct dk_file *f = dk_file (p->files[i], 1);
        struct stat st;
        if (f->archive == dj.number && !f->left_out)
            continue;
        const struct dk_conf *c = dk_find_conf (old, nold, f->path);
        char *at = dk_disk (dk_real (f, p), "");
        int there = !lstat (at, &st), keep = 0;
        if (c && dk_find_conf (dj.confs, dj.nconfs, f->path)) {
            dk_drop_conf (c);           /* "remove-on-upgrade" */
        } else if (c && there) {
            struct dk_conf gone = *c;
            gone.kind = CONF_OBSOLETE;
            dj.confs = xrealloc (dj.confs, (dj.nconfs + 1) * sizeof *dj.confs);
            dj.confs[dj.nconfs++] = gone;
            keep = 1;
        } else if (dk_has_conf (f->path, dj.confs, dj.nconfs))
            keep = 1;
        if (keep) {
            kept = xrealloc (kept, (nkept + 1) * sizeof *kept);
            kept[nkept++] = p->files[i];
            continue;
        }
        dk_drop_owner (f, p);
        if (f->owners || !there || c || !strcmp (f->path, "/."))
            continue;
        if (!S_ISDIR (st.st_mode)) {
            /* another name of a file that was just installed? */
            if (!inodes) {
                inodes = xmalloc ((dj.nfiles + 1) * sizeof *inodes);
                for (size_t k = 0; k < dj.nfiles; k++) {
                    struct stat new;
                    int found = !dj.files[k]->skipped && !lstat (dk_disk (dk_real (dj.files[k], p), ""), &new);
                    inodes[k] = found ? (struct dk_inode) { new.st_dev, new.st_ino } : (struct dk_inode) { 0, 0 };
                }
                qsort (inodes, dj.nfiles, sizeof *inodes, dk_cmp_inodes);
            }
            struct dk_inode mine = { st.st_dev, st.st_ino };
            if (bsearch (&mine, inodes, dj.nfiles, sizeof *inodes, dk_cmp_inodes))
                continue;
        }
        dk_touch (f->path, p);
        if (!dk_unlink (at) || errno == ENOENT)
            continue;
        dp_warning (S_ISDIR (st.st_mode) ? "unable to delete old directory '%s': %s"
                    : "unable to securely remove old file '%s': %s", f->path, strerror (errno));
    }
    /* the list of the new version, and what is left of the old one */
    p->files = xmalloc ((dj.nfiles + nkept + 1) * sizeof *p->files);
    p->nfiles = 0;
    for (size_t i = 0; i < dj.nfiles; i++) {
        p->files[p->nfiles++] = (char *) dj.files[i]->path;
        dk_add_owner (dj.files[i], p);
    }
    while (nkept)
        p->files[p->nfiles++] = kept[--nkept];
}

static void
dk_drop_unless_new (struct dp_pkg *p, const char *path, const char *kind)
{
    if (!strcmp (kind, "triggers"))
        dk_register (p, path, 0);
    if (strcmp (kind, "list") && access (dp_text ("%s/%s", dk.folder, kind), F_OK) && unlink (path) && errno != ENOENT)
        dp_error ("unable to remove obsolete info file '%s': %s", path, strerror (errno));
}

/* Move the control files of the archive to the database. */
static void
dk_keep_info (struct dp_pkg *p)
{
    DIR *d = opendir (dk.folder);

    if (!d)
        dp_error ("cannot open control directory '%s': %s", dk.folder, strerror (errno));
    for (struct dirent *e; (e = readdir (d));) {
        if (strchr (e->d_name, '.') || !strcmp (e->d_name, "control"))
            continue;
        const char *from = dp_text ("%s/%s", dk.folder, e->d_name), *to = dp_info_path (dk.db, p, e->d_name);
        struct stat st;
        if (stat (from, &st) || S_ISDIR (st.st_mode)) {
            dp_warning ("package %s contained a directory '%s' as a control file", dp_name (p), e->d_name);
            continue;
        }
        if (!strcmp (e->d_name, "list")) {
            dp_warning ("package %s contained list as info file", dp_name (p));
            continue;
        }
        if (rename (from, to))
            dp_error ("unable to install new info file '%s' as '%s': %s", from, to, strerror (errno));
    }
    closedir (d);
    const char *sums = dp_info_path (dk.db, p, "md5sums");
    if (access (sums, F_OK)) {
        struct dp_buffer b = { NULL, 0, 0 };
        for (size_t i = 0; i < dj.nfiles; i++)
            if (*dj.files[i]->hash)
                dp_adds (&b, dp_text ("%s  %s\n", dj.files[i]->hash, dj.files[i]->path + 1));
        dk_write_file (sums, b.text ? b.text : "", b.size);
    }
    const char *triggers = dp_info_path (dk.db, p, "triggers");
    if (!access (triggers, F_OK))
        dk_register (p, triggers, 1);
}

/* Take the fields of the archive into the entry of the package. */
static void
dk_take_fields (struct dp_pkg *p)
{
    for (int i = 0; i < DF_KNOWN; i++)
        if (i != DF_STATUS && i != DF_CONFIG_VERSION && i != DF_CONFFILES && i != DF_PENDING && i != DF_AWAITED
            && (dj.new->value[i] || (i != DF_PRIORITY && i != DF_SECTION)))
            p->value[i] = dj.new->value[i];
    p->value[DF_FILENAME] = p->value[DF_SIZE] = p->value[DF_MD5SUM] = p->value[DF_MSDOS] = NULL;
    p->extra = dj.new->extra;
    p->version = dj.new->version;
    p->entry = 1;
    memset (dk_own (p)->parsed, 0, sizeof dk_own (p)->parsed);
}

/* Files of other packages that now belong to this one. A package that has
   none left disappears. */
static void
dk_take_files (struct dp_pkg *p)
{
    struct dp_pkg **changed = NULL;
    size_t n = 0;

    for (size_t i = 0; i < dj.nfiles; i++) {
        struct dk_file *f = dj.files[i];
        if (f->stays || f->skipped)
            continue;
        for (struct dk_owner *o = f->owners, *next; o; o = next) {
            struct dp_pkg *q = o->p;
            next = o->next;
            if (q == p || (q->set == p->set && dp_same (p)) || dk_real (f, q) != dk_real (f, p))
                continue;
            size_t k = 0;
            while (k < n && changed[k] != q)
                k++;
            if (k == n) {
                changed = xrealloc (changed, (n + 1) * sizeof *changed);
                changed[n++] = q;
            }
            dk_drop_owner (f, q);
        }
    }
    for (size_t k = 0; k < n; k++) {
        struct dp_pkg *q = changed[k];
        size_t kept = 0, lonely = 0;
        for (size_t i = 0; i < q->nfiles; i++) {
            struct dk_file *f = dk_file (q->files[i], 1);
            if (!dk_owns (f, q))
                continue;
            q->files[kept++] = q->files[i];
            lonely += f->archive != dj.number;
        }
        q->nfiles = kept;
        dk_save_list (q);
        int gone = !lonely && !dk_own (q)->leaving && !q->value[DF_ESSENTIAL];
        for (size_t j = 0; j < dk.nall && gone; j++) {
            /* it stays if others need it */
            static const int fields[] = { DF_DEPENDS, DF_PRE_DEPENDS };
            struct dp_pkg *d = dk.all[j];
            for (int m = 0; m < 2 && d != q && d->state >= DP_UNPACKED && d->value[fields[m]]; m++) {
                size_t count;
                struct dk_dep *list = dk_deps (d, fields[m], &count);
                for (size_t i = 0; i < count; i++)
                    for (size_t a = 0; a < list[i].n; a++)
                        if (dk_fits (list[i].alts + a, d, q, 0) >= FIT_NAME && dk_fits (list[i].alts + a, d, p, 0) < FIT_NAME)
                            gone = 0;
            }
        }
        if (!gone)
            continue;
        printf ("(Noting disappearance of %s, which has been completely replaced.)\n", dp_name (q));
        dk_log ("disappear %s %s <none>", dk_full (q), dk_version (q));
        dk_status ("processing: disappear: %s", dp_name (q));
        char *why = dk_run_script (q, q, "disappearing", "postrm", dp_info_path (dk.db, q, "postrm"),
                                   DK_LIST ("disappear", p->set->name, dk_version (p)));
        if (why)
            dp_error ("%s", why);
        q->value[DF_CONFFILES] = NULL;
        q->state = DP_CONFIG_FILES;
        dk_release (q);
        dk_forget (q);
        dk_own (q)->job = DK_NO_JOB;
    }
}

/* ---- the whole of it ---- */

/* The package that the archive is a new version of. */
static struct dp_pkg *
dk_target (void)
{
    struct dp_set *set = dp_find_set (dk.db, dj.new->set->name, 1);
    struct dp_pkg *there = NULL, *empty = NULL;
    int instances = 0;

    for (size_t i = 0; i < set->count; i++) {
        struct dp_pkg *q = set->pkgs[i];
        int same_arch = !strcmp (dp_arch (q), dp_arch (dj.new));
        if (q->state != DP_NOT_INSTALLED) {
            instances++;
            if (same_arch || !dp_same (q) || !dp_same (dj.new))
                there = !there || same_arch ? q : there;
        } else if (same_arch || !*dp_arch (q))
            empty = !empty || same_arch ? q : empty;
    }
    if (there && instances > 1 && !dp_same (dj.new))
        dp_error ("%s %s (Multi-Arch: %s) is not co-installable with %s which has multiple installed instances",
                  dk_new_name (), dk_new_version (), dj.new->value[DF_MULTI] ? dj.new->value[DF_MULTI] : "no", set->name);
    return there ? there : empty ? empty : dk_new_package (set->name);
}

/* Whether the package is wanted at all. */
static int
dk_wanted (struct dp_pkg *p)
{
    if (p->want != DP_INSTALL && p->want != DP_HOLD) {
        if (dk.selected_only) {
            printf ("Skipping unselected package %s.\n", dk_new_name ());
            return 0;
        }
        printf ("Selecting previously unselected package %s.\n", dk_new_name ());
        return 1;
    }
    if (p->eflag || p->state < DP_UNPACKED)
        return 1;
    int r = dp_compare (&dj.new->version, &p->version);
    if (!r && dk.skip_same) {
        dp_notice ("package %s (%s) with same version already installed, skipping", dk_new_name (), dk_new_version ());
        return 0;
    }
    if (r >= 0)
        return 1;
    if (dk_forces[FO_DOWNGRADE].on) {
        dp_warning ("downgrading %s (%s) to (%s)", dk_new_name (), dk_version (p), dk_new_version ());
        return 1;
    }
    dp_notice ("will not downgrade %s (%s) to (%s), skipping", dk_new_name (), dk_version (p), dk_new_version ());
    return 0;
}

static void
dk_known_arch (const char *arch)
{
    char *list = dp_read_file (dp_text ("%s/arch", dp_admindir), NULL);

    if (!*arch)
        dk_problem (FO_ARCHITECTURE, "package has no architecture");
    if (!*arch || !dp_foreign (arch))
        return;
    for (char *line; list && (line = strsep (&list, "\n"));)
        if (!strcmp (line, arch))
            return;
    dk_problem (FO_ARCHITECTURE, "package architecture (%s) does not match system (%s)", arch, DP_NATIVE);
}

/* Read the control files of the archive. */
static void
dk_read_archive (void)
{
    if (dk_wipe (dk.folder))
        dp_error ("unable to securely remove '%s': %s", dk.folder, strerror (errno));
    pid_t pid = dk_fork ();
    if (!pid)
        dk_become ("dpkg-deb", (char *[]) { "dpkg-deb", "--control", "--", (char *) dj.archive, (char *) dk.folder, NULL },
                   (char *[]) { NULL });
    char *why = dk_wait (pid, "dpkg-deb --control");
    if (why)
        dp_error ("%s", why);
    dj.new = dp_read_control (dp_text ("%s/control", dk.folder));
    dk_known_arch (dp_arch (dj.new));
}

static void
dk_unpack (void *arg)
{
    static unsigned long number;
    size_t nold;

    memset (&dj, 0, sizeof dj);
    dj.number = ++number;
    dj.archive = arg;
    dj.pipe = -1;
    dk_read_archive ();
    struct dp_pkg *p = dj.p = dk_target ();
    struct dk_own *own = dk_own (p);
    if (dp_action->letter == 'A') {
        struct stat st;
        dj.new->value[DF_SIZE] = !stat (dj.archive, &st) ? dp_text ("%lld", (long long) st.st_size) : NULL;
        if (!*dp_arch (p))
            p->value[DF_ARCH] = dj.new->value[DF_ARCH];
        p->avail = dj.new;
        printf ("Recorded info about %s from %s.\n", dk_new_name (), dj.archive);
        return;
    }
    if (!dk_wanted (p))
        return;
    p->want = DP_INSTALL;
    p->entry = 1;
    if (p->state == DP_NOT_INSTALLED)
        p->value[DF_ARCH] = dj.new->value[DF_ARCH];
    dk_check_before ();
    dk_check_conflicts ();
    dk_load_lists ();
    printf ("Preparing to unpack %s ...\n", dj.archive);
    int there = p->state > DP_CONFIG_FILES;
    const char *name = dj.new->set->name, *version = dk_new_version ();
    if (!there) {
        dk_log ("install %s:%s %s %s", name, dp_arch (dj.new), p->state ? dk_version (p) : "<none>", version);
        dk_status ("processing: install: %s", dk_new_name ());
    } else {
        dk_log ("upgrade %s %s %s", dk_full (p), dk_version (p), version);
        dk_status ("processing: upgrade: %s", dp_name (p));
    }
    if (dk.no_act)
        return;

    dk_read_confs ();
    if (there)
        dk_activate (p, dp_info_path (dk.db, p, "triggers"));
    dk_activate (p, dp_text ("%s/triggers", dk.folder));
    for (size_t i = 0; i < dk.nall; i++)
        dk_own (dk.all[i])->said = 0;
    dj.old_state = p->state;
    dj.old_eflag = p->eflag;
    dj.old_text = p->value[DF_VERSION];

    /* the old version is told, and those that have to make room */
    if (p->state >= DP_HALF_CONFIGURED) {
        if (p->state != DP_HALF_CONFIGURED)
            dk_state (p, DP_HALF_CONFIGURED);
        dk_on_failure (dk_undo_prerm, NULL);
        dk_old_script (p, dj.new, "prerm", DK_LIST ("upgrade", version),
                       DK_LIST ("failed-upgrade", dj.old_text, version));
        dk_state (p, DP_UNPACKED);
    }
    for (size_t i = 0; i < dj.nlosing; i++) {
        struct dp_pkg *d = dj.losing[i], *q = dj.because[i];
        if (d->state <= DP_HALF_CONFIGURED)
            continue;
        if (q)
            printf ("De-configuring %s (%s), to allow removal of %s (%s) ...\n", dp_name (d), dk_version (d), dp_name (q),
                    dk_version (q));
        else
            printf ("De-configuring %s (%s), to allow installation of %s (%s) ...\n", dp_name (d), dk_version (d),
                    dk_new_name (), version);
        dk_state (d, DP_HALF_CONFIGURED);
        dk_on_failure (dk_undo_losing, dj.losing + i);
        dk_script (d, "prerm", q ? DK_LIST ("deconfigure", "in-favour", name, version, "removing", q->set->name, dk_version (q))
                   : DK_LIST ("deconfigure", "in-favour", name, version));
    }
    for (size_t i = 0; i < dj.nleaving; i++) {
        struct dp_pkg *q = dj.leaving[i];
        if (q->state >= DP_HALF_CONFIGURED) {
            if (q->state != DP_HALF_CONFIGURED)
                dk_state (q, DP_HALF_CONFIGURED);
            dk_on_failure (dk_undo_leaving, q);
            dk_script (q, "prerm", DK_LIST ("remove", "in-favour", name, version));
        }
        dk_state (q, DP_HALF_INSTALLED);
    }

    if (p->state == DP_NOT_INSTALLED) {
        p->value[DF_VERSION] = dj.new->value[DF_VERSION];
        p->value[DF_MULTI] = dj.new->value[DF_MULTI];
        p->version = dj.new->version;
    }
    p->eflag = 1;
    dk_state (p, DP_HALF_INSTALLED);
    dk_on_failure (dk_undo_preinst, NULL);
    dk_new_script (p, dj.new, "preinst", dj.old_state == DP_NOT_INSTALLED ? DK_LIST ("install")
                   : DK_LIST (there ? "upgrade" : "install", dj.old_text, version));
    if (there)
        printf ("Unpacking %s (%s) over (%s) ...\n", dk_new_name (), version, dj.old_text);
    else
        printf ("Unpacking %s (%s) ...\n", dk_new_name (), version);
    dk_on_failure (dk_restore_files, NULL);
    dk_extract ();
    if (there) {
        dk_on_failure (dk_undo_postrm, NULL);
        dk_old_script (p, dj.new, "postrm", DK_LIST ("upgrade", version), DK_LIST ("failed-upgrade", dj.old_text, version));
    }

    /* from here on nothing is taken back */
    dk_nundos = 0;
    struct dk_conf *old = dk_confs (p, &nold);
    dp_load_files (dk.db, p);
    char *old_base = savestring (dp_info_path (dk.db, p, "list"));
    dk_info_files (p, dk_drop_unless_new);
    dk_drop_old_files (p, old, nold);
    for (size_t i = 0; i < dj.nfiles; i++)
        if (dj.files[i]->saved)
            dk_wipe (dk_disk (dk_real (dj.files[i], p), ".dpkg-tmp"));
    dk_release (p);
    dk_take_fields (p);
    dk_set_confs (p, dj.confs, dj.nconfs);
    dk_save_list (p);
    if (strcmp (old_base, dp_info_path (dk.db, p, "list")))
        unlink (old_base);              /* it was under another name */
    dk_keep_info (p);
    dk_take_files (p);
    p->eflag = 0;
    own->unpacked = 1;
    own->rounds = 0;
    dk_state (p, DP_UNPACKED);
    for (size_t i = 0; i < dj.nleaving; i++) {
        struct dp_pkg *q = dj.leaving[i];
        printf ("Removing %s (%s), to allow configuration of %s (%s) ...\n", dp_name (q), dk_version (q), dp_name (p),
                dk_version (p));
        dk_own (q)->leaving = 0;
        dk_take_away (q, DK_LIST ("remove"));
    }
    if (dp_action->letter == 'i') {
        dk_enqueue (p, DK_CONFIGURE);
        for (size_t i = 0; i < dj.nlosing; i++)
            if (!dk_job (dj.losing[i]) && dj.losing[i]->state == DP_HALF_CONFIGURED)
                dk_enqueue (dj.losing[i], DK_CONFIGURE);
    }
}

#endif
