/* SPDX-License-Identifier: MIT */
/* The connections the service knows, and the files they are kept in. A file below
   /run stands before one of the same UUID below /etc, and that before one that
   came with the system. A mark, UUID.nmmeta, says that a connection is deleted
   although such a file is still there. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const ns_dirs[] = { "/usr/lib/NetworkManager/system-connections", ND_ETC, ND_RUN };
enum { NS_LIB, NS_ETC, NS_RUN };
#define NS_END ".nmconnection"
#define NS_MARK ".nmmeta"
#define NS_MAX (4u << 20)

struct ns_file { char *path, *under; struct nm_conn *c; char uuid[37]; int dir, owned, made, mark; struct timespec time; };

static char *ns_dup (const char *s) { char *d = s ? strdup (s) : NULL; if (s && !d) abort (); return d; }

static void
ns_file_free (struct ns_file *f)
{
    free (f->path); free (f->under);
    if (f->c) nm_conn_free (f->c);
}

static int
ns_ends (const char *s, const char *end)
{
    size_t n = strlen (s), k = strlen (end);
    return n > k && !strcmp (s + n - k, end);
}

/* Which directory is PATH in? -1: none of ours. */
static int
ns_dir (const char *path)
{
    const char *slash = strrchr (path, '/');
    for (int i = 0; slash && slash[1] && i < 3; i++) if (strlen (ns_dirs[i]) == (size_t) (slash - path) && !strncmp (path, ns_dirs[i], slash - path)) return i;
    return -1;
}

/* A UUID for a file that has none: always the same for the same name. */
static void
ns_uuid (const char *path, char out[37])
{
    uint64_t h[2] = { 0xcbf29ce484222325u, 0x84222325cbf29ce4u };
    unsigned char r[16];
    for (int k = 0; k < 2; k++) for (const char *p = path; *p; p++) h[k] = (h[k] ^ (unsigned char) *p) * 0x100000001b3u + k;
    for (int i = 0; i < 16; i++) r[i] = h[i / 8] >> (i % 8 * 8);
    r[6] = (r[6] & 0x0f) | 0x80;                   /* 8: made in a way of one's own */
    r[8] = (r[8] & 0x3f) | 0x80;
    for (int i = 0, k = 0; i < 16; i++) { if (i == 4 || i == 6 || i == 8 || i == 10) out[k++] = '-'; k += sprintf (out + k, "%02x", r[i]); }
}

/* The value of KEY in the notes at the end of a file. */
static char *
ns_note (const char *text, const char *section, const char *key)
{
    const char *p = strstr (text, section);
    size_t n = strlen (key);
    if (!p || (p != text && p[-1] != '\n')) return NULL;
    while ((p = strchr (p, '\n')) && *++p != '[')
        if (!strncmp (p, key, n) && p[n] == '=') { char *v = strndup (p + n + 1, strcspn (p + n + 1, "\n")); if (!v) abort (); return v; }
    return NULL;
}

static int
ns_yes (const char *text, const char *key)
{
    char *v = ns_note (text, "[.nmmeta]\n", key);
    int yes = v && !strcmp (v, "true");
    free (v);
    return yes;
}

/* Reads a file only its owner may look into. 0, or -1 when there is nothing to use. */
static int
ns_read (const char *path, struct ns_file *f)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY), ok = 0;
    struct stat st;
    const char *name = strrchr (path, '/') + 1;
    char *text = NULL, err[256], id[NAME_MAX + 1], uuid[37], dir[PATH_MAX];
    size_t n = 0;
    ssize_t k;

    memset (f, 0, sizeof *f);
    if (fd < 0) return -1;
    if (fstat (fd, &st) || !S_ISREG (st.st_mode) || st.st_uid != geteuid () || st.st_mode & 077 || st.st_size > NS_MAX || !(text = malloc (st.st_size + 1))) goto done;
    while (n < (size_t) st.st_size && (k = read (fd, text + n, st.st_size - n)) > 0) n += k;
    text[n] = 0;
    f->time = st.st_mtim;
    f->dir = ns_dir (path);
    if (ns_ends (name, NS_MARK)) {
        char *at = ns_note (text, "[nmmeta]\n", "loaded-path");
        f->mark = at && !strcmp (at, "/dev/null");
        free (at);
        ok = f->mark;
        snprintf (f->uuid, sizeof f->uuid, "%.*s", (int) (strlen (name) - sizeof NS_MARK + 1), name);
        goto done;
    }
    snprintf (dir, sizeof dir, "%.*s", (int) (name - 1 - path), path);
    if (strlen (text) != n || !(f->c = nm_file_read (text, n, dir, err, sizeof err))) goto done;
    if (!nm_text (f->c, "connection", "id") || !*nm_text (f->c, "connection", "id")) {
        snprintf (id, sizeof id, "%s", name);
        if (ns_ends (id, NS_END)) id[strlen (id) - sizeof NS_END + 1] = 0;
        nm_put (f->c, "connection", "id", id);
    }
    if (!nm_text (f->c, "connection", "uuid")) { ns_uuid (path, uuid); nm_put (f->c, "connection", "uuid", uuid); }
    if (nm_conn_check (f->c, err, sizeof err)) goto done;
    snprintf (f->uuid, sizeof f->uuid, "%s", nm_text (f->c, "connection", "uuid"));
    if (f->dir == NS_RUN) {
        f->under = ns_note (text, "[.nmmeta]\n", "shadowed-storage");
        if (f->under && (ns_dir (f->under) < 0 || ns_dir (f->under) == NS_RUN)) { free (f->under); f->under = NULL; }
        f->owned = f->under && ns_yes (text, "shadowed-owned");
        f->made = ns_yes (text, "nm-generated");
    }
    ok = 1;
done:
    if (text) explicit_bzero (text, n);
    free (text);
    close (fd);
    if (!ok) { ns_file_free (f); memset (f, 0, sizeof *f); return -1; }
    f->path = ns_dup (path);
    return 0;
}

static int
ns_by_name (const void *a, const void *b) { return strcmp (*(char *const *) a, *(char *const *) b); }

/* All files that count. */
static struct ns_file *
ns_all (size_t *count)
{
    struct ns_file *all = NULL;
    *count = 0;
    for (int i = 0; i < 3; i++) {
        DIR *d = opendir (ns_dirs[i]);
        struct dirent *e;
        char **name = NULL;
        size_t n = 0;
        if (!d) continue;
        while ((e = readdir (d))) {
            static const char *const no[] = { "~", ".rpmnew", ".rpmsave", ".rpmorig", ".dpkg-old", ".dpkg-new", ".dpkg-dist", ".ucf-dist", ".ucf-old", ".ucf-new" };
            int skip = *e->d_name == '.';
            for (size_t k = 0; k < sizeof no / sizeof *no; k++) skip |= ns_ends (e->d_name, no[k]);
            if (skip) continue;
            if (!(name = realloc (name, (n + 1) * sizeof *name))) abort ();
            name[n++] = ns_dup (e->d_name);
        }
        closedir (d);
        if (n) qsort (name, n, sizeof *name, ns_by_name);
        for (size_t k = 0; k < n; k++) {
            char path[PATH_MAX], to[16];
            struct ns_file f = { 0 };
            ssize_t got;
            int ok;
            snprintf (path, sizeof path, "%s/%s", ns_dirs[i], name[k]);
            if (ns_ends (name[k], NS_MARK) && (got = readlink (path, to, sizeof to)) >= 0) {
                if ((ok = got == 9 && !memcmp (to, "/dev/null", 9))) {
                    f.mark = 1; f.dir = i; f.path = ns_dup (path);
                    snprintf (f.uuid, sizeof f.uuid, "%.*s", (int) (strlen (name[k]) - sizeof NS_MARK + 1), name[k]);
                }
            } else ok = !ns_read (path, &f);
            free (name[k]);
            if (!ok) continue;
            if (!(all = realloc (all, (*count + 1) * sizeof *all))) abort ();
            all[(*count)++] = f;
        }
        free (name);
    }
    return all;
}

static void
ns_free (struct ns_file *all, size_t n)
{
    for (size_t i = 0; i < n; i++) ns_file_free (&all[i]);
    free (all);
}

/* Does A stand before B? They have the same UUID. */
static int
ns_before (const struct ns_file *a, const struct ns_file *b)
{
    if (a->dir != b->dir) return a->dir > b->dir;
    if (a->mark != b->mark) return a->mark;
    if (a->time.tv_sec != b->time.tv_sec) return a->time.tv_sec > b->time.tv_sec;
    if (a->time.tv_nsec != b->time.tv_nsec) return a->time.tv_nsec > b->time.tv_nsec;
    return strcmp (a->path, b->path) > 0;
}

/* --- writing ------------------------------------------------------------ */

static int
ns_put (const char *path, const char *text, size_t n)
{
    char tmp[PATH_MAX];
    int fd, ok, was;
    size_t done = 0;
    ssize_t k;
    snprintf (tmp, sizeof tmp, "%.*s/.new-XXXXXX", (int) (strrchr (path, '/') - path), path);
    if ((fd = mkostemp (tmp, O_CLOEXEC)) < 0) return -1;
    ok = !fchmod (fd, 0600);
    while (ok && done < n) if ((k = write (fd, text + done, n - done)) > 0) done += k; else if (errno != EINTR) ok = 0;
    if (ok && fsync (fd)) ok = 0;
    was = errno;
    if (close (fd) && ok) { ok = 0; was = errno; }
    if (ok && rename (tmp, path)) { ok = 0; was = errno; }
    if (!ok) { unlink (tmp); errno = was; return -1; }
    return 0;
}

/* Secrets that a user keeps, or that are asked for each time, are not for us to keep. */
static void
ns_forget (struct nd_conn *whose, int all)
{
    struct nm_conn *c = whose->c;
    if (all && whose->held) { nm_conn_free (whose->held); whose->held = NULL; }
    for (size_t i = 0; i < c->n; i++) {
        struct nm_setting *s = &c->setting[i];
        for (size_t k = s->n; k-- > 0; ) {
            const struct nm_prop *p = s->value[k].prop;
            char flags[96];
            const char *f;
            int vpn = !strcmp (s->section->name, "vpn") && !strcmp (p->name, "secrets");
            if (vpn && !all) {
                for (size_t x = s->value[k].n; x-- > 0; ) {
                    struct nm_value *data = nm_value_get (c, "vpn", "data");
                    snprintf (flags, sizeof flags, "%.80s-flags", s->value[k].key[x]);
                    for (size_t y = 0; data && y < data->n; y++) if (!strcmp (data->key[y], flags) && strcmp (data->item[y], "0")) { nm_value_drop (&s->value[k], x); break; }
                }
                continue;
            }
            if (!(p->flags & NM_SECRET) && !vpn) continue;
            snprintf (flags, sizeof flags, "%.80s-flags", !strncmp (p->name, "wep-key", 7) && strlen (p->name) == 8 ? "wep-key" : p->name);
            f = all ? "1" : nm_text (c, s->section->name, flags);
            if (!f || !strcmp (f, "0")) continue;
            if (!all && !vpn && s->value[k].n) {
                struct nm_setting *to;
                if (!whose->held) whose->held = nm_conn_new ();
                if (!(to = nm_setting_get (whose->held, s->section->name))) to = nm_setting_add (whose->held, s->section);
                nm_value_set (to, p, s->value[k].item[0]);
            }
            nm_value_clear (s, p);
        }
    }
    for (size_t i = 0; i < c->npeers; i++)
        if (c->peer[i].psk && (all || (c->peer[i].psk_flags && nm_word_in ("1,2,3", c->peer[i].psk_flags)))) { free (c->peer[i].psk); c->peer[i].psk = NULL; }
}

static int
ns_write (const struct nd_conn *c, const char *path)
{
    size_t n;
    char *text = nm_file_write (c->c, &n);
    struct nm_buf b = { 0 };
    int bad;
    nm_buf_add (&b, text, n);
    if (c->flags & ND_MADE || (c->under && ns_dir (path) == NS_RUN)) nm_buf_puts (&b, "\n[.nmmeta]\n");
    if (c->flags & ND_MADE) nm_buf_puts (&b, c->flags & ND_OTHERS ? "nm-generated=true\nvolatile=true\nexternal=true\n" : "nm-generated=true\n");
    if (c->under && ns_dir (path) == NS_RUN) nm_buf_printf (&b, "shadowed-storage=%s\n%s", c->under, c->owned ? "shadowed-owned=true\n" : "");
    bad = ns_put (path, b.s, b.n);
    explicit_bzero (text, n); explicit_bzero (b.s, b.n);
    free (text); free (b.s);
    return bad;
}

/* A name for the file of C in the directory DIR that no other one has. */
static char *
ns_name (const struct nd *d, const struct nd_conn *c, int dir)
{
    const char *id = nm_text (c->c, "connection", "id"), *uuid = nm_text (c->c, "connection", "uuid");
    char base[NAME_MAX + 1], path[PATH_MAX];
    size_t n;
    struct stat st;

    snprintf (base, sizeof base, "%.200s", id);
    for (n = strlen (base); n && (base[n - 1] & 0xc0) == 0x80 && strlen (id) > 200; ) base[--n] = 0;        /* no half letter */
    if (strlen (id) > 200 && n && base[n - 1] & 0x80) base[--n] = 0;
    for (char *p = base; *p; p++) if (*p == '/') *p = '_';
    if (*base == '.') *base = '_';
    if (n && base[n - 1] == '~') base[n - 1] = '_';
    for (int turn = 0; turn < 100; turn++) {
        int taken;
        if (!turn) snprintf (path, sizeof path, "%s/%s" NS_END, ns_dirs[dir], base);
        else if (turn == 1) snprintf (path, sizeof path, "%s/%s-%s" NS_END, ns_dirs[dir], base, uuid);
        else snprintf (path, sizeof path, "%s/%s-%s-%d" NS_END, ns_dirs[dir], base, uuid, turn);
        taken = !lstat (path, &st);
        for (size_t i = 0; i < d->conns; i++) taken |= d->conn[i] != c && d->conn[i]->under && !strcmp (d->conn[i]->under, path);
        if (!taken) return ns_dup (path);
    }
    return NULL;
}

static void
ns_mark_path (char path[PATH_MAX], int dir, const char *uuid) { snprintf (path, PATH_MAX, "%s/%s" NS_MARK, ns_dirs[dir], uuid); }

static void
ns_unmark (const char *uuid)
{
    char path[PATH_MAX];
    for (int i = NS_ETC; i <= NS_RUN; i++) { ns_mark_path (path, i, uuid); unlink (path); }
}

static void
ns_show (struct nd_conn *c)
{
    if (!c->obj) return;                           /* nobody knows it yet */
    no_text (c->obj, "Filename", c->file ? c->file : "");
    no_number (c->obj, "Unsaved", c->flags & ND_UNSAVED);
    no_number (c->obj, "Flags", c->flags);
    no_number (c->obj, "VersionId", c->version);
}

/* Writes C where HOW says. -1 and errno: nothing has changed. */
int
ns_store (struct nd *d, struct nd_conn *c, int how)
{
    int dir = c->file ? ns_dir (c->file) : -1, made = c->flags & ND_MADE, owned = c->owned;
    unsigned flags = c->flags;
    char *old = c->file, *under = c->under, *to = NULL, *gone = NULL;

    ns_forget (c, 0);
    if (how == NS_KEEP) how = flags & ND_UNSAVED && !made ? NS_MEMORY : NS_DISK;
    for (int i = NS_ETC; i <= NS_RUN; i++) { char up[PATH_MAX]; snprintf (up, sizeof up, "%.*s", (int) (strrchr (ns_dirs[i], '/') - ns_dirs[i]), ns_dirs[i]); mkdir (up, 0755); mkdir (ns_dirs[i], i == NS_ETC ? 0700 : 0755); }
    if (how == NS_DISK) {
        if (under && ns_dir (under) == NS_ETC) to = ns_dup (under);
        else if (dir == NS_ETC) to = ns_dup (old);
        else to = ns_name (d, c, NS_ETC);
        if (dir == NS_RUN) gone = old;
        c->under = NULL; c->owned = 0; c->flags = 0;
    } else {
        if (dir == NS_RUN) {
            to = ns_dup (old);
            if (how == NS_ONLY && under && ns_dir (under) == NS_ETC) { gone = under; c->under = NULL; c->owned = 0; }
            else if (how == NS_DETACHED) c->owned = 0;
        } else {
            to = ns_name (d, c, NS_RUN);
            if (how == NS_ONLY && dir == NS_ETC) gone = old;
            else if (dir >= 0) { c->under = old; c->owned = how == NS_MEMORY && dir == NS_ETC; }
        }
        c->flags = ND_UNSAVED;
    }
    if (!to || ns_write (c, to)) {
        int was = errno;
        free (to);
        c->under = under; c->owned = owned; c->flags = flags;
        errno = was;
        return -1;
    }
    if (gone) unlink (gone);
    ns_unmark (nm_text (c->c, "connection", "uuid"));
    c->file = to;
    if (under && under != c->under) free (under);
    if (old && old != c->under) free (old);
    c->version++;
    ns_show (c);
    return 0;
}

static struct nd_conn *
ns_known (struct nd *d, const char *uuid)
{
    for (size_t i = 0; i < d->conns; i++) if (!strcmp (nm_text (d->conn[i]->c, "connection", "uuid"), uuid)) return d->conn[i];
    return NULL;
}
struct nd_conn *nd_conn_find (struct nd *d, const char *uuid) { return ns_known (d, uuid); }

/* Makes WHAT known, once its file is there. */
static struct nd_conn *
ns_tell (struct nd *d, struct nd_conn *c)
{
    char path[128];
    if (!(d->conn = realloc (d->conn, (d->conns + 1) * sizeof *d->conn))) abort ();
    snprintf (path, sizeof path, ND_PATH "/Settings/%d", ++d->next_conn);
    c->obj = no_add (&d->tree, path, ".Settings.Connection", c);
    d->conn[d->conns++] = c;
    if (d->tree.conns) {
        struct nb_msg *m;
        c->version = 1;
        ns_show (c);
        no_flush (&d->tree);
        c->version = 2;
        ns_show (c);
        no_flush (&d->tree);
        m = no_signal (d->settings, ND_NAME ".Settings", "NewConnection", "o");
        nb_text (&m->body, c->obj->path);
        no_send_all (&d->tree, m);
    }
    c->version = 2;
    ns_show (c);
    nd_whole (d);
    return c;
}

/* A new connection, kept where HOW says. NULL and errno; WHAT is then still the caller's. */
struct nd_conn *
nd_conn_new (struct nd *d, struct nm_conn *what, int how, unsigned flags)
{
    struct nd_conn *c = calloc (1, sizeof *c);
    if (!c) abort ();
    c->c = what;
    if (flags & ND_MADE) {
        char path[PATH_MAX];
        mkdir ("/run/NetworkManager", 0755); mkdir (ND_RUN, 0755);
        c->flags = flags;
        snprintf (path, sizeof path, ND_RUN "/%s" NS_END, nm_text (what, "connection", "id"));      /* the name of a link has no slash */
        c->file = ns_dup (path);
        ns_write (c, path);
    } else if (ns_store (d, c, how)) { free (c); return NULL; }
    return ns_tell (d, c);
}

static void
ns_signal (struct nd *d, struct nd_conn *c, const char *name)
{
    if (!d->tree.conns) return;
    no_flush (&d->tree);
    no_send_all (&d->tree, no_signal (c->obj, ND_NAME ".Settings.Connection", name, ""));
}

/* C has changed: says so, and gives its new name to what shows it. */
void
nd_conn_changed (struct nd *d, struct nd_conn *c)
{
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->conn == c && d->dev[i]->active) no_text (d->dev[i]->active, "Id", nm_text (c->c, "connection", "id"));
    for (size_t i = 0; i < d->devs; i++) {                 /* a planned device looks at its connections again */
        const char *name = nm_text (c->c, "connection", "interface-name");
        if (d->dev[i]->index < 0 && name && !strcmp (name, d->dev[i]->plan)) d->dev[i]->was = 1;
    }
    ns_signal (d, c, "Updated");
}

/* Forgets C; its files stay as they are. */
static void
ns_drop (struct nd *d, struct nd_conn *c)
{
    size_t i = 0;
    if (c->held) { nm_conn_free (c->held); c->held = NULL; }
    for (size_t k = 0; k < d->devs; k++) if (d->dev[k]->conn == c && d->dev[k]->ours) { d->dev[k]->conn = NULL; nd_release (d, d->dev[k], 30, 38, ND_ORDERLY); }
    while (d->conn[i] != c) i++;
    memmove (d->conn + i, d->conn + i + 1, (--d->conns - i) * sizeof *d->conn);
    nd_whole (d);
    if (d->tree.conns) {
        struct nb_msg *m;
        ns_signal (d, c, "Removed");
        m = no_signal (d->settings, ND_NAME ".Settings", "ConnectionRemoved", "o");
        nb_text (&m->body, c->obj->path);
        no_send_all (&d->tree, m);
        no_flush (&d->tree);
    }
    no_remove (&d->tree, c->obj);
    nm_conn_free (c->c);
    free (c->file); free (c->under); free (c->met); free (c);
}

/* Deletes C with its files. Where one of its UUID remains, a mark is left. */
int
nd_conn_delete (struct nd *d, struct nd_conn *c)
{
    char uuid[37], path[PATH_MAX], text[PATH_MAX + 128];
    char *under = ns_dup (c->under);
    int owned = c->owned, left = 0, bad = 0;
    struct ns_file *all;
    size_t n;

    snprintf (uuid, sizeof uuid, "%s", nm_text (c->c, "connection", "uuid"));
    if (c->file && ns_dir (c->file) != NS_LIB && unlink (c->file) && errno != ENOENT) { free (under); return -1; }
    if (under && owned && unlink (under) && errno != ENOENT) bad = -1;
    if (!(c->flags & ND_MADE)) {
        all = ns_all (&n);
        for (size_t i = 0; i < n; i++) left |= !all[i].mark && !strcmp (all[i].uuid, uuid);
        ns_free (all, n);
    }
    if (left && under && !owned) {
        ns_mark_path (path, NS_RUN, uuid);
        snprintf (text, sizeof text, "[nmmeta]\nuuid=%s\nloaded-path=/dev/null\nshadowed-storage=%s\n", uuid, under);
        bad |= ns_put (path, text, strlen (text));
    } else if (left) {
        ns_mark_path (path, NS_ETC, uuid);
        unlink (path);
        bad |= symlink ("/dev/null", path);
    }
    free (under);
    { int stamp = c->stamp != 0; ns_drop (d, c); if (stamp) nd_stamps (d, 1); }
    return bad;
}

/* --- reading ------------------------------------------------------------ */

/* What F says is so from now on. It becomes the owner of what F holds. */
static void
ns_take (struct nd *d, struct ns_file *f)
{
    struct nd_conn *c = ns_known (d, f->uuid);
    if (!c) {
        if (!(c = calloc (1, sizeof *c))) abort ();
        c->c = f->c; c->file = f->path; c->under = f->under; c->owned = f->owned;
        c->flags = f->dir == NS_RUN ? ND_UNSAVED : 0;
        f->c = NULL; f->path = f->under = NULL;
        ns_tell (d, c);
        return;
    }
    {
        nm_conn_free (c->c); free (c->file); free (c->under); free (c->met);
        c->c = f->c; c->file = f->path; c->under = f->under; c->owned = f->owned;
        c->flags = f->dir == NS_RUN ? ND_UNSAVED : 0;
        f->c = NULL; f->path = f->under = NULL;
        c->version++;
        ns_show (c);
        nd_conn_changed (d, c);
    }
}

void
nd_conn_load (struct nd *d, int first)
{
    size_t n;
    struct ns_file *all = ns_all (&n);

    for (size_t i = 0; i < d->conns; i++) d->conn[i]->seen = 0;
    for (size_t i = 0; i < n; i++) if (all[i].made) {
        /* one of ours, or left by the service that ended: its device may still be as this says */
        int alone = 1;
        for (size_t k = 0; k < n; k++) alone &= k == i || strcmp (all[k].uuid, all[i].uuid);
        if (first && (!alone || strcmp (nm_text (all[i].c, "connection", "id"), nm_text (all[i].c, "connection", "interface-name") ? nm_text (all[i].c, "connection", "interface-name") : ""))) unlink (all[i].path);
        else if (first) { nd_conn_new (d, all[i].c, NS_MEMORY, ND_UNSAVED | ND_MADE | ND_GOES | ND_OTHERS)->seen = 1; all[i].c = NULL; }
        *all[i].uuid = 0;
    }
    for (size_t i = 0; i < n; i++) {
        int best = *all[i].uuid && !all[i].mark;
        for (size_t k = 0; best && k < n; k++) {
            if (k == i || strcmp (all[k].uuid, all[i].uuid)) continue;
            if (ns_before (&all[k], &all[i])) best = 0;
            else if (!all[k].mark && all[i].dir == NS_RUN && !all[i].under && all[k].dir != NS_RUN) all[i].under = ns_dup (all[k].path);
        }
        if (!best) continue;
        ns_take (d, &all[i]);
        ns_known (d, all[i].uuid)->seen = 1;
    }
    for (size_t i = d->conns; i-- > 0; ) {
        struct nd_conn *c = d->conn[i];
        if (c->seen) continue;
        if (c->flags & ND_MADE) { c->version++; ns_show (c); nd_conn_changed (d, c); }
        else ns_drop (d, c);
    }
    ns_free (all, n);
}

/* Looks at one file again. 0: what it says is so now, also when it is gone. */
int
nd_conn_load_file (struct nd *d, const char *path)
{
    struct ns_file f;
    struct nd_conn *old = NULL;
    struct stat st;
    int dir = *path == '/' ? ns_dir (path) : -1;

    if (dir < 0) return -1;
    for (size_t i = 0; i < d->conns; i++) if (d->conn[i]->file && !strcmp (d->conn[i]->file, path)) old = d->conn[i];
    if (lstat (path, &st) && errno == ENOENT) { if (old && !(old->flags & ND_MADE)) ns_drop (d, old); return 0; }
    if (ns_read (path, &f)) return -1;
    if (f.mark || f.made) { ns_file_free (&f); return -1; }
    if (old && strcmp (nm_text (old->c, "connection", "uuid"), f.uuid)) ns_drop (d, old);
    old = ns_known (d, f.uuid);
    if (!old || !old->file || ns_dir (old->file) <= dir) ns_take (d, &f);
    ns_file_free (&f);
    return 0;
}

/* Takes the secrets of OLD into C, which was sent without any. */
void
nd_conn_secrets (struct nm_conn *c, const struct nm_conn *old)
{
    if (ns_secret (c, NULL)) return;
    for (size_t i = 0; i < old->n; i++) {
        struct nm_setting *s = &old->setting[i], *to = nm_setting_get (c, s->section->name);
        for (size_t k = 0; to && k < s->n; k++) {
            struct nm_value *v;
            if (!(s->value[k].prop->flags & NM_SECRET) && !(!strcmp (s->section->name, "vpn") && !strcmp (s->value[k].prop->name, "secrets"))) continue;
            nm_value_clear (to, s->value[k].prop);
            v = nm_value_make (to, s->value[k].prop);
            for (size_t x = 0; x < s->value[k].n; x++) nm_value_push (v, s->value[k].item[x], s->value[k].key ? s->value[k].key[x] : NULL);
        }
    }
    for (size_t i = 0; i < c->npeers; i++) for (size_t k = 0; k < old->npeers; k++)
        if (!strcmp (c->peer[i].key, old->peer[k].key) && old->peer[k].psk && !c->peer[i].psk) c->peer[i].psk = ns_dup (old->peer[k].psk);
}

/* Has C a secret, or has its setting SETTING one? */
int
ns_secret (const struct nm_conn *c, const char *setting)
{
    for (size_t i = 0; i < c->n; i++) {
        const struct nm_setting *s = &c->setting[i];
        if (setting && strcmp (s->section->name, setting)) continue;
        for (size_t k = 0; k < s->n; k++)
            if (s->value[k].n && (s->value[k].prop->flags & NM_SECRET || (!strcmp (s->section->name, "vpn") && !strcmp (s->value[k].prop->name, "secrets")))) return 1;
        if (!strcmp (s->section->name, "wireguard")) for (size_t k = 0; k < c->npeers; k++) if (c->peer[k].psk) return 1;
    }
    return 0;
}

int
nd_conn_forget (struct nd *d, struct nd_conn *c)
{
    ns_forget (c, 1);
    return ns_store (d, c, NS_KEEP);
}

void
nd_conn_free_all (struct nd *d)
{
    while (d->conns) {
        struct nd_conn *c = d->conn[d->conns - 1];
        if (c->flags & ND_MADE && c->file && !d->leaving) unlink (c->file);
        ns_drop (d, c);
    }
    free (d->conn);
    d->conn = NULL;
}
