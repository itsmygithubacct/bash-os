/* SPDX-License-Identifier: MIT */
/* rsync: the receiver. It takes what the sender sends for each file, puts it
   together with what is here already, and moves the result into place. */
#ifndef BASHOS_RSYNC_RECEIVE_H
#define BASHOS_RSYNC_RECEIVE_H

#include "rsync/rsync-disk.h"

/* A file under way: what to do with it if this ends early. */
static struct { char *tmp; const char *dest; const rs_file *f; int fd; int got; } rs_now = { .fd = -1 };

static char *
rs_partial_name (const char *name)
{
    const char *slash = strrchr (name, '/');
    if (*o.partial_dir == '/' || !slash)
        return rs_fmt ("%s/%s", o.partial_dir, slash ? slash + 1 : name);
    return rs_fmt ("%.*s/%s/%s", (int) (slash - name), name, o.partial_dir, slash + 1);
}

/* Make or remove the folder of a partial file. */
static int
rs_partial_way (const char *partial, int make)
{
    char *dir = rs_dup (partial);
    struct stat st;
    int ok = 1;
    *strrchr (dir, '/') = 0;
    if (!*dir)
        ;
    else if (!make) {
        if (*o.partial_dir != '/')
            rmdir (dir);
    } else if (lstat (dir, &st) == 0 ? !S_ISDIR (st.st_mode) : 1) {
        if (errno != ENOENT)
            unlink (dir);
        ok = mkdir (dir, 0700) == 0 || errno == EEXIST;
    }
    free (dir);
    return ok;
}

/* Keep what has come of a file that did not come whole. */
static void
rs_keep_partial (void)
{
    if (!rs_now.tmp)
        return;
    if (rs_now.fd >= 0) {
        close (rs_now.fd);
        rs_now.fd = -1;
    }
    if (o.partial && !o.inplace && rs_now.got) {
        char *to = o.partial_dir ? rs_partial_name (rs_now.dest) : rs_dup (rs_now.dest);
        if (!o.partial_dir || rs_partial_way (to, 1)) {
            /* the time of now, so that it is not taken for the file */
            chmod (rs_now.tmp, rs_now.f->mode & 07777 & ~(mode_t) (S_ISUID | S_ISGID));
            if (rename (rs_now.tmp, to) == 0) {
                free (to);
                rs_now.tmp = NULL;
                return;
            }
        }
        free (to);
    }
    unlink (rs_now.tmp);
    rs_now.tmp = NULL;
}

/* A new file beside NAME, or in the folder of -T. */
static int
rs_temp_file (const char *name, char **path)
{
    const char *slash = strrchr (name, '/'), *base = slash ? slash + 1 : name;
    int n = (int) strlen (base), most = NAME_MAX - 9;
    if (*base == '.') {
        base++;
        n--;
    }
    if (n > most) {
        n = most;
        while (n > 1 && ((unsigned char) base[n] & 0xc0) == 0x80)
            n--;
    }
    if (o.temp_dir)
        *path = rs_fmt ("%s/.%.*s.XXXXXX", o.temp_dir, n, base);
    else
        *path = rs_fmt ("%.*s.%.*s.XXXXXX", slash ? (int) (slash + 1 - name) : 0, name, n, base);
    int fd = mkostemp (*path, O_CLOEXEC);
    if (fd < 0)
        rs_fail (M_ERROR_XFER, "mkstemp", *path);
    return fd;
}

/* ----- writing ----- */

typedef struct {
    int fd;
    const char *path;
    int64_t at;                         /* all before this is in the file or in BUF */
    unsigned char *buf;
    size_t n;
    int hole;                           /* the file ends before AT */
} rs_out;

#define RS_WRITE_MAX (256 * 1024)

static void
rs_out_put (rs_out *w, const unsigned char *p, size_t n, int64_t at)
{
    while (n) {
        size_t k = n;
        if (o.sparse) {
            /* leave out blocks of zeros */
            size_t z = 0;
            while (z < n && !p[z])
                z++;
            if (z >= 1024 || z == n) {
                w->hole = 1;
                if (o.inplace && fallocate (w->fd, 3, at, (off_t) z) < 0) {
                    /* the old data is there, and has to become zeros */
                    static const unsigned char zero[4096];
                    size_t done = 0;
                    while (done < z) {
                        ssize_t r = pwrite (w->fd, zero, z - done < sizeof zero ? z - done : sizeof zero, at + (off_t) done);
                        if (r <= 0)
                            break;
                        done += (size_t) r;
                    }
                }
                p += z;
                n -= z;
                at += (int64_t) z;
                continue;
            }
            for (k = z; k < n; ) {
                size_t e = k;
                while (e < n && !p[e])
                    e++;
                if (e - k >= 1024)
                    break;
                k = e < n ? e + 1 : e;
            }
        }
        ssize_t r = pwrite (w->fd, p, k, at);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            int e = r ? errno : ENOSPC;
            char *full = rs_full (w->path);
            rs_msg (M_ERROR_XFER, "rsync: [%s] write failed on \"%s\": %s (%d)\n", rs_whoami (), full, strerror (e), e);
            rs_exit (RX_FILEIO, "receiver.c(380)");
        }
        w->hole = 0;
        p += r;
        n -= (size_t) r;
        at += r;
    }
}

static void
rs_out_flush (rs_out *w)
{
    if (w->n)
        rs_out_put (w, w->buf, w->n, w->at - (int64_t) w->n);
    w->n = 0;
}

static void
rs_out_add (rs_out *w, const unsigned char *p, size_t n)
{
    if (w->fd < 0) {
        w->at += (int64_t) n;
        return;
    }
    if (!w->buf)
        w->buf = rs_need (malloc (RS_WRITE_MAX));
    if (n >= RS_WRITE_MAX) {
        rs_out_flush (w);
        rs_out_put (w, p, n, w->at);
        w->at += (int64_t) n;
        return;
    }
    if (w->n + n > RS_WRITE_MAX)
        rs_out_flush (w);
    memcpy (w->buf + w->n, p, n);
    w->n += n;
    w->at += (int64_t) n;
}

/* Take the content of a file. BASIS is what the blocks refer to, or -1. OUT
   may be -1: read and forget. Is the file whole? */
static int
rs_take_content (int basis, int64_t basis_size, const rs_sums *s, int out, const char *path, int64_t total, unsigned char *digest)
{
    static unsigned char *keep;
    rs_window w = { .fd = basis, .size = basis_size };
    rs_out x = { .fd = out, .path = path, .buf = keep };
    rs_hash h;
    unsigned char mine[RS_SUM_MAX], theirs[RS_SUM_MAX];
    const unsigned char *data = NULL;
    int32_t t;
    int missing = 0;
    rs_hash_init (&h, o.sum_file);
    if (out >= 0 && o.preallocate && total > 0 && fallocate (out, o.inplace ? 0 : 1, 0, total) < 0 && errno != EOPNOTSUPP && errno != ENOSYS)
        rs_fail (M_ERROR_XFER, "do_fallocate", path);
    if (o.append && s->count) {
        int64_t have = (int64_t) s->count * s->size - (s->rest ? s->size - s->rest : 0);
        if (o.append == 2)
            for (int64_t i = 0; i < have; ) {
                size_t k = have - i > RS_CHUNK ? RS_CHUNK : (size_t) (have - i);
                if (basis >= 0)
                    rs_hash_add (&h, rs_window_at (&w, i, k), k);
                i += (int64_t) k;
                rs_progress (i, total);
            }
        x.at = have;
    }
    while ((t = rs_receive_part (&data)) != 0) {
        rs_progress (x.at, total);
        if (t > 0) {
            rs_data.literal += t;
            rs_hash_add (&h, data, (size_t) t);
            rs_out_add (&x, data, (size_t) t);
            continue;
        }
        int32_t b = -(t + 1);
        if (b < 0 || b >= s->count) {
            rs_msg (M_ERROR, "invalid block number %d of %d [%s]\n", (int) b, (int) s->count, rs_whoami ());
            rs_exit (RX_PROTOCOL, "receiver.c(362)");
        }
        size_t n = b == s->count - 1 && s->rest ? (size_t) s->rest : (size_t) s->size;
        int64_t from = (int64_t) b * s->size;
        rs_data.matched += (int64_t) n;
        if (basis < 0 || from + (int64_t) n > basis_size) {
            missing = 1;                /* it was there when the other half looked */
            x.at += (int64_t) n;
            static unsigned char none[RS_BLOCK_MAX];    /* not const: not stored in the program */
            rs_receive_seen (none, n);
            continue;
        }
        if (o.inplace && x.n && from < x.at && from + (int64_t) n > x.at - (int64_t) x.n)
            rs_out_flush (&x);
        w.n = o.inplace ? 0 : w.n;      /* the file changes under the window */
        data = rs_window_at (&w, from, n);
        rs_hash_add (&h, data, n);
        rs_receive_seen (data, n);
        if (o.inplace && from == x.at && out >= 0) {
            rs_out_flush (&x);
            x.at += (int64_t) n;
            x.hole = 0;
        } else
            rs_out_add (&x, data, n);
    }
    if (out >= 0) {
        rs_out_flush (&x);
        struct stat st;
        if ((x.hole || o.inplace || o.preallocate) && fstat (out, &st) == 0 && st.st_size != x.at && ftruncate (out, x.at) < 0) {
            rs_fail (M_ERROR_XFER, "ftruncate", path);
            missing = 1;
        }
    }
    rs_progress_end (total);
    keep = x.buf;
    free (w.buf);
    rs_hash_end (&h, mine);
    if (digest)
        memcpy (digest, mine, (size_t) rs_hash_len (o.sum_file));
    rs_read (theirs, (size_t) rs_hash_len (o.sum_file));
    return !missing && !w.error && !memcmp (mine, theirs, (size_t) rs_hash_len (o.sum_file));
}

/* ----- into place ----- */

/* The mode for a file that is not to get the sender's as it is. */
static void
rs_settle_mode (rs_file *f, const char *name, const struct stat *have)
{
    if (o.perms)
        return;
    if (have)
        f->mode = rs_new_mode (f->mode, have->st_mode, 0);
    else {
        const char *slash = strrchr (name, '/');
        char *dir = slash ? rs_fmt ("%.*s", (int) (slash - name), name) : rs_dup (".");
        f->mode = rs_new_mode (f->mode, 0, rs_default_perms (dir));
        free (dir);
    }
}

/* Move TMP to NAME, with its attributes. */
static int
rs_into_place (const char *tmp, const char *name, rs_file *f, int time_ok)
{
    struct stat st;
    int have = lstat (name, &st) == 0, how = SA_ACCURATE | (time_ok ? 0 : SA_KEEP_TIME);
    if (have && o.backup && !rs_backup (name, 0))
        return 0;
    rs_set_attrs (tmp, f, NULL, how, have ? name : NULL);
    if (o.fsync) {
        int fd = open (tmp, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            if (fsync (fd) < 0)
                rs_fail (M_ERROR_XFER, "fsync", tmp);
            close (fd);
        }
    }
    if (rename (tmp, name) == 0)
        return 1;
    if (errno == EXDEV) {
        /* -T on another file system: copy beside NAME, and rename that */
        const char *dir = o.temp_dir;
        char *near = NULL;
        o.temp_dir = NULL;
        int fd = rs_temp_file (name, &near), ok = 0;
        o.temp_dir = dir;
        if (fd >= 0) {
            close (fd);
            if (rs_copy_file (tmp, near, 0600, 1) == 0) {
                rs_set_attrs (near, f, NULL, how, tmp);
                ok = rename (near, name) == 0;
                if (!ok)
                    rs_fail (M_ERROR_XFER, "rename", name);
            }
            if (!ok)
                unlink (near);
        }
        free (near);
        unlink (tmp);
        return ok;
    }
    int e = errno;
    char *full = rs_full (tmp);
    rs_msg (M_ERROR_XFER, "rsync: [%s] rename \"%s\" -> \"%s\" failed: %s (%d)\n", rs_whoami (), full, name, strerror (e), e);
    free (full);
    unlink (tmp);
    return 0;
}

static void
rs_tell (int kind, int32_t ndx)
{
    unsigned char b[4];
    bos_put_le32 (b, (uint32_t) ndx);
    rs_frame (kind, b, 4);
}

/* ----- the receiver's loop ----- */

static void
rs_receive_file (rs_file *f, const rs_item *i, int phase)
{
    const char *name = rs_dest_name (f);
    rs_sums s;
    struct stat st, bst;
    int basis = -1, out = -1, ok, have = 0;
    char *from = NULL, *tmp = NULL, *partial = o.partial_dir ? rs_partial_name (name) : NULL;
    uint64_t before = io.data_in;
    rs_sums_read (&s);
    int way = rs_way_ok (name, 1);
    if (way) {
        have = lstat (name, &st) == 0;
        if (i->type < 0x80) {
            if (i->type >= o.dests.n) {
                rs_msg (M_ERROR, "invalid basis_dir index: %d.\n", i->type);
                rs_exit (RX_PROTOCOL, "receiver.c(730)");
            }
            from = rs_join (o.dests.v[i->type], i->it & IT_NAME && *i->name ? i->name : name);
            if (i->it & IT_NAME && *i->name)
                rs_check_name (i->name);
        } else if (i->type == 0x81 && partial)
            from = rs_dup (partial);
        else if (i->type == 0x82)
            from = rs_backup_name (name);
        else if (i->type == BASIS_FUZZY) {
            const char *slash = strrchr (name, '/');
            if (strchr (i->name, '/') || !*i->name || !strcmp (i->name, ".."))
                rs_bad_name (i->name, "");
            from = slash ? rs_fmt ("%.*s/%s", (int) (slash - name), name, i->name) : rs_dup (i->name);
        } else
            from = rs_dup (name);
        basis = open (from, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (basis >= 0 && (fstat (basis, &bst) < 0 || !S_ISREG (bst.st_mode))) {
            close (basis);
            basis = -1;
        }
        if (have && S_ISDIR (st.st_mode)) {
            rs_msg (M_ERROR_XFER, "recv_files: %s is a directory\n", name);
            way = 0;
        }
    }
    if (way) {
        /* the mode that stays is that of the file it is made from */
        rs_settle_mode (f, name, basis >= 0 ? &bst : NULL);
        if (o.inplace) {
            struct stat now;
            out = open (name, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
            /* a file of one's own that is read-only gets its mode back at the end */
            if (out < 0 && errno == EACCES) {
                if (lstat (name, &now) == 0 && S_ISREG (now.st_mode) && !(now.st_mode & S_IWUSR)
                    && fchmodat (AT_FDCWD, name, (now.st_mode & 07777) | S_IWUSR, 0) == 0)
                    out = open (name, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
                else
                    errno = EACCES;
            }
            if (out < 0)
                rs_fail (M_ERROR_XFER, "open", name);
        } else if ((out = rs_temp_file (name, &tmp)) >= 0) {
            rs_now.tmp = tmp;
            rs_now.dest = name;
            rs_now.f = f;
            rs_now.fd = out;
            rs_now.got = 1;
        }
    }
    unsigned char digest[RS_SUM_MAX];
    rs_show_file (f, i->it, i->name, 0, 0, 0, NULL);
    ok = rs_take_content (basis, basis >= 0 ? bst.st_size : 0, &s, out, name, f->size, digest);
    rs_show_file (f, i->it, i->name, 1, (int64_t) (io.data_in - before), 0, digest);
    if (basis >= 0)
        close (basis);
    if (out >= 0 && close (out) < 0) {
        rs_fail (M_ERROR_XFER, "close failed on", name);
        rs_exit (RX_FILEIO, "receiver.c(1050)");
    }
    rs_now.fd = -1;
    if (out < 0) {
        rs_tell (M_NO_SEND, i->ndx);
    } else if (ok) {
        int done;
        if (o.inplace) {
            rs_set_attrs (name, f, NULL, SA_ACCURATE, NULL);
            done = 1;
        } else if (o.delay_updates && partial) {
            done = rs_partial_way (partial, 1);
            if (done) {
                rs_set_attrs (tmp, f, NULL, SA_ACCURATE, have ? name : NULL);
                done = rename (tmp, partial) == 0;
                if (done)
                    f->flags |= FF_LATE;
                else
                    rs_fail (M_ERROR_XFER, "rename", tmp);
            } else
                rs_fail (M_ERROR_XFER, "mkdir", partial);
            if (!done)
                unlink (tmp);
        } else {
            done = rs_into_place (tmp, name, f, 1);
            if (done && partial && i->type == 0x81) {
                unlink (partial);
                rs_partial_way (partial, 0);
            }
        }
        rs_now.tmp = NULL;
        /* one that is not in its place yet is not done */
        rs_tell (!done ? M_NO_SEND : f->flags & FF_LATE ? M_OWN_LATE : M_SUCCESS, i->ndx);
    } else {
        int again = phase == 0 && !o.read_batch;
        int kept = o.inplace || (o.partial && !o.inplace);
        if (!again || o.verbose || o.out_format)
            rs_msg (again ? M_WARNING : M_ERROR_XFER, "%s: %s failed verification -- update %s%s.\n",
                    again ? "WARNING" : "ERROR", name, o.inplace ? "retained" : kept ? "put into partial-dir" : "discarded",
                    again ? " (will try again)" : "");
        rs_keep_partial ();
        rs_now.tmp = NULL;
        rs_tell (again ? M_REDO : M_NO_SEND, i->ndx);
    }
    free (tmp);
    free (from);
    free (partial);
}

/* --delay-updates: all files are here, now put them into place. */
static void
rs_place_late (rs_list *l)
{
    for (int k = 0; k < l->n; k++) {
        rs_file *f = l->f[k];
        if (!(f->flags & FF_LATE))
            continue;
        const char *name = rs_dest_name (f);
        char *partial = rs_partial_name (name);
        struct stat st;
        int done = 0;
        f->flags &= ~(unsigned) FF_LATE;
        if (rs_way_ok (name, 1)) {
            if (lstat (partial, &st) < 0 || !S_ISREG (st.st_mode))
                rs_msg (M_ERROR_XFER, "rsync: [%s] \"%s\" is not the file that came\n", rs_whoami (), partial);
            else if (lstat (name, &st) == 0 && o.backup && !rs_backup (name, 0))
                ;
            else if (rename (partial, name) < 0)
                rs_fail (M_ERROR_XFER, "rename", partial);
            else {
                done = 1;
                rs_partial_way (partial, 0);
            }
        }
        rs_tell (done ? M_SUCCESS : M_NO_SEND, f->index);
        free (partial);
    }
}

static void rs_stats_read (void);

/* A saved stream cannot react to requests. Match the generator's choices
   for this piece against its saved transfers, consuming any unwanted data. */
static int
rs_batch_wants (int32_t ndx)
{
    static int32_t want = INT32_MIN;
    int32_t limit = rs_first->start + rs_first->n;
    rs_flush ();
    for (;;) {
        if (want == INT32_MIN) {
            size_t n = 0;
            while (n < sizeof want) {
                ssize_t k = read (rs_requests, (char *) &want + n, sizeof want - n);
                if (k < 0 && errno == EINTR)
                    continue;
                if (k <= 0)
                    rs_exit (RX_IPC, NULL);
                n += (size_t) k;
            }
        }
        if (want < 0) {
            int32_t end = -(want + 1);
            if (ndx < 0 && end >= limit)
                return 1;
            if (ndx >= 0 && ndx < end)
                return 0;
            want = INT32_MIN;
            continue;
        }
        if (ndx < 0 && want >= limit)
            return 1;
        if (want == ndx) {
            want = INT32_MIN;
            return 1;
        }
        if (ndx >= 0) {
            rs_file *a = rs_file_of (want, NULL), *b = rs_file_of (ndx, NULL);
            if (a && b && (rs_list_of (want) != rs_list_of (ndx) ? want > ndx : rs_name_cmp (a->name, 0, b->name, 0) > 0))
                return 0;
        }
        rs_file *missing = rs_file_of (want, NULL);
        if (missing)
            rs_msg (M_INFO, "(No batched update for \"%s\")\n", rs_dest_name (missing));
        if (!o.dry_run)
            rs_tell (M_NO_SEND, want);
        want = INT32_MIN;
    }
}

static void
rs_receive_files (void)
{
    int phase = 0;
    rs_item i;
    for (;;) {
        uint64_t start = io.got - (io.raw.n - io.pos);
        i.ndx = rs_rndx ();
        if (i.ndx == NDX_FLIST_EOF || i.ndx <= NDX_FLIST)
            rs_flist_bytes += io.got - (io.raw.n - io.pos) - start;
        if (i.ndx == NDX_DONE) {
            if (o.read_batch && rs_inc && !rs_flist_eof && rs_first && !rs_first->next)
                rs_protocol_error ("incomplete batch file list");
            if (o.read_batch && !phase && rs_first)
                rs_batch_wants (NDX_DONE);
            if (rs_inc && rs_first) {
                rs_drop_first ();
                if (rs_first)
                    continue;
            }
            if (++phase > 2)
                break;
            if (phase == 1) {
                if (o.delay_updates) {
                    rs_tell (M_OWN_DONE, 0);
                    continue;
                }
            } else if (o.delay_updates && !o.dry_run) {
                for (rs_list *l = rs_first ? rs_first : rs_last; l; l = l->next)
                    rs_place_late (l);
            }
            rs_tell (M_OWN_DONE, 0);
            continue;
        }
        if (i.ndx == NDX_FLIST_EOF) {
            rs_flist_eof = 1;
            rs_frame (M_OWN_EOF, "", 0);
            if (o.read_batch) rs_flush ();
            continue;
        }
        if (i.ndx == NDX_DEL_STATS) {
            rs_del_stats_read ();
            continue;
        }
        if (i.ndx <= NDX_FLIST) {
            /* another piece of the list, for both halves */
            int32_t dir = NDX_FLIST - i.ndx;
            rs_buf copy = { 0 };
            unsigned char b[4];
            if (!rs_inc || rs_flist_eof || dir < 0 || dir >= rs_dirs_n) {
                rs_msg (M_ERROR, "Invalid file index: %d (%d - %d) [%s]\n", (int) i.ndx, -1, NDX_FLIST - rs_dirs_n + 1, rs_whoami ());
                rs_exit (RX_PROTOCOL, "rsync.c(350)");
            }
            bos_put_le32 (b, (uint32_t) dir);
            rs_add (&copy, b, 4);
            io.tee = &copy;
            uint64_t before = io.got - (io.raw.n - io.pos);
            rs_list_receive (dir);
            rs_flist_bytes += io.got - (io.raw.n - io.pos) - before;
            io.tee = NULL;
            size_t at = 0;
            for (; copy.n - at > 0x800000; at += 0x800000) {
                rs_frame (M_OWN_PART, copy.d + at, 0x800000);
                rs_flush ();
            }
            rs_frame (M_OWN_FLIST, copy.d + at, copy.n - at);
            free (copy.d);
            rs_flush ();
            continue;
        }
        rs_item_read (&i);
        rs_file *f = i.ndx >= 0 ? rs_file_of (i.ndx, NULL) : NULL;
        if (!f) {
            rs_msg (M_ERROR, "File-list index %d not in the list [%s]\n", (int) i.ndx, rs_whoami ());
            rs_exit (RX_PROTOCOL, "rsync.c(398)");
        }
        rs_now_ndx = i.ndx;
        rs_list *in = rs_list_of (i.ndx);
        int64_t was = rs_dealt;
        rs_dealt = rs_position (in, i.ndx);
        if (rs_item_xattrs (i.it)) {
            rs_xattr_take (f);
            if (!o.dry_run && !(f->flags & FF_GONE) && !(i.it & IT_TRANSFER) && rs_way_ok (rs_dest_name (f), 1))
                rs_xattr_set (rs_dest_name (f), f, NULL);
        }
        if (i.it & IT_NEW)
            rs_count_made (f);
        if (!(i.it & IT_TRANSFER)) {
            rs_show_item (f, i.it, i.name);
            rs_dealt = was;
            continue;
        }
        if (!S_ISREG (f->mode)) {
            rs_msg (M_ERROR, "received request to transfer non-regular file: %d [%s]\n", (int) i.ndx, rs_whoami ());
            rs_exit (RX_PROTOCOL, "rsync.c(432)");
        }
        if (phase >= 2) {
            rs_msg (M_ERROR, "got transfer request in phase %d [%s]\n", phase, rs_whoami ());
            rs_exit (RX_PROTOCOL, "receiver.c(700)");
        }
        /* one that comes again goes by blocks */
        int append = o.append, again = f->flags & FF_SENT || phase;
        if (again)
            o.append = 0;
        if (!(f->flags & FF_SENT)) {
            f->flags |= FF_SENT;
            rs_sent.files++;
            rs_sent.size += f->size;
        }
        int wanted = !o.read_batch || (!phase && rs_first && !(f->flags & FF_GONE) && rs_batch_wants (i.ndx));
        if ((o.read_batch && (!wanted || o.dry_run)) || (rs_record_in && o.only_batch)) {
            rs_sums sums;
            rs_sums_read (&sums);
            rs_take_content (-1, 0, &sums, -1, f->name, f->size, NULL);
            if (o.only_batch)
                rs_tell (M_SUCCESS, i.ndx);
            if (wanted)
                rs_show_file (f, i.it, i.name, 0, 0, 0, NULL);
            else
                rs_msg (M_INFO, "(Skipping batched update for \"%s\")\n", rs_dest_name (f));
            o.append = append;
            rs_dealt = was;
            continue;
        }
        if (o.dry_run) {
            if (o.only_batch)
                rs_tell (M_SUCCESS, i.ndx);
            rs_show_file (f, i.it, i.name, 0, 0, 0, NULL);
            rs_sent.done += f->size;
            rs_xfer_no++;
        } else
            rs_receive_file (f, &i, again);
        o.append = append;
        rs_dealt = was;
    }
    rs_progress_over ();
    /* now the numbers, when the other side is the server */
    if (!o.server)
        rs_stats_read ();
}

#endif
