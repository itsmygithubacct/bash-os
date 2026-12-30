/* SPDX-License-Identifier: MIT */
/* rsync: the sender. It gives the list of files, then for each file that the
   other side asks for finds the blocks that are there already and sends the
   rest. */
#ifndef BASHOS_RSYNC_SEND_H
#define BASHOS_RSYNC_SEND_H

#include "rsync/rsync-report.h"

/* What goes with a file number. */
typedef struct { int32_t ndx; unsigned it; int type; char name[PATH_MAX]; } rs_item;
#define BASIS_FUZZY 0x83

static int rs_xattr_optim;              /* no list of values for local changes */

static void
rs_item_read (rs_item *i)
{
    i->type = 0x80;
    i->name[0] = 0;
    i->it = (unsigned) rs_r16 ();
    if (i->it & IT_BASIS)
        i->type = rs_r8 ();
    if (i->it & IT_NAME) {
        size_t n = (size_t) rs_r8 ();
        if (n & 0x80)
            n = (n & 0x7f) << 8 | (size_t) rs_r8 ();
        if (n >= sizeof i->name)
            rs_protocol_error ("a name is too long");
        rs_read (i->name, n);
        i->name[n] = 0;
    }
}

static void
rs_item_write (int32_t ndx, unsigned it, int type, const char *name)
{
    rs_wndx (ndx);
    rs_w16 ((int) (it & 0xffff));
    if (it & IT_BASIS)
        rs_w8 (type);
    if (it & IT_NAME)
        rs_wstring (name, strlen (name));
}

static int
rs_item_xattrs (unsigned it)
{
    return o.xattrs && it & IT_XATTR && !o.dry_run
           && !(rs_xattr_optim && (it & (IT_NAME | IT_LOCAL)) == (IT_NAME | IT_LOCAL));
}

/* ----- a window on the file ----- */

typedef struct {
    int fd;
    int64_t size;
    unsigned char *buf;
    size_t cap;
    int64_t at;
    size_t n;
    int error;
} rs_window;

/* N bytes of the file from AT, zeros where it cannot be read. */
static const unsigned char *
rs_window_at (rs_window *w, int64_t at, size_t n)
{
    if (at >= w->at && at + (int64_t) n <= w->at + (int64_t) w->n)
        return w->buf + (at - w->at);
    size_t want = n + 256 * 1024;
    if (want > w->cap) {
        unsigned char *b = rs_need (malloc (want));
        if (w->n)
            memcpy (b, w->buf, w->n);
        free (w->buf);
        w->buf = b;
        w->cap = want;
    }
    size_t keep = 0;
    if (at >= w->at && at < w->at + (int64_t) w->n) {
        keep = (size_t) (w->at + (int64_t) w->n - at);
        memmove (w->buf, w->buf + (at - w->at), keep);
    }
    w->at = at;
    w->n = keep;
    size_t full = w->cap;
    if ((int64_t) full > w->size - at)
        full = (size_t) (w->size - at);
    while (w->n < full) {
        ssize_t r = pread (w->fd, w->buf + w->n, full - w->n, at + (int64_t) w->n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (!w->error)
                w->error = r < 0 ? errno : ENODATA;
            memset (w->buf + w->n, 0, full - w->n);
            w->n = full;
            break;
        }
        w->n += (size_t) r;
    }
    return w->buf;
}

/* ----- finding blocks ----- */

typedef struct { uint32_t weak; int32_t next; unsigned char strong[16]; } rs_block;
static rs_block *rs_blocks;
static int32_t rs_blocks_cap;
static int32_t *rs_table;
static uint32_t rs_table_mask;
static int64_t rs_hits, rs_false, rs_found;

static void
rs_blocks_read (const rs_sums *s)
{
    if (s->count > rs_blocks_cap) {
        /* room for what has come, not for what is announced */
        int32_t cap = rs_blocks_cap;
        for (int32_t i = 0; i < s->count; i++) {
            if (i == cap) {
                cap = cap ? 2 * cap : 1024;
                if (cap > s->count || cap < 0)
                    cap = s->count;
                rs_blocks = rs_need (realloc (rs_blocks, (size_t) cap * sizeof *rs_blocks));
                rs_blocks_cap = cap;
            }
            rs_blocks[i].weak = rs_r32 ();
            memset (rs_blocks[i].strong, 0, 16);
            rs_read (rs_blocks[i].strong, (size_t) s->len);
        }
    } else
        for (int32_t i = 0; i < s->count; i++) {
            rs_blocks[i].weak = rs_r32 ();
            memset (rs_blocks[i].strong, 0, 16);
            rs_read (rs_blocks[i].strong, (size_t) s->len);
        }
    if (!s->count)
        return;
    uint32_t size = 4096;
    while (size < (uint32_t) s->count * 2 && size < 1u << 30)
        size *= 2;
    if (!rs_table || size != rs_table_mask + 1) {
        free (rs_table);
        rs_table = rs_need (malloc (size * sizeof *rs_table));
        rs_table_mask = size - 1;
    }
    memset (rs_table, 0xff, size * sizeof *rs_table);
    for (int32_t i = s->count - 1; i >= 0; i--) {
        uint32_t h = (rs_blocks[i].weak * 0x9E3779B1u) >> 7 & rs_table_mask;
        rs_blocks[i].next = rs_table[h];
        rs_table[h] = i;
    }
}

typedef struct { rs_window *w; rs_hash h; int64_t done; const rs_sums *s; int64_t lit, match; } rs_job;

/* Send what comes before AT, and then block BLOCK (or -1, -2). */
static void
rs_job_send (rs_job *j, int64_t at, int32_t block)
{
    int64_t n = at - j->done;
    size_t len = 0;
    if (block >= 0) {
        len = block == j->s->count - 1 && j->s->rest ? (size_t) j->s->rest : (size_t) j->s->size;
        rs_data.matched += (int64_t) len;
        j->match += (int64_t) len;
    }
    rs_data.literal += n;
    j->lit += n;
    while (n > RS_CHUNK) {
        const unsigned char *p = rs_window_at (j->w, j->done, RS_CHUNK);
        rs_hash_add (&j->h, p, RS_CHUNK);
        rs_send_part (-2, p, RS_CHUNK, NULL, 0);
        j->done += RS_CHUNK;
        n -= RS_CHUNK;
    }
    const unsigned char *p = n + (int64_t) len ? rs_window_at (j->w, j->done, (size_t) n + len) : (const unsigned char *) "";
    rs_hash_add (&j->h, p, (size_t) n + len);
    rs_send_part (block, p, (size_t) n, p + n, len);
    j->done = at + (int64_t) len;
    rs_progress (j->done, j->w->size);
}

static void
rs_find_blocks (rs_job *j)
{
    const rs_sums *s = j->s;
    rs_window *w = j->w;
    int64_t at = 0, end = w->size - s->size;
    size_t n = (size_t) s->size;
    int32_t want = 0;
    if (w->size < s->size) {
        /* only the short last block could fit */
        end = 0;
        n = (size_t) w->size;
    }
    if (s->rest)
        end = w->size - s->rest;        /* look at the short last block, too */
    const unsigned char *p = rs_window_at (w, 0, n);
    uint32_t weak = rs_roll_sum (p, n);
    uint32_t a = weak & 0xffff, b = weak >> 16;
    for (;;) {
        weak = (a & 0xffff) | b << 16;
        int32_t i = rs_table[(weak * 0x9E3779B1u) >> 7 & rs_table_mask], hit = -1;
        unsigned char strong[RS_SUM_MAX];
        int have = 0;
        for (; i >= 0; i = rs_blocks[i].next) {
            if (rs_blocks[i].weak != weak)
                continue;
            size_t len = i == s->count - 1 && s->rest ? (size_t) s->rest : (size_t) s->size;
            if (len != n)
                continue;
            /* in place, a block that was written over is gone */
            if (o.inplace && (int64_t) i * s->size < at)
                continue;
            rs_hits++;
            if (!have) {
                rs_block_sum (o.sum_file, rs_window_at (w, at, n), n, strong);
                have = 1;
            }
            if (memcmp (strong, rs_blocks[i].strong, (size_t) s->len)) {
                rs_false++;
                continue;
            }
            hit = i;
            /* the one that follows the last makes for short messages; in
               place, the one that is there already saves writing it */
            if (o.inplace ? (int64_t) i * s->size == at : i == want)
                break;
            int32_t good = i;
            for (i = rs_blocks[i].next; i >= 0; i = rs_blocks[i].next)
                if (rs_blocks[i].weak == weak && (o.inplace ? (int64_t) i * s->size == at : i == want)
                    && (i == s->count - 1 && s->rest ? (size_t) s->rest : (size_t) s->size) == n
                    && !memcmp (strong, rs_blocks[i].strong, (size_t) s->len))
                    good = i;
            hit = good;
            break;
        }
        if (hit >= 0) {
            rs_found++;
            rs_job_send (j, at, hit);
            want = hit + 1;
            at += (int64_t) n;
            if (at >= w->size || at > end)
                break;
            n = (int64_t) s->size > w->size - at ? (size_t) (w->size - at) : (size_t) s->size;
            p = rs_window_at (w, at, n);
            weak = rs_roll_sum (p, n);
            a = weak & 0xffff;
            b = weak >> 16;
            continue;
        }
        if (at >= end)
            break;
        p = rs_window_at (w, at, n + 1 <= (size_t) (w->size - at) ? n + 1 : n);
        int more = at + (int64_t) n < w->size;
        a -= (uint32_t) (signed char) p[0];
        b -= (uint32_t) n * (uint32_t) (signed char) p[0];
        if (more) {
            a += (uint32_t) (signed char) p[n];
            b += a;
        } else
            n--;
        at++;
        /* do not hold back too much */
        if (at - j->done >= s->size + RS_CHUNK && end - at > RS_CHUNK)
            rs_job_send (j, at - s->size, -2);
        if (!n)
            break;
    }
}

static void
rs_send_content (rs_window *w, const rs_sums *s, unsigned char *sum, rs_job *j)
{
    memset (j, 0, sizeof *j);
    j->w = w;
    j->s = s;
    rs_hash_init (&j->h, o.sum_file);
    if (o.append && s->count) {
        /* the other side has the beginning */
        int64_t have = (int64_t) s->count * s->size - (s->rest ? s->size - s->rest : 0);
        if (o.append == 2) {
            for (int64_t i = 0; i < have; ) {
                size_t k = have - i > RS_CHUNK ? RS_CHUNK : (size_t) (have - i);
                rs_hash_add (&j->h, rs_window_at (w, i, k), k);
                i += (int64_t) k;
                rs_progress (i, w->size);
            }
        }
        j->done = have;
    } else if (w->size > 0 && s->count)
        rs_find_blocks (j);
    while (w->size - j->done > RS_CHUNK)
        rs_job_send (j, j->done + RS_CHUNK, -2);
    rs_job_send (j, w->size, -1);
    rs_hash_end (&j->h, sum);
    int k = rs_hash_len (o.sum_file);
    if (w->error)
        /* the other side must not take this for the file */
        for (int i = 0; i < k; i++)
            sum[i] ^= 0xff;
    rs_write (sum, (size_t) k);
}

/* ----- the sender's loop ----- */

/* Entry NDX has arrived. PLACE, in a local copy, is the device and the inode
   of the file in the destination. */
static void
rs_sent_ok (int32_t ndx, const char *place)
{
    rs_file *f = rs_file_of (ndx, NULL);
    struct stat st;
    uint64_t dev = 0, ino = 0;
    if (place) {
        memcpy (&dev, place, 8);
        memcpy (&ino, place + 8, 8);
    }
    if (!o.remove_source || o.dry_run || !f || f->flags & FF_MISSING)
        return;
    char *path = rs_join (f->root, f->name);
    if (S_ISDIR (f->mode))
        ;
    else if (o.copy_links ? stat (path, &st) < 0 : lstat (path, &st) < 0)
        rs_fail (M_ERROR_XFER, "sender failed to re-lstat", path);
    else if (place && dev == (uint64_t) st.st_dev && ino == (uint64_t) st.st_ino)
        rs_msg (M_ERROR_XFER, "ERROR: Skipping sender remove of destination file: %s\n", f->name);
    else if (st.st_size != f->size || st.st_mtim.tv_sec != f->mtime || (uint32_t) st.st_mtim.tv_nsec != f->nsec)
        rs_msg (M_ERROR_XFER, "ERROR: Skipping sender remove for changed file: %s\n", f->name);
    else if (unlink (path) < 0) {
        if (errno == ENOENT)
            rs_msg (M_INFO, "sender file already removed: %s\n", f->name);
        else
            rs_fail (M_ERROR_XFER, "sender failed to remove", path);
    } else if (o.info[I_REMOVE])
        rs_msg (M_INFO, "sender removed %s\n", f->name);
    free (path);
}

/* How many entries come before number NDX, which is in L. */
static int64_t
rs_position (const rs_list *l, int32_t ndx)
{
    int64_t n = rs_dealt;
    for (const rs_list *p = rs_first; p && p != l; p = p->next)
        n += p->n;
    return n + ndx - l->start;
}

static void
rs_drop_first (void)
{
    rs_list *l = rs_first;
    rs_first = l->next;
    if (!rs_first && rs_flist_eof)
        rs_last = NULL;
    rs_dealt += l->n;
    if (l == rs_last)
        return;                         /* its numbers are still needed */
    rs_list_free (l);
}

static void
rs_del_stats_read (void)
{
    rs_deleted.reg = rs_rvar ();
    rs_deleted.dir = rs_rvar ();
    rs_deleted.link = rs_rvar ();
    rs_deleted.dev = rs_rvar ();
    rs_deleted.special = rs_rvar ();
}

static void
rs_count_made (const rs_file *f)
{
    if (S_ISREG (f->mode)) rs_made.reg++;
    else if (S_ISDIR (f->mode)) rs_made.dir++;
    else if (S_ISLNK (f->mode)) rs_made.link++;
    else if (S_ISCHR (f->mode) || S_ISBLK (f->mode)) rs_made.dev++;
    else rs_made.special++;
}

/* Counts of deleted files: a server that sends passes them back. */
static void
rs_del_stats_take (void)
{
    rs_del_stats_read ();
    if (o.server && rs_role == ROLE_SENDER) {
        rs_wndx (NDX_DEL_STATS);
        rs_wvar ((uint32_t) rs_deleted.reg); rs_wvar ((uint32_t) rs_deleted.dir);
        rs_wvar ((uint32_t) rs_deleted.link); rs_wvar ((uint32_t) rs_deleted.dev);
        rs_wvar ((uint32_t) rs_deleted.special);
    }
}

static void
rs_send_files (void)
{
    int phase = 0, append = o.append;
    rs_item i;
    rs_sums s;
    int64_t early = 0;
    for (;;) {
        /* what is in the oldest piece does not count: the other side needs the
           next one to finish it */
        early = rs_dealt + (rs_inc && rs_first ? rs_first->n : 0);
        rs_list_more (1000, &early);
        i.ndx = rs_rndx ();
        if (i.ndx == NDX_DONE) {
            if (rs_inc && rs_first) {
                early = rs_dealt + rs_first->n;
                rs_list_more (1000, &early);
                rs_drop_first ();
                if (rs_first) {
                    rs_wndx (NDX_DONE);
                    continue;
                }
            }
            if (++phase > 2)
                break;
            rs_wndx (NDX_DONE);
            continue;
        }
        if (i.ndx == NDX_DEL_STATS) {
            rs_del_stats_take ();
            continue;
        }
        rs_item_read (&i);
        rs_list *l;
        rs_file *f = i.ndx >= 0 ? rs_file_of (i.ndx, &l) : NULL;
        if (!f) {
            rs_msg (M_ERROR, "File-list index %d not in the list [%s]\n", (int) i.ndx, rs_whoami ());
            rs_exit (RX_PROTOCOL, "rsync.c(398)");
        }
        rs_now_ndx = i.ndx;
        int64_t was = rs_dealt;
        rs_dealt = rs_position (l, i.ndx);
        char *path = rs_join (f->root, f->name);
        if (rs_item_xattrs (i.it))
            rs_xattr_asked (f);
        if (i.it & IT_NEW)
            rs_count_made (f);
        if (!(i.it & IT_TRANSFER)) {
            rs_show_item (f, i.it, i.name);
            rs_item_write (i.ndx, i.it, i.type, i.name);
            if (rs_item_xattrs (i.it))
                rs_xattr_answer (path, f);
            free (path);
            rs_dealt = was;
            continue;
        }
        if (phase == 2) {
            rs_msg (M_ERROR, "got transfer request in phase 2 [%s]\n", rs_whoami ());
            rs_exit (RX_PROTOCOL, "sender.c(306)");
        }
        if (!S_ISREG (f->mode)) {
            rs_msg (M_ERROR, "received request to transfer non-regular file: %d [%s]\n", (int) i.ndx, rs_whoami ());
            rs_exit (RX_PROTOCOL, "rsync.c(432)");
        }
        /* what is sent again goes by blocks */
        o.append = f->flags & FF_SENT || phase ? 0 : append;
        if (!(f->flags & FF_SENT)) {
            rs_sent.files++;
            rs_sent.size += f->size;
            f->flags |= FF_SENT;
        }
        if (o.dry_run) {
            rs_sent.done += f->size;
            rs_xfer_no++;
            rs_show_file (f, i.it, i.name, 0, 0, 0, NULL);
            rs_item_write (i.ndx, i.it, i.type, i.name);
            free (path);
            rs_dealt = was;
            continue;
        }
        uint64_t requests = io.data_in;
        rs_sums_read (&s);
        if (!(o.append && s.count))
            rs_blocks_read (&s);
        struct stat st;
        int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | (o.copy_links || o.copy_unsafe || o.copy_dirlinks ? 0 : O_NOFOLLOW)
                       | (o.open_noatime ? O_NOATIME : 0));
        if (fd >= 0 && (fstat (fd, &st) < 0 || !S_ISREG (st.st_mode))) {
            close (fd);
            fd = -1;
            errno = EINVAL;
        }
        if (fd < 0) {
            unsigned char b[4];
            if (errno == ENOENT) {
                char *full = rs_full (path);
                rs_io_error |= IOERR_VANISHED;
                rs_msg (M_WARNING, "file has vanished: \"%s\"\n", full);
                free (full);
            } else {
                rs_io_error |= IOERR_GENERAL;
                rs_fail (M_ERROR_XFER, "send_files failed to open", path);
            }
            free (path);
            bos_put_le32 (b, (uint32_t) i.ndx);
            rs_frame (M_NO_SEND, b, 4);
            rs_dealt = was;
            continue;
        }
        if (o.append && s.count && st.st_size < (int64_t) s.count * s.size - (s.rest ? s.size - s.rest : 0)) {
            /* it became shorter; have the other side go by blocks next time */
            s.count = 0;
        }
        rs_window w = { .fd = fd, .size = st.st_size };
        unsigned char sum[RS_SUM_MAX];
        rs_job j;
        uint64_t before = io.data_out;
        rs_item_write (i.ndx, i.it, i.type, i.name);
        if (rs_item_xattrs (i.it))
            rs_xattr_answer (path, f);
        rs_batch_alone = o.only_batch;
        rs_sums_write (&s);
        rs_show_file (f, i.it, i.name, 0, 0, 0, NULL);
        rs_send_content (&w, &s, sum, &j);
        rs_batch_alone = 0;
        rs_progress_end (w.size);
        rs_show_file (f, i.it, i.name, 1, (int64_t) (io.data_out - before), (int64_t) (io.data_in - requests), sum);
        if (w.error) {
            errno = w.error;
            rs_io_error |= IOERR_GENERAL;
            rs_fail (M_ERROR_XFER, "read errors mapping", path);
        }
        free (w.buf);
        close (fd);
        free (path);
        rs_dealt = was;
    }
    rs_progress_over ();
    if (RS_DEBUG (D_DELTASUM))
        rs_msg (M_INFO, "total: matches=%lld  hash_hits=%lld  false_alarms=%lld data=%lld\n",
                (long long) rs_found, (long long) rs_hits, (long long) rs_false, (long long) rs_data.literal);
    rs_wndx (NDX_DONE);
}

#endif
