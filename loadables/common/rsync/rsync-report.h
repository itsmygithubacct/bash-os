/* SPDX-License-Identifier: MIT */
/* rsync: what is shown: names and changes, progress, and numbers at the end. */
#ifndef BASHOS_RSYNC_REPORT_H
#define BASHOS_RSYNC_REPORT_H

#include "rsync/rsync-token.h"

/* What changes in a file, as it travels. */
enum {
    IT_ATIME = 1, IT_CHANGE = 2, IT_SIZE = 4, IT_TIME = 8, IT_PERMS = 0x10, IT_OWNER = 0x20, IT_GROUP = 0x40,
    IT_ACL = 0x80, IT_XATTR = 0x100, IT_BASIS = 0x800, IT_NAME = 0x1000, IT_NEW = 0x2000, IT_LOCAL = 0x4000,
    IT_TRANSFER = 0x8000, IT_DELETED = 0x20000
};
#define IT_SHOWN (~(unsigned) (IT_BASIS | IT_NAME | IT_LOCAL))

static struct {
    int64_t files;                      /* sent as data */
    int64_t size;                       /* of those */
    int64_t done;                       /* bytes gone through, for progress2 */
} rs_sent;
static uint64_t rs_total_in, rs_total_out;
static int rs_xfer_no;                  /* xfr#N */

/* The eleven letters of %i. */
static void
rs_item_text (const rs_file *f, unsigned it, char *s)
{
    if (it & IT_DELETED) {
        strcpy (s, "*deleting  ");
        return;
    }
    s[0] = it & IT_LOCAL ? (it & IT_NAME ? 'h' : 'c') : !(it & IT_TRANSFER) ? '.'
           : (rs_role == ROLE_SENDER) ? '<' : '>';
    if (it & IT_TRANSFER && rs_local)
        s[0] = '>';
    s[1] = S_ISLNK (f->mode) ? 'L' : S_ISDIR (f->mode) ? 'd' : S_ISCHR (f->mode) || S_ISBLK (f->mode) ? 'D'
           : S_ISFIFO (f->mode) || S_ISSOCK (f->mode) ? 'S' : 'f';
    if (S_ISLNK (f->mode)) {
        s[1] = 'L';
        s[2] = it & IT_CHANGE ? 'c' : '.';
        s[3] = it & IT_SIZE ? 's' : '.';
        s[4] = !(it & IT_TIME) ? '.' : !o.times || (o.omit_link_times) ? 'T' : 't';
    } else {
        s[2] = it & IT_CHANGE ? 'c' : '.';
        s[3] = it & IT_SIZE ? 's' : '.';
        s[4] = !(it & IT_TIME) ? '.' : !rs_times_kept (f) ? 'T' : 't';
    }
    s[5] = it & IT_PERMS ? 'p' : '.';
    s[6] = it & IT_OWNER ? 'o' : '.';
    s[7] = it & IT_GROUP ? 'g' : '.';
    s[8] = !(it & IT_ATIME) ? '.' : S_ISLNK (f->mode) ? 'U' : 'u';
    s[9] = it & IT_ACL ? 'a' : '.';
    s[10] = it & IT_XATTR ? 'x' : '.';
    s[11] = 0;
    if (it & (IT_NEW)) {
        for (int i = 2; i < 11; i++)
            s[i] = '+';
    } else if (s[0] == '.' || s[0] == 'h' || s[0] == 'c') {
        int i = 2;
        while (i < 11 && s[i] == '.')
            i++;
        if (i == 11)
            for (i = 2; i < 11; i++)
                s[i] = ' ';
    }
}

/* Print FORMAT for a file. NAME2 is what it is linked to, or copied from. */
static void
rs_log_format (int kind, const char *format, const char *op, const rs_file *f, const char *name2, unsigned it,
               int64_t bytes, int64_t checksums, const unsigned char *sum)
{
    rs_buf b = { 0 };
    char t[64];
    for (const char *p = format; *p; p++) {
        if (*p != '%' || !p[1]) {
            rs_add (&b, p, 1);
            continue;
        }
        const char *start = p++;
        int human = 0, left = 0;
        size_t width = 0;
        while (*p == '\'') {
            human++;
            p++;
        }
        if (*p == '-') {
            left = 1;
            p++;
        }
        while (isdigit ((unsigned char) *p) && width < 1000)
            width = width * 10 + (size_t) (*p++ - '0');
        const char *v = NULL;
        char *own = NULL;
        int was = o.human;
        o.human = human;
        switch (*p) {
            case 'n': v = own = rs_fmt ("%s%s%s", rs_role == ROLE_SENDER && rs_abs_names && f->root && !strcmp (f->root, "/") ? "/" : "",
                                             f->name, S_ISDIR (f->mode) ? "/" : ""); break;
            case 'f': v = own = rs_role == ROLE_SENDER ? rs_given_name (f) : rs_dup (f->name); break;
            case 'L':
                if (name2 && *name2 && it & IT_LOCAL)
                    v = own = rs_fmt (" %s %s", "=>", name2);
                else if (S_ISLNK (f->mode) && f->link)
                    v = own = rs_fmt (" -> %s", f->link);
                else
                    v = "";
                break;
            case 'i': rs_item_text (f, it, t); v = t; break;
            case 'I': v = ""; break;
            case 'l': v = rs_n (f->size); break;
            case 'b': v = rs_n (bytes); break;
            case 'c': v = rs_n (checksums); break;
            case 'o': v = op; break;
            case 'M': {
                time_t m = (time_t) f->mtime;
                strftime (t, sizeof t, "%Y/%m/%d-%H:%M:%S", localtime (&m));
                v = t;
                break;
            }
            case 't': {
                time_t now = time (NULL);
                strftime (t, sizeof t, "%Y/%m/%d %H:%M:%S", localtime (&now));
                v = t;
                break;
            }
            case 'B': {
                static const char bits[] = "rwxrwxrwx";
                for (int i = 0; i < 9; i++)
                    t[i] = f->mode & (0400 >> i) ? bits[i] : '-';
                t[9] = 0;
                if (f->mode & S_ISUID) t[2] = f->mode & 0100 ? 's' : 'S';
                if (f->mode & S_ISGID) t[5] = f->mode & 010 ? 's' : 'S';
                if (f->mode & S_ISVTX) t[8] = f->mode & 01 ? 't' : 'T';
                v = t;
                break;
            }
            case 'U': snprintf (t, sizeof t, "%u", o.owner ? f->uid : 0); v = t; break;
            case 'G': if (f->flags & FF_SKIP_GROUP || !o.group) strcpy (t, "DEFAULT"); else snprintf (t, sizeof t, "%u", f->gid); v = t; break;
            case 'p': snprintf (t, sizeof t, "%d", (int) getpid ()); v = t; break;
            case 'm': v = ""; break;
            case 'h': case 'a': case 'u': case 'P':     /* only a daemon knows them */
                snprintf (t, sizeof t, o.server ? "" : "%%%c", *p); v = t; break;
            case 'C': {
                const unsigned char *s = o.checksum ? f->sum : sum;
                int type = o.checksum ? o.sum_flist : o.sum_file;
                int k = rs_hash_len (type);
                static const unsigned char zero[RS_SUM_MAX];
                if (!s && o.dry_run)
                    s = zero;
                t[0] = 0;
                if (S_ISREG (f->mode) && s && (o.checksum || it & IT_TRANSFER))
                    for (int i = 0; i < k; i++)
                        snprintf (t + 2 * i, 3, "%02x", s[type >= CS_XXH64 ? k - 1 - i : i]);
                else {
                    memset (t, ' ', (size_t) k * 2);
                    t[2 * k] = 0;
                }
                v = t;
                break;
            }
            case '%': v = "%"; break;
            default: v = own = rs_fmt ("%.*s", (int) (p - start + 1), start);
        }
        o.human = was;
        size_t n = strlen (v);
        while (!left && n < width) {
            rs_adds (&b, " ");
            n++;
        }
        rs_adds (&b, v);
        while (left && n < width) {
            rs_adds (&b, " ");
            n++;
        }
        free (own);
    }
    rs_adds (&b, "\n");
    rs_say (kind, b.d, b.n);
    free (b.d);
}

static int
rs_format_late (const char *f)
{
    /* the numbers of %b, %c and %C are known after the transfer only */
    for (; f && (f = strchr (f, '%')); f++) {
        const char *p = f + 1;
        while (*p == '\'' || *p == '-' || isdigit ((unsigned char) *p))
            p++;
        if (*p == 'b' || *p == 'c' || *p == 'C')
            return 1;
    }
    return 0;
}

/* Show a file, on the client's side only. LATE: after the data. */
static void
rs_show_file (const rs_file *f, unsigned it, const char *name2, int late, int64_t bytes, int64_t checksums, const unsigned char *sum)
{
    static int late_format = -1;
    if (late_format < 0) {
        late_format = rs_format_late (o.out_format);
    }
    if (o.server && (!rs_log || o.dry_run))
        return;
    int data = it & IT_TRANSFER && !o.dry_run;
    const char *op = rs_role == ROLE_SENDER ? "send" : "recv";
    if (!o.server && o.out_format && (!data || late == late_format)) {
        fflush (stdout);
        FILE *keep = rs_log;
        rs_log = NULL;
        rs_log_format (M_INFO, o.out_format, op, f, name2, it, bytes, checksums, sum);
        rs_log = keep;
    }
    if (rs_log && !(o.dry_run && it & IT_TRANSFER) && (!data || late) && (it & (IT_SHOWN | IT_LOCAL)))
        rs_log_format (M_LOG, o.log_format ? o.log_format : "%i %n%L", op, f, name2, it, bytes, checksums, sum);
}

/* A file that is not transferred: worth a line? */
static void
rs_show_item (const rs_file *f, unsigned it, const char *name2)
{
    unsigned seen = it & (IT_SHOWN & 0xffff & ~(unsigned) IT_TRANSFER);
    int letters = o.out_format && strstr (o.out_format, "%i") != NULL;
    if (o.server && !rs_log)
        return;
    if (o.server && seen && (!o.log_format || strstr (o.log_format, "%i")))
        letters = 1;
    if ((letters && (seen || o.itemize > 1 || o.info[I_NAME] > 1 || (o.out_format && strstr (o.out_format, "%i%I"))))
        || (it & IT_LOCAL && seen) || *name2 || (S_ISDIR (f->mode) && seen))
        rs_show_file (f, it, name2, 0, 0, 0, NULL);
}

static void
rs_show_deleted (const char *name, int is_dir)
{
    if (o.server)
        ;
    else if (o.out_format && (strstr (o.out_format, "%i") || strstr (o.out_format, "%o"))) {
        rs_file f = { .name = (char *) (uintptr_t) name, .mode = is_dir ? S_IFDIR | 0755 : S_IFREG | 0644 };
        char *fmt = rs_dup (o.out_format), *l = strstr (fmt, "%L");
        if (l)
            memmove (l, l + 2, strlen (l + 2) + 1);
        FILE *keep = rs_log;
        rs_log = NULL;
        rs_log_format (M_INFO, fmt, "del.", &f, NULL, IT_DELETED, 0, 0, NULL);
        rs_log = keep;
        free (fmt);
    } else if (o.info[I_DEL] || o.out_format) {
        FILE *keep = rs_log;
        rs_log = NULL;
        rs_msg (M_INFO, "deleting %s%s\n", name, is_dir ? "/" : "");
        rs_log = keep;
    }
    if (rs_log && !o.dry_run) {
        const char *form = o.log_format ? o.log_format : "%i %n%L";
        if (strstr (form, "%i") || strstr (form, "%o")) {
            rs_file f = { .name = (char *) (uintptr_t) name, .mode = is_dir ? S_IFDIR | 0755 : S_IFREG | 0644 };
            rs_log_format (M_LOG, form, "del.", &f, NULL, IT_DELETED, 0, 0, NULL);
        } else
            rs_msg (M_LOG, "deleting %s%s\n", name, is_dir ? "/" : "");
    }
}

/* ----- progress ----- */

static struct {
    int64_t start_ms, last_ms;
    int64_t base;                       /* what was there at the start */
    struct { int64_t ms, at; } past[5];
    int newest, oldest, begun;          /* begun: this file has a line */
} rs_pg;

static int64_t rs_dealt;                /* entries gone through */
static int32_t rs_now_ndx;

static void
rs_progress_line (int64_t at, int64_t size, int last)
{
    int64_t now = rs_ms (), from_ms, from_at;
    char eta[32], tail[96] = "  ";
    if (last) {
        from_ms = rs_pg.start_ms;
        from_at = rs_pg.base;
    } else {
        from_ms = rs_pg.past[rs_pg.oldest].ms;
        from_at = rs_pg.past[rs_pg.oldest].at;
    }
    double secs = (double) (now > from_ms ? now - from_ms : 1) / 1000.0;
    double rate = secs > 0 ? (double) (at - from_at) / secs / 1024.0 : 0;
    double left = last ? (double) (now - rs_pg.start_ms) / 1000.0
                  : rate > 0 ? (double) (size - at) / rate / 1024.0 : 0;
    const char *unit = "kB/s";
    if (rate > 1024 * 1024) {
        rate /= 1024.0 * 1024.0;
        unit = "GB/s";
    } else if (rate > 1024) {
        rate /= 1024.0;
        unit = "MB/s";
    }
    if (left < 0 || left > 9999.0 * 3600)
        strcpy (eta, "  ??:??:??");
    else {
        int s = (int) left;
        snprintf (eta, sizeof eta, "%4d:%02d:%02d", s / 3600, s / 60 % 60, s % 60);
    }
    if (last) {
        snprintf (tail, sizeof tail, " (xfr#%d, %s-chk=%lld/%lld)%s", rs_xfer_no,
                  rs_flist_eof ? "to" : "ir", (long long) (rs_file_total - rs_dealt - 1 < 0 ? 0 : rs_file_total - rs_dealt - 1),
                  (long long) rs_file_total, o.info[I_PROGRESS] > 1 ? "" : "\n");
    }
    int pct = size == at ? 100 : size ? (int) (100.0 * (double) at / (double) size) : 100;
    fflush (stderr);
    printf ("\r%15s %3d%% %7.2f%s %s%s", rs_n (at), pct, rate, unit, eta, tail);
    fflush (stdout);
    rs_pg_open = !last || o.info[I_PROGRESS] > 1;
}

static void
rs_progress_from (int64_t now, int64_t at)
{
    rs_pg.start_ms = rs_pg.last_ms = now;
    rs_pg.base = at;
    for (int i = 0; i < 5; i++) {
        rs_pg.past[i].ms = now;
        rs_pg.past[i].at = at;
    }
    rs_pg.newest = rs_pg.oldest = 0;
}

static void
rs_progress (int64_t at, int64_t size)
{
    int64_t now;
    if (o.server || !o.info[I_PROGRESS] || (!size && o.info[I_PROGRESS] < 2))
        return;
    if (o.info[I_PROGRESS] > 1) {
        at += rs_sent.done;
        size = rs_total_size;
    }
    now = rs_ms ();
    if (!rs_pg.begun) {
        rs_pg.begun = 1;
        if (!rs_pg.start_ms)
            rs_progress_from (now, at);
        rs_progress_line (at, size, 0);
        return;
    }
    if (now - rs_pg.last_ms < 1000)
        return;
    rs_pg.last_ms = now;
    rs_pg.newest = (rs_pg.newest + 1) % 5;
    if (rs_pg.newest == rs_pg.oldest)
        rs_pg.oldest = (rs_pg.oldest + 1) % 5;
    rs_pg.past[rs_pg.newest].ms = now;
    rs_pg.past[rs_pg.newest].at = at;
    rs_progress_line (at, size, 0);
}

static void
rs_progress_end (int64_t size)
{
    if (o.server || !o.info[I_PROGRESS]) {
        rs_sent.done += size;
        return;
    }
    rs_xfer_no++;
    if (o.info[I_PROGRESS] < 2) {
        if (!rs_pg.begun && size)
            rs_progress (size, size);
        if (!rs_pg.start_ms)
            rs_progress_from (rs_ms (), 0);
        rs_progress_line (size, size, 1);
        /* the next one is measured from here */
        rs_progress_from (rs_ms (), 0);
        rs_pg.begun = 0;
    } else {
        if (!rs_pg.begun)
            rs_progress (0, size);
        rs_sent.done += size;
        rs_progress_line (rs_sent.done, rs_total_size, 1);
    }
}

/* The whole transfer is over: its line is shown once more for each piece of
   the list, or for each of the three rounds without pieces. */
static void
rs_progress_over (void)
{
    if (o.server || o.info[I_PROGRESS] < 2)
        return;
    if (!rs_pg.start_ms)
        rs_progress_from (rs_ms (), 0);
    rs_dealt = rs_file_total;           /* nothing is left to look at */
    for (int i = rs_inc ? rs_lists_n : 3; i > 0; i--)
        rs_progress_line (rs_sent.done, rs_total_size, 1);
    putchar ('\n');
    fflush (stdout);
    rs_pg_open = 0;
}

/* ----- numbers ----- */

static const char *
rs_kinds (int64_t reg, int64_t dir, int64_t link, int64_t dev, int64_t special)
{
    static char ring[4][200];
    static int at;
    char *s = ring[at++ & 3];
    int human = o.human;
    if (o.human > 1)
        o.human = 1;                    /* counts are never shortened */
    int64_t total = reg + dir + link + dev + special;
    const struct { const char *name; int64_t n; } part[] = {
        { "reg", reg }, { "dir", dir }, { "link", link }, { "dev", dev }, { "special", special }
    };
    int n = snprintf (s, sizeof ring[0], "%s", rs_n (total));
    int some = 0;
    for (size_t i = 0; i < 5; i++)
        if (part[i].n)
            n += snprintf (s + n, sizeof ring[0] - (size_t) n, "%s%s: %s", some++ ? ", " : " (", part[i].name, rs_n (part[i].n));
    if (some)
        snprintf (s + n, sizeof ring[0] - (size_t) n, ")");
    o.human = human;
    return s;
}

/* The last line of a log. */
static void
rs_log_end (void)
{
    if (rs_log && (o.server || o.info[I_STATS] < 1))
        rs_msg (M_LOG, "sent %lld bytes  received %lld bytes  total size %lld\n", (long long) rs_total_out,
                (long long) rs_total_in, (long long) rs_total_size);
}

static void
rs_summary (void)
{
    time_t end = time (NULL);
    uint64_t all = rs_total_out + rs_total_in;
    if (o.server)
        return;
    if (rs_pg_open)
        putchar ('\n');
    rs_pg_open = 0;
    if (o.info[I_STATS] >= 2) {
        rs_msg (M_INFO, "\n");
        rs_msg (M_INFO, "Number of files: %s\n", rs_kinds (rs_count.reg, rs_count.dir, rs_count.link, rs_count.dev, rs_count.special));
        rs_msg (M_INFO, "Number of created files: %s\n", rs_kinds (rs_made.reg, rs_made.dir, rs_made.link, rs_made.dev, rs_made.special));
        rs_msg (M_INFO, "Number of deleted files: %s\n", rs_kinds (rs_deleted.reg, rs_deleted.dir, rs_deleted.link, rs_deleted.dev, rs_deleted.special));
        rs_msg (M_INFO, "Number of regular files transferred: %s\n", rs_n (rs_sent.files));
        rs_msg (M_INFO, "Total file size: %s bytes\n", rs_n (rs_total_size));
        rs_msg (M_INFO, "Total transferred file size: %s bytes\n", rs_n (rs_sent.size));
        rs_msg (M_INFO, "Literal data: %s bytes\n", rs_n (rs_data.literal));
        rs_msg (M_INFO, "Matched data: %s bytes\n", rs_n (rs_data.matched));
        rs_msg (M_INFO, "File list size: %s\n", rs_n (rs_role == ROLE_SENDER || o.read_batch ? 0 : (int64_t) rs_flist_bytes));
        rs_msg (M_INFO, "File list generation time: %s seconds\n", rs_num (0, 3, (double) rs_flist_make_ms / 1000));
        rs_msg (M_INFO, "File list transfer time: %s seconds\n", rs_num (0, 3, (double) rs_flist_send_ms / 1000));
        rs_msg (M_INFO, "Total bytes sent: %s\n", rs_n ((int64_t) rs_total_out));
        rs_msg (M_INFO, "Total bytes received: %s\n", rs_n ((int64_t) rs_total_in));
    }
    if (o.info[I_STATS] >= 1) {
        rs_msg (M_INFO, "\n");
        rs_msg (M_INFO, "sent %s bytes  received %s bytes  %s bytes/sec\n", rs_n ((int64_t) rs_total_out),
                rs_n ((int64_t) rs_total_in), rs_num (0, 2, (double) all / (0.5 + (double) (end - rs_start))));
        rs_msg (M_INFO, "total size is %s  speedup is %s%s\n", rs_n (rs_total_size),
                rs_num (0, 2, all ? (double) rs_total_size / (double) all : 0), o.only_batch ? " (BATCH ONLY)" : o.dry_run ? " (DRY RUN)" : "");
    }
    rs_log_end ();
    fflush (stdout);
}

#endif
