/* SPDX-License-Identifier: MIT */
/* rsync: the stream between the two sides. Data and messages share it in
   frames of a four-byte head (length, and 7 plus the kind of message). */
#ifndef BASHOS_RSYNC_IO_H
#define BASHOS_RSYNC_IO_H

#include "rsync/rsync-base.h"
#include "byte-order.h"

#define RS_OUT_MAX 65536                /* data held back before it is sent */
#define RS_IN_MAX (1024 * 1024)         /* data taken in while a write waits */

static struct {
    int in, out;                        /* -1: none */
    int in_mux, out_mux;
    rs_buf raw;                         /* from IN, not looked at yet */
    size_t pos;
    size_t left;                        /* data left in the present frame */
    rs_buf data;                        /* data not framed yet */
    rs_buf wire;                        /* framed, ready to go */
    uint64_t got, sent;
    uint64_t data_in, data_out;          /* payload without multiplex headers */
    int eof, dead;                      /* nothing more comes / nobody listens */
    const unsigned char *mem;           /* read from here instead (list pieces) */
    size_t mem_left;
    rs_buf *tee;                        /* keep a copy of what is read */
    int ending;                         /* the end of the stream is expected */
} io = { .in = -1, .out = -1 };

static FILE *rs_log;
static FILE *rs_batch;
static int rs_record_in, rs_record_out, rs_batch_alone;
static int rs_requests = -1;            /* generator to receiver during replay */
static void rs_record (const void *p, size_t n);
static int rs_exiting;

static void rs_message (int kind, char *text, size_t n);
static void rs_flush (void);
static void rs_frame (int kind, const void *p, size_t n);

/* ----- messages ----- */

/* Text from file names can hold anything: show what is not printable as
   \#ooo, unless -8 leaves the high half alone. */
static void
rs_print (FILE *f, const char *s, size_t n)
{
    mbstate_t st;
    memset (&st, 0, sizeof st);
    while (n) {
        unsigned char c = (unsigned char) *s;
        if (c == '\\' && n > 4 && s[1] == '#' && isdigit ((unsigned char) s[2])
            && isdigit ((unsigned char) s[3]) && isdigit ((unsigned char) s[4])) {
            fprintf (f, "\\#%03o", c);
        } else if (c < 0x80) {
            if (c >= 32 && c != 127)
                putc (c, f);
            else if ((c == '\n' && n == 1) || c == '\t' || c == '\r')
                putc (c, f);
            else
                fprintf (f, "\\#%03o", c);
        } else if (o.eight_bit)
            putc (c, f);
        else {
            wchar_t w;
            size_t k = MB_CUR_MAX > 1 ? mbrtowc (&w, s, n, &st) : (size_t) -1;
            if (k != (size_t) -1 && k != (size_t) -2 && k > 1) {
                fwrite (s, 1, k, f);
                s += k;
                n -= k;
                continue;
            }
            memset (&st, 0, sizeof st);
            fprintf (f, "\\#%03o", c);
        }
        s++;
        n--;
    }
}

static void
rs_log_line (const char *s, size_t n)
{
    static int fresh = 1;
    if (!rs_log)
        return;
    while (n) {
        const char *nl = memchr (s, '\n', n);
        size_t k = nl ? (size_t) (nl - s) + 1 : n;
        if (fresh) {
            time_t now = time (NULL);
            char t[32];
            if (k == 1)
                break;
            strftime (t, sizeof t, "%Y/%m/%d %H:%M:%S", localtime (&now));
            fprintf (rs_log, "%s [%d] ", t, (int) getpid ());
        }
        rs_print (rs_log, s, k);
        fresh = nl != NULL;
        s += k;
        n -= k;
    }
    fflush (rs_log);
}

static void rs_signal_check (void);      /* in rsync-main.h */

static int rs_pg_open;                  /* a progress line has no end yet */
static int rs_line_open;                /* "file list ... " waits for its end */

/* Show a message on the client's side, or pass it towards there. */
static void
rs_say (int kind, const char *s, size_t n)
{
    if (kind == M_ERROR_XFER)
        rs_xfer_error = 1;
    if (kind == M_LOG) {
        rs_log_line (s, n);
        return;
    }
    if (o.quiet && (kind == M_INFO || kind == M_CLIENT))
        return;
    if (o.server && kind != M_INFO && kind != M_CLIENT)
        rs_log_line (s, n);
    if (o.server && io.out >= 0 && io.out_mux && !io.dead) {
        /* A message that fits no frame does not exist; cut a silly one. */
        if (n > 0xffff)
            n = 0xffff;
        rs_frame (kind, s, n);
        return;
    }
    FILE *f = kind == M_INFO || kind == M_CLIENT ? stdout : stderr;
    if (o.stderr_mode == 'a')
        f = stderr;
    else if (o.stderr_mode == 'c' && kind != M_INFO && kind != M_CLIENT)
        f = stderr;
    if (o.server)
        f = stderr;
    if (f == stderr) {
        fflush (stdout);
    }
    if (rs_line_open)
        fputc ('\n', f);
    rs_line_open = 0;
    if (rs_pg_open && !(n == 1 && *s == '\n'))
        putchar ('\n');
    rs_pg_open = 0;
    rs_print (f, s, n);
    if (f == stderr)
        fflush (stderr);
    if (kind != M_CLIENT)
        rs_log_line (s, n);
}

static void
rs_msg (int kind, const char *fmt, ...)
{
    va_list ap;
    char fixed[1024], *s = fixed;
    va_start (ap, fmt);
    int n = vsnprintf (fixed, sizeof fixed, fmt, ap);
    va_end (ap);
    if (n < 0)
        return;
    if ((size_t) n >= sizeof fixed) {
        s = malloc ((size_t) n + 1);
        if (!s)
            return;
        va_start (ap, fmt);
        vsnprintf (s, (size_t) n + 1, fmt, ap);
        va_end (ap);
    }
    rs_say (kind, s, (size_t) n);
    if (s != fixed)
        free (s);
}

/* "WHAT "PATH" failed: reason (errno)". */
static void
rs_fail (int kind, const char *what, const char *path)
{
    int e = errno;
    char *full = rs_full (path);
    int call = !strcmp (what, "readlink_stat");
    rs_msg (kind, "rsync: [%s] %s%s\"%s\"%s%s: %s (%d)\n", rs_whoami (), what, call ? "(" : " ", full, call ? ")" : "",
            strstr (what, "failed") ? "" : " failed", strerror (e), e);
    free (full);
    errno = e;
}

static void rs_cleanup (int code);      /* in rsync-main.h: temporary files, children */

static void
rs_exit (int code, const char *where)
{
    if (rs_exiting++)
        _exit (code);
    rs_cleanup (code);
    if (code && where) {
        rs_msg (code == RX_VANISHED ? M_WARNING : M_ERROR,
                "rsync %s: %s (code %d) at %s [%s=%s]\n",
                code == RX_VANISHED ? "warning" : "error",
                rs_exit_text (code), code, where, rs_whoami (), RS_VERSION);
        if (io.out >= 0 && io.out_mux && !io.dead && (o.server || rs_role == ROLE_RECEIVER)) {
            unsigned char b[4] = { (unsigned char) code, 0, 0, 0 };
            rs_frame (M_ERROR_EXIT, b, 4);
        }
    }
    if (io.out >= 0 && !io.dead)
        rs_flush ();
    fflush (stdout);
    fflush (stderr);
    if (rs_log)
        fflush (rs_log);
    _exit (code);
}

static void
rs_protocol_error (const char *what)
{
    rs_msg (M_ERROR, "%s [%s]\n", what, rs_whoami ());
    rs_exit (RX_PROTOCOL, "io.c(1500)");
}

/* ----- reading and writing ----- */

static time_t rs_last_io;

static void
rs_frame (int kind, const void *p, size_t n)
{
    unsigned char h[4];
    bos_put_le32 (h, (uint32_t) n | (uint32_t) (kind + 7) << 24);
    rs_add (&io.wire, h, 4);
    rs_add (&io.wire, p, n);
    io.sent += 4 + n;
}

/* Take what IN has now into the raw buffer. */
static void
rs_take (void)
{
    rs_signal_check ();
    if (io.pos == io.raw.n)
        io.pos = io.raw.n = 0;
    else if (io.pos > 256 * 1024) {
        memmove (io.raw.d, io.raw.d + io.pos, io.raw.n - io.pos);
        io.raw.n -= io.pos;
        io.pos = 0;
    }
    rs_room (&io.raw, 65536);
    ssize_t n;
    do
        n = read (io.in, io.raw.d + io.raw.n, 65536);
    while (n < 0 && errno == EINTR);
    if (n < 0 && errno == EAGAIN)
        return;
    if (n <= 0) {
        io.eof = 1;
        return;
    }
    io.raw.n += (size_t) n;
    io.got += (uint64_t) n;
    rs_last_io = time (NULL);
}

static void
rs_timeout_check (void)
{
    rs_signal_check ();
    time_t now = time (NULL);
    if (o.stop_at && now >= o.stop_at) {
        rs_msg (M_ERROR, "stopping at requested limit\n");
        rs_exit (RX_TIMEOUT, "io.c(844)");
    }
    if (o.timeout && now - rs_last_io >= o.timeout && !(rs_role == ROLE_GENERATOR)) {
        if (!o.server)
            rs_msg (M_ERROR, "[%s] io timeout after %d seconds -- exiting\n", rs_whoami (), (int) (now - rs_last_io));
        rs_exit (RX_TIMEOUT, "io.c(248)");
    }
}

static int
rs_wait_ms (void)
{
    return o.timeout || o.stop_at ? 1000 : 2000;     /* never for good: a signal may just have come */
}

/* Every process of a side that is silent for long says so, if there is a
   limit on silence. */
static void
rs_keepalive (void)
{
    static time_t said;
    time_t now;
    if (!o.timeout || !io.out_mux || io.out < 0 || io.dead || rs_role == ROLE_RECEIVER)
        return;
    now = time (NULL);
    if (!said)
        said = now;
    if (now - said < (o.timeout + 1) / 2)
        return;
    said = now;
    rs_frame (M_NOOP, "", 0);
    rs_flush ();
}

static void
rs_pace (size_t n)
{
    static struct timeval since;
    static int64_t debt;
    struct timeval now;
    if (o.bwlimit <= 0)
        return;
    gettimeofday (&now, NULL);
    if (since.tv_sec) {
        int64_t us = (now.tv_sec - since.tv_sec) * 1000000LL + now.tv_usec - since.tv_usec;
        debt -= us * o.bwlimit / 1000000;
        if (debt < 0)
            debt = 0;
    }
    since = now;
    debt += (int64_t) n;
    if (debt > o.bwlimit / 10) {
        struct timespec t = { debt / o.bwlimit, (long) (debt % o.bwlimit * 1000000000.0 / (double) o.bwlimit) };
        nanosleep (&t, NULL);
    }
}

/* Send all that waits. While the other side does not take it, go on
   reading what it says, or both would wait for ever. */
static void
rs_flush (void)
{
    size_t at = 0;
    if (io.data.n) {
        if (io.out_mux) {
            for (size_t i = 0; i < io.data.n; ) {
                size_t k = io.data.n - i > 0xffffff ? 0xffffff : io.data.n - i;
                rs_frame (M_DATA, io.data.d + i, k);
                i += k;
            }
        } else {
            rs_add (&io.wire, io.data.d, io.data.n);
            io.sent += io.data.n;
        }
        io.data.n = 0;
    }
    while (at < io.wire.n && !io.dead) {
        size_t want = io.wire.n - at;
        if (o.bwlimit > 0 && want > 4096)
            want = 4096;
        ssize_t n = write (io.out, io.wire.d + at, want);
        if (n > 0) {
            at += (size_t) n;
            rs_last_io = time (NULL);
            rs_pace ((size_t) n);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno != EAGAIN) {
            io.dead = 1;
            if (rs_exiting)
                break;
            if (rs_role == ROLE_RECEIVER)
                _exit (RX_STREAMIO);
            if (errno != EPIPE && errno != ECONNRESET) {
                rs_msg (M_ERROR, "rsync: [%s] write error: %s (%d)\n", rs_whoami (), strerror (errno), errno);
                rs_exit (RX_STREAMIO, "io.c(848)");
            }
            /* the reason may be among the messages that are still to come */
            break;
        }
        struct pollfd p[2] = { { io.out, POLLOUT, 0 }, { io.in, POLLIN, 0 } };
        int two = io.in >= 0 && !io.eof
                  && (rs_role == ROLE_GENERATOR || io.raw.n - io.pos < RS_IN_MAX);
        poll (p, two ? 2 : 1, rs_wait_ms ());
        if (two && p[1].revents)
            rs_take ();
        if (!rs_exiting)
            rs_timeout_check ();
    }
    io.wire.n = 0;
}

static void rs_stream_end (void) __attribute__ ((noreturn));

/* Wait for more input; before that, send what the other side waits for. */
static void
rs_fill (void)
{
    if (io.eof)
        rs_stream_end ();
    struct pollfd p = { io.in, POLLIN, 0 };
    /* A local sender hands off pending data before reading more requests. */
    if ((rs_local && rs_role == ROLE_SENDER) || poll (&p, 1, 0) == 0) {
        size_t had = io.raw.n - io.pos;
        if (io.out >= 0 && !io.dead && (io.data.n || io.wire.n))
            rs_flush ();
        fflush (stdout);
        if (io.raw.n - io.pos > had || io.eof)
            return;                     /* it came while that went out */
        while (poll (&p, 1, rs_wait_ms ()) <= 0) {
            rs_timeout_check ();
            rs_keepalive ();
        }
    }
    rs_take ();
}

static void
rs_raw (void *to, size_t n)
{
    char *t = to;
    while (n) {
        size_t have = io.raw.n - io.pos;
        if (!have) {
            rs_fill ();
            continue;
        }
        if (have > n)
            have = n;
        memcpy (t, io.raw.d + io.pos, have);
        io.pos += have;
        t += have;
        n -= have;
    }
}

/* Read the head of the next frame; take care of a message. */
static void
rs_next_frame (void)
{
    unsigned char h[4];
    rs_raw (h, 4);
    uint32_t v = bos_le32 (h);
    size_t n = v & 0xffffff;
    int kind = (int) (v >> 24) - 7;
    if (kind == M_DATA) {
        io.left = n;
        return;
    }
    if (n > (kind == M_OWN_FLIST || kind == M_OWN_PART ? 0xffffffu : 0x10000u) || kind < 0) {
        rs_msg (M_ERROR, "unexpected tag %d [%s]\n", kind, rs_whoami ());
        rs_exit (RX_STREAMIO, "io.c(1762)");
    }
    char *text = rs_alloc (n + 1);
    rs_raw (text, n);
    rs_message (kind, text, n);
    free (text);
}

static void
rs_read (void *to, size_t n)
{
    char *t = to;
    if (io.mem) {
        if (n > io.mem_left)
            rs_protocol_error ("file list piece is too short");
        memcpy (to, io.mem, n);
        io.mem += n;
        io.mem_left -= n;
        return;
    }
    if (io.tee)
        rs_room (io.tee, n + 1);
    if (!io.in_mux) {
        rs_raw (to, n);
    } else
        for (size_t want = n; want; ) {
            if (!io.left) {
                rs_next_frame ();
                continue;
            }
            size_t k = want < io.left ? want : io.left;
            rs_raw (t, k);
            t += k;
            want -= k;
            io.left -= k;
        }
    if (io.tee)
        rs_add (io.tee, to, n);
    io.data_in += n;
    if (rs_record_in)
        rs_record (to, n);
}

/* Look after messages that are here already, without waiting. */
static void
rs_poll_messages (void)
{
    while (!io.left && io.in >= 0) {
        if (io.raw.n == io.pos) {
            struct pollfd p = { io.in, POLLIN, 0 };
            if (io.eof || poll (&p, 1, 0) <= 0)
                return;
            rs_take ();
            if (io.raw.n == io.pos)
                return;
        }
        rs_next_frame ();
    }
}

static void
rs_write (const void *p, size_t n)
{
    if (rs_record_out)
        rs_record (p, n);
    if (rs_batch_alone || (o.read_batch && rs_role == ROLE_GENERATOR))
        return;
    io.data_out += n;
    if (io.data.n && io.data.n + n > RS_OUT_MAX)
        rs_flush ();
    rs_add (&io.data, p, n);
    if (io.data.n > RS_OUT_MAX)
        rs_flush ();
}

/* ----- numbers ----- */

static void rs_w8 (int v) { unsigned char c = (unsigned char) v; rs_write (&c, 1); }
static void rs_w32 (uint32_t v) { unsigned char b[4]; bos_put_le32 (b, v); rs_write (b, 4); }
static void rs_w16 (int v) { unsigned char b[2] = { (unsigned char) v, (unsigned char) (v >> 8) }; rs_write (b, 2); }
static int rs_r8 (void) { unsigned char c; rs_read (&c, 1); return c; }
static uint32_t rs_r32 (void) { unsigned char b[4]; rs_read (b, 4); return bos_le32 (b); }
static int rs_r16 (void) { unsigned char b[2]; rs_read (b, 2); return b[0] | b[1] << 8; }

/* A number of at least MIN and at most MAX bytes. The first byte holds the
   top bits of the number, below as many ones as there are bytes past MIN. */
static size_t
rs_var_put (unsigned char *out, uint64_t v, int min, int max)
{
    int cnt = max;
    unsigned char b[9] = { 0 };
    for (int i = 0; i < max; i++)
        b[i + 1] = (unsigned char) (v >> 8 * i);
    while (cnt > min && !b[cnt])
        cnt--;
    unsigned bit = 1u << (7 - cnt + min);
    if (b[cnt] >= bit) {
        cnt++;
        b[0] = (unsigned char) ~(bit - 1);
    } else if (cnt > min)
        b[0] = (unsigned char) (b[cnt] | ~(bit * 2 - 1));
    else
        b[0] = b[cnt];
    memcpy (out, b, (size_t) cnt);
    return (size_t) cnt;
}

static void
rs_wvar (uint32_t v)
{
    unsigned char b[9];
    rs_write (b, rs_var_put (b, v, 1, 4));
}

static void
rs_wlong (uint64_t v, int min)
{
    unsigned char b[9];
    rs_write (b, rs_var_put (b, v, min, 8));
}

static uint64_t
rs_var_get (int min, int max)
{
    unsigned char b[9] = { 0 }, t[8];
    int first, extra = 0;
    rs_read (t, (size_t) min);
    first = t[0];
    memcpy (b, t + 1, (size_t) min - 1);
    while (extra < 6 && first & (0x80 >> extra))
        extra++;
    if (min + extra > max + 1) {
        rs_msg (M_ERROR, "Overflow in read_var%s()\n", max == 4 ? "int" : "long");
        rs_exit (RX_STREAMIO, "io.c(1846)");
    }
    if (extra) {
        rs_read (b + min - 1, (size_t) extra);
        b[min - 1 + extra] = (unsigned char) (first & ((1 << (8 - extra)) - 1));
    } else
        b[min - 1] = (unsigned char) first;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t) b[i] << 8 * i;
    return v;
}

static uint32_t rs_rvar (void) { return (uint32_t) rs_var_get (1, 4); }
static int64_t rs_rlong (int min) { return (int64_t) rs_var_get (min, 8); }

/* A count or length that has to lie between 0 and MAX. */
static int
rs_rlen (int max, const char *what)
{
    int32_t v = (int32_t) rs_rvar ();
    if (v < 0 || v > max) {
        rs_msg (M_ERROR, "%s is out of range: %d [%s]\n", what, (int) v, rs_whoami ());
        rs_exit (RX_PROTOCOL, "io.c(1860)");
    }
    return v;
}

/* File numbers are sent as steps from the last one. */
#define NDX_DONE (-1)
#define NDX_FLIST_EOF (-2)
#define NDX_DEL_STATS (-3)
#define NDX_FLIST (-101)

typedef struct { int32_t pos, neg; } rs_ndx;
static rs_ndx rs_ndx_in = { -1, 1 }, rs_ndx_out = { -1, 1 };

static void
rs_wndx (int32_t n)
{
    unsigned char b[6];
    size_t k = 0;
    int32_t step;
    if (n >= 0) {
        step = n - rs_ndx_out.pos;
        rs_ndx_out.pos = n;
    } else if (n == NDX_DONE) {
        rs_w8 (0);
        return;
    } else {
        b[k++] = 0xff;
        n = -n;
        step = n - rs_ndx_out.neg;
        rs_ndx_out.neg = n;
    }
    if (step > 0 && step < 0xfe)
        b[k++] = (unsigned char) step;
    else if (step < 0 || step > 0x7fff) {
        b[k++] = 0xfe;
        b[k++] = (unsigned char) (n >> 24 | 0x80);
        b[k++] = (unsigned char) n;
        b[k++] = (unsigned char) (n >> 8);
        b[k++] = (unsigned char) (n >> 16);
    } else {
        b[k++] = 0xfe;
        b[k++] = (unsigned char) (step >> 8);
        b[k++] = (unsigned char) step;
    }
    rs_write (b, k);
}

static int32_t
rs_rndx (void)
{
    int c = rs_r8 (), neg = 0;
    int32_t *last = &rs_ndx_in.pos;
    if (!c)
        return NDX_DONE;
    if (c == 0xff) {
        c = rs_r8 ();
        neg = 1;
        last = &rs_ndx_in.neg;
    }
    uint32_t n;
    if (c == 0xfe) {
        int hi = rs_r8 ();
        if (hi & 0x80) {
            unsigned char b[3];
            rs_read (b, 3);
            n = (uint32_t) (hi & 0x7f) << 24 | b[0] | (uint32_t) b[1] << 8 | (uint32_t) b[2] << 16;
        } else
            n = (uint32_t) (hi << 8 | rs_r8 ()) + (uint32_t) *last;
    } else
        n = (uint32_t) c + (uint32_t) *last;
    if (n > 0x7fffffff)
        rs_protocol_error ("Invalid file index");
    *last = (int32_t) n;
    return neg ? -(int32_t) n : (int32_t) n;
}

/* Names agreed on at the start: a length of one or two bytes, and text. */
static void
rs_wstring (const char *s, size_t n)
{
    if (n > 0x7f)
        rs_w8 ((int) (n >> 8) | 0x80);
    rs_w8 ((int) (n & 0xff));
    rs_write (s, n);
}

static char *
rs_rstring (size_t max)
{
    size_t n = (size_t) rs_r8 ();
    if (n & 0x80)
        n = (n & 0x7f) << 8 | (size_t) rs_r8 ();
    if (n > max)
        rs_protocol_error ("over-long string received");
    char *s = rs_alloc (n + 1);
    rs_read (s, n);
    return s;
}

#endif
