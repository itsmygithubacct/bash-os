/* SPDX-License-Identifier: MIT */
/* _git/proto.c — pkt-line framing, and the shape of protocol v2. See
 * proto.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"

#include "idset.h"
#include "odb.h"
#include "proto.h"

unsigned bgit_pkt_timeout;

/* ---- reading ------------------------------------------------------------ */

void
bgit_pkt_from_fd (bgit_pkt_reader *reader, int fd)
{
    memset (reader, 0, sizeof *reader);
    reader->fd = fd;
}

void
bgit_pkt_from_memory (bgit_pkt_reader *reader, const unsigned char *data,
                      size_t len)
{
    memset (reader, 0, sizeof *reader);
    reader->fd = -1;
    reader->buf = (unsigned char *) data;
    reader->len = len;
}

void
bgit_pkt_release (bgit_pkt_reader *reader)
{
    if (reader->owns) free (reader->buf);
    memset (reader, 0, sizeof *reader);
    reader->fd = -1;
}

/* Make sure WANT bytes past the read point are in hand, reading more when
   they are not. Returns 0, or -1 when the stream ends first. */
static int
bgit_pkt_fill (bgit_pkt_reader *reader, size_t want)
{
    if (reader->len - reader->at >= want) return 0;
    if (reader->fd < 0) return -1;              /* memory holds all there is */

    /* Make room by dropping what has been used. */
    if (reader->at) {
        memmove (reader->buf, reader->buf + reader->at, reader->len - reader->at);
        reader->len -= reader->at;
        reader->at = 0;
    }
    while (reader->len < want) {
        if (reader->len + 8192 > reader->cap) {
            size_t next = reader->cap ? reader->cap * 2 : 16384;
            while (next < reader->len + 8192) next *= 2;
            unsigned char *grown = realloc (reader->buf, next);
            if (!grown) return -1;
            reader->buf = grown;
            reader->cap = next;
            reader->owns = 1;
        }
        if (bgit_pkt_timeout) alarm (bgit_pkt_timeout);
        ssize_t got = read (reader->fd, reader->buf + reader->len,
                            reader->cap - reader->len);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (!got) return -1;                    /* the far end stopped */
        reader->len += (size_t) got;
    }
    return 0;
}

static int
bgit_pkt_hex (const unsigned char *four)
{
    int value = 0;
    for (int i = 0; i < 4; i++) {
        int digit;
        unsigned char c = four[i];
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return -1;
        value = value * 16 + digit;
    }
    return value;
}

int
bgit_pkt_read (bgit_pkt_reader *reader, const unsigned char **data)
{
    if (data) *data = NULL;
    if (bgit_pkt_fill (reader, 4) < 0)
        return reader->at == reader->len ? BGIT_PKT_EOF : BGIT_PKT_ERROR;
    int length = bgit_pkt_hex (reader->buf + reader->at);
    if (length < 0 || (length > 0 && length < 4)) {
        if (length == 1) { reader->at += 4; return BGIT_PKT_DELIM; }
        if (length == 2) { reader->at += 4; return BGIT_PKT_END; }
        return BGIT_PKT_ERROR;
    }
    if (!length) { reader->at += 4; return BGIT_PKT_FLUSH; }
    if (bgit_pkt_fill (reader, (size_t) length) < 0) return BGIT_PKT_ERROR;
    if (data) *data = reader->buf + reader->at + 4;
    reader->at += (size_t) length;
    return length - 4;
}

int
bgit_pkt_read_line (bgit_pkt_reader *reader, char **line)
{
    const unsigned char *data = NULL;
    *line = NULL;
    int length = bgit_pkt_read (reader, &data);
    if (length < 0) return length;
    while (length > 0 && (data[length - 1] == '\n' || data[length - 1] == '\r'))
        length--;
    char *copy = malloc ((size_t) length + 1);
    if (!copy) return BGIT_PKT_ERROR;
    memcpy (copy, data, (size_t) length);
    copy[length] = '\0';
    *line = copy;
    return length;
}

void
bgit_pkt_pending (const bgit_pkt_reader *reader, const unsigned char **data,
                  size_t *len)
{
    *data = reader->buf + reader->at;
    *len = reader->len - reader->at;
}

/* ---- writing ------------------------------------------------------------ */

static int
bgit_write_all (int fd, const void *data, size_t len)
{
    const char *at = data;
    while (len) {
        if (bgit_pkt_timeout) alarm (bgit_pkt_timeout);
        ssize_t put = write (fd, at, len);
        if (put < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        at += put;
        len -= (size_t) put;
    }
    return 0;
}

int
bgit_pkt_write (int fd, const void *data, size_t len)
{
    /* A packet carries its own four digits, and cannot hold more than
       65516 bytes of payload. */
    if (len + 4 > 65520) return -1;
    char header[5];
    snprintf (header, sizeof header, "%04x", (unsigned) (len + 4));
    if (bgit_write_all (fd, header, 4) < 0) return -1;
    return bgit_write_all (fd, data, len);
}

int
bgit_pkt_write_raw (int fd, const void *data, size_t len)
{
    return bgit_write_all (fd, data, len);
}

int
bgit_pkt_write_band (int fd, int channel, const void *data, size_t len)
{
    /* A packet holds 65516 bytes at most, one of which is the channel. */
    const unsigned char *at = data;
    unsigned char framed[65516];
    framed[0] = (unsigned char) channel;
    do {
        size_t take = len > sizeof framed - 1 ? sizeof framed - 1 : len;
        memcpy (framed + 1, at, take);
        if (bgit_pkt_write (fd, framed, take + 1) < 0) return -1;
        at += take;
        len -= take;
    } while (len);
    return 0;
}

int
bgit_pkt_writef (int fd, const char *format, ...)
{
    char buf[4096];
    va_list args;
    va_start (args, format);
    int len = vsnprintf (buf, sizeof buf, format, args);
    va_end (args);
    if (len < 0 || (size_t) len >= sizeof buf) return -1;
    return bgit_pkt_write (fd, buf, (size_t) len);
}

int
bgit_pkt_flush (int fd)
{
    return bgit_write_all (fd, "0000", 4);
}

int
bgit_pkt_delim (int fd)
{
    return bgit_write_all (fd, "0001", 4);
}

/* ---- where a request goes ----------------------------------------------- */

static int
bgit_proto_io_fd_write (bgit_proto_io *io, const void *data, size_t len)
{
    return bgit_write_all (io->fd, data, len);
}

static int
bgit_proto_io_fd_done (bgit_proto_io *io)
{
    (void) io;
    return 0;                      /* a pipe has already carried it */
}

void
bgit_proto_io_fd (bgit_proto_io *io, bgit_pkt_reader *reader, int fd)
{
    memset (io, 0, sizeof *io);
    io->reader = reader;
    io->fd = fd;
    io->write = bgit_proto_io_fd_write;
    io->done = bgit_proto_io_fd_done;
}

int
bgit_proto_write (bgit_proto_io *io, const void *data, size_t len)
{
    if (len + 4 > 65520) return -1;
    char header[5];
    snprintf (header, sizeof header, "%04x", (unsigned) (len + 4));
    if (io->write (io, header, 4) < 0) return -1;
    return io->write (io, data, len);
}

int
bgit_proto_writef (bgit_proto_io *io, const char *format, ...)
{
    char buf[4096];
    va_list args;
    va_start (args, format);
    int len = vsnprintf (buf, sizeof buf, format, args);
    va_end (args);
    if (len < 0 || (size_t) len >= sizeof buf) return -1;
    return bgit_proto_write (io, buf, (size_t) len);
}

int
bgit_proto_flush (bgit_proto_io *io)
{
    return io->write (io, "0000", 4);
}

int
bgit_proto_delim (bgit_proto_io *io)
{
    return io->write (io, "0001", 4);
}

int
bgit_proto_raw (bgit_proto_io *io, const void *data, size_t len)
{
    return io->write (io, data, len);
}

int
bgit_proto_done (bgit_proto_io *io)
{
    return io->done (io);
}

/* ---- protocol v2 -------------------------------------------------------- */

static int
bgit_caps_add (bgit_proto_caps *caps, char *line)
{
    char **grown = realloc (caps->lines, (caps->n + 1) * sizeof *grown);
    if (!grown) { free (line); return -1; }
    caps->lines = grown;
    caps->lines[caps->n++] = line;
    return 0;
}

void
bgit_proto_caps_release (bgit_proto_caps *caps)
{
    for (size_t i = 0; i < caps->n; i++) free (caps->lines[i]);
    free (caps->lines);
    caps->lines = NULL;
    caps->n = 0;
}

/* The lines of a v2 advertisement behind the one that names the version. */
static int
bgit_proto_read_caps (bgit_pkt_reader *reader, bgit_proto_caps *caps)
{
    char *line = strdup ("version 2");
    int length = 0;
    while (line && length >= 0) {
        if (bgit_caps_add (caps, line) < 0) line = NULL;
        else if ((length = bgit_pkt_read_line (reader, &line)) == BGIT_PKT_FLUSH) return 0;
    }
    bgit_proto_caps_release (caps);
    return -1;
}

const char *
bgit_proto_cap (const bgit_proto_caps *caps, const char *name)
{
    size_t len = strlen (name);
    for (size_t i = 1; i < caps->n; i++) {
        const char *line = caps->lines[i];
        if (strncmp (line, name, len)) continue;
        if (!line[len]) return "";
        if (line[len] == '=') return line + len + 1;
    }
    return NULL;
}

void
bgit_proto_refs_release (bgit_proto_ref *refs, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free (refs[i].name);
        free (refs[i].symref);
    }
    free (refs);
}

/* Room for LEN more bytes in a growing buffer. */
static int
bgit_proto_room (unsigned char **buf, size_t len, size_t *cap, size_t more)
{
    if (len + more <= *cap) return 0;
    size_t next = *cap ? *cap : 65536;
    while (next < len + more) next *= 2;
    unsigned char *grown = realloc (*buf, next);
    if (!grown) return -1;
    *buf = grown;
    *cap = next;
    return 0;
}

void
bgit_proto_aside_say (bgit_proto_aside *aside, const unsigned char *data,
                      size_t len)
{
    fflush (stdout);
    for (size_t i = 0; i < len; i++) {
        char c = (char) data[i];
        if (c == '\n' || aside->len + 1 >= sizeof aside->held) {
            fprintf (stderr, "remote: %.*s\n", (int) aside->len, aside->held);
            aside->len = 0;
            if (c == '\n') continue;
        }
        aside->held[aside->len++] = c;
    }
}

void
bgit_proto_aside_flush (bgit_proto_aside *aside)
{
    if (!aside->len) return;
    fflush (stdout);
    fprintf (stderr, "remote: %.*s\n", (int) aside->len, aside->held);
    aside->len = 0;
}

/* Whether a packet is the far end's word that it will not go on; it is told. */
static int
bgit_proto_refused (const unsigned char *data, int got)
{
    if (got < 4 || memcmp (data, "ERR ", 4)) return 0;
    fflush (stdout);
    fprintf (stderr, "fatal: remote error: ");
    for (int i = 4; i < got && data[i] != '\n'; i++)
        fputc (data[i] < 32 || data[i] == 127 ? '?' : data[i], stderr);
    fputc ('\n', stderr);
    return 1;
}

int
bgit_proto_offers (const char *caps, const char *name)
{
    size_t want = strlen (name);
    for (const char *at = caps; at && *at; at += strspn (at, " ")) {
        size_t len = strcspn (at, " ");
        if (len >= want && !memcmp (at, name, want) && (len == want || at[want] == '='))
            return 1;
        at += len;
    }
    return 0;
}

static int
bgit_proto_keep_id (char (**ids)[41], size_t *n, const char *id)
{
    char (*grown)[41] = realloc (*ids, (*n + 1) * sizeof *grown);
    if (!grown) return -1;
    *ids = grown;
    memcpy (grown[*n], id, 40);
    grown[(*n)++][40] = '\0';
    return 0;
}

/* Take one line of the refs a v0 far end opens with: "<id> <name>", the first
   with what it can do after a NUL, or "shallow <id>". A ref may be followed by
   what it leads to, as <name>^{}. Returns 0, or -1. */
static int
bgit_proto_opening_line (struct bgit_proto_opening *old, size_t *cap,
                         const unsigned char *data, size_t len)
{
    unsigned char raw[20];
    const unsigned char *nul = memchr (data, '\0', len);
    if (nul) {
        if (!old->caps) {
            size_t caps_len = len - (size_t) (nul + 1 - data);
            while (caps_len && (nul[caps_len] == '\n' || nul[caps_len] == '\r')) caps_len--;
            if (!(old->caps = strndup ((const char *) nul + 1, caps_len))) return -1;
        }
        len = (size_t) (nul - data);
    }
    while (len && (data[len - 1] == '\n' || data[len - 1] == '\r')) len--;
    char id[41];
    int ends = len == 48 && !memcmp (data, "shallow ", 8);
    if (!ends && (len < 42 || data[40] != ' ')) return -1;
    memcpy (id, data + 8 * ends, 40);
    id[40] = '\0';
    if (bgit_hex_to_sha (id, raw) < 0) return -1;
    if (ends) return bgit_proto_keep_id (&old->ends, &old->n_ends, id);
    const char *name = (const char *) data + 41;
    size_t name_len = len - 41;
    /* An empty repository names no ref, only what it can do. */
    if (name_len == 15 && !memcmp (name, "capabilities^{}", 15)) return 0;
    if (name_len > 3 && !memcmp (name + name_len - 3, "^{}", 3)) {
        bgit_proto_ref *last = old->n_refs ? &old->refs[old->n_refs - 1] : NULL;
        if (last && strlen (last->name) == name_len - 3 && !memcmp (last->name, name, name_len - 3))
            memcpy (last->peeled, id, 41);
        return 0;
    }
    if (old->n_refs == *cap) {
        size_t next = *cap ? *cap * 2 : 32;
        bgit_proto_ref *grown = realloc (old->refs, next * sizeof *grown);
        if (!grown) return -1;
        old->refs = grown;
        *cap = next;
    }
    bgit_proto_ref *ref = &old->refs[old->n_refs];
    memset (ref, 0, sizeof *ref);
    memcpy (ref->id, id, 41);
    if (!(ref->name = strndup (name, name_len))) return -1;
    old->n_refs++;
    return 0;
}

static void
bgit_proto_opening_clear (struct bgit_proto_opening *old)
{
    bgit_proto_refs_release (old->refs, old->n_refs);
    free (old->caps);
    free (old->ends);
    memset (old, 0, sizeof *old);
}

void
bgit_proto_opening_release (bgit_proto_io *io)
{
    if (io->old) bgit_proto_opening_clear (io->old);
    free (io->old);
    io->old = NULL;
}

/* The refs up to the flush. GOT and DATA are the packet read last. */
static int
bgit_proto_opening_read (bgit_pkt_reader *reader, struct bgit_proto_opening *old,
                         int got, const unsigned char *data, int *said)
{
    size_t cap = 0;
    for (; got != BGIT_PKT_FLUSH; got = bgit_pkt_read (reader, &data)) {
        if (got < 0) return -1;
        if (bgit_proto_refused (data, got)) {
            *said = 1;
            return -1;
        }
        if (bgit_proto_opening_line (old, &cap, data, (size_t) got) < 0) return -1;
    }
    return 0;
}

static int
bgit_proto_is_line (const unsigned char *data, int got, const char *line)
{
    int len = (int) strlen (line);
    return (got == len || (got == len + 1 && data[len] == '\n')) && !memcmp (data, line, (size_t) len);
}

/* The first packet that says something: over HTTP the advertisement may open by
   naming the service, and the flush after that line is not the end of it. All
   that v1 adds to v0 is a line that names it. */
static int
bgit_proto_first (bgit_pkt_reader *reader, const unsigned char **data)
{
    int got = bgit_pkt_read (reader, data);
    if (got > 10 && !memcmp (*data, "# service=", 10)) {
        got = bgit_pkt_read (reader, data);
        if (got == BGIT_PKT_FLUSH) got = bgit_pkt_read (reader, data);
    }
    if (got > 0 && bgit_proto_is_line (*data, got, "version 1")) got = bgit_pkt_read (reader, data);
    return got;
}

int
bgit_proto_read_refs_v0 (bgit_pkt_reader *reader, bgit_proto_ref **out,
                         size_t *n_out, char **caps)
{
    struct bgit_proto_opening old = { 0 };
    const unsigned char *data = NULL;
    int said = 0, got = bgit_proto_first (reader, &data);
    if (caps) *caps = NULL;
    /* One that stops at once is for the caller to tell of. */
    if (got != BGIT_PKT_EOF && bgit_proto_opening_read (reader, &old, got, data, &said) < 0) {
        bgit_proto_opening_clear (&old);
        return -1;
    }
    *out = old.refs;
    *n_out = old.n_refs;
    old.refs = NULL;
    old.n_refs = 0;
    if (caps) {
        *caps = old.caps;
        old.caps = NULL;
    }
    bgit_proto_opening_clear (&old);
    return 0;
}

int
bgit_proto_open (bgit_proto_io *io, bgit_proto_caps *caps)
{
    const unsigned char *data = NULL;
    memset (caps, 0, sizeof *caps);
    int got = bgit_proto_first (io->reader, &data);
    if (got > 0 && bgit_proto_is_line (data, got, "version 2"))
        return bgit_proto_read_caps (io->reader, caps);
    if (!(io->old = calloc (1, sizeof *io->old))) return -1;
    if (bgit_proto_opening_read (io->reader, io->old, got, data, &io->said) < 0) {
        /* Of a repository with longer ids none could be read. */
        if (!io->said && io->old->caps && bgit_proto_offers (io->old->caps, "object-format") &&
            !bgit_proto_offers (io->old->caps, "object-format=sha1")) {
            fflush (stdout);
            fprintf (stderr, "fatal: the far end names its objects by another hash than sha1\n");
            io->said = 1;
        }
        bgit_proto_opening_release (io);
        return -1;
    }
    return 0;
}

/* What a fetch says of a history that is cut short, or is to be. */
static int
bgit_proto_cut (bgit_proto_io *io, const struct bgit_proto_shallow *cut)
{
    for (size_t i = 0; i < cut->n_ends; i++)
        if (bgit_proto_writef (io, "shallow %s\n", cut->ends[i]) < 0) return -1;
    if (cut->depth && bgit_proto_writef (io, "deepen %d\n", cut->depth) < 0) return -1;
    if (cut->relative && !io->old && bgit_proto_writef (io, "deepen-relative\n") < 0) return -1;
    if (cut->since && bgit_proto_writef (io, "deepen-since %s\n", cut->since) < 0) return -1;
    for (size_t i = 0; i < cut->n_nots; i++)
        if (bgit_proto_writef (io, "deepen-not %s\n", cut->nots[i]) < 0) return -1;
    return 0;
}

/* One line of the far end on that: "shallow <id>" or "unshallow <id>". The
   first are kept in front of the second. */
static int
bgit_proto_end (bgit_proto_io *io, const unsigned char *line, size_t len)
{
    while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
    size_t opened = len > 10 && !memcmp (line, "unshallow ", 10) ? 10 : 0;
    size_t skip = opened ? opened : len > 8 && !memcmp (line, "shallow ", 8) ? 8 : 0;
    char id[41];
    unsigned char raw[20];
    if (!skip || len != skip + 40) return 0;
    memcpy (id, line + skip, 40);
    id[40] = '\0';
    if (bgit_hex_to_sha (id, raw) < 0) return 0;
    size_t n = io->n_ends + io->n_opened;
    char (*grown)[41] = realloc (io->ends, (n + 1) * sizeof *grown);
    if (!grown) return -1;
    io->ends = grown;
    if (opened) {
        memcpy (grown[n], id, 41);
        io->n_opened++;
    } else {
        memmove (grown[n], grown[io->n_ends], 41);
        memcpy (grown[io->n_ends++], id, 41);
    }
    return 0;
}

/* The pack a far end sends down the first side-band channel, up to the flush. */
static int
bgit_proto_banded (bgit_pkt_reader *reader, unsigned char **pack, size_t *pack_len)
{
    unsigned char *body = NULL;
    size_t len = 0, cap = 0;
    bgit_proto_aside aside;
    memset (&aside, 0, sizeof aside);
    for (;;) {
        const unsigned char *data = NULL;
        int got = bgit_pkt_read (reader, &data);
        if (got == BGIT_PKT_FLUSH || got == BGIT_PKT_EOF) break;
        if (got == BGIT_PKT_DELIM || !got) continue;
        if (got < 0) { free (body); return -1; }
        int channel = data[0];
        if (channel == 1) {
            if (bgit_proto_room (&body, len, &cap, (size_t) got - 1) < 0) {
                free (body);
                return -1;
            }
            memcpy (body + len, data + 1, (size_t) got - 1);
            len += (size_t) got - 1;
        } else if (channel == 2) {
            bgit_proto_aside_say (&aside, data + 1, (size_t) got - 1);
        } else {
            fflush (stdout);
            fprintf (stderr, "remote: %.*s", got - 1, (const char *) data + 1);
            free (body);
            return -1;
        }
    }
    bgit_proto_aside_flush (&aside);
    *pack = body;
    *pack_len = len;
    return 0;
}

/* The pack of a far end without side-bands: all there is up to the end. */
static int
bgit_proto_unbanded (bgit_pkt_reader *reader, unsigned char **pack, size_t *pack_len)
{
    const unsigned char *data;
    unsigned char *body = NULL;
    size_t len, cap = 0;
    bgit_pkt_pending (reader, &data, &len);
    if (bgit_proto_room (&body, 0, &cap, len + 1) < 0) return -1;
    memcpy (body, data, len);
    while (reader->fd >= 0) {
        ssize_t got = -1;
        if (bgit_proto_room (&body, len, &cap, 65536) == 0)
            while ((got = read (reader->fd, body + len, 65536)) < 0 && errno == EINTR) ;
        if (got < 0) { free (body); return -1; }
        if (!got) break;
        len += (size_t) got;
    }
    *pack = body;
    *pack_len = len;
    return 0;
}

/* The answer of v0 to a wish for less history: its ends, up to a flush. */
static int
bgit_proto_ends_v0 (bgit_proto_io *io)
{
    for (;;) {
        const unsigned char *data = NULL;
        int got = bgit_pkt_read (io->reader, &data);
        if (got == BGIT_PKT_FLUSH) return 0;
        if (got < 0) return -1;
        if (bgit_proto_refused (data, got)) {
            io->said = 1;
            return -1;
        }
        if (bgit_proto_end (io, data, (size_t) got) < 0) return -1;
    }
}

/* The same in v0 and v1: the wants, the first with what is made use of, then
   the haves and "done". Of the ways to acknowledge the plain one will do, since
   all haves go at once: one ACK at most, so that the far end is not held up by
   answers nobody reads yet. */
static int
bgit_proto_fetch_v0 (bgit_proto_io *io, const char *const *wants, size_t n_wants,
                     const char *const *haves, size_t n_haves,
                     unsigned char **pack, size_t *pack_len)
{
    static const char *const use[] = { "side-band-64k", "side-band", "ofs-delta", "no-progress",
                                       "include-tag" };
    const struct bgit_proto_opening *old = io->old;
    const struct bgit_proto_shallow *cut = io->can_shallow ? io->cut : NULL;
    int wish = cut && (cut->depth || cut->since || cut->n_nots), banded = 0;
    char asked[256] = "";
    for (size_t i = 0; i < sizeof use / sizeof *use; i++) {
        if (!bgit_proto_offers (old->caps, use[i]) || (i == 1 && banded)) continue;
        banded |= i < 2;
        strcat (strcat (asked, " "), use[i]);
    }
    if (cut && cut->since) strcat (asked, " deepen-since");
    if (cut && cut->n_nots) strcat (asked, " deepen-not");
    if (cut && cut->relative) strcat (asked, " deepen-relative");
    const char *filter = io->can_filter ? io->filter : NULL;
    if (filter) strcat (asked, " filter");
    /* What it did not name it gives only when it says so. */
    int any = bgit_proto_offers (old->caps, "allow-tip-sha1-in-want") ||
              bgit_proto_offers (old->caps, "allow-reachable-sha1-in-want");
    for (size_t i = 0, last = 0; !any && i < n_wants; i++) {
        /* The wants mostly stand in the order of the refs. */
        size_t k = 0;
        while (k < old->n_refs && strcmp (old->refs[(last + k) % old->n_refs].id, wants[i])) k++;
        if (k < old->n_refs) {
            last = (last + k) % old->n_refs;
            continue;
        }
        fflush (stdout);
        fprintf (stderr, "error: Server does not allow request for unadvertised object %s\n", wants[i]);
        io->said = 2;
        return -1;
    }
    for (size_t i = 0; i < n_wants; i++)
        if (bgit_proto_writef (io, "want %s%s\n", wants[i], i ? "" : asked) < 0) return -1;
    if ((cut && bgit_proto_cut (io, cut) < 0) ||
        (filter && bgit_proto_writef (io, "filter %s\n", filter) < 0) || bgit_proto_flush (io) < 0)
        return -1;
    /* Over a pipe the ends come before the haves are read. */
    int held = io->write != bgit_proto_io_fd_write;
    if (wish && !held && bgit_proto_ends_v0 (io) < 0) return -1;
    /* Each one once: a commit named again would be acknowledged again. */
    bgit_idset named = { 0 };
    int bad = 0;
    for (size_t i = 0; !bad && i < n_haves; i++) {
        unsigned char raw[20];
        int is_new = 0;
        bad = bgit_hex_to_sha (haves[i], raw) < 0 || bgit_idset_add (&named, raw, &is_new) < 0 ||
              (is_new && bgit_proto_writef (io, "have %s\n", haves[i]) < 0);
    }
    bgit_idset_release (&named);
    if (bad || bgit_proto_writef (io, "done\n") < 0 || bgit_proto_done (io) < 0) return -1;
    if (wish && held && bgit_proto_ends_v0 (io) < 0) return -1;
    io->shallow = wish || old->n_ends;
    for (size_t i = 0; !wish && i < old->n_ends; i++)
        if (bgit_proto_keep_id (&io->ends, &io->n_ends, old->ends[i]) < 0) return -1;
    for (;;) {
        const unsigned char *data = NULL;
        int got = bgit_pkt_read (io->reader, &data);
        if (got < 0) return -1;
        if (bgit_proto_refused (data, got)) {
            io->said = 1;
            return -1;
        }
        if (bgit_proto_is_line (data, got, "NAK") ||
            (got >= 44 && got <= 45 && !memcmp (data, "ACK ", 4)))
            break;
    }
    /* It says so once more for each parent of the first commit it knows. */
    while (bgit_pkt_fill (io->reader, 8) == 0 &&
           !memcmp (io->reader->buf + io->reader->at + 4, "ACK ", 4)) {
        const unsigned char *data = NULL;
        if (bgit_pkt_read (io->reader, &data) < 0) return -1;
    }
    return banded ? bgit_proto_banded (io->reader, pack, pack_len)
                  : bgit_proto_unbanded (io->reader, pack, pack_len);
}

/* The refs a far end before v2 opened with, as ls-refs would give them. */
static int
bgit_proto_ls_refs_v0 (const struct bgit_proto_opening *old, const char *const *prefixes,
                       size_t n_prefixes, int want_symrefs, int want_peeled,
                       bgit_proto_ref **out, size_t *n_out)
{
    bgit_proto_ref *refs = calloc (old->n_refs + 1, sizeof *refs);
    size_t n = 0;
    if (!refs) return -1;
    for (size_t i = 0; i < old->n_refs; i++) {
        const bgit_proto_ref *ref = &old->refs[i];
        size_t k = 0, len = strlen (ref->name);
        while (k < n_prefixes && strncmp (ref->name, prefixes[k], strlen (prefixes[k]))) k++;
        if (n_prefixes && k == n_prefixes) continue;
        memcpy (refs[n].id, ref->id, 41);
        if (want_peeled) memcpy (refs[n].peeled, ref->peeled, 41);
        refs[n].name = strdup (ref->name);
        /* symref=<ref>:<what it names>, among what the far end can do */
        for (const char *at = old->caps; want_symrefs && !refs[n].symref && at && (at = strstr (at, "symref=")); at += 7)
            if ((at == old->caps || at[-1] == ' ') && !strncmp (at + 7, ref->name, len) && at[7 + len] == ':')
                refs[n].symref = strndup (at + 8 + len, strcspn (at + 8 + len, " "));
        if (!refs[n++].name) {
            bgit_proto_refs_release (refs, n);
            return -1;
        }
    }
    *out = refs;
    *n_out = n;
    return 0;
}

int
bgit_proto_fetch (bgit_proto_io *io,
                  const char *const *wants, size_t n_wants,
                  const char *const *haves, size_t n_haves,
                  unsigned char **pack, size_t *pack_len)
{
    *pack = NULL;
    *pack_len = 0;
    io->shallow = 0;
    free (io->ends);
    io->ends = NULL;
    io->n_ends = io->n_opened = 0;
    if (io->old) return bgit_proto_fetch_v0 (io, wants, n_wants, haves, n_haves, pack, pack_len);
    if (bgit_proto_writef (io, "command=fetch\n") < 0 ||
        bgit_proto_writef (io, "object-format=sha1\n") < 0 ||
        bgit_proto_delim (io) < 0)
        return -1;
    /* No thin pack is asked for: this end completes nothing from its own
       objects yet. Offset deltas it can read. */
    if (bgit_proto_writef (io, "ofs-delta\n") < 0 ||
        bgit_proto_writef (io, "no-progress\n") < 0 ||
        bgit_proto_writef (io, "include-tag\n") < 0)
        return -1;
    if (io->cut && io->can_shallow && bgit_proto_cut (io, io->cut) < 0) return -1;
    if (io->filter && io->can_filter && bgit_proto_writef (io, "filter %s\n", io->filter) < 0) return -1;
    for (size_t i = 0; i < n_wants; i++)
        if (bgit_proto_writef (io, "want %s\n", wants[i]) < 0) return -1;
    for (size_t i = 0; i < n_haves; i++)
        if (bgit_proto_writef (io, "have %s\n", haves[i]) < 0) return -1;
    /* Saying "done" ends the negotiation in one round: the far end works
       out what to send from the haves it has been given. */
    if (bgit_proto_writef (io, "done\n") < 0 || bgit_proto_flush (io) < 0 ||
        bgit_proto_done (io) < 0)
        return -1;
    bgit_pkt_reader *reader = io->reader;

    int in_info = 0;
    for (;;) {
        const unsigned char *data = NULL;
        int got = bgit_pkt_read (reader, &data);
        if (got == BGIT_PKT_FLUSH || got == BGIT_PKT_EOF) break;
        if (got == BGIT_PKT_DELIM) { in_info = 0; continue; }
        if (got < 0) return -1;
        /* Section headers, and the acknowledgments of a far end that
           answers one even though this one said it was done. */
        if (bgit_proto_refused (data, got)) {
            io->said = 1;
            return -1;
        }
        if (got >= 12 && !memcmp (data, "shallow-info", 12)) in_info = io->shallow = 1;
        else if (in_info && bgit_proto_end (io, data, (size_t) got) < 0) return -1;
        if (got >= 8 && !memcmp (data, "packfile", 8))
            return bgit_proto_banded (reader, pack, pack_len);
    }
    return 0;
}

int
bgit_proto_ls_refs (bgit_proto_io *io,
                    const char *const *prefixes, size_t n_prefixes,
                    int want_symrefs, int want_peeled,
                    bgit_proto_ref **refs_out, size_t *n_out)
{
    bgit_pkt_reader *reader = io->reader;
    *io->unborn = '\0';
    if (io->old)
        return bgit_proto_ls_refs_v0 (io->old, prefixes, n_prefixes, want_symrefs, want_peeled,
                                      refs_out, n_out);
    if (bgit_proto_writef (io, "command=ls-refs\n") < 0 ||
        bgit_proto_writef (io, "object-format=sha1\n") < 0 ||
        bgit_proto_delim (io) < 0)
        return -1;
    if (want_peeled && bgit_proto_writef (io, "peel\n") < 0) return -1;
    if (want_symrefs && bgit_proto_writef (io, "symrefs\n") < 0) return -1;
    if (io->ask_unborn && want_symrefs && bgit_proto_writef (io, "unborn\n") < 0) return -1;
    for (size_t i = 0; i < n_prefixes; i++)
        if (bgit_proto_writef (io, "ref-prefix %s\n", prefixes[i]) < 0)
            return -1;
    if (bgit_proto_flush (io) < 0 || bgit_proto_done (io) < 0) return -1;
    reader = io->reader;           /* a POST answers into a new one */

    bgit_proto_ref *refs = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        char *line = NULL;
        int length = bgit_pkt_read_line (reader, &line);
        if (length == BGIT_PKT_FLUSH) break;
        if (length < 0) {
            bgit_proto_refs_release (refs, n);
            return -1;
        }
        /* "<id> <name>[ symref-target:<ref>][ peeled:<id>]" */
        if (io->ask_unborn && !strncmp (line, "unborn HEAD symref-target:", 26)) {
            if (strlen (line + 26) < sizeof io->unborn)
                strcpy (io->unborn, line + 26);
            free (line);
            continue;
        }
        char *space = strchr (line, ' ');
        if (!space || space - line != 40) { free (line); continue; }
        if (n == cap) {
            size_t next = cap ? cap * 2 : 32;
            bgit_proto_ref *grown = realloc (refs, next * sizeof *grown);
            if (!grown) {
                free (line);
                bgit_proto_refs_release (refs, n);
                return -1;
            }
            refs = grown;
            cap = next;
        }
        bgit_proto_ref *ref = &refs[n];
        memset (ref, 0, sizeof *ref);
        memcpy (ref->id, line, 40);
        ref->id[40] = '\0';
        char *name = space + 1;
        char *attribute = strchr (name, ' ');
        if (attribute) *attribute++ = '\0';
        ref->name = strdup (name);
        if (!ref->name) {
            free (line);
            bgit_proto_refs_release (refs, n);
            return -1;
        }
        while (attribute && *attribute) {
            char *next = strchr (attribute, ' ');
            if (next) *next++ = '\0';
            if (!strncmp (attribute, "symref-target:", 14))
                ref->symref = strdup (attribute + 14);
            else if (!strncmp (attribute, "peeled:", 7) &&
                     strlen (attribute + 7) == 40)
                memcpy (ref->peeled, attribute + 7, 41);
            attribute = next;
        }
        n++;
        free (line);
    }
    *refs_out = refs;
    *n_out = n;
    return 0;
}
