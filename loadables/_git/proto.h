/* SPDX-License-Identifier: MIT */
/* _git/proto.h — pkt-line framing, and the shapes of the protocol.
 *
 * Everything git sends over a connection is a packet: four hexadecimal
 * digits giving the length of the packet including those four digits,
 * then that many bytes less four. Three lengths carry no payload and mean
 * something on their own — 0000 ends a section, 0001 divides one, and
 * 0002 ends a response.
 *
 * Protocol v2 is a conversation in those packets: the server offers what
 * it can do, and the client asks for one thing at a time by name. A server
 * that is not told of v2, as by an sshd that passes no GIT_PROTOCOL on, opens
 * with its refs instead (v0, or v1 with one line in front), and then answers
 * one fetch.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_PROTO_H
#define BASH_OS_GIT_PROTO_H

#include <stddef.h>
extern unsigned bgit_pkt_timeout;

/* What a packet turned out to be. A packet with a payload reports how
   long it is, which is never negative. */
enum {
    BGIT_PKT_FLUSH = -1,       /* 0000, the end of a section */
    BGIT_PKT_DELIM = -2,       /* 0001, the divide inside one */
    BGIT_PKT_END   = -3,       /* 0002, the end of a response */
    BGIT_PKT_EOF   = -4,       /* nothing left to read */
    BGIT_PKT_ERROR = -5        /* the stream is not pkt-line */
};

/* A stream of packets, read from a descriptor or from bytes already in
   hand — an HTTP response body arrives whole, a pipe does not. */
typedef struct {
    int fd;                    /* -1 when the bytes are already here */
    unsigned char *buf;        /* what has been read and not yet used */
    size_t len, at, cap;
    int owns;                  /* whether buf must be freed */
} bgit_pkt_reader;

/* Read packets from FD, or from LEN bytes at DATA (which must outlive the
   reader). Release with bgit_pkt_release. */
void bgit_pkt_from_fd (bgit_pkt_reader *reader, int fd);
void bgit_pkt_from_memory (bgit_pkt_reader *reader, const unsigned char *data,
                           size_t len);
void bgit_pkt_release (bgit_pkt_reader *reader);

/* The next packet. Returns its length and points DATA at its payload,
   which stays valid until the next read, or one of the markers above.
   The payload is not copied and is not terminated. */
int bgit_pkt_read (bgit_pkt_reader *reader, const unsigned char **data);

/* The same, as a string with any trailing newline removed, in a buffer
   the caller must free. Returns the length, or a marker. */
int bgit_pkt_read_line (bgit_pkt_reader *reader, char **line);

/* What the reader has read but not yet used. A reader fills its buffer
   from the descriptor in whole chunks, so bytes that follow the packets
   — the pack a push sends after its commands — are already in hand, and
   whoever reads that stream must start with these. */
void bgit_pkt_pending (const bgit_pkt_reader *reader, const unsigned char **data,
                       size_t *len);

/* Write one packet, a formatted packet, or a marker. Return 0, or -1. */
int bgit_pkt_write (int fd, const void *data, size_t len);

/* Write bytes that are not a packet: the pack a push sends goes over the
   connection as it is, after the commands and before the report. */
int bgit_pkt_write_raw (int fd, const void *data, size_t len);

/* Write LEN bytes down one side-band channel — 1 for the pack itself, 2
   for progress, 3 for an error — in as many packets as it takes. */
int bgit_pkt_write_band (int fd, int channel, const void *data, size_t len);
int bgit_pkt_writef (int fd, const char *format, ...)
    __attribute__ ((format (printf, 2, 3)));
int bgit_pkt_flush (int fd);
int bgit_pkt_delim (int fd);

/* Where a request goes, and where its answer comes from. Over a pipe the
   two ends are one connection and a write goes straight out; over HTTP
   each request is a POST of its own, so what is written is held until
   the request is complete and DONE sends it. */
struct bgit_proto_shallow {
    const char *const *ends;     /* where the history here ends */
    size_t n_ends;
    int depth, relative;         /* so many commits; 0 for no such wish */
    const char *since;           /* seconds since 1970, or NULL */
    const char *const *nots;     /* refs whose commits are left out */
    size_t n_nots;
};

/* One ref as ls-refs reports it. */
typedef struct {
    char id[41];
    char *name;
    char *symref;              /* what HEAD points at, when asked */
    char peeled[41];           /* what a tag points at, when asked */
} bgit_proto_ref;

/* What a v0 or v1 far end opens with. */
struct bgit_proto_opening {
    bgit_proto_ref *refs;
    size_t n_refs;
    char *caps;                  /* what it can do, with spaces between */
    char (*ends)[41];            /* where its own history ends */
    size_t n_ends;
};

typedef struct bgit_proto_io {
    bgit_pkt_reader *reader;
    int fd;                      /* where a pipe's writes go */
    void *context;               /* what anything else needs */
    int (*write) (struct bgit_proto_io *io, const void *data, size_t len);
    int (*done) (struct bgit_proto_io *io);
    int ask_unborn;              /* ls-refs: ask for a HEAD without a commit */
    char unborn[1024];           /* the branch such a HEAD names, or "" */
    int can_shallow;             /* the far end can cut a history short */
    const struct bgit_proto_shallow *cut; /* what a fetch is to say of that */
    int can_filter;              /* and leave objects out, as FILTER says, when */
    const char *filter;          /* that is not NULL */
    int shallow;                 /* the answer to a fetch told of an end */
    char (*ends)[41];            /* the ends it told of, then those that */
    size_t n_ends, n_opened;     /* are none any more */
    int said;                    /* why nothing came has been told; 2 when it
                                    was this end that did not ask */
    struct bgit_proto_opening *old; /* for v0 and v1, else NULL */
} bgit_proto_io;

/* Point IO at a descriptor, where a write is a write and nothing has to
   be held back. */
void bgit_proto_io_fd (bgit_proto_io *io, bgit_pkt_reader *reader, int fd);

/* Write a packet, a formatted packet, or a marker, to wherever IO goes;
   then say the request is complete. Each returns 0, or -1. */
int bgit_proto_write (bgit_proto_io *io, const void *data, size_t len);
int bgit_proto_writef (bgit_proto_io *io, const char *format, ...)
    __attribute__ ((format (printf, 2, 3)));
int bgit_proto_flush (bgit_proto_io *io);
int bgit_proto_delim (bgit_proto_io *io);
int bgit_proto_raw (bgit_proto_io *io, const void *data, size_t len);
int bgit_proto_done (bgit_proto_io *io);

/* What a server said it can do: the lines of a v2 advertisement, each
   "name" or "name=value". */
typedef struct {
    char **lines;
    size_t n;
} bgit_proto_caps;

void bgit_proto_caps_release (bgit_proto_caps *caps);

/* The value of a capability, or NULL if the server did not offer it. A
   capability offered without a value reads as "". */
const char *bgit_proto_cap (const bgit_proto_caps *caps, const char *name);

/* Read what the far end opens with, whichever version it is: a v2
   advertisement goes into CAPS, that of an older one into IO->old, and what is
   asked of IO later goes by that. Returns 0, or -1, with IO->said when a
   message came with it. */
int bgit_proto_open (bgit_proto_io *io, bgit_proto_caps *caps);
void bgit_proto_opening_release (bgit_proto_io *io);

/* Whether NAME, or NAME=something, stands in the capabilities CAPS of v0. */
int bgit_proto_offers (const char *caps, const char *name);

void bgit_proto_refs_release (bgit_proto_ref *refs, size_t n);

/* Ask for refs, or take them from what a far end before v2 opened with: write the request to OUT, read the
   answer from READER. PREFIXES names what to list, empty for everything.
   Returns 0, or -1. */
int bgit_proto_ls_refs (bgit_proto_io *io,
                        const char *const *prefixes, size_t n_prefixes,
                        int want_symrefs, int want_peeled,
                        bgit_proto_ref **refs, size_t *n_refs);

/* What the far end says for itself, which git prints with "remote: " in
   front of every line. A packet may hold several lines, or half of one,
   so the tail is held until the rest of it comes. */
typedef struct {
    char held[8192];
    size_t len;
} bgit_proto_aside;

void bgit_proto_aside_say (bgit_proto_aside *aside, const unsigned char *data,
                           size_t len);
void bgit_proto_aside_flush (bgit_proto_aside *aside);

/* Read the refs a server opens with in git's first protocol, which is
   what a push still speaks: "<id> <name>" a line, the first carrying what
   the server can do after a NUL, then a flush. A repository with no refs
   says so under a name no ref could have, and that line is left out here.
   CAPS, when asked for, is what the server said it can do. Returns 0, or
   -1. */
int bgit_proto_read_refs_v0 (bgit_pkt_reader *reader, bgit_proto_ref **refs,
                             size_t *n_refs, char **caps);

/* Ask for everything WANTS reaches that HAVES does not, and read the
   pack that comes back: the request goes to OUT, the answer comes from
   READER. The pack is returned whole, for the caller to free; progress
   from the far end goes to stderr, and an error from it is reported the
   way git reports one. Returns 0, or -1. */
int bgit_proto_fetch (bgit_proto_io *io,
                      const char *const *wants, size_t n_wants,
                      const char *const *haves, size_t n_haves,
                      unsigned char **pack, size_t *pack_len);

#endif /* BASH_OS_GIT_PROTO_H */
