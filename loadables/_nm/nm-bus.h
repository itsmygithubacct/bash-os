/* SPDX-License-Identifier: MIT */
/* D-Bus messages and connections, written from the public D-Bus specification. */
#ifndef NM_BUS_H
#define NM_BUS_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum { NB_CALL = 1, NB_RETURN, NB_ERROR, NB_SIGNAL };
enum { NB_NO_REPLY = 1, NB_NO_START = 2, NB_INTERACTIVE = 4 };
#define NB_MAX_MESSAGE (128u << 20)
#define NB_MAX_ARRAY (64u << 20)
#define NB_MAX_FDS 16

/* Writer. Offsets count from the start, which stands at a multiple of 8. */
struct nb_out { unsigned char *d; size_t n, cap; };
void nb_align (struct nb_out *, size_t);
void nb_u8 (struct nb_out *, uint8_t);
void nb_u16 (struct nb_out *, uint16_t);
void nb_u32 (struct nb_out *, uint32_t);
void nb_u64 (struct nb_out *, uint64_t);
void nb_double (struct nb_out *, double);
void nb_text (struct nb_out *, const char *);      /* s and o */
void nb_sig (struct nb_out *, const char *);       /* g, and the type of a variant */
size_t nb_array (struct nb_out *, char first);     /* FIRST: type of the elements; gives the mark for nb_end */
void nb_end (struct nb_out *, size_t mark);

/* Reader. After a wrong value BAD is set and everything reads as 0 or "". */
struct nb_in { const unsigned char *d; size_t n, at; int swap, bad; };
uint8_t nb_get_u8 (struct nb_in *);
uint16_t nb_get_u16 (struct nb_in *);
uint32_t nb_get_u32 (struct nb_in *);
uint64_t nb_get_u64 (struct nb_in *);
double nb_get_double (struct nb_in *);
const char *nb_get_text (struct nb_in *);
const char *nb_get_sig (struct nb_in *);
size_t nb_get_array (struct nb_in *, char first);  /* gives the end; elements follow while at < end */
void nb_get_align (struct nb_in *, size_t);
void nb_skip (struct nb_in *, const char *sig);    /* checks and passes over all values of SIG */
void nb_copy (struct nb_in *, struct nb_out *, const char *sig);

size_t nb_type_length (const char *sig);           /* of the first complete type, 0 when wrong */
int nb_sig_ok (const char *);
int nb_path_ok (const char *);
int nb_interface_ok (const char *);
int nb_member_ok (const char *);
int nb_name_ok (const char *);
int nb_utf8_ok (const char *, size_t);

struct nb_msg {
    int type, flags;
    uint32_t serial, reply_to, nfds;
    char *path, *interface, *member, *error, *destination, *sender, *sig;
    struct nb_out body;                            /* always in this machine's byte order */
    int fd[NB_MAX_FDS];
};
struct nb_msg *nb_new (int type);
void nb_free (struct nb_msg *);                    /* closes the descriptors as well */
void nb_set (char **field, const char *value);
struct nb_in nb_read (const struct nb_msg *);
void nb_encode (const struct nb_msg *, struct nb_out *);
/* Length of the message that starts at D: 0 when more bytes are needed, -1 when it is none. */
long long nb_length (const unsigned char *d, size_t n);
struct nb_msg *nb_decode (const unsigned char *d, size_t n);

/* A connection: to a bus, or between two programs without one. */
struct nb_conn {
    int fd, server, state, fds_ok, dead;           /* STATE: greeting, 0 when messages flow */
    uid_t uid;                                     /* of the other side, for a server */
    uint32_t serial;
    char *name;                                    /* given by the bus */
    struct nb_out in, out;                         /* bytes not yet handled, not yet sent */
    int fd_in[NB_MAX_FDS], n_in;
    struct nb_msg **queue;                         /* arrived while waiting for an answer */
    size_t queued;
};
struct nb_conn *nb_connect (const char *address, int bus);   /* BUS: say Hello. NULL and errno */
struct nb_conn *nb_accept (int fd);                /* server side of an accepted socket */
void nb_close (struct nb_conn *);
uint32_t nb_send (struct nb_conn *, struct nb_msg *);        /* gives the serial, 0 when dead; frees nothing */
int nb_flush (struct nb_conn *);                   /* 0 all sent, 1 some left, -1 dead */
struct nb_msg *nb_next (struct nb_conn *);         /* a message that is there, or NULL; never waits */
struct nb_msg *nb_call (struct nb_conn *, struct nb_msg *, int ms);  /* the answer; frees the call */
struct nb_msg *nb_method (const char *to, const char *path, const char *interface, const char *member);
struct nb_msg *nb_answer (const struct nb_msg *call);
struct nb_msg *nb_refuse (const struct nb_msg *call, const char *name, const char *text);
#endif
