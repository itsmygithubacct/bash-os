/* SPDX-License-Identifier: MIT */
/* The service as a program that uses it sees it: its objects with all their
   properties, kept up to date from the signals. */
#ifndef NM_CLIENT_H
#define NM_CLIENT_H
#include "nm-bus.h"
#include "nm-conn.h"

#define NK_NAME "org.freedesktop.NetworkManager"
#define NK_ROOT "/org/freedesktop/NetworkManager"

struct nk_prop { char *name, *sig; struct nb_out value; };
struct nk_face { char *name; struct nk_prop *prop; size_t n; };      /* the name without NK_NAME and its dot: "Device.Wired", "" */
struct nk_obj {
    char *path; struct nk_face *face; size_t n;
    struct nm_conn *conn;                          /* a saved connection, once it was asked for */
    int changed, gone;
};
struct nk {
    struct nb_conn *bus;
    char *owner;                                   /* the bus name the service has now, NULL while it is not there */
    struct nk_obj **obj; size_t n;
    char error[512], error_name[128];              /* of the last call that failed */
    /* Told of every signal of the service after the objects have followed it. */
    void (*heard) (void *data, struct nk *, struct nb_msg *); void *data;
    void (*called) (void *data, struct nk *, struct nb_msg *);       /* somebody calls a method; it is to be answered and freed */
};

struct nk *nk_open (void);                         /* NULL and errno: no bus. OWNER may be NULL */
void nk_close (struct nk *);
int nk_load (struct nk *);                         /* reads all objects; -1 when the service does not answer */
struct nk_obj *nk_find (struct nk *, const char *path);
struct nk_face *nk_face (const struct nk_obj *, const char *name);
/* The value of a property of the first face that has it; BAD is set when there is none. SIG: its type must be this. */
struct nb_in nk_get (const struct nk_obj *, const char *face, const char *name, const char *sig);
const char *nk_text (const struct nk_obj *, const char *face, const char *name);    /* s and o; "" */
uint64_t nk_number (const struct nk_obj *, const char *face, const char *name);     /* b y u i x t; 0 */
/* An array of texts or of paths: the I-th or NULL. */
const char *nk_item (const struct nk_obj *, const char *face, const char *name, size_t i);
size_t nk_count (const struct nk_obj *, const char *face, const char *name);
struct nk_obj *nk_at (struct nk *, const struct nk_obj *, const char *face, const char *name);   /* the object whose path it is */
int nk_path_number (const char *path);             /* the number at its end */

/* Calls METHOD (Face.Method) with the arguments SIG in ARGS, which it empties. NULL: ERROR and ERROR_NAME say why. */
struct nb_msg *nk_call (struct nk *, const char *path, const char *method, const char *sig, struct nb_out *args, int ms);
int nk_do (struct nk *, const char *path, const char *method, const char *sig, struct nb_out *args, int ms);    /* the same without an answer: 0 or -1 */
int nk_set (struct nk *, const char *path, const char *face, const char *name, const char *sig, struct nb_out *value);
uint32_t nk_send (struct nk *, const char *path, const char *method, const char *sig, struct nb_out *args);     /* does not wait; the serial */
/* Reads the settings of a saved connection; SECRETS: with its passwords, as far as they are given out (1: to show them, 2: for a copy). */
struct nm_conn *nk_settings (struct nk *, struct nk_obj *, int secrets);
int nk_secrets (struct nk *, const struct nk_obj *, struct nm_conn *, const char *section);     /* adds those of one section: 0 or -1 */
/* What a device was set up with, to be freed, and the number of that state (may be NULL). */
struct nm_conn *nk_applied (struct nk *, const struct nk_obj *device, uint64_t *version);
/* Handles what has arrived. nk_wait waits for it up to MS (-1 for ever): 1 something came, 0 not, -1 the bus is gone or a signal of the system. */
void nk_handle (struct nk *);
int nk_wait (struct nk *, int ms);
#endif
