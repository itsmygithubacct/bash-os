/* SPDX-License-Identifier: MIT */
/* Objects with typed properties that other programs see over D-Bus. */
#ifndef NM_OBJECT_H
#define NM_OBJECT_H
#include "nm-bus.h"

struct no_member { char kind; const char *name, *in, *out; };   /* a property: type and access in IN and OUT */
struct no_api { const char *name; const struct no_member *member; };
extern const struct no_api no_apis[];

struct no_value { unsigned char *d; size_t n; int changed; };
struct no_face { const struct no_api *api; struct no_value *value; };
struct no_obj { char *path; struct no_face *face; int faces, told; void *of; };

/* Answers a method, or a property being set (MEMBER->kind is P, IN stands at the value).
   NULL: no answer now. */
typedef struct nb_msg *no_handler (void *data, struct no_obj *, const struct no_api *, const struct no_member *, struct nb_msg *call, struct nb_in *in);

struct no_tree {
    struct no_obj **obj; size_t n;
    struct nb_conn **conn; size_t conns;           /* the first may be the bus */
    no_handler *handler; void *data;
    struct nb_conn *from;                          /* the call that is being answered came from here */
};
/* FACES: names after "org.freedesktop.NetworkManager", with | between them. */
struct no_obj *no_add (struct no_tree *, const char *path, const char *faces, void *of);
void no_remove (struct no_tree *, struct no_obj *);
struct no_obj *no_find (struct no_tree *, const char *path);
void no_put (struct no_obj *, const char *property, struct nb_out *);     /* empties the value written there */
void no_text (struct no_obj *, const char *property, const char *);      /* s and o */
void no_number (struct no_obj *, const char *property, uint64_t);        /* b u q t i */
void no_paths (struct no_obj *, const char *property, char *const *, size_t);
uint64_t no_get_number (struct no_obj *, const char *property);
const char *no_get_text (struct no_obj *, const char *property);          /* until it changes */
struct nb_msg *no_signal (struct no_obj *, const char *interface, const char *member, const char *sig);
void no_send_all (struct no_tree *, struct nb_msg *);                    /* and frees it */
void no_announce (struct no_tree *);                                    /* tells of new objects */
void no_flush (struct no_tree *);                                       /* and then what changed */
void no_handle (struct no_tree *, struct nb_conn *, struct nb_msg *);    /* and frees it */
#endif
