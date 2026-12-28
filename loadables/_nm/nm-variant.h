/* SPDX-License-Identifier: MIT */
/* A connection as D-Bus carries it: a{sa{sv}}. */
#ifndef NM_VARIANT_H
#define NM_VARIANT_H
#include "nm-bus.h"
#include "nm-conn.h"

/* Writes the settings of C. SECRETS: only those of this setting, the others empty, for GetSecrets;
   NULL: everything but the secrets; nv_owned: all but the secrets that are not kept by an agent; nv_all: all. */
extern const char nv_owned[], nv_all[];
void nv_put (const struct nm_conn *c, const char *secrets, struct nb_out *o);
/* Writes the text ADDRESS as four bytes in the order of the network, or 0. */
uint32_t nv_ip4 (const char *address);
void nv_entry (struct nb_out *o, const char *key, const char *type);     /* begins {key, <value of TYPE>} */
const char *nv_type (const char *setting, const struct nm_prop *);          /* of its value on D-Bus */
const char *nv_name_from (const char *name);
/* nm-dict.c: the way back. NULL: *KIND is the last part of the name of the error, ERR what is wrong. It is not checked as a whole. */
struct nm_conn *nv_get (struct nb_in *, int part, const char **kind, char *err, size_t max);
#endif
