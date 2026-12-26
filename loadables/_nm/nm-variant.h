/* SPDX-License-Identifier: MIT */
/* A connection as D-Bus carries it: a{sa{sv}}. */
#ifndef NM_VARIANT_H
#define NM_VARIANT_H
#include "nm-bus.h"
#include "nm-conn.h"

/* Writes the settings of C. SECRETS: only those of this setting, for GetSecrets;
   NULL: everything but the secrets. */
void nv_put (const struct nm_conn *c, const char *secrets, struct nb_out *o);
/* Writes the text ADDRESS as four bytes in the order of the network, or 0. */
uint32_t nv_ip4 (const char *address);
void nv_entry (struct nb_out *o, const char *key, const char *type);     /* begins {key, <value of TYPE>} */
#endif
