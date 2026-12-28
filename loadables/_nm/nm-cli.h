/* SPDX-License-Identifier: MIT */
/* What the parts of nmcli share. */
#ifndef NM_CLI_H
#define NM_CLI_H
#include "nm-client.h"
#include "nm-out.h"

enum { NC_FAILED = 1, NC_USAGE = 2, NC_LATE = 3, NC_NO_START = 4, NC_NO_END = 5, NC_NOT_RUNNING = 8, NC_NOT_FOUND = 10 };

struct nc {
    struct nk *k;
    struct nt_view view;
    const char *fields;                /* as given, or NULL */
    int offline, ask, secrets;
    long wait;                         /* seconds, -1 when not given */
};
__attribute__ ((format (printf, 1, 2))) void nc_error (const char *format, ...);     /* in nmcli.c */
int nc_is (const char *word, const char *full);        /* WORD is FULL or its beginning */

/* The fields a command shows of ALL, by default those of COMMON. NULL: there was an error. */
int *nc_choose (struct nc *, const char *all, const char *common);
/* Shows the row, or rows, of a table and frees it. */
int nc_show (struct nc *, struct nt *, const char *all, const char *common, const char *title);

/* The commands; WORD is what follows, ended by NULL. They give the exit status. */
int nl_overview (struct nc *);
int nl_general (struct nc *);
int nl_hostname (struct nc *);
int nl_permissions (struct nc *);
int nl_logging (struct nc *);
int nl_networking (struct nc *);
int nl_connectivity (struct nc *, int check);
int nl_radio (struct nc *, const char *which);         /* "all", "wifi" or "wwan" */
int nl_connections (struct nc *, char **word);
int nl_devices (struct nc *, char **word);
int nl_device_show (struct nc *, char **word);
int nl_lldp (struct nc *, char **word);
int nl_wifi (struct nc *, char **word);
int nl_wifi_password (struct nc *, char **word);

/* What a device and a connection are called. */
const char *nl_type (const struct nk_obj *device);                 /* "ethernet" */
const char *nl_name (const struct nk_obj *device);                 /* the interface */
struct nk_obj *nl_device_named (struct nc *, const char *name);
struct nk_obj *nl_active_of (struct nc *, const struct nk_obj *connection);
struct nk_obj **nl_sorted_devices (struct nc *, size_t *n);        /* to be freed */
/* The connections WORD means, as "id", "uuid", "path", "filename", "apath" or, KIND NULL, any of them. */
size_t nl_find (struct nc *, const char *kind, const char *word, struct nk_obj **found, size_t max);
#endif
