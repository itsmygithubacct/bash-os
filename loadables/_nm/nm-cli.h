/* SPDX-License-Identifier: MIT */
/* What the parts of nmcli share. */
#ifndef NM_CLI_H
#define NM_CLI_H
#include "nm-client.h"
#include "nm-out.h"

enum { NC_FAILED = 1, NC_USAGE = 2, NC_LATE = 3, NC_NO_START = 4, NC_NO_END = 5, NC_STILL_UP = 6, NC_NOT_DELETED = 7, NC_NOT_RUNNING = 8, NC_NOT_FOUND = 10 };

struct nc {
    struct nk *k;
    struct nt_view view;
    const char *fields;                /* as given, or NULL */
    int offline, ask, secrets;
    char *answer, **words;             /* last reply to a question about missing arguments */
    long wait;                         /* seconds, -1 when not given */
};
__attribute__ ((format (printf, 1, 2))) void nc_error (const char *format, ...);     /* in nmcli.c */
int nc_interrupted (void);                             /* in nmcli.c */
int nc_is (const char *word, const char *full);        /* WORD is FULL or its beginning */

/* The fields a command shows of ALL, by default those of COMMON. NULL: there was an error. */
int *nc_choose (struct nc *, const char *all, const char *common);
/* Shows the row, or rows, of a table and frees it. */
int nc_show (struct nc *, struct nt *, const char *all, const char *common, const char *title);

/* The commands; WORD is what follows, ended by NULL. They give the exit status. */
void nl_field_names (struct nm_buf *);
int ncomp_value (const char *option, const char *word, const char *value);
int ncomp_choices (const char *const *list, const char *prefix);
int ncomp_args (struct nc *, const char *object, const char *cmd, char **word, char **last);
enum nw_scope { NW_ALL, NW_DEVICE, NW_CONNECTION };
int nw_monitor (struct nc *, enum nw_scope, char **word);
const char *nl_connectivity_word (uint64_t);
const char *nl_connectivity_colour (uint64_t);
const char *nl_manager_state (uint64_t, const char **colour);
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
void nq_wifi (const char *security, const char *ssid, const char *password, int hidden);

/* The commands that change something, in nm-do.c. */
int ne_up (struct nc *, char **word);
int ne_down (struct nc *, char **word);
int ne_delete (struct nc *, char **word);
int ne_migrate (struct nc *, char **word);
int ne_checkpoint (struct nc *, char **word);
int nc_child (char **argv);                            /* run a command and return errno, or 0 */
struct nm_known ne_known (struct nc *);
int ne_add (struct nc *, char **word);
int ne_modify (struct nc *, char **word, int temporary);
int ne_clone (struct nc *, char **word, int temporary);
int ne_reload (struct nc *);
int ne_load (struct nc *, char **word);
int ne_hostname (struct nc *, char **word);
int ne_logging (struct nc *, char **word);
int ne_general_reload (struct nc *, char **word);
int ne_networking (struct nc *, int on);
int ne_radio (struct nc *, const char *which, int on);
int ne_device_connect (struct nc *, char **word);
int ne_device_disconnect (struct nc *, char **word);
int ne_device_delete (struct nc *, char **word);
int ne_device_reapply (struct nc *, char **word);
int ne_device_modify (struct nc *, char **word);
int ne_device_set (struct nc *, char **word);
/* Those for Wi-Fi, in nm-join.c. */
int nj_connect (struct nc *, char **word);
int nj_hotspot (struct nc *, char **word);
int nj_rescan (struct nc *, char **word);

/* What is waited for after the service was asked to do something. */
struct ne_item { char *path, *id, *uuid; unsigned state; int ended; };       /* STATE: as its last signal had it */
struct ne {
    struct nc *n;
    struct { char **name, **value; size_t n; } given;      /* the passwords of a file, by SETTING.PROPERTY */
    char active[256], device[256];                         /* the paths of what is being activated */
    unsigned state, reason;                                /* of the active connection, as it was told last */
    int told;                                              /* that was after the last look at it */
    struct nb_msg *ask[8]; int asks;                       /* the service wants a password */
    int question;
    int cancelled, stopped;                                /* it does not any more; nobody will give one */
    struct ne_item *item; size_t items;                    /* what is to end, for down, delete and disconnect */
    int (*ends) (struct ne *, struct ne_item *);
    const char *checkpoint, *checkpoint_owner;             /* valid while waiting for confirmation */
    const char *after;                                     /* one more line when it has worked */
};
void ne_begin (struct ne *, struct nc *);
void ne_free (struct ne *);
void ne_agent (struct ne *);                               /* tells the service that this can ask for passwords */
/* Has a connection activated; "/" is none. ADD: with this one, which is new. -1: K->ERROR says why. */
int ne_activate (struct ne *, const char *connection, const char *device, const char *specific, const struct nm_conn *add);
int ne_device_up (struct ne *);                            /* waits until the device is connected; the exit status */
void ne_back (const struct nc *);                          /* to the beginning of the line that shows the progress */
int ne_fits (const struct nm_conn *, const struct nk_obj *device);       /* the device can have this connection */
char *ne_free_id (struct nc *, const char *id);            /* ID or ID-1, ID-2, ...: no connection has it; to be freed */
int ne_put (struct nc *, const struct nk_obj *connection, const struct nm_conn *, unsigned flags);     /* changes a saved one: 0 or -1 */

/* nm-ask.c: passwords, from a file or from somebody who types them. */
int ni_read (struct ne *, const char *file);               /* 0, or -1 after a message */
void ni_answer (struct ne *, struct nb_msg *call);         /* the question of the service; CALL is freed */
/* One line from standard input, shown as it is typed (OPEN) or as dots; START is there already. NULL: there is none. */
enum ni_input { NI_LINE, NI_WORDS, NI_NAMES };
int ni_words (struct nc *, char ***word, const char *prompt, enum ni_input);
char *ni_line (struct ne *, const char *prompt, const char *start, int open);

/* Of nm-look.c, for the others. */
const char *nl_device_state (struct nc *, const struct nk_obj *device, const char **colour);
const char *nl_reason (unsigned why);              /* why a device is in its state */
struct nk_obj **nl_access_points (struct nc *, const struct nk_obj *device, const char *bssid, size_t *n);     /* the best first; to be freed */

/* What a device and a connection are called. */
const char *nl_type (const struct nk_obj *device);                 /* "ethernet" */
const char *nl_name (const struct nk_obj *device);                 /* the interface */
struct nk_obj *nl_device_named (struct nc *, const char *name);
struct nk_obj *nl_active_of (struct nc *, const struct nk_obj *connection);
struct nk_obj **nl_sorted_devices (struct nc *, size_t *n);        /* to be freed */
/* The connections WORD means, as "id", "uuid", "path", "filename", "apath" or, KIND NULL, any of them. */
size_t nl_find (struct nc *, const char *kind, const char *word, struct nk_obj **found, size_t max);
#endif
