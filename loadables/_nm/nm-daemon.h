/* SPDX-License-Identifier: MIT */
/* The parts of the NetworkManager service among themselves. */
#ifndef NM_DAEMON_H
#define NM_DAEMON_H
#include "nm-conn.h"
#include "nm-net.h"
#include "nm-object.h"

#define ND_NAME "org.freedesktop.NetworkManager"
#define ND_PATH "/org/freedesktop/NetworkManager"
#define ND_RUN "/run/NetworkManager/system-connections"
enum { ND_ETHERNET = 1, ND_WIFI = 2, ND_BOND = 10, ND_VLAN = 11, ND_BRIDGE = 13, ND_GENERIC = 14, ND_TEAM = 15, ND_TUN = 16, ND_IPTUNNEL = 17,
       ND_MACVLAN = 18, ND_VXLAN = 19, ND_VETH = 20, ND_DUMMY = 22, ND_WIREGUARD = 29, ND_VRF = 31, ND_LOOPBACK = 32 };

/* A connection that is known, and its object below Settings. */
struct nd_conn { struct nm_conn *c; struct no_obj *obj; char *file; };
/* MANAGED: what a user said, -1 nothing. KEPT: it was looked after and stays so. */
struct nd_dev { int index, type, seen, managed, kept, controller; struct no_obj *obj, *ip[2], *active; struct nd_conn *conn; };
struct nd_job;
struct nd {
    struct no_tree tree;
    struct nn net;
    struct no_obj *manager, *settings, *dns, *agents;
    struct nd_dev **dev; size_t devs;
    struct nd_conn **conn; size_t conns;
    int next_dev, next_ip, next_conn, next_active, stop, asleep, sleeping, disabled, deleting, radio;
    char *level, *domains;                         /* of the log */
    struct nd_job *job; int jobs;                  /* calls that wait for an answer of PolicyKit */
    const char *granted;                           /* the answer came: what may be done; "" nothing, "!" nobody could say */
};

struct nd_dev *nd_find (struct nd *, int index);

/* nm-external.c: a connection that says what link L is and has. CONTROLLER: the connection of the one L is a port of. */
struct nm_conn *nx_connection (struct nd *, const struct nd_dev *, const struct nn_link *l, const struct nm_conn *controller);
int nx_address (const struct nn *, int index, int family, int local);  /* has it one, but for link-local ones? or one of those */
unsigned nx_wireguard_port (int index);
void nx_sysfs (const char *name, const char *what, char *to, size_t max);

/* nm-allow.c: may whoever sent CALL do this? 1: yes. 0: no, *ANSWER says so, or it is NULL and the call comes again when there is an answer.
   PERMISSION: the last part of its name, NULL for what only root may. */
int nd_allow (struct nd *, struct nb_msg *call, const char *permission, struct nb_msg **answer);
struct nb_msg *nd_permissions (struct nd *, struct nb_msg *call);
int nd_reply (struct nd *, struct nb_msg *);       /* 1: it was an answer somebody waited for */
void nd_jobs_free (struct nd *);

/* nm-radio.c */
uint32_t nr_abilities (int index);                 /* WirelessCapabilities */
int nr_open (void);                                /* tells when a switch changes; -1 */
void nr_state (int *found, int *hard, int *soft);  /* of all Wi-Fi radios together: any found, any not blocked by hardware, by software */
int nr_switch (int on);
#endif
