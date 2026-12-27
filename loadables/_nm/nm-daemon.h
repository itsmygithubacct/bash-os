/* SPDX-License-Identifier: MIT */
/* The parts of the NetworkManager service among themselves. */
#ifndef NM_DAEMON_H
#define NM_DAEMON_H
#include "nm-conn.h"
#include "nm-net.h"
#include "nm-object.h"

#define ND_NAME "org.freedesktop.NetworkManager"
#define ND_PATH "/org/freedesktop/NetworkManager"
#define ND_ETC "/etc/NetworkManager/system-connections"
#define ND_RUN "/run/NetworkManager/system-connections"
#define ND_REFUSE(name, text) nb_refuse (call, ND_NAME "." name, text)
#define ND_ALLOW(permission) do { struct nb_msg *no; if (!nd_allow (d, call, permission, &no)) return no; } while (0)
enum { ND_ETHERNET = 1, ND_WIFI = 2, ND_BOND = 10, ND_VLAN = 11, ND_BRIDGE = 13, ND_GENERIC = 14, ND_TEAM = 15, ND_TUN = 16, ND_IPTUNNEL = 17,
       ND_MACVLAN = 18, ND_VXLAN = 19, ND_VETH = 20, ND_DUMMY = 22, ND_WIREGUARD = 29, ND_VRF = 31, ND_LOOPBACK = 32 };

/* What Flags of a connection says: not saved, made by us, goes when it ends, somebody else's. */
enum { ND_UNSAVED = 1, ND_MADE = 2, ND_GOES = 4, ND_OTHERS = 8 };
/* A connection that is known, and its object below Settings. MET: the access points it has been connected with, "XX:..,YY:..,". UNDER: the file that FILE, below /run, stands before; OWNED: it goes with it. */
/* HELD: secrets that are not for us to keep, to pass on to an agent; nothing is connected with them. */
struct nd_conn { struct nm_conn *c, *held; struct no_obj *obj; char *file, *under, *met; int owned, seen; unsigned flags; uint64_t version, stamp; int blocked, tries; int64_t again; };
struct nd_conf;
struct nu_live;
/* MANAGED: what a user said, -1 nothing. KEPT: it was looked after and stays so. OURS: we have connected it, with CONF and as APPLIED says.
   NEXT: what it is to be connected with now. MAC, MTU: as they were before.
   LIVE: what is asked of others and tried out for it. UNPLUGGED: since when the cable has been out.
   NOTED: what its file below /run says. RESUMED: it was connected before this service began, and what it has stays until there is something new.
   PLUGGED: there was a cable since it is connected. TAKEN: somebody else has set it up and it was connected before this service began;
   2 once the link is up. INDEX below 0: there is no link yet, only a connection for one with the name PLAN. MADE: the link is ours
   and goes when it is not used. WAS: there was one before.
   TABLE: where its routes go when the connection does not say. SINCE: when it began to wait for a port. SLEPT: networking was off. DEFAULTED: it was looked whether it gets a connection by itself. */
struct nd_dev { int index, type, seen, managed, kept, controller; struct no_obj *obj, *ip[2], *active; struct nd_conn *conn;
    int ours, blocked, mac_set, mtu; uint32_t metric; unsigned char mac[6]; struct nd_conf *conf; struct nm_conn *applied; uint64_t applied_version; struct no_obj *next; struct nd_conn *next_conn; unsigned next_flags;
    struct nu_live *live; struct no_obj *dhcp[2]; int64_t unplugged; char *noted; int resumed, plugged, taken, made, was; char plan[16]; uint32_t table; int64_t since; int slept, defaulted;
    void *wifi; struct ng_ask *ask; char *asker; uid_t asker_uid; };          /* ASKER: who wanted the connection */
struct nd_job;
struct nd_point;
struct ng_agent;
struct ng_ask;
struct ng_wish;
struct nd {
    struct no_tree tree;
    struct nn net;
    struct no_obj *manager, *settings, *dns, *agents;
    struct nd_dev **dev; size_t devs;
    struct nd_conn **conn; size_t conns;
    int leaving, next_dev, next_ip, next_conn, next_active, next_dhcp[2], next_plan, next_virtual, stop, asleep, sleeping, disabled, deleting, radio, etc;
    char *level, *domains;                         /* of the log */
    struct nd_point **point; size_t points; int next_point;
    struct nd_job *job; int jobs;                  /* calls that wait for an answer of PolicyKit */
    char *resolv;                                  /* what we have written there */
    struct ng_agent **agent; size_t agent_count; struct ng_wish *wish;          /* WISH: who waits for secrets */
    int more, next_ap, busy;                       /* BUSY: it is still starting */
                               /* MORE: one descriptor for all that nm-wifi.c listens to */
    const char *object;                            /* the network a call is about */
    const char *granted;                           /* the answer came: what may be done; "" nothing, "!" nobody could say */
};

struct nd_dev *nd_find (struct nd *, int index);
void nd_list (struct nd *);
void nd_whole (struct nd *);                       /* the lists of what there is */
int nd_leave (struct nd *, struct nd_dev *, unsigned reason, int down);
struct nm_conn *nd_copy (const struct nm_conn *);          /* without its timestamp */
int nd_begin (struct nd *, struct nd_dev *, struct nd_conn *, const char **why);          /* connects; 0, or WHY not */
int nd_restarts (const struct nd *, const struct nd_conn *);          /* the controller of the connection does */
struct nb_msg *nd_deactivate (struct nd *, struct nd_dev *, struct nb_msg *call, unsigned reason, int down);
struct nb_msg *nd_path_answer (struct nb_msg *call, struct no_obj *);
struct nb_msg *nd_copy_answer (struct nb_msg *call, struct no_obj *, const char *property);

/* nm-store.c: the connections and their files. Where one is kept: as before; on disk; in memory, before the file, which goes with it;
   before the file, which stays; in memory, the file is deleted. */
enum { NS_KEEP, NS_DISK, NS_MEMORY, NS_DETACHED, NS_ONLY };
struct nd_conn *nd_conn_new (struct nd *, struct nm_conn *, int how, unsigned flags);
struct nd_conn *nd_conn_find (struct nd *, const char *uuid);
int ns_store (struct nd *, struct nd_conn *, int how);
int ns_secret (const struct nm_conn *, const char *setting);
void nd_conn_secrets (struct nm_conn *, const struct nm_conn *old);
int nd_conn_forget (struct nd *, struct nd_conn *);     /* its secrets */
void nd_conn_changed (struct nd *, struct nd_conn *);
int nd_conn_delete (struct nd *, struct nd_conn *);
void nd_conn_load (struct nd *, int first);
int nd_conn_load_file (struct nd *, const char *path);
void nd_conn_free_all (struct nd *);

/* nm-service.c: how a device leaves what it had: the link went, a user disconnected it, it is taken down for another reason,
   a user deleted the link, it could not be connected. */
enum { ND_LOST, ND_ASKED, ND_ORDERLY, ND_DELETED, ND_FAILED };
void nd_state (struct nd *, struct nd_dev *, unsigned state, unsigned reason);
void nd_active_state (struct nd *, struct no_obj *, unsigned state, unsigned reason);
void nd_release (struct nd *, struct nd_dev *, unsigned state, unsigned reason, int how);
void nd_show (struct nd *, struct nd_dev *, struct nn_link *);
void nd_quiet (const char *name, int ours, int card);
void nd_key (struct nb_out *, const char *key, const char *type);
struct nl_said;
void nd_dhcp_show (struct nd *, struct nd_dev *, int six, const struct nl_said *);      /* NULL: nothing is known yet */
#define ND_PATIENCE 6000                           /* a cable may be out for this long, in ms */

/* nm-apply.c: what a connection says about addresses, routes and rules, and how the kernel gets it. IGNORE: IPv6 is the kernel's own affair. */
struct nd_conf { struct nn_addr *addr; size_t addrs; struct nn_way *way; size_t ways; struct nn_rule *rule; size_t rules; int gateway[2], ignore, temporary, mtu; };     /* TEMPORARY: the kernel makes addresses that change */
int na_known (const struct nm_conn *);             /* can we do this method of addressing? */
struct nd_conf *na_conf (struct nd_dev *, const struct nn_link *);
void na_add_addr (struct nd_conf *, int index, int family, const unsigned char a[16], int prefix, unsigned flags, uint32_t valid, uint32_t preferred, int protocol, uint32_t metric, uint32_t table);     /* PROTOCOL: of the route to its network, 0 none */
void na_add_way (struct nd_conf *, int index, int family, const unsigned char to[16], int prefix, const unsigned char *via, const unsigned char *from, int protocol, uint32_t metric, uint32_t table, int pref);
void na_drop_ways (struct nd_conf *, const unsigned char *a);            /* the IPv4 routes that need the address A; NULL: all */
void na_suffix (const struct nm_conn *, const char *name, const unsigned char mac[6], int ethernet, const unsigned char prefix[16], int turn, unsigned char out[16]);
void na_stable (const struct nm_conn *, const char *name, const char *use, unsigned char out[32]);
void na_secret_hash (const char *use, unsigned char out[32]);
void na_six_number (const char *name, const char *what, int value);
void na_apply (struct nd *, struct nd_dev *, struct nd_conf *);          /* in place of what was there; NULL: nothing */
uint32_t na_metric (const struct nd *, const struct nd_dev *);          /* of its routes, nobody else has it */
void na_conf_free (struct nd_dev *);                                     /* only forgets it */
void na_link (struct nd *, struct nd_dev *, const struct nn_link *);     /* up, with its address and MTU */
void na_link_back (struct nd *, struct nd_dev *);

/* nm-auto.c: what others say about addresses, and what is tried out. */
struct pollfd;
void nu_start (struct nd *, struct nd_dev *, const struct nn_link *);
void nu_stop (struct nd_dev *);
void nu_again (struct nd_dev *);                   /* the link was gone for a while */
void nu_tick (struct nd *, struct nd_dev *);
void nu_extend (struct nd_dev *, struct nd_conf *, uint32_t metric4, uint32_t table4, uint32_t metric6, uint32_t table6);
const struct nm_value *nu_names (struct nd_dev *, int six, int which);   /* 0 name servers, 1 domains to search, 2 domains, 3 WINS servers */
void nu_served (struct nd_dev *);
const struct nl_said *nu_said (const struct nd_dev *, int six);          /* by a server; NULL */
int nu_ready (const struct nd_dev *);              /* 1: enough to be connected; 0: not yet; -1: it will not be */
int nu_has (const struct nd_dev *, int six);
int nu_turn (const struct nd_dev *);               /* how many addresses made by ourselves were taken */
int nu_dirty (struct nd_dev *);                    /* is there something new for the kernel? */
void nu_touch (struct nd_dev *);
int nu_fds (struct nd *, struct pollfd **, int n); /* adds to the N there are */
int nu_wait (struct nd *);                         /* for poll */
void nu_poll (struct nd *, const struct pollfd *, int n);
int64_t nd_now (void);                             /* ms */

/* nm-notes.c: files below /run/NetworkManager, for others and for the next time the service starts */
void nz_note (struct nd *);
void nz_forget (const struct nd *, struct nd_dev *);
struct nd_conn *nz_before (struct nd *, const struct nd_dev *, int *was, int *made);          /* WAS: it had one, known or not; MADE: the link was ours */
void nz_begin (void);
void nz_end (void);

/* nm-point.c: checkpoints */
struct nb_msg *np_on (struct nd *, const char *name, struct nb_msg *call, struct nb_in *);
void np_gone (struct nd *, const char *path);
int64_t np_wait (const struct nd *);               /* when the next one is due; 0: never */
void np_tick (struct nd *);
void np_end (struct nd *);

/* nm-default.c: connections that nobody has written, and the configuration */
char *nd_config (const char *section, const char *key);
int nd_listed (struct nd_dev *, const struct nn_link *, const char *list);
void nd_default (struct nd *, struct nd_dev *, const struct nn_link *);
void nd_defaults (struct nd *);
void nd_no_default (struct nd *, const struct nd_conn *);
void nd_machine_hash (const char *what, unsigned char out[32]);

/* nm-make.c: links that connections ask for */
int nk_type (const char *type, const char **driver);                   /* ND_*, -1: not a kind that can be made */
int nk_makes (int dev);
int nk_parent (struct nd *, const struct nm_conn *, struct nd_dev **other);          /* its index, 0: none; -1: not there, OTHER would be it */
int nk_make (const struct nm_conn *, const char *name, int parent);
int nk_options (const struct nm_conn *, const struct nn_link *, int type);          /* before it goes up */
void nk_vlans (const struct nm_conn *, const char *section, int index, int own);
int64_t nk_mtu (const struct nm_conn *);
void nd_plans (struct nd *);                       /* a device for each connection that has none to be */
int nd_make (struct nd *, struct nd_dev *, struct nd_conn *, const char **why);          /* the link of a planned one */
void nd_unmake (struct nd *, struct nd_dev *);
int nd_wanted (const struct nd *, const char *name, int type);
void nd_ports_leave (struct nd *, int controller);
struct nn_link *nd_link (struct nd *, const struct nd_dev *);          /* for a planned one what it will be */

/* nm-shared.c */
int nh_start (const struct nm_conn *, const char *link, const unsigned char own[4], int prefix, int *child, int *pid);
void nh_stop (const char *link, int pid);
void nh_six (void);
const char *nh_program (const char *name, char path[64]);          /* where it is, NULL */
int nh_spawn (const char *path, char *const *arg, int in);
void nh_end (int pid);

/* nm-wifi.c */
int nw_start (struct nd *, struct nd_dev *, const char *link);
void nw_stop (struct nd *, struct nd_dev *);
void nw_off (struct nd *, struct nd_dev *);         /* the radio is switched off; nw_stop when it is on again */
void nw_login (struct nd *, struct nd_dev *);      /* goes on with nd_linked */
void nw_leave (struct nd *, struct nd_dev *);
void nw_secrets (struct nd *, struct nd_dev *, int found);
int nw_there (const struct nd_dev *, const struct nm_conn *, int itself);
void nw_complete (struct nm_conn *, const struct nd_dev *, const char *object);
void nw_poll (struct nd *);
void nw_tick (struct nd *);
int64_t nw_wait (const struct nd *);
int nw_busy (const struct nd *);                   /* is a radio still looking for the first time? */
struct no_obj *nw_peer (const struct nd_dev *);    /* its device for Wi-Fi Direct, NULL */
void nw_met (struct nd *, struct nd_conn *, const char *mac);          /* MAC NULL: reads all of them */
struct nb_msg *nw_scan (struct nd *, struct nd_dev *, struct nb_msg *call, struct nb_in *);

/* nm-agent.c */
int ng_ask (struct nd *, struct nd_dev *, const char *setting, unsigned flags);          /* FLAGS: 1 somebody may be asked, 2 the old ones were wrong, 4 a user wanted this */
void ng_cancel (struct nd *, struct nd_dev *);
void ng_keep (struct nd *, const struct nb_msg *call, const struct nd_conn *, const char *path);          /* an agent is to keep the secrets that are its own */
void ng_drop (struct nd *, const struct nb_msg *call, const struct nd_conn *, const char *path);          /* or to forget them */
int ng_get (struct nd *, const struct nb_msg *call, struct nd_conn *, const char *setting);          /* 0: CALL is answered later */
int ng_message (struct nd *, struct nb_msg *);
void ng_tick (struct nd *);
int64_t ng_wait (const struct nd *);
void ng_forget (struct nd *, const char *who);
void ng_free (struct nd *);
struct nb_msg *ng_on (struct nd *, const char *name, struct nb_msg *call, struct nb_in *);

/* nm-dns.c */
void nd_dns (struct nd *);

/* nm-active.c */
struct nb_msg *nd_activate (struct nd *, const char *name, struct nb_msg *call, struct nb_in *);
struct nb_msg *nd_reapply (struct nd *, struct nd_dev *, struct nb_msg *call, struct nb_in *);
void nd_resume (struct nd *, struct nd_dev *, struct nd_conn *);          /* connects it with what it had */
int nd_fits (const struct nm_conn *, const struct nd_dev *, const struct nn_link *, const char **why);
void nd_complete (const struct nd *, struct nm_conn *, const struct nd_dev *);      /* with what follows from the device */
void nd_available (struct nd *);
void nd_steps (struct nd *);                       /* connects what is to be connected, and goes on where something has arrived */
void nd_primary (struct nd *);
void nd_linked (struct nd *, struct nd_dev *);     /* the link is ready, now the addresses */
void nd_stamps (struct nd *, int write);

/* nm-settings.c */
struct nm_conn *nt_read (const struct nd *, struct nb_msg *call, struct nb_in *, const char *uuid, const struct nd_dev *, struct nb_msg **no);
int nt_sees (const struct nm_conn *, uid_t uid, int *own);
struct nb_msg *nd_on_connection (struct nd *, struct nd_conn *, const char *name, struct nb_msg *call, struct nb_in *);
struct nb_msg *nd_on_settings (struct nd *, const char *name, struct nb_msg *call, struct nb_in *);
void nd_hostname (struct nd *);

/* nm-external.c: a connection that says what link L is and has. CONTROLLER: the connection of the one L is a port of. */
struct nm_conn *nx_connection (struct nd *, const struct nd_dev *, const struct nn_link *l, const struct nm_conn *controller);
int nx_address (const struct nn *, int index, int family, int local);  /* has it one, but for link-local ones? or one of those */
unsigned nx_wireguard_port (int index);
void nx_sysfs (const char *name, const char *what, char *to, size_t max);

/* nm-allow.c: may whoever sent CALL do this? 1: yes. 0: no, *ANSWER says so, or it is NULL and the call comes again when there is an answer.
   PERMISSION: the last part of its name, NULL for what only root may. */
int nd_allow (struct nd *, struct nb_msg *call, const char *permission, struct nb_msg **answer);
uid_t nd_caller (struct nd *, const struct nb_msg *call);    /* (uid_t) -1: nobody can tell */
struct nb_msg *nd_permissions (struct nd *, struct nb_msg *call);
int nd_reply (struct nd *, struct nb_msg *);       /* 1: it was an answer somebody waited for */
void nd_jobs_free (struct nd *);

/* nm-radio.c */
uint32_t nr_abilities (int index);                 /* WirelessCapabilities */
int nr_open (void);                                /* tells when a switch changes; -1 */
void nr_state (int *found, int *hard, int *soft);  /* of all Wi-Fi radios together: any found, any not blocked by hardware, by software */
int nr_switch (int on);
#endif
