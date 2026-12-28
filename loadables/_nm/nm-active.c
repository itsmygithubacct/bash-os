/* SPDX-License-Identifier: MIT */
/* Connects devices: which connection goes with which device, the steps from one state to the next, and what is connected by itself. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <linux/if_link.h>
#include "nm-variant.h"
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* METRIC: of the routes, when the connection names none. READY: the kind can be connected here. */
static const struct { const char *type; int dev, metric, ready; const char *name; } na_types[] = {
    { "802-3-ethernet", ND_ETHERNET, 100, 1, "Wired" }, { "802-3-ethernet", ND_VETH, 100, 1, "Wired" }, { "veth", ND_VETH, 100, 1, "Veth" }, { "dummy", ND_DUMMY, 550, 1, "Dummy" },
    { "802-11-wireless", ND_WIFI, 600, 1, "Wi-Fi" }, { "bridge", ND_BRIDGE, 425, 1, "Bridge" }, { "bond", ND_BOND, 300, 1, "Bond" }, { "team", ND_TEAM, 350, 0, "Team" }, { "vlan", ND_VLAN, 400, 1, "VLAN" },
    { "macvlan", ND_MACVLAN, 410, 1, "MACVLAN" }, { "vxlan", ND_VXLAN, 500, 1, "VXLAN" }, { "tun", ND_TUN, 450, 1, "TUN" }, { "ip-tunnel", ND_IPTUNNEL, 675, 1, "IP tunnel" }, { "vrf", ND_VRF, 470, 1, "VRF" },
    { "wireguard", ND_WIREGUARD, 50, 1, "WireGuard" }, { "loopback", ND_LOOPBACK, 30, 0, "Loopback" }, { "generic", ND_GENERIC, 950, 0, "Generic" } };
#define NA_TYPES (sizeof na_types / sizeof *na_types)

static int
na_type (int dev, const char *type)
{
    for (size_t i = 0; i < NA_TYPES; i++) if (na_types[i].dev == dev && (!type || !strcmp (na_types[i].type, type))) return i;
    return -1;
}

int
nd_fits (const struct nm_conn *c, const struct nd_dev *v, const struct nn_link *l, const char **why)
{
    const char *type = nm_text (c, "connection", "type"), *name = nm_text (c, "connection", "interface-name"), *mac;
    const struct nm_value *not;
    unsigned char want[6];
    *why = "the connection is for another kind of device";
    if (na_type (v->type, type) < 0) return 0;
    *why = "the connection is for a device with another name";
    if (name && *name && strcmp (name, l->name)) return 0;
    *why = "the connection is for a card with another address";
    if ((!strcmp (type, "802-3-ethernet") || !strcmp (type, "802-11-wireless")) && l->permanent_len == 6) {
        if ((mac = nm_text (c, type, "mac-address")) && *mac && nm_parse_mac (mac, want, 6) == 6 && memcmp (want, l->permanent, 6)) return 0;
        not = nm_value_get (c, type, "mac-address-denylist");
        for (size_t i = 0; not && i < not->n; i++) if (nm_parse_mac (not->item[i], want, 6) == 6 && !memcmp (want, l->permanent, 6)) return 0;
    }
    return 1;
}

void
nd_complete (const struct nd *d, struct nm_conn *c, const struct nd_dev *v)
{
    char text[64];
    const char *had;
    int t = na_type (v->type, NULL), used = 1;
    if (t < 0) return;
    nm_put (c, "connection", "type", na_types[t].type);                /* whatever it said */
    if (v->type == ND_WIFI) nw_complete (c, v, d->object);
    if (!(had = nm_text (c, "connection", "uuid")) || !*had) { nm_new_uuid (text); nm_put (c, "connection", "uuid", text); }
    if (!(had = nm_text (c, "connection", "id")) || !*had) {
        for (int n = 1; used; n++) {
            snprintf (text, sizeof text, "%s connection %d", na_types[t].name, n);
            used = 0;
            for (size_t i = 0; i < d->conns; i++) used |= !strcmp (nm_text (d->conn[i]->c, "connection", "id"), text);
        }
        nm_put (c, "connection", "id", text);
    }
    if ((!(had = nm_text (c, "connection", "interface-name")) || !*had) && if_indextoname (v->index, text)) nm_put (c, "connection", "interface-name", text);
    if (!nm_setting_get (c, "ipv6")) nm_put (c, "ipv6", "addr-gen-mode", "3");
    /* Behind a card there may be somebody to ask for an address. */
    for (int six = 0; six < 2; six++)
        if (!(had = nm_text (c, six ? "ipv6" : "ipv4", "method")) || !*had) nm_put (c, six ? "ipv6" : "ipv4", "method", v->type == ND_DUMMY ? "disabled" : "auto");
}

/* Is there something in C that would be left out without a word? */
static const char *
na_missing (const struct nm_conn *c, const struct nd_dev *v)
{
    const char *type = nm_text (c, "connection", "type"), *above = nm_text (c, "connection", "controller");
    int t = na_type (v->type, type);
    if (t < 0 || !na_types[t].ready) return "connecting this kind of device is not written yet";
    if (above && *above && !nm_word_in ("bridge,bond,vrf", nm_text (c, "connection", "port-type"))) return "ports of this kind are not written yet";
    if (!strcmp (type, "wireguard") && !nm_text (c, type, "private-key")) return "the private key is missing";
    if (!strcmp (type, "802-11-wireless") && nm_setting_get (c, "802-11-wireless-security") && nm_text (c, "802-11-wireless-security", "key-mgmt") && !nm_word_in ("none,wpa-psk,sae,owe,wpa-eap,wpa-eap-suite-b-192,ieee8021x", nm_text (c, "802-11-wireless-security", "key-mgmt"))) return "this kind of login is not written yet";
    if (nm_setting_get (c, "802-1x") && v->type != ND_WIFI && v->type != ND_ETHERNET && v->type != ND_VETH) return "802.1X is not written yet";
    if (!na_known (c)) return "this method of addressing is not written yet";
    return NULL;
}

static int
na_in_use (const struct nd *d, const struct nd_conn *c)
{
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->conn == c || d->dev[i]->next_conn == c) return 1;
    return 0;
}

/* Every device lists the connections it could have now. */
void
nd_available (struct nd *d)
{
    char **path = calloc (d->conns + 1, sizeof *path);
    if (!path) abort ();
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        struct nn_link *l = v->index < 0 && !v->was ? NULL : nd_link (d, v);
        size_t n = 0;
        const char *why;
        for (size_t k = 0; l && (v->index < 0 || no_get_number (v->obj, "State") >= 30) && k < d->conns; k++)
            if ((d->conn[k] == v->conn && !v->ours) || (!(d->conn[k]->flags & ND_OTHERS) && nd_fits (d->conn[k]->c, v, l, &why) && (v->type != ND_WIFI || d->conn[k] == v->conn || nw_there (v, d->conn[k]->c, 0)))) path[n++] = d->conn[k]->obj->path;
        no_paths (v->obj, "AvailableConnections", path, n);
    }
    free (path);
}

/* Through which connection does the machine reach the rest of the world? */
void
nd_primary (struct nd *d)
{
    struct nd_dev *best[2] = { NULL, NULL }, *first;
    int ours = 0, busy = 0, others = 0, leaving = 0, level;
    const char *going = "/";
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        unsigned state = no_get_number (v->obj, "State");
        if (!v->active || v->type == ND_LOOPBACK) continue;
        if (!v->ours) { others = 1; continue; }
        if (state > 30 && state < 100) { busy = 1; going = v->active->path; }
        if (state == 110) leaving = 1;
        if (state == 100) ours = 1;
        for (int six = 0; six < 2; six++) if (state != 110 && v->conf && v->conf->gateway[six] && (!best[six] || v->metric < best[six]->metric)) best[six] = v;
    }
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->active) for (int six = 0; six < 2; six++) no_number (d->dev[i]->active, six ? "Default6" : "Default", best[six] == d->dev[i]);
    first = best[0] ? best[0] : best[1];
    no_text (d->manager, "PrimaryConnection", first ? first->active->path : "/");
    no_text (d->manager, "PrimaryConnectionType", first ? nm_text (first->applied, "connection", "type") : "");
    no_text (d->manager, "ActivatingConnection", going);
    no_number (d->manager, "Metered", first && no_get_number (first->obj, "State") == 100 ? 4 : 0);
    if (first && no_get_number (first->obj, "State") != 100) first = NULL;
    no_number (d->manager, "Connectivity", first ? 4 : others || ours ? 3 : 1);
    level = d->asleep ? 10 : first ? 70 : busy ? 40 : ours || others ? 50 : leaving ? 30 : 20;
    if (level != (int) no_get_number (d->manager, "State")) {
        struct nb_msg *m;
        no_number (d->manager, "State", level);
        if (!d->tree.conns) return;
        no_flush (&d->tree);
        m = no_signal (d->manager, ND_NAME, "StateChanged", "u");
        nb_u32 (&m->body, level);
        no_send_all (&d->tree, m);
    }
}

/* When each connection was last there. */
#define NA_STAMPS "/var/lib/NetworkManager/timestamps"
void
nd_stamps (struct nd *d, int write)
{
    char line[128];
    FILE *f;
    if (!write) {
        nw_met (d, NULL, NULL);
        if (!(f = fopen (NA_STAMPS, "re"))) return;
        while (fgets (line, sizeof line, f)) {
            char *eq = strchr (line, '=');
            if (!eq) continue;
            *eq = 0;
            for (size_t i = 0; i < d->conns; i++) if (!strcmp (nm_text (d->conn[i]->c, "connection", "uuid"), line)) d->conn[i]->stamp = strtoull (eq + 1, NULL, 10);
        }
        fclose (f);
        return;
    }
    mkdir ("/var/lib/NetworkManager", 0700);
    if (!(f = fopen (NA_STAMPS ".new", "we"))) return;
    fputs ("[timestamps]\n", f);
    for (size_t i = 0; i < d->conns; i++) if (d->conn[i]->stamp) fprintf (f, "%s=%llu\n", nm_text (d->conn[i]->c, "connection", "uuid"), (unsigned long long) d->conn[i]->stamp);
    if (fclose (f) || rename (NA_STAMPS ".new", NA_STAMPS)) unlink (NA_STAMPS ".new");
}

/* A copy, by way of the text of its file. */
struct nm_conn *
nd_copy (const struct nm_conn *c)
{
    char err[256];
    size_t n;
    char *text = nm_file_write (c, &n);
    struct nm_conn *copy = nm_file_read (text, n, "/", err, sizeof err);
    explicit_bzero (text, n);
    free (text);
    if (copy && nm_conn_check (copy, err, sizeof err)) { nm_conn_free (copy); copy = NULL; }
    if (copy) nm_value_clear (nm_setting_get (copy, "connection"), nm_prop_named (nm_section_named ("connection"), "timestamp"));
    return copy;
}

/* As the connection has it; or the usual number for this kind of device, the next one when another device has that. */
uint32_t
na_metric (const struct nd *d, const struct nd_dev *v)
{
    uint32_t m = na_types[na_type (v->type, NULL)].metric;
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i] != v && d->dev[i]->ours && d->dev[i]->metric == m) { m++; i = (size_t) -1; }
    return m;
}

/* V is to be connected with C as soon as the call is answered. */
static struct no_obj *
na_begin (struct nd *d, struct nd_dev *v, struct nd_conn *c, unsigned flags)
{
    char path[96];
    if (v->next) no_remove (&d->tree, v->next);
    snprintf (path, sizeof path, ND_PATH "/ActiveConnection/%d", ++d->next_active);
    v->next = no_add (&d->tree, path, ".Connection.Active", v);
    v->next_conn = c;
    v->next_flags = flags;
    no_text (v->next, "Connection", c->obj->path);
    no_text (v->next, "Id", nm_text (c->c, "connection", "id"));
    no_text (v->next, "Uuid", nm_text (c->c, "connection", "uuid"));
    no_text (v->next, "Type", nm_text (c->c, "connection", "type"));
    no_paths (v->next, "Devices", &v->obj->path, 1);
    no_number (v->next, "State", 1);
    no_number (v->next, "StateFlags", flags);
    return v->next;
}

void
nd_resume (struct nd *d, struct nd_dev *v, struct nd_conn *c)
{
    const char *why;
    struct nn_link *l = nn_find (&d->net, v->index);
    if (!l || v->active || v->next || na_in_use (d, c) || !nd_fits (c->c, v, l, &why) || na_missing (c->c, v)) return;
    na_begin (d, v, c, 0x40);
    v->resumed = 1;
}

static void
na_state (struct nd *d, struct nd_dev *v, unsigned state)
{
    nd_state (d, v, state, 0);
    nd_primary (d);
    if (d->tree.conns) no_flush (&d->tree);
}

/* What is known now goes to the kernel and to those who ask. */
static void
na_tell (struct nd *d, struct nd_dev *v)
{
    struct nn_link *l = nn_find (&d->net, v->index);
    if (l) { struct nn_link copy = *l; na_apply (d, v, na_conf (v, &copy)); nu_served (v); }
    nd_dns (d);
    if ((l = nn_find (&d->net, v->index))) nd_show (d, v, l);
}

/* It has what it needs. */
static void
na_finish (struct nd *d, struct nd_dev *v)
{
    na_state (d, v, 80);
    na_state (d, v, 90);
    v->conn->stamp = time (NULL);
    v->conn->tries = 0;
    na_state (d, v, 100);
    nd_active_state (d, v->active, 2, 0);
    nd_primary (d);
    if (d->tree.conns) no_flush (&d->tree);
    no_text (v->active, "Ip4Config", v->ip[0]->path); no_text (v->active, "Ip6Config", v->ip[1]->path);
    nd_stamps (d, 1);
}

/* It is not to be had. After some tries there is a pause. */
#define NA_TRIES 4
#define NA_PAUSE 300000
static void
na_fail (struct nd *d, struct nd_dev *v)
{
    struct nd_conn *c = v->conn;
    int64_t most = nm_number (c->c, "connection", "autoconnect-retries");
    if (most < 0) most = NA_TRIES;
    if (most && ++c->tries >= most) { c->tries = 0; c->again = nd_now () + NA_PAUSE; }
    nd_release (d, v, 30, 5, ND_FAILED);
}

static int
na_addressed (const struct nm_conn *c)
{
    for (int six = 0; six < 2; six++) {
        const char *m = nm_text (c, six ? "ipv6" : "ipv4", "method");
        if (m && strcmp (m, "disabled") && strcmp (m, "ignore")) return 1;
    }
    return 0;
}

/* Goes on where something has arrived or its time has come. */
static void
na_progress (struct nd *d, struct nd_dev *v)
{
    unsigned state = no_get_number (v->obj, "State"), flags, old;
    int turns = 0, r;
    if (!v->live || (state != 70 && state != 100)) return;
    if (v->unplugged && nd_now () >= v->unplugged + ND_PATIENCE) { v->unplugged = 0; nd_release (d, v, 20, 40, ND_LOST); return; }
    do {
        nu_tick (d, v);
        if (!nu_dirty (v)) break;
        na_tell (d, v);
        nu_tick (d, v);
        nd_primary (d);
    } while (++turns < 4);
    old = no_get_number (v->active, "StateFlags");
    flags = (old & ~24u) | (nu_has (v, 0) ? 8 : 0) | (nu_has (v, 1) ? 16 : 0);
    if (state == 100) flags |= old;
    r = nu_ready (v);
    if (r > 0 && state == 70 && (v->type == ND_BRIDGE || v->type == ND_BOND) && na_addressed (v->applied)) {        /* it waits for a port */
        struct nn_link *l = nn_find (&d->net, v->index);
        int ports = 0;
        for (size_t i = 0; i < d->net.links; i++) ports |= d->net.link[i].controller == v->index;
        if (l && !l->carrier && (!ports || nd_now () < v->since + 2000)) r = 0;       /* one that is not ready to send will do after a while */
    }
    if (flags != old) { no_number (v->active, "StateFlags", flags); if (d->tree.conns) no_flush (&d->tree); }
    if (r < 0) { na_fail (d, v); return; }
    if (state == 70 && r) na_finish (d, v);
    if (v->resumed && nu_has (v, 0) && nu_has (v, 1)) { v->resumed = 0; nu_touch (v); }
    if (no_get_number (v->obj, "State") != 100) return;
    for (int six = 0; six < 2; six++) {
        no_number (v->obj, six ? "Ip6Connectivity" : "Ip4Connectivity", v->conf && (v->conf->gateway[0] || v->conf->gateway[1]) ? 4 : 3);
        no_text (v->active, six ? "Dhcp6Config" : "Dhcp4Config", v->dhcp[six] ? v->dhcp[six]->path : "/");
    }
}

/* The connection of the controller that C is a port for, by its UUID, its name or that of its link; the best one there is. */
static struct nd_conn *
na_above (const struct nd *d, const struct nm_conn *c)
{
    const char *want = nm_text (c, "connection", "controller"), *type = nm_text (c, "connection", "port-type");
    struct nd_conn *best = NULL;
    if (!want || !*want) return NULL;
    for (size_t i = 0; i < d->conns; i++) {
        struct nd_conn *x = d->conn[i];
        const char *name = nm_text (x->c, "connection", "interface-name"), *id = nm_text (x->c, "connection", "id");
        if (x->flags & ND_OTHERS || !type || strcmp (nm_text (x->c, "connection", "type"), type)) continue;
        if (!strcmp (nm_text (x->c, "connection", "uuid"), want)) return x;
        if ((!name || strcmp (name, want)) && (!id || strcmp (id, want))) continue;
        if (!best || (na_in_use (d, x) && !na_in_use (d, best)) || (na_in_use (d, x) == na_in_use (d, best) && x->stamp > best->stamp)) best = x;
    }
    return best;
}

/* Its device, as far as it is there. */
static struct nd_dev *
na_above_device (const struct nd *d, const struct nm_conn *c)
{
    struct nd_conn *x = na_above (d, c);
    for (size_t i = 0; x && i < d->devs; i++) if (d->dev[i]->conn == x || d->dev[i]->next_conn == x) return d->dev[i];
    return NULL;
}

/* Has it no addresses of its own? */
static int
na_is_port (const struct nm_conn *c)
{
    const char *above = nm_text (c, "connection", "controller"), *type = nm_text (c, "connection", "port-type");
    return above && *above && type && strcmp (type, "vrf");
}

static int
na_attach (struct nd *d, struct nd_dev *v, struct nd_dev *above)
{
    const struct nm_conn *c = v->applied;
    struct nn_info *i = calloc (1, sizeof *i);
    const char *t;
    if (!i) abort ();
    v->controller = above->index;
    if (above->type == ND_BOND) nn_set_up (v->index, 0);                 /* it takes no link that is up */
    if (nn_set_controller (v->index, above->index)) {
        fprintf (stderr, "NetworkManager: %s cannot be a port of %s: %s\n", no_get_text (v->obj, "Interface"), no_get_text (above->obj, "Interface"), strerror (errno));
        free (i);
        return -1;
    }
    nn_set_up (v->index, 1);
    if (above->type == ND_BRIDGE) {
        nn_add16 (i, IFLA_BRPORT_PRIORITY, (t = nm_text (c, "bridge-port", "priority")) ? strtoul (t, NULL, 10) : 32);
        nn_add32 (i, IFLA_BRPORT_COST, (t = nm_text (c, "bridge-port", "path-cost")) ? strtoul (t, NULL, 10) : 100);
        nn_add8 (i, IFLA_BRPORT_MODE, nm_number (c, "bridge-port", "hairpin-mode"));
        nn_set_port (v->index, "bridge", i);
        nk_vlans (c, "bridge-port", v->index, 0);
    } else if (above->type == ND_BOND && nm_setting_get (c, "bond-port")) {
        nn_add16 (i, IFLA_BOND_SLAVE_QUEUE_ID, nm_number (c, "bond-port", "queue-id"));
        nn_add32 (i, IFLA_BOND_SLAVE_PRIO, nm_number (c, "bond-port", "prio"));
        nn_set_port (v->index, "bond", i);
    }
    free (i);
    nn_read (&d->net);
    d->net.changed = 1;
    no_number (above->active, "StateFlags", no_get_number (above->active, "StateFlags") | 0x20);
    return 0;
}

static void
na_step (struct nd *d, struct nd_dev *v)
{
    struct nd_dev *above = na_above_device (d, v->next_conn->c);
    struct no_obj *a = v->next;
    struct nd_conn *c = v->next_conn;
    unsigned flags = v->next_flags;
    struct nn_link *l;

    if (v->active) nd_release (d, v, 30, 60, ND_ORDERLY);
    if (v->managed < 0 && no_get_number (v->obj, "State") < 20) nd_state (d, v, 20, 39);
    v->next = NULL; v->next_conn = NULL;
    v->active = a; v->conn = c; v->ours = 1; v->kept = 1; v->controller = 0;
    if (!v->applied && !(v->applied = nd_copy (c->c))) abort ();         /* it was looked at when it was stored */
    v->applied_version = 1;
    v->metric = na_metric (d, v);
    if (above) { flags |= 2; no_text (a, "Controller", above->obj->path); no_text (a, "Master", above->obj->path); }
    if (v->type == ND_BRIDGE || v->type == ND_BOND) flags |= 1;
    if (v->type == ND_VRF) v->table = nm_number (v->applied, "vrf", "table");
    if (above && above->type == ND_VRF) v->table = above->table;
    no_number (a, "StateFlags", flags);
    nd_state (d, v, 30, 39);
    nd_available (d);
    no_text (v->obj, "ActiveConnection", a->path);
    nd_whole (d);
    na_state (d, v, 40);
    nd_active_state (d, a, 1, 0);
    if ((l = nn_find (&d->net, v->index))) { struct nn_link copy = *l; if (nk_options (v->applied, &copy, v->type)) fprintf (stderr, "NetworkManager: %s: %s\n", copy.name, strerror (errno)); na_link (d, v, &copy); }
    if (v->made && (l = nn_find (&d->net, v->index)) && !(l->flags & IFF_UP)) { nd_release (d, v, 30, 4, ND_FAILED); return; }          /* what it is on top of is down */
    na_state (d, v, 50);
    if (v->type == ND_WIFI || nm_setting_get (v->applied, "802-1x")) { v->next_flags = v->next_flags & 0x40; nw_login (d, v); return; }
    nd_linked (d, v);
}

void
nd_linked (struct nd *d, struct nd_dev *v)
{
    struct nd_dev *above = na_above_device (d, v->conn->c);
    struct no_obj *a = v->active;
    unsigned flags = no_get_number (a, "StateFlags") | 4;
    struct nn_link *l;

    no_number (a, "StateFlags", flags);
    na_state (d, v, 70);
    v->unplugged = v->plugged = 0;
    v->since = v->type == ND_BRIDGE || v->type == ND_BOND ? nd_now () : 0;
    if (above && na_attach (d, v, above)) { nd_release (d, v, 30, 4, ND_FAILED); return; }
    if (na_is_port (v->conn->c)) {
        no_number (a, "StateFlags", flags |= 24);
        if ((l = nn_find (&d->net, v->index))) nd_show (d, v, l);
        if ((l = nn_find (&d->net, above->index))) nd_show (d, above, l);
        na_finish (d, v);
        return;
    }
    if ((l = nn_find (&d->net, v->index))) v->plugged = l->carrier, nu_start (d, v, l);
    na_progress (d, v);
}

/* May C go up now as far as its controller is concerned? WITH and X: that one has to be started too. */
static int
na_above_goes (struct nd *d, struct nd_conn *c, int asked, const char **why, struct nd_dev **with, struct nd_conn **its)
{
    const char *want = nm_text (c->c, "connection", "controller");
    struct nd_conn *x;
    struct nd_dev *v = NULL;
    struct nn_link *l;
    *with = NULL;
    if (!want || !*want) return 1;
    *why = "the controller has no connection";
    if (!(x = na_above (d, c->c))) return 0;
    if (na_in_use (d, x)) return 1;
    *why = "the controller was disconnected";
    if (!asked && (x->blocked || x->again)) return 0;
    for (size_t i = 0; !v && i < d->devs; i++) if ((l = nd_link (d, d->dev[i])) && !d->dev[i]->active && !d->dev[i]->next && (asked || !d->dev[i]->blocked) && nd_fits (x->c, d->dev[i], l, why)) v = d->dev[i];
    if (!v) return 0;
    if ((*why = na_missing (x->c, v))) return 0;
    *with = v;
    *its = x;
    return 1;
}

/* C begins with V, and what it is a port of. */
static int
na_go (struct nd *d, struct nd_dev *v, struct nd_conn *c, unsigned flags, struct nd_dev *with, struct nd_conn *its, const char **why)
{
    if (with && with->index < 0 && nd_make (d, with, its, why)) return -1;
    na_begin (d, v, c, flags);
    if (with) {
        its->blocked = with->blocked = 0;
        na_begin (d, with, its, 0);
    }
    return 0;
}

/* The ports that come with C. */
static void
na_ports_too (struct nd *d, const struct nd_conn *c)
{
    const char *why;
    struct nn_link *l;
    if (nm_number (c->c, "connection", "autoconnect-ports") != 1) return;
    for (size_t i = 0; i < d->conns; i++) {
        struct nd_conn *p = d->conn[i];
        struct nd_dev *v = NULL;
        if (na_above (d, p->c) != c || na_in_use (d, p)) continue;
        for (size_t k = 0; !v && k < d->devs; k++) if ((l = nd_link (d, d->dev[k])) && !d->dev[k]->next && d->dev[k]->managed && nd_fits (p->c, d->dev[k], l, &why)) v = d->dev[k];
        if (!v || na_missing (p->c, v) || (v->index < 0 && nd_make (d, v, p, &why))) continue;
        p->blocked = v->blocked = 0;
        na_begin (d, v, p, 0);
    }
}

/* What connects by itself: the highest priority first, then what was there last. */
static void
na_auto (struct nd *d)
{
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        struct nn_link *l = nd_link (d, v), *below;
        struct nd_conn *best = NULL;
        struct nd_dev *other, *with;
        struct nd_conn *its;
        const char *why;
        if (l && v->made && !v->active && no_get_number (v->obj, "State") == 20 && (!l->parent || !(v->type == ND_VLAN || v->type == ND_MACVLAN) || ((below = nn_find (&d->net, l->parent)) && below->flags & IFF_UP))) nd_state (d, v, 30, 0);
        if (!l || v->active || v->next || v->blocked || d->asleep || (v->index > 0 && no_get_number (v->obj, "State") != 30) || !no_get_number (v->obj, "Autoconnect")) continue;
        for (size_t k = 0; k < d->conns; k++) {
            struct nd_conn *c = d->conn[k];
            int64_t p = nm_number (c->c, "connection", "autoconnect-priority"), q = best ? nm_number (best->c, "connection", "autoconnect-priority") : 0;
            const char *wanted = nm_text (c->c, "connection", "autoconnect");
            if (c->blocked || c->again || c->flags & ND_OTHERS || (wanted && !strcmp (wanted, "false")) || na_in_use (d, c) || !nd_fits (c->c, v, l, &why) || na_missing (c->c, v) || (v->type == ND_WIFI && !nw_there (v, c->c, 1))) continue;
            if (!best || p > q || (p == q && c->stamp > best->stamp)) best = c;
        }
        if (!best || !na_above_goes (d, best, 0, &why, &with, &its)) continue;
        if (v->index < 0) {
            if (nk_type (nm_text (best->c, "connection", "type"), NULL) != v->type) continue;
            if (nk_parent (d, best->c, &other) < 0) {
                const char *itself = other ? "" : NULL;
                struct nd_conn *x = NULL;
                for (size_t k = 0; itself && k < d->conns; k++) if ((itself = nm_text (d->conn[k]->c, "connection", "interface-name")) && !strcmp (itself, other->plan) && !d->conn[k]->blocked) x = d->conn[k]; else itself = "";
                if (!x || nd_make (d, other, x, &why)) continue;
            }
            if (nd_make (d, v, best, &why)) { fprintf (stderr, "NetworkManager: %s\n", why); best->again = nd_now () + NA_PAUSE; }
            i = (size_t) -1;                       /* now it may be ready */
            continue;
        }
        if (na_go (d, v, best, 0x40, with, its, &why)) { best->again = nd_now () + NA_PAUSE; continue; }
        na_ports_too (d, best);
    }
}

void
nd_steps (struct nd *d)
{
    int turns = 0, any;
    for (size_t i = 0; i < d->conns; i++) if (d->conn[i]->again && d->conn[i]->again <= nd_now ()) d->conn[i]->again = 0;
    np_tick (d);
    nw_tick (d);
    ng_tick (d);
    if (d->busy && !nw_busy (d)) { d->busy = 0; no_number (d->manager, "Startup", 0); }
    nd_plans (d);
    nd_defaults (d);
    do {
        any = 0;
        na_auto (d);
        for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->next) {
            struct nd_dev *above = na_above_device (d, d->dev[i]->next_conn->c);
            if (above && above->next) continue;                        /* that one first */
            any = 1;
            no_announce (&d->tree); nd_whole (d);
            if (!above && na_is_port (d->dev[i]->next_conn->c)) { no_remove (&d->tree, d->dev[i]->next); d->dev[i]->next = NULL; d->dev[i]->next_conn = NULL; nd_whole (d); continue; }
            na_step (d, d->dev[i]);
        }
        for (size_t i = 0; i < d->devs; i++) na_progress (d, d->dev[i]);
        for (size_t i = d->devs; i-- > 0 && i < d->devs; ) {           /* a link of ours that nobody uses */
            struct nd_dev *v = d->dev[i];
            unsigned state = no_get_number (v->obj, "State");
            if (v->made && v->index > 0 && !v->active && !v->next && !(v->conn) && (state == 30 || d->asleep || (state == 20 && !nd_wanted (d, no_get_text (v->obj, "Interface"), v->type)))) { nd_unmake (d, v); any = 1; }
        }
    } while (any && ++turns < 8);
}

static struct nd_dev *
na_device (struct nd *d, const char *path)
{
    for (size_t i = 0; i < d->devs; i++) if (!strcmp (d->dev[i]->obj->path, path)) return d->dev[i];
    return NULL;
}

int
nd_restarts (const struct nd *d, const struct nd_conn *c)
{
    struct nd_dev *above = na_above_device (d, c->c);
    return above && above->next;
}

int
nd_begin (struct nd *d, struct nd_dev *v, struct nd_conn *c, const char **why)
{
    struct nd_dev *with, *other;
    struct nd_conn *its;
    if (!v->managed) v->managed = -1;
    v->blocked = c->blocked = c->tries = 0;
    c->again = 0;
    no_number (v->obj, "Autoconnect", 1);
    if (!na_above_goes (d, c, 1, why, &with, &its)) return -1;
    if (v->index < 0) {
        if (nk_parent (d, c->c, &other) < 0 && other) {                 /* that connection comes first */
            struct nd_conn *x = nd_conn_find (d, nm_text (c->c, nm_text (c->c, "connection", "type"), "parent"));
            const char *itself = x ? nm_text (x->c, "connection", "autoconnect") : NULL;
            *why = "the device it is to be on top of has no connection that goes up by itself";
            if (!x || (itself && !strcmp (itself, "false")) || nd_make (d, other, x, why)) return -1;
            na_begin (d, other, x, 0);
        }
        if (nd_make (d, v, c, why)) return -1;
    }
    /* It can be connected with one device only. */
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i] != v && d->dev[i]->conn == c) nd_release (d, d->dev[i], 30, 60, ND_ORDERLY);
    if (na_go (d, v, c, 0, with, its, why)) return -1;
    na_ports_too (d, c);
    return 0;
}

/* ActivateConnection, AddAndActivateConnection and AddAndActivateConnection2. */
struct nb_msg *
nd_activate (struct nd *d, const char *name, struct nb_msg *call, struct nb_in *in)
{
    int add = *name == 'A' && name[1] == 'd', second = !strcmp (name, "AddAndActivateConnection2"), own, how = NS_DISK;
    struct nb_in at = *in;
    const char *path = NULL, *device, *why = "", *persist = "disk";
    struct nd_conn *c = NULL;
    struct nd_dev *v;
    struct nn_link *l;
    struct nm_conn *new = NULL;
    struct nb_msg *a;

    if (add) nb_skip (in, "a{sa{sv}}"); else path = nb_get_text (in);
    device = nb_get_text (in);
    d->object = nb_get_text (in);                                      /* which network */
    if (second) {
        size_t end = nb_get_array (in, '{');
        while (in->at < end && !in->bad) {
            const char *key, *type;
            nb_get_align (in, 8);
            key = nb_get_text (in); type = nb_get_sig (in);
            if (!strcmp (key, "persist") && !strcmp (type, "s")) persist = nb_get_text (in);
            else if (!strcmp (key, "bind-activation") && !strcmp (type, "s")) nb_get_text (in);
            else return ND_REFUSE ("InvalidArguments", "there is an option nobody knows");
        }
        if (!nm_word_in ("volatile,memory,disk", persist)) return ND_REFUSE ("InvalidArguments", "persist can be volatile, memory or disk");
        if (*persist != 'd') how = NS_MEMORY;
    }
    if (!add && !strcmp (path, "/") && !strcmp (device, "/")) return ND_REFUSE ("UnknownDevice", "neither a connection nor a device is given");
    v = na_device (d, device);
    if (!add && strcmp (path, "/")) {
        for (size_t i = 0; i < d->conns; i++) if (!strcmp (d->conn[i]->obj->path, path)) c = d->conn[i];
        if (!c) return ND_REFUSE ("UnknownConnection", "there is no such connection");
        if (!nt_sees (c->c, nd_caller (d, call), &own)) return ND_REFUSE ("PermissionDenied", "the connection is for other users");
    }
    if (!v && strcmp (device, "/")) return ND_REFUSE ("UnknownDevice", "there is no such device");
    ND_ALLOW ("network-control");
    if (add && !v) {
        if (!(new = nt_read (d, call, &at, NULL, NULL, &a))) return a;
        if (nd_conn_find (d, nm_text (new, "connection", "uuid"))) { nm_conn_free (new); return ND_REFUSE ("Settings.UuidExists", "there is a connection with this UUID already"); }
        if (nk_type (nm_text (new, "connection", "type"), NULL) < 0) { nm_conn_free (new); return ND_REFUSE ("UnknownDevice", "this connection needs a device"); }
        if (!(c = nd_conn_new (d, new, how, 0))) { nm_conn_free (new); return ND_REFUSE ("Failed", strerror (errno)); }
        if (*persist == 'v') c->flags |= ND_GOES;
    }
    nd_plans (d);
    for (int planned = 0; planned < 2; planned++)
        for (size_t i = 0; !v && c && i < d->devs; i++) if ((d->dev[i]->index < 0) == planned && (l = nd_link (d, d->dev[i])) && nd_fits (c->c, d->dev[i], l, &why)) v = d->dev[i];
    if (!v) return ND_REFUSE ("UnknownDevice", "there is no device for this connection");
    if (!(l = nd_link (d, v))) return ND_REFUSE ("UnknownDevice", "the device has just gone");
    if (add && !c) {
        if (!(new = nt_read (d, call, &at, NULL, v, &a))) return a;
        if (!nd_fits (new, v, l, &why)) { nm_conn_free (new); return ND_REFUSE ("UnknownConnection", why); }
        if (nd_conn_find (d, nm_text (new, "connection", "uuid"))) { nm_conn_free (new); return ND_REFUSE ("Settings.UuidExists", "there is a connection with this UUID already"); }
        if ((why = na_missing (new, v))) { nm_conn_free (new); return ND_REFUSE ("Failed", why); }
        if (!(c = nd_conn_new (d, new, how, 0))) { nm_conn_free (new); return ND_REFUSE ("Failed", strerror (errno)); }
        if (*persist == 'v') c->flags |= ND_GOES;
    }
    for (size_t i = 0; !c && i < d->conns; i++) if (!(d->conn[i]->flags & ND_OTHERS) && nd_fits (d->conn[i]->c, v, l, &why)) c = d->conn[i];
    if (!c) return ND_REFUSE ("UnknownConnection", "there is no connection for this device");
    if (!nd_fits (c->c, v, l, &why)) return ND_REFUSE ("UnknownConnection", why);
    if (v->type == ND_WIFI && no_get_number (v->obj, "State") > 10 && no_get_number (v->obj, "State") < 30) return ND_REFUSE ("UnknownConnection", "the radio is switched off or not ready");
    if ((why = na_missing (c->c, v))) return ND_REFUSE ("Failed", why);
    if (v->index < 0 && nk_type (nm_text (c->c, "connection", "type"), NULL) != v->type) return ND_REFUSE ("UnknownDevice", "the connection cannot make its device");
    if (nd_begin (d, v, c, &why)) return ND_REFUSE ("Failed", why);
    nb_set (&v->asker, call->sender ? call->sender : "");
    v->asker_uid = nd_caller (d, call);
    a = nb_answer (call);
    nb_set (&a->sig, second ? "ooa{sv}" : add ? "oo" : "o");
    if (add) nb_text (&a->body, c->obj->path);
    nb_text (&a->body, v->next->path);
    if (second) nb_end (&a->body, nb_array (&a->body, '{'));
    return a;
}

/* What the connection says now, or another one, without going down in between. */
struct nb_msg *
nd_reapply (struct nd *d, struct nd_dev *v, struct nb_msg *call, struct nb_in *in)
{
    struct nb_in peek = *in, at = *in;
    size_t end = nb_get_array (&peek, '{');
    struct nm_conn *new;
    struct nb_msg *a;
    uint64_t version;
    struct nn_link *l = nn_find (&d->net, v->index);
    const char *why;
    int other = 0;

    nb_skip (in, "a{sa{sv}}");
    version = nb_get_u64 (in);
    if (nb_get_u32 (in) & ~1u) return ND_REFUSE ("Failed", "there are flags nobody knows");
    if (!v->ours || !l || no_get_number (v->obj, "State") != 100) return ND_REFUSE ("Device.NotActive", "the device is not connected");
    if (version && version != v->applied_version) return ND_REFUSE ("Device.VersionIdMismatch", "the device has been changed since");
    if (peek.at < end) { if (!(new = nt_read (d, call, &at, NULL, v, &a))) return a; }
    else if (!(new = nd_copy (v->conn->c))) return ND_REFUSE ("Failed", "the connection cannot be read");
    if (strcmp (nm_text (new, "connection", "type"), nm_text (v->applied, "connection", "type")) || !nd_fits (new, v, l, &why)) {
        nm_conn_free (new);
        return ND_REFUSE ("Device.IncompatibleConnection", "the connection is for another device");
    }
    if ((why = na_missing (new, v))) { nm_conn_free (new); return ND_REFUSE ("Failed", why); }
    for (int six = 0; six < 2; six++) {            /* what others have said stays, unless they are asked another way */
        const char *s = six ? "ipv6" : "ipv4", *was = nm_text (v->applied, s, "method"), *is = nm_text (new, s, "method");
        if (strcmp (was ? was : "", is ? is : "")) other = 1;
    }
    if (other) nu_stop (v);
    nm_conn_free (v->applied);
    v->applied = new;
    v->applied_version++;
    { struct nn_link copy = *l; na_link (d, v, &copy); }
    if (!v->live && (l = nn_find (&d->net, v->index))) nu_start (d, v, l);
    nu_touch (v);
    na_progress (d, v);
    return nb_answer (call);
}
