/* SPDX-License-Identifier: MIT */
/* The NetworkManager service: its objects on D-Bus follow what the kernel has. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include "nm-lease.h"
#include "nm-service.h"
#include "nm-variant.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/rtnetlink.h>
#include <linux/if.h>
#include <linux/if_link.h>
#include <linux/if_tunnel.h>
#include <linux/sockios.h>
#include <net/if_arp.h>
#include <poll.h>
#include <sys/epoll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const struct { const char *kind; int type; const char *face; } nd_kinds[] = {
    { "bridge", ND_BRIDGE, "Bridge" }, { "bond", ND_BOND, "Bond" }, { "vlan", ND_VLAN, "Vlan" }, { "dummy", ND_DUMMY, "Dummy" },
    { "veth", ND_VETH, "Veth|.Device.Wired" }, { "wireguard", ND_WIREGUARD, "WireGuard" },
    { "tun", ND_TUN, "Tun" }, { "macvlan", ND_MACVLAN, "Macvlan" }, { "macvtap", ND_MACVLAN, "Macvlan" }, { "vxlan", ND_VXLAN, "Vxlan" }, { "vrf", ND_VRF, "Vrf" },
    { "ipip", ND_IPTUNNEL, "IPTunnel" }, { "sit", ND_IPTUNNEL, "IPTunnel" }, { "gre", ND_IPTUNNEL, "IPTunnel" }, { "gretap", ND_IPTUNNEL, "IPTunnel" }, { "ip6tnl", ND_IPTUNNEL, "IPTunnel" },
    { "ip6gre", ND_IPTUNNEL, "IPTunnel" }, { "ip6gretap", ND_IPTUNNEL, "IPTunnel" }, { "vti", ND_IPTUNNEL, "IPTunnel" }, { "vti6", ND_IPTUNNEL, "IPTunnel" } };

/* A value that udev has noted for a link. */
static int
nd_udev (int index, const char *key, char *to, size_t max)
{
    char path[64], line[1024];
    size_t k = strlen (key);
    int found = 0;
    FILE *f;
    *to = 0;
    snprintf (path, sizeof path, "/run/udev/data/n%d", index);
    if (!(f = fopen (path, "re"))) return 0;
    while (!found && fgets (line, sizeof line, f))
        if (!strncmp (line, "E:", 2) && !strncmp (line + 2, key, k) && line[2 + k] == '=') {
            line[strcspn (line, "\n")] = 0;
            snprintf (to, max, "%s", line + 3 + k);
            found = 1;
        }
    fclose (f);
    return found;
}

struct nd_dev *
nd_find (struct nd *d, int index)
{
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->index == index) return d->dev[i];
    return NULL;
}

static const char *
nd_kind (const struct nn_link *l, int *type)
{
    char text[64];
    *type = ND_GENERIC;
    for (size_t i = 0; i < sizeof nd_kinds / sizeof *nd_kinds; i++) if (!strcmp (l->kind, nd_kinds[i].kind)) { *type = nd_kinds[i].type; return nd_kinds[i].face; }
    if (l->arp == ARPHRD_LOOPBACK) { *type = ND_LOOPBACK; return "Loopback"; }
    if (*l->kind || l->arp != ARPHRD_ETHER) return "Generic";
    snprintf (text, sizeof text, "/sys/class/net/%s/phy80211", l->name);
    if (!access (text, F_OK)) { *type = ND_WIFI; return "Wireless"; }
    *type = ND_ETHERNET;
    return "Wired";
}

/* A device without a link yet. */
static struct nd_dev *
nd_new (struct nd *d, int type, const char *face)
{
    struct nd_dev *v = calloc (1, sizeof *v);
    char path[96], faces[128];

    if (!v) abort ();
    v->index = --d->next_plan;
    v->type = type;
    v->managed = -1;
    snprintf (faces, sizeof faces, ".Device|.Device.Statistics|.Device.%s", face);
    snprintf (path, sizeof path, ND_PATH "/Devices/%d", ++d->next_dev);
    v->obj = no_add (&d->tree, path, faces, v);
    no_number (v->obj, "DeviceType", v->type);
    no_number (v->obj, "Autoconnect", 1);
    if (!(d->dev = realloc (d->dev, (d->devs + 1) * sizeof *d->dev))) abort ();
    d->dev[d->devs++] = v;
    return v;
}

/* Now it has the link L. */
static void
nd_real (struct nd *d, struct nd_dev *v, struct nn_link *l)
{
    char path[96], text[1024], real[PATH_MAX];
    struct ethtool_drvinfo info = { .cmd = ETHTOOL_GDRVINFO };
    struct ifreq r = { 0 };
    int s;

    v->index = l->index;
    v->was = 1;
    v->kept = 0;
    d->next_ip++;
    for (int i = 0; i < 2; i++) {
        snprintf (path, sizeof path, ND_PATH "/IP%dConfig/%d", i ? 6 : 4, d->next_ip);
        v->ip[i] = no_add (&d->tree, path, i ? ".IP6Config" : ".IP4Config", v);
        no_text (v->obj, i ? "Ip6Config" : "Ip4Config", path);
    }
    no_number (v->obj, "Real", 1);
    snprintf (text, sizeof text, "/sys/class/net/%s", l->name);
    if (realpath (text, real)) no_text (v->obj, "Udi", real);
    nd_udev (l->index, "ID_PATH", text, sizeof text);
    no_text (v->obj, "Path", text);
    nx_sysfs (l->name, "phys_port_id", text, sizeof text);
    no_text (v->obj, "PhysicalPortId", text);
    no_text (v->obj, "Driver", "unknown");
    snprintf (r.ifr_name, sizeof r.ifr_name, "%s", l->name);
    r.ifr_data = (void *) &info;
    if ((s = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) >= 0) {
        if (!ioctl (s, SIOCETHTOOL, &r)) {
            info.driver[31] = info.version[31] = info.fw_version[31] = 0;
            no_text (v->obj, "Driver", *l->kind ? l->kind : info.driver);
            no_text (v->obj, "DriverVersion", info.version);
            no_text (v->obj, "FirmwareVersion", info.fw_version);
        }
        close (s);
    }
    if (v->type == ND_WIREGUARD) {
        struct nb_out key = { 0 };
        size_t mark = nb_array (&key, 'y');
        for (int i = 0; i < 32; i++) nb_u8 (&key, 0);
        nb_end (&key, mark);
        no_put (v->obj, "PublicKey", &key);
        free (key.d);
    }
    if (v->type == ND_WIFI) {
        no_number (v->obj, "Mode", 2);
        no_number (v->obj, "WirelessCapabilities", nr_abilities (l->index));
        no_number (v->obj, "LastScan", (uint64_t) -1);
    }
}

/* The planned device that L is, if somebody wants one like it. */
static struct nd_dev *
nd_planned (struct nd *d, const char *name, int type)
{
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->index < 0 && d->dev[i]->type == type && !strcmp (d->dev[i]->plan, name)) return d->dev[i];
    return NULL;
}

int
nd_wanted (const struct nd *d, const char *name, int type)
{
    for (size_t i = 0; i < d->conns; i++) {
        const struct nm_conn *c = d->conn[i]->c;
        const char *n = nm_text (c, "connection", "interface-name");
        if (!(d->conn[i]->flags & ND_OTHERS) && n && !strcmp (n, name) && nk_type (nm_text (c, "connection", "type"), NULL) == type) return 1;
    }
    return 0;
}

static void
nd_plan_look (struct nd_dev *v, const char *driver)
{
    int two = v->type == ND_VETH || v->type == ND_BRIDGE || v->type == ND_BOND || v->type == ND_VLAN || v->type == ND_MACVLAN;
    no_text (v->obj, "Interface", v->plan);
    no_text (v->obj, "Driver", driver);
    no_number (v->obj, "Capabilities", two ? 7 : 5);
    if (v->type == ND_MACVLAN) no_text (v->obj, "Mode", "unknown");
    if (v->type == ND_TUN) { no_number (v->obj, "Owner", (uint64_t) -1); no_number (v->obj, "Group", (uint64_t) -1); no_number (v->obj, "NoPi", 1); }
}

void
nd_list (struct nd *d)
{
    char **path = calloc (2 * d->devs + 1, sizeof *path);
    if (!path) abort ();
    for (int all = 0; all < 2; all++) {
        size_t n = 0;
        for (size_t i = 0; i < d->devs; i++) if (all || d->dev[i]->index > 0) path[n++] = d->dev[i]->obj->path;
        for (size_t i = 0; i < d->devs; i++) if (nw_peer (d->dev[i])) path[n++] = nw_peer (d->dev[i])->path;
        no_paths (d->manager, all ? "AllDevices" : "Devices", path, n);
    }
    free (path);
}

void
nd_state (struct nd *d, struct nd_dev *v, unsigned state, unsigned reason)
{
    unsigned old = no_get_number (v->obj, "State");
    struct nn_link *l = nn_find (&d->net, v->index);
    struct nb_out o = { 0 };
    struct nb_msg *m;
    if (old == state && !(state == 10 && v->slept != (reason == 73))) return;
    if (old == state && reason != 73 && reason != 70) return;
    v->slept = reason == 73;
    no_number (v->obj, "State", state);
    nb_u32 (&o, state); nb_u32 (&o, reason);
    no_put (v->obj, "StateReason", &o);
    free (o.d);
    if (old == state) return;
    no_number (v->obj, "Managed", state > 10);
    no_text (v->obj, "IpInterface", l && (state == 10 || state >= 80) ? l->name : "");
    no_number (v->obj, "Metered", state == 100 ? 4 : 0);        /* 4: none has said so, but it seems to cost nothing */
    if (state == 100 || state <= 30 || state == 110)
        for (int i = 0; i < 2; i++) {
            const char *name = i ? "Ip6Connectivity" : "Ip4Connectivity";
            if (state == 100) no_number (v->obj, name, v->conf && (v->conf->gateway[0] || v->conf->gateway[1]) ? 4 : 3);
            else if (state != 10 || no_get_number (v->obj, name)) no_number (v->obj, name, 1);
        }
    if (!v->obj->told) return;
    no_flush (&d->tree);
    m = no_signal (v->obj, ND_NAME ".Device", "StateChanged", "uuu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, old); nb_u32 (&m->body, reason);
    no_send_all (&d->tree, m);
}

/* What the manager says about all of them together. */
void
nd_whole (struct nd *d)
{
    char **path = calloc (2 * d->devs + 1, sizeof *path);
    size_t n = 0;
    if (!path) abort ();
    /* the newest first */
    for (int k = d->next_active; k; k--)
        for (size_t i = 0; i < d->devs; i++) {
            char name[96];
            snprintf (name, sizeof name, ND_PATH "/ActiveConnection/%d", k);
            if (d->dev[i]->active && !strcmp (d->dev[i]->active->path, name)) path[n++] = d->dev[i]->active->path;
            if (d->dev[i]->next && !strcmp (d->dev[i]->next->path, name)) path[n++] = d->dev[i]->next->path;
        }
    no_paths (d->manager, "ActiveConnections", path, n);
    if (!(path = realloc (path, (d->conns + 1) * sizeof *path))) abort ();
    for (size_t i = 0; i < d->conns; i++) path[i] = d->conn[i]->obj->path;
    no_paths (d->settings, "Connections", path, d->conns);
    free (path);
    nd_available (d);
    nd_primary (d);
}

void
nd_active_state (struct nd *d, struct no_obj *a, unsigned state, unsigned reason)
{
    struct nb_msg *m;
    no_number (a, "State", state);
    if (!a->told) return;
    m = no_signal (a, ND_NAME ".Connection.Active", "StateChanged", "uu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, reason);
    no_send_all (&d->tree, m);
}

/* V leaves its controller, which may have others. */
static void
nd_port_gone (struct nd *d, const struct nd_dev *v)
{
    struct nd_dev *above = nd_find (d, v->controller);
    int left = 0;
    if (!above || !above->active || !above->ours) return;
    for (size_t i = 0; i < d->devs; i++) left |= d->dev[i] != v && d->dev[i]->ours && d->dev[i]->controller == above->index;
    if (!left) no_number (above->active, "StateFlags", no_get_number (above->active, "StateFlags") & ~0x20u);
}

/* The controller is not connected any more: neither are the ports we have given it. */
void
nd_ports_leave (struct nd *d, int controller)
{
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->ours && d->dev[i]->active && d->dev[i]->controller == controller) nd_release (d, d->dev[i], 30, d->asleep ? 37 : 39, d->asleep ? ND_ORDERLY : ND_ASKED);
}

struct nn_link *
nd_link (struct nd *d, const struct nd_dev *v)
{
    static struct nn_link plan;
    if (v->index > 0) return nn_find (&d->net, v->index);
    memset (&plan, 0, sizeof plan);
    snprintf (plan.name, sizeof plan.name, "%s", v->plan);
    plan.index = v->index;
    return &plan;
}

/* The device is no longer connected and goes to STATE. */
void
nd_release (struct nd *d, struct nd_dev *v, unsigned state, unsigned reason, int how)
{
    struct no_obj *a = v->active;
    if (!a) { nd_state (d, v, state, reason); return; }
    if (how == ND_FAILED) { nd_state (d, v, 120, reason); nd_active_state (d, a, 4, 3); reason = 0; }
    if (how == ND_ASKED || how == ND_ORDERLY) { nd_state (d, v, 110, reason); nd_active_state (d, a, 3, how == ND_ASKED ? 2 : 0); }
    v->unplugged = 0;
    v->resumed = 0;
    v->table = 0;
    v->since = 0;
    if (v->ours) {
        nu_stop (v);
        if (v->wifi) nw_leave (d, v);
        if (d->leaving && v->type != ND_WIFI) na_conf_free (v); else { if (v->controller) { nn_set_controller (v->index, 0); if (!v->made) nn_set_up (v->index, 1); nd_port_gone (d, v); } na_apply (d, v, NULL); na_link_back (d, v); }
        v->ours = 0;
        nm_conn_free (v->applied);
        v->applied = NULL;
        if (!d->leaving) nd_dns (d);
    }
    v->active = NULL;
    no_text (v->obj, "ActiveConnection", "/");
    no_paths (v->obj, "AvailableConnections", NULL, 0);
    if (how == ND_FAILED) nd_whole (d);
    nd_state (d, v, state, reason);
    if (how != ND_FAILED) nd_active_state (d, a, 4, how == ND_ASKED || how == ND_DELETED ? 2 : 3);
    nd_whole (d);
    for (int i = 0; i < 2; i++) if (v->dhcp[i]) no_text (v->obj, i ? "Dhcp6Config" : "Dhcp4Config", "/");
    if (d->tree.conns) no_flush (&d->tree);
    no_remove (&d->tree, a);
    for (int i = 0; i < 2; i++) if (v->dhcp[i]) { no_remove (&d->tree, v->dhcp[i]); v->dhcp[i] = NULL; }
    v->taken = 0;
    if (v->conn && v->conn->flags & ND_GOES && !(d->leaving && v->conn->flags & ND_OTHERS)) nd_conn_delete (d, v->conn);
    v->conn = NULL;
    v->controller = 0;
    if (!d->leaving) nd_ports_leave (d, v->index);
}

/* Somebody else has set the link up: it is connected, by a connection that says what is there; OLD, if there was one already. */
static void
nd_adopt (struct nd *d, struct nd_dev *v, struct nn_link *l, struct nd_dev *controller, struct nd_conn *old)
{
    static const unsigned way[] = { 40, 50, 70, 80, 90, 100 };
    char path[96];
    unsigned flags = 0xc0;                         /* bound to those who see it, external */
    int ports = 0;

    if (no_get_number (v->obj, "State") < 20) nd_state (d, v, 20, 41);
    v->conn = old ? old : nd_conn_new (d, nx_connection (d, v, l, controller ? controller->conn->c : NULL), NS_MEMORY, ND_UNSAVED | ND_MADE | ND_GOES | ND_OTHERS);
    no_paths (v->obj, "AvailableConnections", &v->conn->obj->path, 1);
    nd_state (d, v, 30, 41);
    snprintf (path, sizeof path, ND_PATH "/ActiveConnection/%d", ++d->next_active);
    v->active = no_add (&d->tree, path, ".Connection.Active", v);
    v->controller = controller ? controller->index : 0;
    no_text (v->active, "Connection", v->conn->obj->path);
    no_text (v->active, "Id", nm_text (v->conn->c, "connection", "id"));
    no_text (v->active, "Uuid", nm_text (v->conn->c, "connection", "uuid"));
    no_text (v->active, "Type", nm_text (v->conn->c, "connection", "type"));
    no_paths (v->active, "Devices", &v->obj->path, 1);
    no_text (v->active, "Ip4Config", v->ip[0]->path);
    no_text (v->active, "Ip6Config", v->ip[1]->path);
    if (controller) { no_text (v->active, "Controller", controller->obj->path); no_text (v->active, "Master", controller->obj->path); flags |= 2; }
    if (v->type == ND_BOND || v->type == ND_BRIDGE || v->type == ND_TEAM) flags |= 1;
    for (size_t i = 0; i < d->net.links; i++) ports |= d->net.link[i].controller == l->index;
    no_number (v->active, "StateFlags", flags);
    no_text (v->obj, "ActiveConnection", path);
    nd_whole (d);
    for (size_t i = 0; i < sizeof way / sizeof *way; i++) {
        if (way[i] == 70) flags |= 4;
        if (way[i] == 80) flags |= 8 | (ports && flags & 1 && nx_address (&d->net, l->index, AF_INET, 0) ? 0x20 : 0);
        if (way[i] == 90) flags |= 16;
        no_number (v->active, "StateFlags", flags);
        nd_state (d, v, way[i], 0);
        if (way[i] == 40) nd_active_state (d, v->active, 1, 0);
        if (way[i] == 100) nd_active_state (d, v->active, 2, 0);
    }
    v->kept = 1;
    v->conn->stamp = time (NULL);
    if (d->tree.conns) nd_stamps (d, 1);
}

/* The kernel gives a card no IPv6 addresses by itself while the card is ours: that is for a connection to say. */
void
nd_quiet (const char *name, int ours, int card)
{
    static const char *const what[][3] = { { "addr_gen_mode", "0", "1" }, { "accept_ra", "1", "0" } };
    char path[128];
    for (int i = 0; i < 1 + card; i++) {
        int fd;
        snprintf (path, sizeof path, "/proc/sys/net/ipv6/conf/%s/%s", name, what[i][0]);
        if ((fd = open (path, O_WRONLY | O_CLOEXEC)) < 0) continue;
        if (write (fd, what[i][1 + ours], 1) < 0) { /* the card still works, with an address more */ }
        close (fd);
    }
}

/* A card is ours, or no longer. While a Wi-Fi card is not connected it shows an address that says nothing about it. */
static void
nd_keep (struct nd *d, struct nd_dev *v, const struct nn_link *l, int ours)
{
    unsigned char mac[6];
    int up = (l->flags & IFF_UP) != 0;
    if (v->kept == ours) return;
    v->kept = ours;
    if (v->type != ND_ETHERNET && v->type != ND_WIFI) return;
    nd_quiet (l->name, ours, 1);
    if (v->type == ND_WIFI && !ours) nw_stop (d, v);
    if (v->type == ND_WIFI && l->permanent_len == 6) {
        memcpy (mac, l->permanent, 6);
        if (ours) { if (getentropy (mac, 6)) return; mac[0] = (mac[0] & 0xfc) | 2; }
        if (up) nn_set_up (l->index, 0);
        up = 0;
        nn_set_mac (l->index, mac);
    }
    if (ours && !up) nn_set_up (l->index, 1);
    nn_read (&d->net);
}

/* What the user has switched off stays off when the service starts again. */
#define ND_STATE "/var/lib/NetworkManager"
static void
nd_remember (struct nd *d)
{
    FILE *f;
    mkdir (ND_STATE, 0700);
    if (!(f = fopen (ND_STATE "/NetworkManager.state.new", "we"))) return;
    fprintf (f, "[main]\nNetworkingEnabled=%s\nWirelessEnabled=%s\nWWANEnabled=%s\n", d->disabled ? "false" : "true",
             no_get_number (d->manager, "WirelessEnabled") ? "true" : "false", no_get_number (d->manager, "WwanEnabled") ? "true" : "false");
    if (fclose (f) || rename (ND_STATE "/NetworkManager.state.new", ND_STATE "/NetworkManager.state")) unlink (ND_STATE "/NetworkManager.state.new");
}

static void
nd_recall (struct nd *d)
{
    char line[128];
    FILE *f = fopen (ND_STATE "/NetworkManager.state", "re");
    while (f && fgets (line, sizeof line, f)) {
        line[strcspn (line, "\r\n")] = 0;
        if (!strcmp (line, "NetworkingEnabled=false")) { d->asleep = d->disabled = 1; no_number (d->manager, "NetworkingEnabled", 0); }
        if (!strcmp (line, "WirelessEnabled=false")) { no_number (d->manager, "WirelessEnabled", 0); nr_switch (0); }
        if (!strcmp (line, "WWANEnabled=false")) no_number (d->manager, "WwanEnabled", 0);
    }
    if (f) fclose (f);
}

/* What should become of the device as things are. */
static void
nd_decide (struct nd *d, struct nd_dev *v, struct nn_link *l)
{
    char flag[8];
    int physical = v->type == ND_ETHERNET || v->type == ND_WIFI, up = (l->flags & IFF_UP) != 0, has = nx_address (&d->net, l->index, 0, 0), ports = 0, state = no_get_number (v->obj, "State");
    int leads = v->type == ND_BOND || v->type == ND_BRIDGE || v->type == ND_TEAM || v->type == ND_VRF;
    struct nd_dev *above = l->controller ? nd_find (d, l->controller) : NULL;

    for (size_t i = 0; i < d->net.links; i++) ports |= d->net.link[i].controller == l->index;
    if (d->asleep) {
        if (v->active) nd_release (d, v, 30, 37, ND_ORDERLY);
        if (v->made) return;                               /* its link goes */
        nd_state (d, v, 10, 73);
        if (physical && v->kept) { nd_keep (d, v, l, 0); nn_set_up (l->index, 0); nn_read (&d->net); }
        v->kept = 0;
        return;
    }
    if (!v->managed) { int was = v->active != NULL; nd_release (d, v, 10, 75, ND_LOST); if (was) v->kept = 0; else nd_keep (d, v, l, 0); return; }
    if (!d->tree.conns && !v->active && !v->next) {        /* the service has just started */
        int was, made;
        struct nd_conn *c = nz_before (d, v, &was, &made);
        if (was && !c && v->type == ND_ETHERNET) { nd_default (d, v, l); c = nz_before (d, v, &was, &made); }          /* it may have had one like that */
        if (made) v->made = 1;
        if (was && !l->controller && (!c || c->flags & ND_OTHERS)) {
            v->taken = 1 + up;
            v->metric = na_metric (d, v);
            nd_adopt (d, v, l, NULL, c);
        } else if (c && up && !(c->flags & ND_OTHERS)) nd_resume (d, v, c);
    }
    if (v->active && v->taken == 1) { if (!up) return; v->taken = 2; }
    if (v->next) return;
    if (v->active && v->ours) {                            /* somebody has asked for it, whatever udev says */
        if (v->type != ND_ETHERNET && v->type != ND_VETH) return;
        if (!l->carrier) { if (!v->unplugged && v->plugged) v->unplugged = nd_now (); }
        else { v->plugged = 1; if (v->unplugged) { v->unplugged = 0; nu_again (v); } }
        return;
    }
    if (v->managed < 0 && !v->kept && !(v->active && v->taken) && nd_udev (l->index, "NM_UNMANAGED", flag, sizeof flag) && *flag == '1') { nd_release (d, v, 10, 77, ND_LOST); return; }
    if (v->managed < 0 && v->type == ND_GENERIC) { nd_release (d, v, 10, 69, ND_LOST); return; }
    if (v->made && !v->active) return;                     /* it waits to be used */
    if (v->active) {
        if (!up) { v->kept = 0; if (physical) nd_release (d, v, 20, 40, ND_LOST); else nd_release (d, v, 10, 70, ND_LOST); }
        else if (leads && !has && !ports) { v->kept = 0; nd_release (d, v, 10, 70, ND_LOST); }
        else if (v->controller && v->controller != l->controller) nd_release (d, v, 30, 41, ND_ORDERLY);
        return;
    }
    if (up && above && above->active && above->type != ND_VRF) { nd_adopt (d, v, l, above, NULL); return; }
    if (up && !above && (has || (leads && ports))) { nd_adopt (d, v, l, NULL, NULL); return; }
    if (v->type == ND_WIFI) {
        if (!no_get_number (d->manager, "WirelessEnabled")) { nd_state (d, v, 20, state < 20 ? 2 : 0); return; }
        nd_keep (d, v, l, 1);
        if (nw_start (d, v, l->name) || state < 20) nd_state (d, v, 20, 2);
        return;
    }
    if (v->managed > 0 && !physical) { if (state < 20) nd_state (d, v, 20, 41); nd_state (d, v, 30, 0); return; }
    if (physical) {
        /* Without being up a card cannot tell whether a cable is there. */
        if (!v->kept) { nd_keep (d, v, l, 1); return; }
        if (l->carrier) nd_state (d, v, 30, 40); else nd_state (d, v, 20, 40);
        return;
    }
    if (v->kept || (up && above)) { v->kept = 1; nd_state (d, v, 30, state < 30 ? 0 : 41); return; }
    nd_state (d, v, 10, 70);
}

/* Until nothing more follows: ports wait for those they belong to. */
static void
nd_settle (struct nd *d)
{
    size_t before;
    int turns = 0;
    do {
        before = d->next_active + d->conns;
        /* A port leaves before the one it belonged to. */
        for (size_t i = 0; i < d->devs; i++) {
            struct nn_link *l = nn_find (&d->net, d->dev[i]->index);
            if (l && d->dev[i]->active && l->flags & IFF_UP && d->dev[i]->controller && d->dev[i]->controller != l->controller) nd_release (d, d->dev[i], 30, 41, ND_ORDERLY);
        }
        for (size_t i = 0; i < d->net.links; i++) {
            struct nn_link l = d->net.link[i];                                 /* reading the kernel may move the list */
            struct nd_dev *v = nd_find (d, l.index);
            if (v) nd_decide (d, v, &l);
        }
    } while ((before != d->next_active + d->conns || !turns) && ++turns < 8);
    nd_whole (d);
}

/* Takes down what was adopted, because somebody asked for it. DOWN: the link as well. */
int
nd_leave (struct nd *d, struct nd_dev *v, unsigned reason, int down)
{
    if (v->ours) {
        struct nd_conn *c = v->conn;
        if (reason == 39) { if (down) c->blocked = 1; else { v->blocked = 1; no_number (v->obj, "Autoconnect", 0); } }
        nd_release (d, v, 30, reason, reason == 38 ? ND_ORDERLY : ND_ASKED);
        if (reason == 38) for (size_t i = 0; i < d->conns; i++) if (d->conn[i] == c && (nd_no_default (d, c), 1)) return nd_conn_delete (d, c);      /* it may have gone with the device */
        return 0;
    }
    if (reason == 39 && !down) { v->blocked = 1; no_number (v->obj, "Autoconnect", 0); }
    if (v->type == ND_LOOPBACK) { nd_release (d, v, 30, reason, ND_ASKED); return 0; }   /* it comes back at once */
    if (nn_flush (&d->net, v->index)) return -1;
    if (!down) { struct nn_link *l = nn_find (&d->net, v->index); if (l) nd_quiet (l->name, 1, 0); }
    if (down && nn_set_up (v->index, 0)) return -1;
    if (reason == 38) { nd_conn_delete (d, v->conn); v->conn = NULL; }
    nd_release (d, v, 30, reason, reason == 38 ? ND_ORDERLY : ND_ASKED);
    v->kept = v->type == ND_ETHERNET || v->type == ND_WIFI;
    nn_read (&d->net);
    return 0;
}

/* Its link has gone, or was never there. The object goes last, so nobody is told of a path that is no longer there; it stays
   when a connection could make the link again. */
static void
nd_drop (struct nd *d, struct nd_dev *v)
{
    size_t i = 0;
    struct nb_msg *m = NULL;
    int real = v->index > 0, index = v->index, stays = real && !d->leaving && nk_makes (v->type);
    const char *driver = "";
    char name[16];

    if (real) {
        snprintf (name, sizeof name, "%.15s", no_get_text (v->obj, "Interface"));
        stays = stays && nd_wanted (d, name, v->type);
        if (index == d->deleting) nd_release (d, v, 10, 39, ND_DELETED);
        else if (d->leaving && v->type == ND_WIFI && (v->ours || v->kept)) {       /* nobody would be there to keep the login alive */
            struct nn_link *l;
            nd_release (d, v, 10, 72, ND_LOST);
            if ((l = nn_find (&d->net, index))) { nd_keep (d, v, l, 0); nn_set_up (index, 0); }
        } else nd_release (d, v, 10, 3, ND_LOST);
        m = no_signal (d->manager, ND_NAME, "DeviceRemoved", "o");
        nb_text (&m->body, v->obj->path);
        nz_forget (d, v);
    }
    if (stays) {
        v->index = --d->next_plan;
        v->made = v->kept = 0;
        v->managed = -1;
        snprintf (v->plan, sizeof v->plan, "%s", name);
    } else {
        while (d->dev[i] != v) i++;
        memmove (d->dev + i, d->dev + i + 1, (--d->devs - i) * sizeof *d->dev);
    }
    for (i = 0; real && i < d->devs; i++)
        for (int f = 0; f < d->dev[i]->obj->faces; f++) {
            const char *face = d->dev[i]->obj->face[f].api->name + sizeof "org.freedesktop.NetworkManager.Device" - 1;
            struct nn_link *l = nn_find (&d->net, d->dev[i]->index);
            if (!l || l->parent != index) continue;
            if (!strcmp (face, ".Vlan")) no_text (d->dev[i]->obj, "Parent", "/");
            if (!strcmp (face, ".Veth")) no_text (d->dev[i]->obj, "Peer", "/");
            if (!strcmp (face, ".Macvlan") || !strcmp (face, ".Vxlan") || !strcmp (face, ".IPTunnel")) no_text (d->dev[i]->obj, "Parent", "/");
        }
    if (stays) {
        static const char *const none[] = { "Udi", "Path", "DriverVersion", "FirmwareVersion", "HwAddress", "IpInterface", "PhysicalPortId" };
        for (i = 0; i < sizeof none / sizeof *none; i++) no_text (v->obj, none[i], "");
        no_number (v->obj, "Mtu", 0); no_number (v->obj, "Real", 0); no_number (v->obj, "InterfaceFlags", 0); no_number (v->obj, "RxBytes", 0); no_number (v->obj, "TxBytes", 0);
        no_text (v->obj, "Ip4Config", "/"); no_text (v->obj, "Ip6Config", "/");
        no_paths (v->obj, "Ports", NULL, 0);
        if (v->type == ND_BRIDGE || v->type == ND_BOND) no_paths (v->obj, "Slaves", NULL, 0);
        if (v->type == ND_VETH || v->type == ND_BRIDGE || v->type == ND_BOND || v->type == ND_VLAN) no_number (v->obj, "Carrier", 0);
        if (v->type == ND_VLAN) { no_text (v->obj, "Parent", "/"); no_number (v->obj, "VlanId", 0); }
        if (v->type == ND_VETH) no_text (v->obj, "Peer", "/");
        nd_plan_look (v, driver);
    }
    if (m) no_send_all (&d->tree, m);
    nd_list (d);
    if (d->tree.conns) no_flush (&d->tree);
    nw_stop (d, v);
    if (!stays) { np_gone (d, v->obj->path); no_remove (&d->tree, v->obj); }
    for (i = 0; i < 2; i++) if (v->ip[i]) { no_remove (&d->tree, v->ip[i]); v->ip[i] = NULL; }
    if (!stays) { free (v->asker); free (v->noted); free (v); }
}

/* A device for each connection that would make one, as long as there is no such link. */
void
nd_plans (struct nd *d)
{
    int new = 0;
    for (size_t i = d->devs; i--; ) if (d->dev[i]->index < 0 && !nd_wanted (d, d->dev[i]->plan, d->dev[i]->type)) nd_drop (d, d->dev[i]);
    for (size_t i = 0; i < d->conns; i++) {
        const struct nm_conn *c = d->conn[i]->c;
        const char *name = nm_text (c, "connection", "interface-name"), *driver, *face = NULL;
        int type = nk_type (nm_text (c, "connection", "type"), &driver), there = 0;
        struct nb_out o = { 0 };
        struct nd_dev *v;
        if (type < 0 || !name || !*name || d->conn[i]->flags & ND_OTHERS || nd_planned (d, name, type)) continue;
        for (size_t k = 0; k < d->devs; k++) there |= d->dev[k]->index > 0 && d->dev[k]->type == type && !strcmp (no_get_text (d->dev[k]->obj, "Interface"), name);
        if (there) continue;
        for (size_t k = 0; k < sizeof nd_kinds / sizeof *nd_kinds; k++) if (nd_kinds[k].type == type) { face = nd_kinds[k].face; break; }
        v = nd_new (d, type, face);
        snprintf (v->plan, sizeof v->plan, "%s", name);
        nd_plan_look (v, driver);
        if (type == ND_IPTUNNEL) no_number (v->obj, "Mode", nm_number (c, "ip-tunnel", "mode"));
        no_number (v->obj, "State", 10);
        nb_u32 (&o, 10); nb_u32 (&o, 71);
        no_put (v->obj, "StateReason", &o);
        free (o.d);
        new = 1;
    }
    if (!new) return;
    if (d->tree.conns) no_announce (&d->tree);
    nd_list (d);
}

/* Tells of devices that have a link now. */
static void
nd_added (struct nd *d, struct nd_dev *v)
{
    struct nb_msg *m;
    if (!d->tree.conns) return;
    no_announce (&d->tree);
    no_flush (&d->tree);
    m = no_signal (d->manager, ND_NAME, "DeviceAdded", "o");
    nb_text (&m->body, v->obj->path);
    no_send_all (&d->tree, m);
    nd_list (d);
    no_flush (&d->tree);
}

int
nd_make (struct nd *d, struct nd_dev *v, struct nd_conn *c, const char **why)
{
    struct nd_dev *other;
    struct nn_link *l = NULL;
    int parent = nk_parent (d, c->c, &other);
    static char text[160];

    *why = text;
    if (parent < 0) { snprintf (text, sizeof text, "the device it is to be on top of is not there"); return -1; }
    for (size_t i = 0; i < d->net.links; i++) if (!strcmp (d->net.link[i].name, v->plan)) { snprintf (text, sizeof text, "there is a link with the name %s already, of another kind", v->plan); return -1; }
    if (nk_make (c->c, v->plan, parent)) { snprintf (text, sizeof text, "the link %s cannot be made: %s", v->plan, strerror (errno)); return -1; }
    nn_read (&d->net);
    for (size_t i = 0; i < d->net.links; i++) if (!strcmp (d->net.link[i].name, v->plan)) l = &d->net.link[i];
    if (!l) { snprintf (text, sizeof text, "the link %s has gone at once", v->plan); return -1; }
    nd_real (d, v, l);
    v->made = 1;
    nd_show (d, v, l);
    nd_added (d, v);
    v->kept = 1;
    nd_state (d, v, 20, 2);
    d->net.changed = 1;
    return 0;
}

void
nd_unmake (struct nd *d, struct nd_dev *v)
{
    d->deleting = v->index;
    if (nn_delete (v->index)) { v->made = 0; return; }             /* it is not ours any more */
    nn_read (&d->net);
    if (!nn_find (&d->net, v->index)) nd_drop (d, v);
    d->net.changed = 1;
}

void
nd_key (struct nb_out *o, const char *key, const char *type)
{
    nb_align (o, 8);
    nb_text (o, key);
    nb_sig (o, type);
}

static void
nd_ay (struct nb_out *o, const unsigned char *d)
{
    size_t mark = nb_array (o, 'y');
    for (int i = 0; i < 16; i++) nb_u8 (o, d[i]);
    nb_end (o, mark);
}

static void
nd_show_ip (struct nd *d, struct nd_dev *v, int six)
{
    static const unsigned char none[16];
    int family = six ? AF_INET6 : AF_INET;
    struct nb_out data = { 0 }, old = { 0 };
    size_t a = nb_array (&data, 'a'), b = nb_array (&old, six ? '(' : 'a'), k;
    char text[64], gateway[64] = "";
    uint64_t best = UINT64_MAX;
    unsigned char via[16] = { 0 };

    for (size_t i = 0; i < d->net.routes; i++) {
        struct nn_route *x = &d->net.route[i];
        if (x->index != v->index || x->family != family || x->type != 1 || x->prefix || (x->table && x->table != 254) || !memcmp (x->via, none, 16) || x->metric >= best) continue;
        best = x->metric;
        memcpy (via, x->via, 16);
        inet_ntop (family, via, gateway, sizeof gateway);
    }
    for (size_t i = 0; i < d->net.addrs; i++) {
        struct nn_addr *x = &d->net.addr[i];
        uint32_t n;
        if (x->index != v->index || x->family != family) continue;
        inet_ntop (family, x->own, text, sizeof text);
        k = nb_array (&data, '{');
        nd_key (&data, "address", "s"); nb_text (&data, text);
        nd_key (&data, "prefix", "u"); nb_u32 (&data, x->prefix);
        if (memcmp (x->own, x->a, 16)) { inet_ntop (family, x->a, text, sizeof text); nd_key (&data, "peer", "s"); nb_text (&data, text); }
        nb_end (&data, k);
        if (six) { nb_align (&old, 8); nd_ay (&old, x->own); nb_u32 (&old, x->prefix); nd_ay (&old, via); }
        else { k = nb_array (&old, 'u'); memcpy (&n, x->own, 4); nb_u32 (&old, n); nb_u32 (&old, x->prefix); memcpy (&n, via, 4); nb_u32 (&old, n); nb_end (&old, k); }
        memset (via, 0, sizeof via);               /* only the first one says it */
    }
    nb_end (&data, a); nb_end (&old, b);
    no_put (v->ip[six], "AddressData", &data);
    no_put (v->ip[six], "Addresses", &old);
    a = nb_array (&data, 'a'); b = nb_array (&old, six ? '(' : 'a');
    /* Of what we have set up: the routes that were asked for, those to the networks of the addresses, those from a DHCP server, those in other tables. */
    for (size_t j = 0, parts = v->ours && !six ? 5 : 1; j < parts * d->net.routes; j++) {
        struct nn_route *x = &d->net.route[j % d->net.routes];
        uint32_t n;
        int table = x->table != 254 && x->table;
        if (parts > 1 && j / d->net.routes != (table ? 4u : x->protocol == RTPROT_KERNEL ? 1u : x->protocol != RTPROT_DHCP ? 0u : x->prefix ? 2u : 3u)) continue;
        if (x->index != v->index || x->family != family || x->type != 1 || x->table == 255) continue;
        inet_ntop (family, x->to, text, sizeof text);
        k = nb_array (&data, '{');
        nd_key (&data, "dest", "s"); nb_text (&data, text);
        nd_key (&data, "prefix", "u"); nb_u32 (&data, x->prefix);
        if (memcmp (x->via, none, 16)) {
            inet_ntop (family, x->via, text, sizeof text);
            nd_key (&data, "next-hop", "s"); nb_text (&data, text);
        }
        nd_key (&data, "metric", "u"); nb_u32 (&data, x->metric);
        if (table) { nd_key (&data, "table", "u"); nb_u32 (&data, x->table); }
        nb_end (&data, k);
        if (!x->prefix || table) continue;         /* the old form knows neither */
        if (six) { nb_align (&old, 8); nd_ay (&old, x->to); nb_u32 (&old, x->prefix); nd_ay (&old, x->via); nb_u32 (&old, x->metric); }
        else { k = nb_array (&old, 'u'); memcpy (&n, x->to, 4); nb_u32 (&old, n); nb_u32 (&old, x->prefix); memcpy (&n, x->via, 4); nb_u32 (&old, n); nb_u32 (&old, x->metric); nb_end (&old, k); }
    }
    nb_end (&data, a); nb_end (&old, b);
    no_text (v->ip[six], "Gateway", gateway);
    no_put (v->ip[six], "RouteData", &data);
    no_put (v->ip[six], "Routes", &old);
    free (data.d); free (old.d);
}

/* The answers of DHCP servers. */
void
nd_dhcp_show (struct nd *d, struct nd_dev *v, int six, const struct nl_said *said)
{
    struct nb_out o = { 0 };
    size_t mark;
    if (!v->dhcp[six]) {
        char path[96];
        snprintf (path, sizeof path, ND_PATH "/DHCP%dConfig/%d", six ? 6 : 4, ++d->next_dhcp[six]);
        v->dhcp[six] = no_add (&d->tree, path, six ? ".DHCP6Config" : ".DHCP4Config", v);
        no_text (v->obj, six ? "Dhcp6Config" : "Dhcp4Config", path);
    }
    mark = nb_array (&o, '{');
    for (size_t i = 0; said && i < said->n; i++) { nd_key (&o, said->p[i].name, "s"); nb_text (&o, said->p[i].value); }
    nb_end (&o, mark);
    no_put (v->dhcp[six], "Options", &o);
    free (o.d);
    if (d->tree.conns) no_flush (&d->tree);
}

static void
nd_ip_text (struct no_obj *o, const char *name, const struct nn_link *l, int type)
{
    unsigned char a[16] = { 0 };
    char text[64] = "";
    int n = nn_info_bytes (l, type, a, sizeof a);
    if ((n == 4 || n == 16) && memcmp (a, (unsigned char[16]) { 0 }, 16)) inet_ntop (n == 4 ? AF_INET : AF_INET6, a, text, sizeof text);
    no_text (o, name, text);
}

/* What only this kind of device has. */
static void
nd_show_kind (struct nd *d, struct nd_dev *v, struct nn_link *l)
{
    struct nd_dev *p;
    uint32_t n;
    char text[97];

    switch (v->type) {
    case ND_TUN:
        n = nn_info (l, IFLA_TUN_OWNER, UINT32_MAX); no_number (v->obj, "Owner", n == UINT32_MAX ? (uint64_t) -1 : n);
        n = nn_info (l, IFLA_TUN_GROUP, UINT32_MAX); no_number (v->obj, "Group", n == UINT32_MAX ? (uint64_t) -1 : n);
        no_text (v->obj, "Mode", nn_info (l, IFLA_TUN_TYPE, 1) == 2 ? "tap" : "tun");
        no_number (v->obj, "NoPi", !nn_info (l, IFLA_TUN_PI, 0));
        no_number (v->obj, "VnetHdr", nn_info (l, IFLA_TUN_VNET_HDR, 0));
        no_number (v->obj, "MultiQueue", nn_info (l, IFLA_TUN_MULTI_QUEUE, 0));
        break;
    case ND_MACVLAN:
        p = nd_find (d, l->parent);
        n = nn_info (l, IFLA_MACVLAN_MODE, 0);
        no_text (v->obj, "Parent", p ? p->obj->path : "/");
        no_text (v->obj, "Mode", n == MACVLAN_MODE_PRIVATE ? "private" : n == MACVLAN_MODE_VEPA ? "vepa" : n == MACVLAN_MODE_BRIDGE ? "bridge" : n == MACVLAN_MODE_PASSTHRU ? "passthru" : n == MACVLAN_MODE_SOURCE ? "source" : "unknown");
        no_number (v->obj, "NoPromisc", nn_info (l, IFLA_MACVLAN_FLAGS, 0) & MACVLAN_FLAG_NOPROMISC);
        no_number (v->obj, "Tab", !strcmp (l->kind, "macvtap"));
        break;
    case ND_VXLAN: {
        static const struct { const char *name; int attr; } list[] = { { "Id", IFLA_VXLAN_ID }, { "Tos", IFLA_VXLAN_TOS }, { "Ttl", IFLA_VXLAN_TTL }, { "Learning", IFLA_VXLAN_LEARNING },
            { "Ageing", IFLA_VXLAN_AGEING }, { "Limit", IFLA_VXLAN_LIMIT }, { "Proxy", IFLA_VXLAN_PROXY }, { "Rsc", IFLA_VXLAN_RSC }, { "L2miss", IFLA_VXLAN_L2MISS }, { "L3miss", IFLA_VXLAN_L3MISS } };
        unsigned char port[4] = { 0 };
        for (size_t i = 0; i < sizeof list / sizeof *list; i++) no_number (v->obj, list[i].name, nn_info (l, list[i].attr, 0));
        nn_info_bytes (l, IFLA_VXLAN_PORT_RANGE, port, 4);
        no_number (v->obj, "SrcPortMin", port[0] << 8 | port[1]); no_number (v->obj, "SrcPortMax", port[2] << 8 | port[3]);
        no_number (v->obj, "DstPort", ntohs (nn_info (l, IFLA_VXLAN_PORT, 0)));
        nd_ip_text (v->obj, "Local", l, nn_info_bytes (l, IFLA_VXLAN_LOCAL6, text, 16) ? IFLA_VXLAN_LOCAL6 : IFLA_VXLAN_LOCAL);
        nd_ip_text (v->obj, "Group", l, nn_info_bytes (l, IFLA_VXLAN_GROUP6, text, 16) ? IFLA_VXLAN_GROUP6 : IFLA_VXLAN_GROUP);
        p = nd_find (d, nn_info (l, IFLA_VXLAN_LINK, 0));
        no_text (v->obj, "Parent", p ? p->obj->path : "/");
        break; }
    case ND_IPTUNNEL:
        if (strcmp (l->kind, "ipip") && strcmp (l->kind, "sit")) break;            /* the others are not looked at yet */
        no_number (v->obj, "Mode", *l->kind == 'i' ? 1 : 3);
        nd_ip_text (v->obj, "Local", l, IFLA_IPTUN_LOCAL); nd_ip_text (v->obj, "Remote", l, IFLA_IPTUN_REMOTE);
        no_number (v->obj, "Ttl", nn_info (l, IFLA_IPTUN_TTL, 0)); no_number (v->obj, "Tos", nn_info (l, IFLA_IPTUN_TOS, 0));
        no_number (v->obj, "PathMtuDiscovery", nn_info (l, IFLA_IPTUN_PMTUDISC, 0));
        p = nd_find (d, nn_info (l, IFLA_IPTUN_LINK, 0));
        no_text (v->obj, "Parent", p ? p->obj->path : "/");
        break;
    case ND_WIREGUARD: no_number (v->obj, "ListenPort", nx_wireguard_port (l->index)); break;
    case ND_VRF: no_number (v->obj, "Table", nn_info (l, IFLA_VRF_TABLE, 0)); break;
    case ND_GENERIC: no_text (v->obj, "TypeDescription", *l->kind ? l->kind : "unknown"); break;
    }
}

void
nd_show (struct nd *d, struct nd_dev *v, struct nn_link *l)
{
    char text[97], word[16];
    int software = v->type != ND_ETHERNET && v->type != ND_WIFI && v->type != ND_GENERIC;
    char *port[256];
    size_t ports = 0;

    no_text (v->obj, "Interface", l->name);
    if (no_get_number (v->obj, "State") <= 10 || no_get_number (v->obj, "State") >= 80) no_text (v->obj, "IpInterface", l->name);
    no_number (v->obj, "Mtu", l->mtu);
    nn_mac (l->mac, l->mac_len, text);
    no_text (v->obj, "HwAddress", text);
    no_number (v->obj, "InterfaceFlags", (l->flags & IFF_UP ? 1 : 0) | (l->carrier ? 0x10002 : 0));
    no_number (v->obj, "Capabilities", 1 | (v->type == ND_ETHERNET || v->type == ND_VETH || v->type == ND_BRIDGE || v->type == ND_BOND || v->type == ND_TEAM || v->type == ND_VLAN || v->type == ND_MACVLAN ? 2 : 0) | (software ? 4 : 0));
    no_number (v->obj, "RxBytes", l->rx); no_number (v->obj, "TxBytes", l->tx);
    if (v->type == ND_WIFI) {
        nn_mac (l->permanent, l->permanent_len, text);
        no_text (v->obj, "PermHwAddress", text);
    }
    if (v->type == ND_ETHERNET || v->type == ND_VETH) {
        nn_mac (l->permanent, l->permanent_len, text);
        no_text (v->obj, "PermHwAddress", text);
        nx_sysfs (l->name, "speed", word, sizeof word);
        no_number (v->obj, "Speed", atoi (word) > 0 && (l->carrier || v->type != ND_VETH) ? atoi (word) : 0);
    }
    if (v->type == ND_ETHERNET || v->type == ND_VETH || v->type == ND_BRIDGE || v->type == ND_BOND || v->type == ND_VLAN) no_number (v->obj, "Carrier", l->carrier);
    if (v->type == ND_VLAN || v->type == ND_VETH) {
        struct nd_dev *p = nd_find (d, l->parent);
        no_text (v->obj, v->type == ND_VLAN ? "Parent" : "Peer", p ? p->obj->path : "/");
        if (v->type == ND_VLAN) no_number (v->obj, "VlanId", l->vlan);
    }
    for (size_t i = 0; i < d->devs && ports < 256 && no_get_number (v->obj, "Managed"); i++) {
        struct nn_link *p = nn_find (&d->net, d->dev[i]->index);
        if (p && p->controller == l->index && no_get_number (d->dev[i]->obj, "Managed")) port[ports++] = d->dev[i]->obj->path;
    }
    no_paths (v->obj, "Ports", port, ports);
    if (v->type == ND_BRIDGE || v->type == ND_BOND) no_paths (v->obj, "Slaves", port, ports);
    nd_show_kind (d, v, l);
    nd_show_ip (d, v, 0);
    nd_show_ip (d, v, 1);
}

/* New devices get their numbers in this order: the loopback, by name, those on top of others. */
static int
nd_order (const void *a, const void *b)
{
    const struct nn_link *x = *(struct nn_link *const *) a, *y = *(struct nn_link *const *) b;
    int i = x->arp == ARPHRD_LOOPBACK ? 0 : strcmp (x->kind, "vlan") ? 1 : 2, k = y->arp == ARPHRD_LOOPBACK ? 0 : strcmp (y->kind, "vlan") ? 1 : 2;
    return i != k ? i - k : strcmp (x->name, y->name);
}

static void
nd_sync (struct nd *d)
{
    struct nn_link **order;
    for (size_t i = 0; i < d->devs; i++) d->dev[i]->seen = 0;
    if (!(order = malloc ((d->net.links + 1) * sizeof *order))) abort ();
    for (size_t i = 0; i < d->net.links; i++) order[i] = &d->net.link[i];
    qsort (order, d->net.links, sizeof *order, nd_order);
    for (size_t i = 0; i < d->net.links; i++) {
        struct nd_dev *v = nd_find (d, order[i]->index);
        if (!v) {
            int type;
            const char *face = nd_kind (order[i], &type);
            if (!(v = nd_planned (d, order[i]->name, type))) v = nd_new (d, type, face);
            nd_real (d, v, order[i]);
            v->seen = 2;
        } else v->seen = 1;
    }
    free (order);
    for (size_t i = d->devs; i--; ) if (!d->dev[i]->seen && d->dev[i]->index > 0) nd_drop (d, d->dev[i]);
    for (size_t i = 0; i < d->net.links; i++) nd_show (d, nd_find (d, d->net.link[i].index), &d->net.link[i]);
    nd_list (d);
    if (d->tree.conns) {
        size_t fresh = 0;
        struct nb_msg **m = calloc (d->devs + 1, sizeof *m);
        if (!m) abort ();
        for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->seen == 2) {
            m[fresh] = no_signal (d->manager, "org.freedesktop.NetworkManager", "DeviceAdded", "o");
            nb_text (&m[fresh++]->body, d->dev[i]->obj->path);
        }
        no_announce (&d->tree);
        for (size_t i = 0; i < fresh; i++) no_send_all (&d->tree, m[i]);
        free (m);
    }
    nd_plans (d);
    d->net.changed = 0;
    nd_settle (d);
    /* ports that were adopted now show up with those they belong to */
    for (size_t i = 0; i < d->net.links; i++) { struct nd_dev *v = nd_find (d, d->net.link[i].index); if (v) nd_show (d, v, &d->net.link[i]); }
}

struct nb_msg *
nd_path_answer (struct nb_msg *call, struct no_obj *o)
{
    struct nb_msg *a = nb_answer (call);
    nb_set (&a->sig, "o");
    nb_text (&a->body, o ? o->path : "/");
    return a;
}

struct nb_msg *
nd_copy_answer (struct nb_msg *call, struct no_obj *o, const char *property)
{
    struct nb_msg *a = nb_answer (call);
    for (int f = 0; f < o->faces; f++)
        for (int i = 0; o->face[f].api->member[i].kind; i++) {
            const struct no_member *m = &o->face[f].api->member[i];
            struct nb_in in = { o->face[f].value[i].d, o->face[f].value[i].n, 0, 0, 0 };
            if (m->kind != 'P' || strcmp (m->name, property) || a->sig) continue;
            nb_set (&a->sig, m->in);
            nb_copy (&in, &a->body, m->in);
        }
    return a;
}


/* The switches of the radios: what the kernel says. */
static void
nd_radio (struct nd *d)
{
    int found, hard, soft;
    nr_state (&found, &hard, &soft);
    no_number (d->manager, "RadioFlags", found ? 1 : 0);
    no_number (d->manager, "WirelessHardwareEnabled", hard);
    if (!found) return;
    no_number (d->manager, "WirelessEnabled", soft && hard);
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        if (v->type != ND_WIFI || no_get_number (v->obj, "State") < 20) continue;
        if (soft && hard) { if (!v->kept) d->net.changed = 1; continue; }          /* it is looked at again */
        nd_release (d, v, 20, 0, ND_LOST);
        nw_off (d, v);
        v->kept = 0;
    }
}

static struct nb_msg *
nd_set (struct nd *d, struct no_obj *o, const struct no_member *m, struct nb_msg *call, struct nb_in *in)
{
    static const char *const who[][2] = { { "WirelessEnabled", "enable-disable-wifi" }, { "WwanEnabled", "enable-disable-wwan" }, { "WimaxEnabled", "enable-disable-wimax" },
        { "ConnectivityCheckEnabled", "enable-disable-connectivity-check" }, { "GlobalDnsConfiguration", "settings.modify.global-dns" }, { "RefreshRateMs", "enable-disable-statistics" },
        { "Managed", "network-control" }, { "Autoconnect", "network-control" } };
    size_t i = 0;
    struct nb_out v = { 0 };

    while (i < sizeof who / sizeof *who && strcmp (who[i][0], m->name)) i++;
    ND_ALLOW (i < sizeof who / sizeof *who ? who[i][1] : NULL);
    if (!strcmp (m->name, "Managed")) {
        struct nd_dev *v2 = o->of;
        v2->managed = nb_get_u32 (in) != 0;
        v2->kept = 0;
        nd_settle (d); nd_settle (d);
        return nb_answer (call);
    }
    if (!strcmp (m->name, "WirelessEnabled")) {
        int on = nb_get_u32 (in) != 0;
        if (d->radio >= 0 && nr_switch (on)) return ND_REFUSE ("Failed", "the radio could not be switched");
        no_number (o, m->name, on);
        nd_remember (d);
        return nb_answer (call);
    }
    if (!strcmp (m->name, "GlobalDnsConfiguration")) return ND_REFUSE ("Failed", "this is not written yet");
    if (!strcmp (m->name, "WimaxEnabled")) return nb_answer (call);                /* there is none, as in the real one */
    if (!strcmp (m->name, "ConnectivityCheckEnabled")) {
        if (nb_get_u32 (in)) return ND_REFUSE ("Failed", "no address for the check is set");
        return nb_answer (call);
    }
    nb_copy (in, &v, m->in);
    no_put (o, m->name, &v);
    if (!strcmp (m->name, "WwanEnabled")) nd_remember (d);
    free (v.d);
    return nb_answer (call);
}

struct nb_msg *
nd_deactivate (struct nd *d, struct nd_dev *v, struct nb_msg *call, unsigned reason, int down)
{
    if (nd_leave (d, v, reason, down)) return ND_REFUSE ("Failed", "the kernel did not let go of the link");
    nd_settle (d);
    return nb_answer (call);
}

/* Which words may stand in LIST, with commas between them? */
static int
nd_words_ok (const char *list, const char *all, int level)
{
    char word[64];
    for (const char *p = list; *p; ) {
        size_t n = strcspn (p, ", ");
        const char *colon = memchr (p, ':', n);
        size_t k = colon ? (size_t) (colon - p) : n;
        if (k >= sizeof word) return 0;
        memcpy (word, p, k); word[k] = 0;
        for (char *c = word; *c; c++) if (*c >= 'a' && *c <= 'z') *c -= 32;
        if (*word && !nm_word_in (all, word) && (level || !nm_word_in ("ALL,DEFAULT,NONE,DHCP,IP,VPN_PLUGIN", word))) return 0;
        p += n; if (*p) p++;
    }
    return 1;
}

static struct nb_msg *
nd_on_device (struct nd *d, struct nd_dev *v, const char *name, struct nb_msg *call, struct nb_in *in)
{
    struct nn_link *l = nn_find (&d->net, v->index);
    if (!strcmp (name, "Disconnect")) {
        if (!v->active) return ND_REFUSE ("Device.NotActive", "the device is not connected");
        ND_ALLOW ("network-control");
        return nd_deactivate (d, v, call, 39, 0);
    }
    if (!strcmp (name, "Delete")) {
        ND_ALLOW ("network-control");
        if (v->type == ND_ETHERNET || v->type == ND_WIFI || v->type == ND_LOOPBACK || v->type == ND_GENERIC || !l) return ND_REFUSE ("Device.NotSoftware", "only software devices can be deleted");
        d->deleting = v->index;
        if (nn_delete (v->index)) return ND_REFUSE ("Failed", strerror (errno));
        v->blocked = 1;
        nn_read (&d->net);
        nd_sync (d);
        return nb_answer (call);
    }
    if (!strcmp (name, "GetAppliedConnection")) {
        struct nb_msg *a;
        if (!v->active) return ND_REFUSE ("Device.NotActive", "the device is not connected");
        a = nb_answer (call);
        nb_set (&a->sig, "a{sa{sv}}t");
        nv_put (v->ours ? v->applied : v->conn->c, NULL, &a->body);
        nb_u64 (&a->body, v->ours ? v->applied_version : 1);
        return a;
    }
    if (!strcmp (name, "GetAccessPoints") || !strcmp (name, "GetAllAccessPoints")) return nd_copy_answer (call, v->obj, "AccessPoints");
    if (!strcmp (name, "RequestScan")) { ND_ALLOW ("wifi.scan"); return nw_scan (d, v, call, in); }
    ND_ALLOW ("network-control");
    if (!strcmp (name, "Reapply")) return nd_reapply (d, v, call, in);
    return ND_REFUSE ("Failed", "this is not written yet");
}

static struct nb_msg *
nd_on_manager (struct nd *d, const char *name, struct nb_msg *call, struct nb_in *in)
{
    struct no_obj *o = d->manager;
    struct nb_msg *a;

    if (!strcmp (name, "GetDevices")) return nd_copy_answer (call, o, "Devices");
    if (!strcmp (name, "GetAllDevices")) return nd_copy_answer (call, o, "AllDevices");
    if (!strcmp (name, "state")) return nd_copy_answer (call, o, "State");
    if (!strcmp (name, "GetPermissions")) return nd_permissions (d, call);
    if (!strcmp (name, "GetDeviceByIpIface")) {
        const char *link = nb_get_text (in);
        for (size_t i = 0; i < d->net.links; i++) if (!strcmp (d->net.link[i].name, link)) return nd_path_answer (call, nd_find (d, d->net.link[i].index)->obj);
        return ND_REFUSE ("UnknownDevice", "there is no such device");
    }
    if (!strcmp (name, "GetLogging")) {
        a = nb_answer (call);
        nb_set (&a->sig, "ss");
        nb_text (&a->body, d->level); nb_text (&a->body, d->domains);
        return a;
    }
    if (!strcmp (name, "SetLogging")) {
        const char *level, *domains;
        ND_ALLOW (NULL);
        level = nb_get_text (in);
        domains = nb_get_text (in);
        if (!nd_words_ok (level, "OFF,ERR,WARN,INFO,DEBUG,TRACE,KEEP", 1) || strpbrk (level, ", ")) return ND_REFUSE ("UnknownLogLevel", "there is no such log level");
        if (!nd_words_ok (domains, d->domains, 0)) return ND_REFUSE ("UnknownLogDomain", "there is no such log domain");
        if (*level && strcasecmp (level, "keep")) { nb_set (&d->level, level); for (char *p = d->level; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32; }
        return nb_answer (call);
    }
    if (!strcmp (name, "CheckConnectivity")) { ND_ALLOW ("network-control"); return nd_copy_answer (call, o, "Connectivity"); }
    if (!strcmp (name, "Reload")) {
        ND_ALLOW ("reload");
        if (nb_get_u32 (in) & ~7u) return ND_REFUSE ("InvalidArguments", "there are no such flags");
        return nb_answer (call);
    }
    if (!strcmp (name, "Enable") || !strcmp (name, "Sleep")) {
        int off;
        ND_ALLOW (*name == 'E' ? "enable-disable-network" : NULL);
        off = (nb_get_u32 (in) != 0) == (*name == 'S');
        if (off == (*name == 'S' ? d->sleeping : d->disabled)) return ND_REFUSE ("AlreadyEnabledOrDisabled", "it is so already");
        if (*name == 'S') d->sleeping = off;
        else {
            d->disabled = off;
            no_number (o, "NetworkingEnabled", !off);
            nd_remember (d);
        }
        off = d->sleeping || d->disabled;
        if (off == d->asleep) return nb_answer (call);
        if (off) for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->active && !d->dev[i]->ours && d->dev[i]->type != ND_LOOPBACK) {
            struct nn_link *l = nn_find (&d->net, d->dev[i]->index);
            nn_flush (&d->net, d->dev[i]->index);
            if (l) nd_quiet (l->name, 1, 0);
        }
        d->asleep = off;
        nn_read (&d->net);
        nd_settle (d); nd_settle (d);
        return nb_answer (call);
    }
    if (!strcmp (name, "DeactivateConnection")) {
        const char *path = nb_get_text (in);
        for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->active && !strcmp (d->dev[i]->active->path, path)) {
            ND_ALLOW ("network-control");
            return nd_deactivate (d, d->dev[i], call, 39, 1);
        }
        return ND_REFUSE ("ConnectionNotActive", "this connection is not active");
    }
    if (!strcmp (name, "ActivateConnection") || !strncmp (name, "AddAndActivate", 14)) return nd_activate (d, name, call, in);
    if (!strncmp (name, "Checkpoint", 10)) return np_on (d, name, call, in);
    ND_ALLOW ("network-control");
    return ND_REFUSE ("Failed", "this is not written yet");
}

static struct nb_msg *
nd_handler (void *data, struct no_obj *o, const struct no_api *api, const struct no_member *m, struct nb_msg *call, struct nb_in *in)
{
    struct nd *d = data;
    if (!o->of && !strncmp (api->name, ND_NAME ".Device", sizeof ND_NAME ".Device" - 1)) return ND_REFUSE ("Failed", "Wi-Fi Direct is not written yet");
    if (m->kind == 'P') return nd_set (d, o, m, call, in);
    if (o == d->manager) return nd_on_manager (d, m->name, call, in);
    if (o == d->settings) return nd_on_settings (d, m->name, call, in);
    if (o == d->agents) return ng_on (d, m->name, call, in);
    if (!strcmp (api->name, ND_NAME ".Settings.Connection")) return nd_on_connection (d, o->of, m->name, call, in);
    if (!strncmp (api->name, ND_NAME ".Device", sizeof ND_NAME ".Device" - 1)) return nd_on_device (d, o->of, m->name, call, in);
    return ND_REFUSE ("Failed", "this is not written yet");
}

static void
nd_start (struct nd *d)
{
    struct nb_out v = { 0 };
    size_t mark;
    d->manager = no_add (&d->tree, ND_PATH, "", d);
    d->agents = no_add (&d->tree, ND_PATH "/AgentManager", ".AgentManager", d);
    d->dns = no_add (&d->tree, ND_PATH "/DnsManager", ".DnsManager", d);
    d->settings = no_add (&d->tree, ND_PATH "/Settings", ".Settings", d);
    nb_set (&d->level, "INFO");
    nb_set (&d->domains, "PLATFORM,RFKILL,ETHER,WIFI,BT,MB,DHCP4,DHCP6,PPP,IP4,IP6,AUTOIP4,DNS,VPN,SHARING,SUPPLICANT,AGENTS,SETTINGS,SUSPEND,CORE,DEVICE,OLPC,"
            "INFINIBAND,FIREWALL,ADSL,BOND,VLAN,BRIDGE,TEAM,CONCHECK,DCB,DISPATCH,AUDIT,SYSTEMD,PROXY");
    no_text (d->manager, "Version", "1.52.1");
    mark = nb_array (&v, 'u'); nb_u32 (&v, 78849); nb_u32 (&v, 1); nb_end (&v, mark);
    no_put (d->manager, "VersionInfo", &v);
    mark = nb_array (&v, 'u'); nb_u32 (&v, 1); nb_end (&v, mark);   /* 1: team devices */
    no_put (d->manager, "Capabilities", &v);
    free (v.d);
    no_number (d->manager, "NetworkingEnabled", 1);
    no_number (d->manager, "WirelessEnabled", 1);
    no_number (d->manager, "WirelessHardwareEnabled", 1);
    no_number (d->manager, "WwanEnabled", 1);
    no_number (d->manager, "WwanHardwareEnabled", 1);
    no_number (d->manager, "State", 20);
    no_text (d->dns, "Mode", "default");
    no_text (d->dns, "RcManager", "symlink");
    no_number (d->settings, "CanModify", 1);
    nd_hostname (d);
    nd_recall (d);
    d->radio = nr_open ();
    if ((d->etc = inotify_init1 (IN_CLOEXEC | IN_NONBLOCK)) >= 0) inotify_add_watch (d->etc, "/etc", IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE);
    nd_radio (d);
}

static int
nd_own (struct nb_conn *c)
{
    struct nb_msg *m = nb_method ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName");
    struct nb_in i;
    uint32_t r = 0;
    nb_set (&m->sig, "su");
    nb_text (&m->body, "org.freedesktop.NetworkManager");
    nb_u32 (&m->body, 4);
    if (!(m = nb_call (c, m, 25000))) return -1;
    if (m->type == NB_RETURN) { i = nb_read (m); r = nb_get_u32 (&i); }
    nb_free (m);
    return r == 1 || r == 4 ? 0 : -1;
}

/* A link that is deleted goes down first: waits a moment, to tell one from the other. */
static void
nd_gone (struct nd *d)
{
    struct pollfd p = { d->net.fd, POLLIN, 0 };
    for (size_t i = 0; i < d->devs; i++) {
        struct nn_link *l = d->dev[i]->active ? nn_find (&d->net, d->dev[i]->index) : NULL;
        if (l && !(l->flags & IFF_UP)) { for (int k = 0; k < 8 && poll (&p, 1, 40) > 0; k++) nn_read (&d->net); return; }
    }
}

int
nm_service (const char *bus)
{
    struct nd d = { 0 };
    struct nb_conn *c;
    sigset_t set, old;
    int sig, rc = 0;
    struct pollfd *p = malloc (6 * sizeof *p);

    if (!p) abort ();
    d.tree.handler = nd_handler;
    d.tree.data = &d;
    if (nn_open (&d.net)) { fprintf (stderr, "NetworkManager: netlink: %s\n", strerror (errno)); free (p); return 1; }
    if (!(c = nb_connect (bus, 1))) { fprintf (stderr, "NetworkManager: D-Bus: %s\n", strerror (errno)); nn_close (&d.net); free (p); return 1; }
    /* Before anything is touched: only one may look after the links. */
    if (nd_own (c)) { fprintf (stderr, "NetworkManager: another one is running\n"); nb_close (c); nn_close (&d.net); free (p); return 1; }
    d.more = epoll_create1 (EPOLL_CLOEXEC);
    nd_start (&d);
    nd_conn_load (&d, 1);
    nd_stamps (&d, 0);
    nz_begin ();
    nd_sync (&d);
    if ((d.busy = nw_busy (&d))) no_number (d.manager, "Startup", 1);
    for (size_t i = d.conns; i-- > 0; ) {                  /* whose device is gone */
        int used = 0;
        for (size_t k = 0; k < d.devs; k++) used |= d.dev[k]->conn == d.conn[i];
        if (!used && d.conn[i]->flags & ND_OTHERS) nd_conn_delete (&d, d.conn[i]);
    }
    no_flush (&d.tree);
    d.tree.conn = &c;
    d.tree.conns = 1;
    nd_stamps (&d, 1);
    sigemptyset (&set);
    sigaddset (&set, SIGTERM); sigaddset (&set, SIGINT);
    sigprocmask (SIG_BLOCK, &set, &old);
    sig = signalfd (-1, &set, SFD_CLOEXEC);
    while (!d.stop && !c->dead) {
        const int fixed[6] = { c->fd, d.net.fd, sig, d.radio, d.etc, d.more };
        int fds;
        struct nb_msg *m;
        /* Whoever asked for a connection has the answer before anything happens. */
        while ((m = nb_next (c))) { if (nd_reply (&d, m) || ng_message (&d, m)) nb_free (m); else no_handle (&d.tree, c, m); nd_steps (&d); }
        nd_steps (&d);
        for (int turns = 0; d.net.changed && turns < 8; turns++) { nd_gone (&d); nd_sync (&d); nd_steps (&d); }       /* what we have done ourselves */
        no_flush (&d.tree);
        nz_note (&d);
        if (c->dead) break;
        for (int i = 0; i < 6; i++) p[i] = (struct pollfd) { fixed[i], POLLIN, 0 };
        if (c->out.n) p[0].events |= POLLOUT;
        fds = nu_fds (&d, &p, 6);
        if (poll (p, fds, nu_wait (&d)) < 0) { if (errno != EINTR) break; continue; }
        nb_flush (c);
        nu_poll (&d, p + 6, fds - 6);
        if (p[5].revents) nw_poll (&d);
        if (p[2].revents) { struct signalfd_siginfo got; if (read (sig, &got, sizeof got) > 0) d.stop = 1; }
        if (p[3].revents) {
            char event[64];
            while (read (d.radio, event, sizeof event) > 0);
            nd_radio (&d);
            no_flush (&d.tree);
        }
        if (p[4].revents) {
            char event[4096] __attribute__ ((aligned (8)));
            ssize_t n;
            int named = 0;
            while ((n = read (d.etc, event, sizeof event)) > 0)
                for (char *e = event; e < event + n; e += sizeof (struct inotify_event) + ((struct inotify_event *) (void *) e)->len)
                    named |= ((struct inotify_event *) (void *) e)->len && !strcmp (((struct inotify_event *) (void *) e)->name, "hostname");
            if (named) nd_hostname (&d);
            no_flush (&d.tree);
        }
        if (p[1].revents) {
            nn_read (&d.net);
            nd_gone (&d);
            if (d.net.changed) nd_sync (&d);
            no_flush (&d.tree);
        }
    }
    free (p);
    close (sig);
    sigprocmask (SIG_SETMASK, &old, NULL);
    if (c->dead) rc = 1;
    nb_close (c);
    d.tree.conns = 0;
    d.tree.conn = NULL;
    nd_jobs_free (&d);
    d.leaving = 1;
    np_end (&d);
    nz_note (&d);
    nz_end ();
    while (d.devs) nd_drop (&d, d.dev[d.devs - 1]);
    nd_conn_free_all (&d);
    while (d.tree.n) no_remove (&d.tree, d.tree.obj[d.tree.n - 1]);
    free (d.tree.obj); free (d.dev); free (d.level); free (d.domains); free (d.resolv);
    if (d.radio >= 0) close (d.radio);
    if (d.etc >= 0) close (d.etc);
    nd_jobs_free (&d);
    ng_free (&d);
    if (d.more >= 0) close (d.more);
    nn_close (&d.net);
    return rc;
}
