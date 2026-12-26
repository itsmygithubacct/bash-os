/* SPDX-License-Identifier: MIT */
/* The NetworkManager service: its objects on D-Bus follow what the kernel has. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include "nm-service.h"
#include "nm-variant.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/if.h>
#include <linux/if_link.h>
#include <linux/if_tunnel.h>
#include <linux/sockios.h>
#include <net/if_arp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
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

static struct nd_dev *
nd_new (struct nd *d, struct nn_link *l)
{
    struct nd_dev *v = calloc (1, sizeof *v);
    char path[96], faces[96] = ".Device|.Device.Statistics", text[1024], real[PATH_MAX];
    const char *face = NULL;
    struct ethtool_drvinfo info = { .cmd = ETHTOOL_GDRVINFO };
    struct ifreq r = { 0 };
    int s;

    if (!v) abort ();
    v->index = l->index;
    v->type = ND_GENERIC;
    v->managed = -1;
    face = "Generic";
    for (size_t i = 0; i < sizeof nd_kinds / sizeof *nd_kinds; i++) if (!strcmp (l->kind, nd_kinds[i].kind)) { v->type = nd_kinds[i].type; face = nd_kinds[i].face; }
    if (l->arp == ARPHRD_LOOPBACK) { v->type = ND_LOOPBACK; face = "Loopback"; }
    else if (!*l->kind && l->arp == ARPHRD_ETHER) {
        snprintf (text, sizeof text, "/sys/class/net/%s/phy80211", l->name);
        if (!access (text, F_OK)) { v->type = ND_WIFI; face = "Wireless"; } else { v->type = ND_ETHERNET; face = "Wired"; }
    }
    if (face) { strcat (faces, "|.Device."); strcat (faces, face); }
    snprintf (path, sizeof path, ND_PATH "/Devices/%d", ++d->next_dev);
    v->obj = no_add (&d->tree, path, faces, v);
    d->next_ip++;
    for (int i = 0; i < 2; i++) {
        snprintf (path, sizeof path, ND_PATH "/IP%dConfig/%d", i ? 6 : 4, d->next_ip);
        v->ip[i] = no_add (&d->tree, path, i ? ".IP6Config" : ".IP4Config", v);
        no_text (v->obj, i ? "Ip6Config" : "Ip4Config", path);
    }
    no_number (v->obj, "DeviceType", v->type);
    no_number (v->obj, "Real", 1);
    no_number (v->obj, "Autoconnect", 1);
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
    d->dev = realloc (d->dev, (d->devs + 1) * sizeof *d->dev);
    if (!d->dev) abort ();
    d->dev[d->devs++] = v;
    return v;
}

static void
nd_list (struct nd *d)
{
    char **path = calloc (d->devs + 1, sizeof *path);
    if (!path) abort ();
    for (size_t i = 0; i < d->devs; i++) path[i] = d->dev[i]->obj->path;
    no_paths (d->manager, "Devices", path, d->devs);
    no_paths (d->manager, "AllDevices", path, d->devs);
    free (path);
}

static void
nd_state (struct nd *d, struct nd_dev *v, unsigned state, unsigned reason)
{
    unsigned old = no_get_number (v->obj, "State");
    struct nn_link *l = nn_find (&d->net, v->index);
    struct nb_out o = { 0 };
    struct nb_msg *m;
    if (old == state) return;
    no_number (v->obj, "State", state);
    nb_u32 (&o, state); nb_u32 (&o, reason);
    no_put (v->obj, "StateReason", &o);
    free (o.d);
    no_number (v->obj, "Managed", state > 10);
    no_text (v->obj, "IpInterface", l && (state == 10 || state >= 80) ? l->name : "");
    no_number (v->obj, "Metered", state == 100 ? 4 : 0);        /* 4: none has said so, but it seems to cost nothing */
    if (state == 100 || state <= 30 || state == 110)
        for (int i = 0; i < 2; i++) {
            const char *name = i ? "Ip6Connectivity" : "Ip4Connectivity";
            if (state == 100) no_number (v->obj, name, 3);
            else if (state != 10 || no_get_number (v->obj, name)) no_number (v->obj, name, 1);
        }
    if (!v->obj->told) return;
    no_flush (&d->tree);
    m = no_signal (v->obj, ND_NAME ".Device", "StateChanged", "uuu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, old); nb_u32 (&m->body, reason);
    no_send_all (&d->tree, m);
}

/* What the manager says about all of them together. */
static void
nd_whole (struct nd *d)
{
    char **path = calloc (d->devs + 1, sizeof *path);
    size_t n = 0;
    int others = 0;
    if (!path) abort ();
    /* the newest first */
    for (int k = d->next_active; k; k--)
        for (size_t i = 0; i < d->devs; i++) {
            char name[96];
            if (!d->dev[i]->active) continue;
            snprintf (name, sizeof name, ND_PATH "/ActiveConnection/%d", k);
            if (strcmp (d->dev[i]->active->path, name)) continue;
            path[n++] = d->dev[i]->active->path;
            others |= d->dev[i]->type != ND_LOOPBACK;
        }
    no_paths (d->manager, "ActiveConnections", path, n);
    no_number (d->manager, "Connectivity", others ? 3 : 1);
    no_number (d->manager, "State", d->asleep ? 10 : others ? 50 : 20);
    if (!(path = realloc (path, (d->conns + 1) * sizeof *path))) abort ();
    for (size_t i = 0; i < d->conns; i++) path[i] = d->conn[i]->obj->path;
    no_paths (d->settings, "Connections", path, d->conns);
    free (path);
}

/* Writes the connection into a file that only root can read. */
static void
nd_save (struct nd_conn *c)
{
    static const char more[] = "\n[.nmmeta]\nnm-generated=true\nvolatile=true\nexternal=true\n";
    char path[640];
    size_t n;
    char *text = nm_file_write (c->c, &n);
    int fd, ok;
    mkdir ("/run/NetworkManager", 0755);
    mkdir (ND_RUN, 0755);
    snprintf (path, sizeof path, "%s.new", c->file);
    unlink (path);
    if ((fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)) >= 0) {
        ok = write (fd, text, n) == (ssize_t) n && write (fd, more, sizeof more - 1) == sizeof more - 1;
        ok &= !close (fd);
        if (!ok || rename (path, c->file)) unlink (path);
    }
    free (text);
}

static struct nd_conn *
nd_conn_new (struct nd *d, struct nm_conn *what, const char *name)
{
    struct nd_conn *c = calloc (1, sizeof *c);
    char path[128];
    if (!c || !(d->conn = realloc (d->conn, (d->conns + 1) * sizeof *d->conn))) abort ();
    c->c = what;
    snprintf (path, sizeof path, ND_RUN "/%s.nmconnection", name);         /* the name of a link has no slash */
    if (!(c->file = strdup (path))) abort ();
    snprintf (path, sizeof path, ND_PATH "/Settings/%d", ++d->next_conn);
    c->obj = no_add (&d->tree, path, ".Settings.Connection", c);
    no_text (c->obj, "Filename", c->file);
    no_number (c->obj, "Unsaved", 1);
    no_number (c->obj, "Flags", 15);               /* not saved, made by us, goes when it ends, somebody else's */
    no_number (c->obj, "VersionId", 2);
    d->conn[d->conns++] = c;
    nd_save (c);
    if (d->tree.conns) {
        struct nb_msg *m;
        no_flush (&d->tree);
        m = no_signal (d->settings, ND_NAME ".Settings", "NewConnection", "o");
        nb_text (&m->body, c->obj->path);
        no_send_all (&d->tree, m);
    }
    nd_whole (d);
    return c;
}

static void
nd_conn_drop (struct nd *d, struct nd_conn *c)
{
    size_t i = 0;
    while (d->conn[i] != c) i++;
    memmove (d->conn + i, d->conn + i + 1, (--d->conns - i) * sizeof *d->conn);
    nd_whole (d);
    if (d->tree.conns) {
        struct nb_msg *m = no_signal (c->obj, ND_NAME ".Settings.Connection", "Removed", "");
        no_send_all (&d->tree, m);
        m = no_signal (d->settings, ND_NAME ".Settings", "ConnectionRemoved", "o");
        nb_text (&m->body, c->obj->path);
        no_send_all (&d->tree, m);
        no_flush (&d->tree);
    }
    no_remove (&d->tree, c->obj);
    unlink (c->file);
    nm_conn_free (c->c);
    free (c->file); free (c);
}

static void
nd_active_state (struct nd *d, struct no_obj *a, unsigned state, unsigned reason)
{
    struct nb_msg *m;
    no_number (a, "State", state);
    if (!a->told) return;
    m = no_signal (a, ND_NAME ".Connection.Active", "StateChanged", "uu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, reason);
    no_send_all (&d->tree, m);
}

enum { ND_LOST, ND_ASKED, ND_ORDERLY, ND_DELETED };
/* The device is no longer connected and goes to STATE. HOW: the link went, a user disconnected it, it is taken down for another reason, a user deleted the link. */
static void
nd_release (struct nd *d, struct nd_dev *v, unsigned state, unsigned reason, int how)
{
    struct no_obj *a = v->active;
    if (!a) { nd_state (d, v, state, reason); return; }
    if (how == ND_ASKED || how == ND_ORDERLY) { nd_state (d, v, 110, reason); nd_active_state (d, a, 3, how == ND_ASKED ? 2 : 0); }
    v->active = NULL;
    no_text (v->obj, "ActiveConnection", "/");
    no_paths (v->obj, "AvailableConnections", NULL, 0);
    nd_state (d, v, state, reason);
    nd_active_state (d, a, 4, how == ND_ASKED || how == ND_DELETED ? 2 : 3);
    nd_whole (d);
    if (d->tree.conns) no_flush (&d->tree);
    no_remove (&d->tree, a);
    if (v->conn) nd_conn_drop (d, v->conn);
    v->conn = NULL;
    v->controller = 0;
}

/* Somebody else has set the link up: it is connected, by a connection that says what is there. */
static void
nd_adopt (struct nd *d, struct nd_dev *v, struct nn_link *l, struct nd_dev *controller)
{
    static const unsigned way[] = { 40, 50, 70, 80, 90, 100 };
    char path[96];
    unsigned flags = 0xc0;                         /* bound to those who see it, external */
    int ports = 0;

    if (no_get_number (v->obj, "State") < 20) nd_state (d, v, 20, 41);
    v->conn = nd_conn_new (d, nx_connection (d, v, l, controller ? controller->conn->c : NULL), l->name);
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
}

/* The kernel gives a card no IPv6 addresses by itself while the card is ours: that is for a connection to say. */
static void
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
        nd_state (d, v, 10, 73);
        if (physical && v->kept) { nd_keep (d, v, l, 0); nn_set_up (l->index, 0); nn_read (&d->net); }
        v->kept = 0;
        return;
    }
    if (!v->managed) { int was = v->active != NULL; nd_release (d, v, 10, 75, ND_LOST); if (was) v->kept = 0; else nd_keep (d, v, l, 0); return; }
    if (v->managed < 0 && nd_udev (l->index, "NM_UNMANAGED", flag, sizeof flag) && *flag == '1') { nd_release (d, v, 10, 77, ND_LOST); return; }
    if (v->managed < 0 && v->type == ND_GENERIC) { nd_release (d, v, 10, 69, ND_LOST); return; }
    if (v->active) {
        if (!up) { v->kept = 0; if (physical) nd_release (d, v, 20, 40, ND_LOST); else nd_release (d, v, 10, 70, ND_LOST); }
        else if (leads && !has && !ports) { v->kept = 0; nd_release (d, v, 10, 70, ND_LOST); }
        else if (v->controller && v->controller != l->controller) nd_release (d, v, 30, 41, ND_ORDERLY);
        return;
    }
    if (up && above && above->active && above->type != ND_VRF) { nd_adopt (d, v, l, above); return; }
    if (up && !above && (has || (leads && ports))) { nd_adopt (d, v, l, NULL); return; }
    if (v->type == ND_WIFI) { nd_keep (d, v, l, 1); nd_state (d, v, 20, 2); return; }      /* nothing yet that would log in */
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
static int
nd_leave (struct nd *d, struct nd_dev *v, unsigned reason, int down)
{
    if (v->type == ND_LOOPBACK) { nd_release (d, v, 30, reason, ND_ASKED); return 0; }   /* it comes back at once */
    if (nn_flush (&d->net, v->index)) return -1;
    if (!down) { struct nn_link *l = nn_find (&d->net, v->index); if (l) nd_quiet (l->name, 1, 0); }
    if (down && nn_set_up (v->index, 0)) return -1;
    if (reason == 38) { nd_conn_drop (d, v->conn); v->conn = NULL; }
    nd_release (d, v, 30, reason, reason == 38 ? ND_ORDERLY : ND_ASKED);
    v->kept = v->type == ND_ETHERNET || v->type == ND_WIFI;
    nn_read (&d->net);
    return 0;
}

/* The object goes last, so nobody is told of a path that is no longer there. */
static void
nd_drop (struct nd *d, struct nd_dev *v)
{
    size_t i = 0;
    struct nb_msg *m;
    if (v->index == d->deleting) nd_release (d, v, 10, 39, ND_DELETED); else nd_release (d, v, 10, 3, ND_LOST);
    m = no_signal (d->manager, ND_NAME, "DeviceRemoved", "o");
    nb_text (&m->body, v->obj->path);
    while (d->dev[i] != v) i++;
    memmove (d->dev + i, d->dev + i + 1, (--d->devs - i) * sizeof *d->dev);
    for (i = 0; i < d->devs; i++)
        for (int f = 0; f < d->dev[i]->obj->faces; f++) {
            const char *name = d->dev[i]->obj->face[f].api->name + sizeof "org.freedesktop.NetworkManager.Device" - 1;
            struct nn_link *l = nn_find (&d->net, d->dev[i]->index);
            if (!l || l->parent != v->index) continue;
            if (!strcmp (name, ".Vlan")) no_text (d->dev[i]->obj, "Parent", "/");
            if (!strcmp (name, ".Veth")) no_text (d->dev[i]->obj, "Peer", "/");
            if (!strcmp (name, ".Macvlan") || !strcmp (name, ".Vxlan") || !strcmp (name, ".IPTunnel")) no_text (d->dev[i]->obj, "Parent", "/");
        }
    no_send_all (&d->tree, m);
    nd_list (d);
    if (d->tree.conns) no_flush (&d->tree);
    no_remove (&d->tree, v->obj);
    no_remove (&d->tree, v->ip[0]);
    no_remove (&d->tree, v->ip[1]);
    free (v);
}

static void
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
    for (size_t i = 0; i < d->net.routes; i++) {
        struct nn_route *x = &d->net.route[i];
        uint32_t n;
        int table = x->table != 254 && x->table;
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

static void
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
        no_number (v->obj, "Speed", atoi (word) > 0 ? atoi (word) : 0);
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
        if (!v) v = nd_new (d, order[i]);
        v->seen = 1;
    }
    free (order);
    for (size_t i = d->devs; i--; ) if (!d->dev[i]->seen) nd_drop (d, d->dev[i]);
    for (size_t i = 0; i < d->net.links; i++) nd_show (d, nd_find (d, d->net.link[i].index), &d->net.link[i]);
    nd_list (d);
    if (d->tree.conns) {
        size_t fresh = 0;
        struct nb_msg **m = calloc (d->devs + 1, sizeof *m);
        if (!m) abort ();
        for (size_t i = 0; i < d->devs; i++) if (!d->dev[i]->obj->told) {
            m[fresh] = no_signal (d->manager, "org.freedesktop.NetworkManager", "DeviceAdded", "o");
            nb_text (&m[fresh++]->body, d->dev[i]->obj->path);
        }
        no_announce (&d->tree);
        for (size_t i = 0; i < fresh; i++) no_send_all (&d->tree, m[i]);
        free (m);
    }
    d->net.changed = 0;
    nd_settle (d);
    /* ports that were adopted now show up with those they belong to */
    for (size_t i = 0; i < d->net.links; i++) { struct nd_dev *v = nd_find (d, d->net.link[i].index); if (v) nd_show (d, v, &d->net.link[i]); }
}

static struct nb_msg *
nd_path_answer (struct nb_msg *call, struct no_obj *o)
{
    struct nb_msg *a = nb_answer (call);
    nb_set (&a->sig, "o");
    nb_text (&a->body, o ? o->path : "/");
    return a;
}

static struct nb_msg *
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

#define ND_REFUSE(name, text) nb_refuse (call, ND_NAME "." name, text)
#define ND_ALLOW(permission) do { struct nb_msg *no; if (!nd_allow (d, call, permission, &no)) return no; } while (0)

/* The switches of the radios: what the kernel says. */
static void
nd_radio (struct nd *d)
{
    int found, hard, soft;
    nr_state (&found, &hard, &soft);
    no_number (d->manager, "RadioFlags", found ? 1 : 0);
    no_number (d->manager, "WirelessHardwareEnabled", hard);
    if (found) no_number (d->manager, "WirelessEnabled", soft && hard);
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

static struct nb_msg *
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
nd_on_device (struct nd *d, struct nd_dev *v, const char *name, struct nb_msg *call)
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
        nn_read (&d->net);
        nd_sync (d);
        return nb_answer (call);
    }
    if (!strcmp (name, "GetAppliedConnection")) {
        struct nb_msg *a;
        if (!v->active) return ND_REFUSE ("Device.NotActive", "the device is not connected");
        a = nb_answer (call);
        nb_set (&a->sig, "a{sa{sv}}t");
        nv_put (v->conn->c, NULL, &a->body);
        nb_u64 (&a->body, 1);
        return a;
    }
    if (!strcmp (name, "GetAccessPoints") || !strcmp (name, "GetAllAccessPoints")) return nd_copy_answer (call, v->obj, "AccessPoints");
    if (!strcmp (name, "RequestScan")) ND_ALLOW ("wifi.scan");
    else ND_ALLOW ("network-control");
    return ND_REFUSE ("Failed", "this is not written yet");
}

static struct nb_msg *
nd_on_connection (struct nd *d, struct nd_conn *c, const char *name, struct nb_msg *call, struct nb_in *in)
{
    struct nb_msg *a;
    if (!strcmp (name, "GetSettings")) {
        a = nb_answer (call);
        nb_set (&a->sig, "a{sa{sv}}");
        nv_put (c->c, NULL, &a->body);
        return a;
    }
    ND_ALLOW ("settings.modify.system");
    if (!strcmp (name, "GetSecrets")) {
        const char *setting = nb_get_text (in);
        if (*setting && !nm_setting_get (c->c, setting)) return ND_REFUSE ("Settings.Connection.SettingNotFound", "the connection has no such setting");
        a = nb_answer (call);
        nb_set (&a->sig, "a{sa{sv}}");
        nv_put (c->c, *setting ? setting : "connection", &a->body);
        return a;
    }
    if (!strcmp (name, "Delete"))
        for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->conn == c) return nd_deactivate (d, d->dev[i], call, 38, 1);
    return ND_REFUSE ("Failed", "this is not written yet");
}

static struct nb_msg *
nd_on_settings (struct nd *d, const char *name, struct nb_msg *call, struct nb_in *in)
{
    if (!strcmp (name, "ListConnections")) return nd_copy_answer (call, d->settings, "Connections");
    if (!strcmp (name, "GetConnectionByUuid")) {
        const char *uuid = nb_get_text (in);
        for (size_t i = 0; i < d->conns; i++) if (!strcmp (nm_text (d->conn[i]->c, "connection", "uuid"), uuid)) return nd_path_answer (call, d->conn[i]->obj);
        return ND_REFUSE ("Settings.InvalidConnection", "no connection has this UUID");
    }
    if (!strcmp (name, "ReloadConnections")) {     /* there are only those of links so far, and they are not read from files */
        struct nb_msg *a;
        ND_ALLOW (NULL);
        a = nb_answer (call);
        nb_set (&a->sig, "b");
        nb_u32 (&a->body, 1);
        return a;
    }
    ND_ALLOW (!strcmp (name, "LoadConnections") ? NULL : !strcmp (name, "SaveHostname") ? "settings.modify.hostname" : "settings.modify.system");
    return ND_REFUSE ("Settings.Failed", "this is not written yet");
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
        if (off) for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->active && d->dev[i]->type != ND_LOOPBACK) {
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
    if (!strcmp (name, "ActivateConnection")) {
        const char *path = nb_get_text (in), *device = nb_get_text (in);
        int known = 0;
        if (!strcmp (path, "/") && !strcmp (device, "/")) return ND_REFUSE ("UnknownDevice", "neither a connection nor a device is given");
        for (size_t i = 0; i < d->conns; i++) known |= !strcmp (d->conn[i]->obj->path, path);
        if (strcmp (path, "/") && !known) return ND_REFUSE ("UnknownConnection", "there is no such connection");
    }
    ND_ALLOW (!strncmp (name, "Checkpoint", 10) ? "checkpoint-rollback" : "network-control");
    return ND_REFUSE ("Failed", "this is not written yet");
}

static struct nb_msg *
nd_handler (void *data, struct no_obj *o, const struct no_api *api, const struct no_member *m, struct nb_msg *call, struct nb_in *in)
{
    struct nd *d = data;
    if (m->kind == 'P') return nd_set (d, o, m, call, in);
    if (o == d->manager) return nd_on_manager (d, m->name, call, in);
    if (o == d->settings) return nd_on_settings (d, m->name, call, in);
    if (!strcmp (api->name, ND_NAME ".Settings.Connection")) return nd_on_connection (d, o->of, m->name, call, in);
    if (!strncmp (api->name, ND_NAME ".Device", sizeof ND_NAME ".Device" - 1)) return nd_on_device (d, o->of, m->name, call);
    return ND_REFUSE ("Failed", "this is not written yet");
}

static void
nd_start (struct nd *d)
{
    struct nb_out v = { 0 };
    size_t mark;
    char name[256] = "";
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
    gethostname (name, sizeof name - 1);
    no_text (d->settings, "Hostname", name);
    nd_recall (d);
    d->radio = nr_open ();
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

    d.tree.handler = nd_handler;
    d.tree.data = &d;
    if (nn_open (&d.net)) { fprintf (stderr, "NetworkManager: netlink: %s\n", strerror (errno)); return 1; }
    if (!(c = nb_connect (bus, 1))) { fprintf (stderr, "NetworkManager: D-Bus: %s\n", strerror (errno)); nn_close (&d.net); return 1; }
    /* Before anything is touched: only one may look after the links. */
    if (nd_own (c)) { fprintf (stderr, "NetworkManager: another one is running\n"); nb_close (c); nn_close (&d.net); return 1; }
    nd_start (&d);
    nd_sync (&d);
    no_flush (&d.tree);
    d.tree.conn = &c;
    d.tree.conns = 1;
    sigemptyset (&set);
    sigaddset (&set, SIGTERM); sigaddset (&set, SIGINT);
    sigprocmask (SIG_BLOCK, &set, &old);
    sig = signalfd (-1, &set, SFD_CLOEXEC);
    while (!d.stop && !c->dead) {
        struct pollfd p[] = { { c->fd, POLLIN | (c->out.n ? POLLOUT : 0), 0 }, { d.net.fd, POLLIN, 0 }, { sig, POLLIN, 0 }, { d.radio, POLLIN, 0 } };
        struct nb_msg *m;
        while ((m = nb_next (c))) if (nd_reply (&d, m)) nb_free (m); else no_handle (&d.tree, c, m);
        no_flush (&d.tree);
        if (c->dead) break;
        if (c->out.n) p[0].events |= POLLOUT;
        if (poll (p, 4, -1) < 0 && errno != EINTR) break;
        nb_flush (c);
        if (p[2].revents) { struct signalfd_siginfo got; if (read (sig, &got, sizeof got) > 0) d.stop = 1; }
        if (p[3].revents) {
            char event[64];
            while (read (d.radio, event, sizeof event) > 0);
            nd_radio (&d);
            no_flush (&d.tree);
        }
        if (p[1].revents) {
            nn_read (&d.net);
            nd_gone (&d);
            if (d.net.changed) nd_sync (&d);
            no_flush (&d.tree);
        }
    }
    close (sig);
    sigprocmask (SIG_SETMASK, &old, NULL);
    if (c->dead) rc = 1;
    nb_close (c);
    d.tree.conns = 0;
    d.tree.conn = NULL;
    nd_jobs_free (&d);
    while (d.devs) nd_drop (&d, d.dev[d.devs - 1]);
    while (d.tree.n) no_remove (&d.tree, d.tree.obj[d.tree.n - 1]);
    free (d.tree.obj); free (d.dev); free (d.level); free (d.domains);
    if (d.radio >= 0) close (d.radio);
    nd_jobs_free (&d);
    free (d.conn);
    nn_close (&d.net);
    return rc;
}
