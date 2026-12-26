/* SPDX-License-Identifier: MIT */
/* The NetworkManager service: its objects on D-Bus follow what the kernel has. */
#define _GNU_SOURCE
#include "nm-object.h"
#include "nm-net.h"
#include "nm-service.h"
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <unistd.h>

#define ND_PATH "/org/freedesktop/NetworkManager"
enum { ND_ETHERNET = 1, ND_WIFI = 2, ND_BOND = 10, ND_VLAN = 11, ND_BRIDGE = 13, ND_GENERIC = 14, ND_TEAM = 15, ND_TUN = 16, ND_IPTUNNEL = 17,
       ND_MACVLAN = 18, ND_VXLAN = 19, ND_VETH = 20, ND_DUMMY = 22, ND_WIREGUARD = 29, ND_VRF = 31, ND_LOOPBACK = 32 };

struct nd_dev { int index, type, seen; struct no_obj *obj, *ip[2]; };
struct nd {
    struct no_tree tree;
    struct nn net;
    struct no_obj *manager, *settings, *dns, *agents;
    struct nd_dev **dev; size_t devs;
    int next_dev, next_ip, stop;
    char *level, *domains;                         /* of the log */
};

static const struct { const char *kind; int type; const char *face; } nd_kinds[] = {
    { "bridge", ND_BRIDGE, "Bridge" }, { "bond", ND_BOND, "Bond" }, { "vlan", ND_VLAN, "Vlan" }, { "dummy", ND_DUMMY, "Dummy" },
    { "veth", ND_VETH, "Veth|.Device.Wired" }, { "wireguard", ND_WIREGUARD, "WireGuard" } };

static void
nd_file (const char *name, const char *what, char *to, size_t max)
{
    char path[128];
    FILE *f;
    *to = 0;
    snprintf (path, sizeof path, "/sys/class/net/%s/%s", name, what);
    if (!(f = fopen (path, "re"))) return;
    if (!fgets (to, max, f)) *to = 0;
    fclose (f);
    to[strcspn (to, "\n")] = 0;
}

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

static struct nd_dev *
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
    for (size_t i = 0; i < sizeof nd_kinds / sizeof *nd_kinds; i++) if (!strcmp (l->kind, nd_kinds[i].kind)) { v->type = nd_kinds[i].type; face = nd_kinds[i].face; }
    if (l->arp == ARPHRD_LOOPBACK) { v->type = ND_LOOPBACK; face = "Loopback"; }
    else if (!*l->kind && l->arp == ARPHRD_ETHER) { v->type = ND_ETHERNET; face = "Wired"; }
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
    nd_file (l->name, "phys_port_id", text, sizeof text);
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

/* The object goes last, so nobody is told of a path that is no longer there. */
static void
nd_drop (struct nd *d, struct nd_dev *v)
{
    size_t i = 0;
    struct nb_msg *m = no_signal (d->manager, "org.freedesktop.NetworkManager", "DeviceRemoved", "o");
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
    char text[64];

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
        if (six) { nb_align (&old, 8); nd_ay (&old, x->own); nb_u32 (&old, x->prefix); nd_ay (&old, none); }
        else { k = nb_array (&old, 'u'); memcpy (&n, x->own, 4); nb_u32 (&old, n); nb_u32 (&old, x->prefix); nb_u32 (&old, 0); nb_end (&old, k); }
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
        if (memcmp (x->via, none, 16)) { inet_ntop (family, x->via, text, sizeof text); nd_key (&data, "next-hop", "s"); nb_text (&data, text); }
        nd_key (&data, "metric", "u"); nb_u32 (&data, x->metric);
        if (table) { nd_key (&data, "table", "u"); nb_u32 (&data, x->table); }
        nb_end (&data, k);
        if (!x->prefix || table) continue;         /* the old form knows neither */
        if (six) { nb_align (&old, 8); nd_ay (&old, x->to); nb_u32 (&old, x->prefix); nd_ay (&old, x->via); nb_u32 (&old, x->metric); }
        else { k = nb_array (&old, 'u'); memcpy (&n, x->to, 4); nb_u32 (&old, n); nb_u32 (&old, x->prefix); memcpy (&n, x->via, 4); nb_u32 (&old, n); nb_u32 (&old, x->metric); nb_end (&old, k); }
    }
    nb_end (&data, a); nb_end (&old, b);
    no_put (v->ip[six], "RouteData", &data);
    no_put (v->ip[six], "Routes", &old);
    free (data.d); free (old.d);
}

static void
nd_state (struct nd *d, struct nd_dev *v, unsigned state, unsigned reason)
{
    unsigned old = no_get_number (v->obj, "State");
    struct nb_out o = { 0 };
    struct nb_msg *m;
    if (old == state) return;
    no_number (v->obj, "State", state);
    nb_u32 (&o, state); nb_u32 (&o, reason);
    no_put (v->obj, "StateReason", &o);
    free (o.d);
    if (!v->obj->told) return;
    m = no_signal (v->obj, "org.freedesktop.NetworkManager.Device", "StateChanged", "uuu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, old); nb_u32 (&m->body, reason);
    no_send_all (&d->tree, m);
}

static void
nd_show (struct nd *d, struct nd_dev *v, struct nn_link *l)
{
    char text[97], word[16], flag[8];
    int software = v->type != ND_ETHERNET && v->type != ND_WIFI;
    char *port[256];
    size_t ports = 0;

    no_text (v->obj, "Interface", l->name);
    no_text (v->obj, "IpInterface", l->name);
    no_number (v->obj, "Mtu", l->mtu);
    nn_mac (l->mac, l->mac_len, text);
    no_text (v->obj, "HwAddress", text);
    no_number (v->obj, "InterfaceFlags", (l->flags & IFF_UP ? 1 : 0) | (l->carrier ? 0x10002 : 0));
    no_number (v->obj, "Capabilities", 1 | (v->type == ND_DUMMY || v->type == ND_LOOPBACK || v->type == ND_WIREGUARD ? 0 : 2) | (software ? 4 : 0));
    no_number (v->obj, "TxBytes", 0);
    if (v->type == ND_ETHERNET || v->type == ND_VETH) {
        nn_mac (l->permanent, l->permanent_len, text);
        no_text (v->obj, "PermHwAddress", text);
        nd_file (l->name, "speed", word, sizeof word);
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
        if (p && p->controller == l->index) port[ports++] = d->dev[i]->obj->path;
    }
    no_paths (v->obj, "Ports", port, ports);
    if (v->type == ND_BRIDGE || v->type == ND_BOND) no_paths (v->obj, "Slaves", port, ports);
    if (nd_udev (l->index, "NM_UNMANAGED", flag, sizeof flag) && *flag == '1') nd_state (d, v, 10, 77);
    else if (software) nd_state (d, v, 10, 70);
    else {
        no_number (v->obj, "Managed", 1);
        if (l->carrier) nd_state (d, v, 30, 0); else nd_state (d, v, 20, 40);
    }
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

static struct nb_msg *
nd_handler (void *data, struct no_obj *o, const struct no_api *api, const struct no_member *m, struct nb_msg *call, struct nb_in *in)
{
    struct nd *d = data;
    (void) api;
    if (m->kind == 'P') {
        struct nb_out v = { 0 };
        nb_copy (in, &v, m->in);
        no_put (o, m->name, &v);
        free (v.d);
        return nb_answer (call);
    }
    if (o == d->manager) {
        if (!strcmp (m->name, "GetDevices")) return nd_copy_answer (call, o, "Devices");
        if (!strcmp (m->name, "GetAllDevices")) return nd_copy_answer (call, o, "AllDevices");
        if (!strcmp (m->name, "state")) return nd_copy_answer (call, o, "State");
        if (!strcmp (m->name, "CheckConnectivity")) return nd_copy_answer (call, o, "Connectivity");
        if (!strcmp (m->name, "GetDeviceByIpIface")) {
            const char *name = nb_get_text (in);
            for (size_t i = 0; i < d->net.links; i++) if (!strcmp (d->net.link[i].name, name)) return nd_path_answer (call, nd_find (d, d->net.link[i].index)->obj);
            return nb_refuse (call, "org.freedesktop.NetworkManager.UnknownDevice", "there is no such device");
        }
        if (!strcmp (m->name, "GetLogging")) {
            struct nb_msg *a = nb_answer (call);
            nb_set (&a->sig, "ss");
            nb_text (&a->body, d->level); nb_text (&a->body, d->domains);
            return a;
        }
        if (!strcmp (m->name, "GetPermissions")) {
            static const char *const what[] = { "checkpoint-rollback", "enable-disable-connectivity-check", "enable-disable-network", "enable-disable-statistics", "enable-disable-wifi",
                "enable-disable-wimax", "enable-disable-wwan", "network-control", "reload", "settings.modify.global-dns", "settings.modify.hostname", "settings.modify.own",
                "settings.modify.system", "sleep-wake", "wifi.scan", "wifi.share.open", "wifi.share.protected" };
            struct nb_msg *a = nb_answer (call);
            size_t mark = nb_array (&a->body, '{');
            char name[96];
            nb_set (&a->sig, "a{ss}");
            for (size_t i = 0; i < sizeof what / sizeof *what; i++) {
                snprintf (name, sizeof name, "org.freedesktop.NetworkManager.%s", what[i]);
                nb_align (&a->body, 8); nb_text (&a->body, name); nb_text (&a->body, "yes");
            }
            nb_end (&a->body, mark);
            return a;
        }
    }
    if (o == d->settings && !strcmp (m->name, "ListConnections")) return nd_copy_answer (call, o, "Connections");
    return nb_refuse (call, "org.freedesktop.NetworkManager.Failed", "this is not written yet");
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
    nd_start (&d);
    nd_sync (&d);
    if (!(c = nb_connect (bus, 1))) { fprintf (stderr, "NetworkManager: D-Bus: %s\n", strerror (errno)); rc = 1; goto out; }
    d.tree.conn = &c;
    d.tree.conns = 1;
    no_flush (&d.tree);
    if (nd_own (c)) { fprintf (stderr, "NetworkManager: another one is running\n"); rc = 1; goto close; }
    sigemptyset (&set);
    sigaddset (&set, SIGTERM); sigaddset (&set, SIGINT);
    sigprocmask (SIG_BLOCK, &set, &old);
    sig = signalfd (-1, &set, SFD_CLOEXEC);
    while (!d.stop && !c->dead) {
        struct pollfd p[] = { { c->fd, POLLIN | (c->out.n ? POLLOUT : 0), 0 }, { d.net.fd, POLLIN, 0 }, { sig, POLLIN, 0 } };
        struct nb_msg *m;
        while ((m = nb_next (c))) no_handle (&d.tree, c, m);
        if (c->dead) break;
        if (c->out.n) p[0].events |= POLLOUT;
        if (poll (p, 3, -1) < 0 && errno != EINTR) break;
        nb_flush (c);
        if (p[2].revents) { struct signalfd_siginfo got; if (read (sig, &got, sizeof got) > 0) d.stop = 1; }
        if (p[1].revents) { nn_read (&d.net); if (d.net.changed) nd_sync (&d); no_flush (&d.tree); }
    }
    close (sig);
    sigprocmask (SIG_SETMASK, &old, NULL);
    if (c->dead) rc = 1;
close:
    nb_close (c);
    d.tree.conns = 0;
out:
    while (d.devs) nd_drop (&d, d.dev[d.devs - 1]);
    while (d.tree.n) no_remove (&d.tree, d.tree.obj[d.tree.n - 1]);
    free (d.tree.obj); free (d.dev); free (d.level); free (d.domains);
    nn_close (&d.net);
    return rc;
}
