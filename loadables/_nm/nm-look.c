/* SPDX-License-Identifier: MIT */
/* The commands of nmcli that only look: the overview, states, connections and
   devices. Written from what nmcli 1.52 prints. */
#define _GNU_SOURCE
#include "nm-cli.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define NL_ACTIVE "Connection.Active"
#define NL_SAVED "Settings.Connection"
#define NL_CONNECTION_FIELDS "NAME,UUID,TYPE,TIMESTAMP,TIMESTAMP-REAL,AUTOCONNECT,AUTOCONNECT-PRIORITY,READONLY,DBUS-PATH,ACTIVE,DEVICE,STATE,ACTIVE-PATH,SLAVE,FILENAME"
#define NL_STATUS_FIELDS "RUNNING,VERSION,STATE,STARTUP,CONNECTIVITY,NETWORKING,WIFI-HW,WIFI,WWAN-HW,WWAN,METERED"
#define NL_RADIO_FIELDS "WIFI-HW,WIFI,WWAN-HW,WWAN"
#define NL_DEVICE_FIELDS "DEVICE,TYPE,STATE,IP4-CONNECTIVITY,IP6-CONNECTIVITY,DBUS-PATH,CONNECTION,CON-UUID,CON-PATH"
#define NL_WIFI_FIELDS "NAME,SSID,SSID-HEX,BSSID,MODE,CHAN,FREQ,RATE,BANDWIDTH,SIGNAL,BARS,SECURITY,WPA-FLAGS,RSN-FLAGS,DEVICE,ACTIVE,IN-USE,DBUS-PATH"
#define NL_WIFI_COMMON "IN-USE,BSSID,SSID,MODE,CHAN,RATE,SIGNAL,BARS,SECURITY"
#define NL_LLDP_FIELDS "DEVICE,CHASSIS-ID,PORT-ID,PORT-DESCRIPTION,SYSTEM-NAME,SYSTEM-DESCRIPTION,SYSTEM-CAPABILITIES,IEEE-802-1-PVID,IEEE-802-1-PPVID,IEEE-802-1-PPVID-FLAGS,IEEE-802-1-VID,IEEE-802-1-VLAN-NAME,DESTINATION,CHASSIS-ID-TYPE,PORT-ID-TYPE"
#define NL_LLDP_COMMON "DEVICE,CHASSIS-ID,PORT-ID,PORT-DESCRIPTION,SYSTEM-NAME,SYSTEM-DESCRIPTION,SYSTEM-CAPABILITIES"

int nc_is (const char *word, const char *full) { return *word && !strncmp (word, full, strlen (word)); }

int *
nc_choose (struct nc *n, const char *all, const char *common)
{
    char bad[128];
    const char *list = !n->fields || !strcasecmp (n->fields, "common") ? common : !strcasecmp (n->fields, "all") ? all : n->fields;
    int *field = nt_fields (list, all, bad, sizeof bad);

    if (!field) { nc_error ("there is no field '%s' here, only %s", bad, all); return NULL; }
    if (*field < 0) { nc_error ("no field is chosen; there are %s", all); free (field); return NULL; }
    return field;
}

int
nc_show (struct nc *n, struct nt *t, const char *all, const char *common, const char *title)
{
    int *field = nc_choose (n, all, common);
    if (field) nt_print (t, field, &n->view, NT_TABULAR, title);
    nt_free (t);
    free (field);
    return field ? 0 : NC_USAGE;
}

/* --- words for numbers ------------------------------------------------------- */

static struct nk_obj *nl_root (struct nc *n) { return nk_find (n->k, NK_ROOT); }
static const char *nl_yes (int on) { return on ? "yes" : "no"; }

const char *
nl_connectivity_word (uint64_t v)
{
    static const char *const word[] = { "unknown", "none", "portal", "limited", "full" };
    return word[v < 5 ? v : 0];
}

const char *
nl_connectivity_colour (uint64_t v)
{
    return v == 1 ? NT_RED : v == 2 || v == 3 ? NT_YELLOW : v == 4 ? NT_GREEN : NULL;
}

static const char *
nl_metered (uint64_t v)
{
    static const char *const word[] = { "unknown", "yes", "no", "yes (guessed)", "no (guessed)" };
    return word[v < 5 ? v : 0];
}

static const char *
nl_state_word (uint64_t v)
{
    switch (v) {
    case 10: return "unmanaged";
    case 20: return "unavailable";
    case 30: return "disconnected";
    case 40: return "connecting (prepare)";
    case 50: return "connecting (configuring)";
    case 60: return "connecting (need authentication)";
    case 70: return "connecting (getting IP configuration)";
    case 80: return "connecting (checking IP connectivity)";
    case 90: return "connecting (starting secondary connections)";
    case 100: return "connected";
    case 110: return "deactivating";
    case 120: return "connection failed";
    default: return "unknown";
    }
}

static int nl_external (const struct nk_obj *active) { return active && nk_number (active, NL_ACTIVE, "StateFlags") & 0x80; }

/* The state of a device in words; those that others have set up say so. */
const char *
nl_device_state (struct nc *n, const struct nk_obj *d, const char **colour)
{
    uint64_t v = nk_number (d, "Device", "State");
    int outside = nl_external (nk_at (n->k, d, "Device", "ActiveConnection"));

    *colour = v == 100 ? outside ? NT_FAINT_GREEN : NT_GREEN : v >= 40 && v <= 90 ? outside ? NT_FAINT_GREEN : NT_YELLOW : v == 30 ? NT_RED : v <= 20 ? NT_FAINT : NULL;
    if (outside && v == 100) return "connected (externally)";
    if (outside && v >= 40 && v <= 90) return "connecting (externally)";
    return nl_state_word (v);
}

static const char *
nl_active_word (uint64_t v)
{
    static const char *const word[] = { "unknown", "activating", "activated", "deactivating", "deactivated" };
    return word[v < 5 ? v : 0];
}

static const char *
nl_active_colour (const struct nk_obj *active)
{
    uint64_t v = nk_number (active, NL_ACTIVE, "State");
    return nl_external (active) && (v == 1 || v == 2) ? NT_FAINT_GREEN : v == 2 ? NT_GREEN : v == 1 ? NT_YELLOW : v ? NT_RED : NULL;
}

/* Why a device is in its state, after the numbers of the D-Bus interface. */
const char *
nl_reason (unsigned v)
{
    static const char *const why[] = {
        "No reason given", "Unknown reason", "It is managed from now on", "It is not managed any longer", "It could not be made ready for its settings", "No address, gateway or name server could be set", "The addresses from outside are gone", "A password is needed and nobody gave it",
        "wpa_supplicant ended the connection", "wpa_supplicant refused the settings", "wpa_supplicant failed", "wpa_supplicant took too long", "PPP did not start", "PPP ended the connection", "PPP failed", "DHCP did not start",
        "DHCP failed with an error", "DHCP failed", "Sharing did not start", "Sharing failed", "AutoIP did not start", "AutoIP failed with an error", "AutoIP failed", "The line is busy",
        "There is no dial tone", "There is no carrier", "Dialling took too long", "Dialling failed", "The modem could not be set up", "The access point name (APN) was not accepted", "No network is being searched for", "The network refused the registration",
        "The registration took too long", "The registration failed", "The PIN could not be checked", "Its firmware may be missing", "The device is gone", "It was put to sleep", "Its connection was removed or replaced", "A user or a program ended the connection",
        "The cable or the signal is gone or back", "An existing connection was taken over", "wpa_supplicant is there now", "The modem was not found", "The Bluetooth connection failed or ran out of time", "The SIM card is missing", "The PIN of the SIM card is needed", "The PUK of the SIM card is needed",
        "The SIM card is wrong", "The InfiniBand device cannot do the connected mode", "A connection it depends on failed", "RFC 2684 over ADSL could not be set up", "ModemManager is not there", "The Wi-Fi network was not found", "A second connection it needs failed", "DCB or FCoE could not be set up",
        "teamd could not be controlled", "The modem failed or is not there any longer", "The modem is ready now", "The PIN of the SIM card is wrong", "A new connection was started", "The device it belongs to changed", "The device it belongs to was managed differently", "The Open vSwitch database does not answer",
        "Two devices have the same address", "The way to manage addresses changed", "SR-IOV could not be set up", "The other side of the peer-to-peer connection was not found", "The device handler ended with an error", "This type is not managed by default", "It is set up from outside, and is down or without addresses", "It has no link",
        "NetworkManager is shutting down", "NetworkManager sleeps, or networking is off", "The configuration has it unmanaged (unmanaged-devices, managed)", "A command or a program has it unmanaged", "The settings have it unmanaged", "A rule of udev has it unmanaged" };
    return v < sizeof why / sizeof *why ? why[v] : "Unknown reason";
}

/* --- devices and connections -------------------------------------------------- */

static const struct { const char *face, *type, *name; } nl_kinds[] = {
    { "Device.Veth", "ethernet", "Veth" }, { "Device.Wired", "ethernet", "Ethernet" }, { "Device.Wireless", "wifi", "Wifi" }, { "Device.Bluetooth", "bt", "Bt" }, { "Device.OlpcMesh", "olpcmesh", "OlpcMesh" },
    { "Device.Infiniband", "infiniband", "Infiniband" }, { "Device.Bond", "bond", "Bond" }, { "Device.Vlan", "vlan", "Vlan" }, { "Device.Adsl", "adsl", "Adsl" }, { "Device.Bridge", "bridge", "Bridge" },
    { "Device.Generic", "generic", "Generic" }, { "Device.Team", "team", "Team" }, { "Device.Tun", "tun", "Tun" }, { "Device.IPTunnel", "iptunnel", "IPTunnel" }, { "Device.Macvlan", "macvlan", "Macvlan" },
    { "Device.Vxlan", "vxlan", "Vxlan" }, { "Device.Macsec", "macsec", "Macsec" }, { "Device.Dummy", "dummy", "Dummy" }, { "Device.Ppp", "ppp", "Ppp" }, { "Device.OvsInterface", "ovs-interface", "OvsInterface" },
    { "Device.OvsPort", "ovs-port", "OvsPort" }, { "Device.OvsBridge", "ovs-bridge", "OvsBridge" }, { "Device.Wpan", "wpan", "Wpan" }, { "Device.Lowpan", "6lowpan", "6Lowpan" }, { "Device.WireGuard", "wireguard", "WireGuard" },
    { "Device.WifiP2P", "wifi-p2p", "WifiP2P" }, { "Device.Vrf", "vrf", "Vrf" }, { "Device.Loopback", "loopback", "Loopback" }, { "Device.Hsr", "hsr", "Hsr" }, { "Device.Ipvlan", "ipvlan", "Ipvlan" }, { "Device.Modem", "gsm", "Modem" } };

static int
nl_kind (const struct nk_obj *d)
{
    for (size_t i = 0; i < sizeof nl_kinds / sizeof *nl_kinds; i++) if (nk_face (d, nl_kinds[i].face)) return i;
    return -1;
}

const char *
nl_type (const struct nk_obj *d)
{
    int k = nl_kind (d);
    const char *own;

    if (k < 0) return "unknown";
    own = nk_text (d, "Device.Generic", "TypeDescription");
    if (*own) return own;
    if (!strcmp (nl_kinds[k].name, "Modem")) return nk_number (d, "Device.Modem", "CurrentCapabilities") & 0xc ? "gsm" : nk_number (d, "Device.Modem", "CurrentCapabilities") & 2 ? "cdma" : "modem";
    return nl_kinds[k].type;
}

const char *nl_name (const struct nk_obj *d) { return nk_text (d, "Device", "Interface"); }

/* The I-th device there is; others have a profile, but no interface yet. */
static struct nk_obj *
nl_device (struct nc *n, size_t i, int *end)
{
    const char *path = nk_item (nk_find (n->k, NK_ROOT), "", "Devices", i);
    struct nk_obj *d = path ? nk_find (n->k, path) : NULL;
    *end = !path;
    return d && nl_kind (d) >= 0 ? d : NULL;
}

struct nk_obj *
nl_device_named (struct nc *n, const char *name)
{
    int end = 0;
    for (size_t i = 0; !end; i++) { struct nk_obj *d = nl_device (n, i, &end); if (d && !strcmp (nl_name (d), name)) return d; }
    return NULL;
}

struct nk_obj *
nl_active_of (struct nc *n, const struct nk_obj *c)
{
    struct nk_obj *best = NULL;
    for (size_t i = 0; c && i < n->k->n; i++) {
        struct nk_obj *a = n->k->obj[i];
        if (nk_face (a, NL_ACTIVE) && !strcmp (nk_text (a, NL_ACTIVE, "Connection"), c->path) && (!best || nk_path_number (a->path) < nk_path_number (best->path))) best = a;
    }
    return best;
}

static struct nc *nl_now;              /* for the functions that compare */

static int
nl_state_rank (const struct nk_obj *a)
{
    uint64_t v = nk_number (a, NL_ACTIVE, "State");
    if (v > 4) return 7;
    if (nl_external (a) && (v == 1 || v == 2)) return v == 2 ? 5 : 6;
    return v == 2 ? 0 : v == 1 ? 1 : v == 3 ? 2 : v == 4 ? 3 : 4;
}

/* How many addresses it has. */
static int
nl_addressed (const struct nk_obj *a)
{
    int n = 0;
    for (int six = 0; six < 2; six++) {
        struct nk_obj *c = nk_at (nl_now->k, a, NL_ACTIVE, six ? "Ip6Config" : "Ip4Config");
        struct nb_in in = nk_get (c, six ? "IP6Config" : "IP4Config", "AddressData", "aa{sv}");
        size_t end = nb_get_array (&in, 'a');
        while (in.at < end && !in.bad) { size_t stop = nb_get_array (&in, '{'); if (in.bad || stop > end) break; in.at = stop; n++; }
    }
    return n;
}

/* The most useful first; one that is there before none. */
static int
nl_compare_active (const struct nk_obj *a, const struct nk_obj *b)
{
    int r;
    if (!a || !b) return !a - !b;
    if ((r = nl_state_rank (a) - nl_state_rank (b))) return r;
    if ((r = (int) nk_number (b, NL_ACTIVE, "Vpn") - (int) nk_number (a, NL_ACTIVE, "Vpn"))) return r;
    if ((r = (int) nk_number (b, NL_ACTIVE, "Default") - (int) nk_number (a, NL_ACTIVE, "Default"))) return r;
    if ((r = (int) nk_number (b, NL_ACTIVE, "Default6") - (int) nk_number (a, NL_ACTIVE, "Default6"))) return r;
    return nl_addressed (b) - nl_addressed (a);
}

static int
nl_compare_devices (const void *x, const void *y)
{
    const struct nk_obj *a = *(struct nk_obj *const *) x, *b = *(struct nk_obj *const *) y;
    uint64_t s = nk_number (a, "Device", "State"), t = nk_number (b, "Device", "State");
    int r = nl_compare_active (nk_at (nl_now->k, a, "Device", "ActiveConnection"), nk_at (nl_now->k, b, "Device", "ActiveConnection"));

    if (r) return r;
    if (s != t) return s > t ? -1 : 1;
    if ((r = strcmp (nl_type (a), nl_type (b)))) return r;
    if ((r = strcmp (nl_name (a), nl_name (b)))) return r;
    return nk_path_number (a->path) - nk_path_number (b->path);
}

struct nk_obj **
nl_sorted_devices (struct nc *n, size_t *count)
{
    struct nk_obj **d = calloc (nk_count (nk_find (n->k, NK_ROOT), "", "Devices") + 1, sizeof *d), *one;
    int end = 0;
    *count = 0;
    if (!d) abort ();
    for (size_t i = 0; !end; i++) if ((one = nl_device (n, i, &end))) d[(*count)++] = one;
    nl_now = n;
    qsort (d, *count, sizeof *d, nl_compare_devices);
    return d;
}

static const char *nl_id (struct nc *n, struct nk_obj *c) { struct nm_conn *s = nk_settings (n->k, c, 0); const char *t = s ? nm_text (s, "connection", "id") : NULL; return t ? t : ""; }
static const char *nl_uuid (struct nc *n, struct nk_obj *c) { struct nm_conn *s = nk_settings (n->k, c, 0); const char *t = s ? nm_text (s, "connection", "uuid") : NULL; return t ? t : ""; }

/* The names of the devices a property lists, with BETWEEN; with IP the interfaces that carry the addresses. */
static char *
nl_device_names (struct nc *n, const struct nk_obj *o, const char *face, const char *property, const char *between, int ip)
{
    struct nm_buf b = { 0 };
    const char *path;

    nm_buf_add (&b, "", 0);
    for (size_t i = 0; (path = nk_item (o, face, property, i)); i++) {
        struct nk_obj *d = nk_find (n->k, path);
        const char *name = !d ? "" : ip ? nk_text (d, "Device", "IpInterface") : nl_name (d);
        if (!*name) continue;
        if (b.n) nm_buf_puts (&b, between);
        nm_buf_puts (&b, name);
    }
    return b.s ? b.s : strdup ("");
}

/* --- general, networking, radio ----------------------------------------------- */

const char *
nl_manager_state (uint64_t state, const char **colour)
{
    static const struct { int state; const char *word, *colour; } states[] = {
        { 10, "asleep", NT_RED }, { 20, "disconnected", NT_RED }, { 30, "disconnecting", NT_YELLOW }, { 40, "connecting", NT_YELLOW }, { 50, "connected (local only)", NT_GREEN }, { 60, "connected (site only)", NT_GREEN }, { 70, "connected", NT_GREEN } };

    for (size_t i = 0; i < sizeof states / sizeof *states; i++)
        if (states[i].state == (int) state) { *colour = states[i].colour; return states[i].word; }
    *colour = NULL;
    return "unknown";
}

int
nl_general (struct nc *n)
{
    struct nk_obj *o = nl_root (n);
    uint64_t state = nk_number (o, "", "State"), c = nk_number (o, "", "Connectivity"), radio = nk_number (o, "", "RadioFlags");
    struct nt *t = nt_new (NULL, 0, NL_STATUS_FIELDS);
    const char *colour;

    nt_row (t, NULL, NULL);
    nt_put (t, 0, "running");
    nt_put (t, 1, nk_text (o, "", "Version"));
    nt_put (t, 2, nl_manager_state (state, &colour));
    nt_paint (t, 2, colour);
    nt_put (t, 3, nk_number (o, "", "Startup") ? "starting" : "started");
    nt_paint (t, 3, nk_number (o, "", "Startup") ? NT_YELLOW : NT_GREEN);
    nt_put (t, 4, nl_connectivity_word (c));
    nt_paint (t, 4, nl_connectivity_colour (c));
    nt_put (t, 5, nk_number (o, "", "NetworkingEnabled") ? "enabled" : "disabled");
    nt_paint (t, 5, nk_number (o, "", "NetworkingEnabled") ? NT_GREEN : NT_RED);
    for (int i = 0; i < 4; i++) {
        static const char *const property[] = { "WirelessHardwareEnabled", "WirelessEnabled", "WwanHardwareEnabled", "WwanEnabled" };
        int on = nk_number (o, "", property[i]) != 0, missing = !(i & 1) && !(radio & (i ? 2 : 1));
        nt_put (t, 6 + i, missing ? "missing" : on ? "enabled" : "disabled");
        nt_paint (t, 6 + i, missing ? NULL : on ? NT_GREEN : NT_RED);
    }
    nt_put (t, 10, nl_metered (nk_number (o, "", "Metered")));
    return nc_show (n, t, NL_STATUS_FIELDS, "STATE,CONNECTIVITY,WIFI-HW,WIFI,WWAN-HW,WWAN,METERED", "NetworkManager status");
}

/* One value alone; a table only when it is to look pretty. */
static int
nl_single (struct nc *n, const char *name, const char *title, const char *value, const char *colour)
{
    struct nt *t = nt_new (NULL, 0, name);
    int bad = 0;

    if (n->fields) {
        char which[128];
        int *field = nt_fields (n->fields, name, which, sizeof which);
        bad = !field || *field < 0;
        if (bad) nc_error ("the only field here is %s", name);
        free (field);
    }
    if (bad) { nt_free (t); return NC_USAGE; }
    nt_row (t, NULL, colour);
    nt_put (t, 0, value);
    if (n->view.pretty) nt_print (t, NULL, &n->view, NT_TABULAR, title);
    else {
        struct nt_view v = n->view;
        v.terse = 1;
        nt_print (t, NULL, &v, NT_TABULAR, NULL);
    }
    nt_free (t);
    return 0;
}

int
nl_networking (struct nc *n)
{
    int on = nk_number (nl_root (n), "", "NetworkingEnabled") != 0;
    return nl_single (n, "NETWORKING", "Networking", on ? "enabled" : "disabled", on ? NT_GREEN : NT_RED);
}

int
nl_connectivity (struct nc *n, int check)
{
    uint64_t c = nk_number (nl_root (n), "", "Connectivity");

    if (check) {
        struct nb_msg *m = nk_call (n->k, NK_ROOT, "CheckConnectivity", "", NULL, 60000);
        struct nb_in in;
        if (!m) { nc_error ("the connectivity could not be checked: %s", n->k->error); return NC_FAILED; }
        in = nb_read (m);
        c = nb_get_u32 (&in);
        nb_free (m);
    }
    return nl_single (n, "CONNECTIVITY", "Connectivity", nl_connectivity_word (c), nl_connectivity_colour (c));
}

int
nl_radio (struct nc *n, const char *which)
{
    struct nk_obj *o = nl_root (n);
    uint64_t flags = nk_number (o, "", "RadioFlags");
    static const char *const property[] = { "WirelessHardwareEnabled", "WirelessEnabled", "WwanHardwareEnabled", "WwanEnabled" };
    struct nt *t;

    if (*which == 'w') {
        int on = nk_number (o, "", which[1] == 'i' ? "WirelessEnabled" : "WwanEnabled") != 0;
        return nl_single (n, which[1] == 'i' ? "WIFI" : "WWAN", which[1] == 'i' ? "Wi-Fi radio switch" : "WWAN radio switch", on ? "enabled" : "disabled", on ? NT_GREEN : NT_RED);
    }
    t = nt_new (NULL, 0, NL_RADIO_FIELDS);
    nt_row (t, NULL, NULL);
    for (int i = 0; i < 4; i++) {
        int on = nk_number (o, "", property[i]) != 0, missing = !(i & 1) && !(flags & (i ? 2 : 1));
        nt_put (t, i, missing ? "missing" : on ? "enabled" : "disabled");
        nt_paint (t, i, missing ? NULL : on ? NT_GREEN : NT_RED);
    }
    return nc_show (n, t, NL_RADIO_FIELDS, NL_RADIO_FIELDS, "Radio switches");
}

int
nl_hostname (struct nc *n)
{
    nt_say (nk_text (nk_find (n->k, NK_ROOT "/Settings"), "Settings", "Hostname"));
    putchar ('\n');
    return 0;
}

int
nl_permissions (struct nc *n)
{
    static const char *const name[] = { "checkpoint-rollback", "enable-disable-connectivity-check", "enable-disable-network", "enable-disable-statistics", "enable-disable-wifi", "enable-disable-wimax", "enable-disable-wwan", "network-control", "reload",
        "settings.modify.global-dns", "settings.modify.hostname", "settings.modify.own", "settings.modify.system", "sleep-wake", "wifi.scan", "wifi.share.open", "wifi.share.protected" };
    const char *value[sizeof name / sizeof *name] = { 0 };
    struct nt *t = nt_new (NULL, 0, "PERMISSION,VALUE");
    struct nb_msg *m = nk_call (n->k, NK_ROOT, "GetPermissions", "", NULL, 25000);
    struct nb_in in;
    size_t end;
    int rc;

    if (!m || !m->sig || strcmp (m->sig, "a{ss}")) { nc_error ("the permissions could not be read: %s", n->k->error); nb_free (m); nt_free (t); return NC_FAILED; }
    in = nb_read (m);
    end = nb_get_array (&in, '{');
    while (in.at < end && !in.bad) {
        const char *key, *v;
        nb_get_align (&in, 8);
        key = nb_get_text (&in);
        v = nb_get_text (&in);
        for (size_t i = 0; i < sizeof name / sizeof *name; i++) if (!strncmp (key, NK_NAME ".", sizeof NK_NAME) && !strcmp (key + sizeof NK_NAME, name[i])) value[i] = v;
    }
    for (size_t i = 0; i < sizeof name / sizeof *name; i++) {
        const char *v = value[i] && nm_word_in ("yes,no,auth", value[i]) ? value[i] : "unknown";
        nt_row (t, NULL, NULL);
        nt_putf (t, 0, "%s.%s", NK_NAME, name[i]);
        nt_put (t, 1, v);
        nt_paint (t, 1, *v == 'y' ? NT_GREEN : *v == 'n' ? NT_RED : *v == 'a' ? NT_YELLOW : NULL);
    }
    rc = nc_show (n, t, "PERMISSION,VALUE", "PERMISSION,VALUE", "NetworkManager permissions");
    nb_free (m);
    return rc;
}

int
nl_logging (struct nc *n)
{
    struct nb_msg *m = nk_call (n->k, NK_ROOT, "GetLogging", "", NULL, 25000);
    struct nt *t = nt_new (NULL, 0, "LEVEL,DOMAINS");
    struct nb_in in;
    int rc;

    if (!m) { nc_error ("the logging could not be read: %s", n->k->error); nt_free (t); return NC_FAILED; }
    in = nb_read (m);
    nt_row (t, NULL, NULL);
    nt_put (t, 0, nb_get_text (&in));
    nt_put (t, 1, nb_get_text (&in));
    rc = nc_show (n, t, "LEVEL,DOMAINS", "LEVEL,DOMAINS", "NetworkManager logging");
    nb_free (m);
    return rc;
}

/* --- the list of connections ---------------------------------------------------- */

struct nl_line { struct nk_obj *saved, *active; const char *name, *uuid; };
static char nl_order[64];              /* small letter: ascending, capital: descending; a, n, t, p */

static const char *
nl_short_type (const char *type)
{
    return !strcmp (type, "802-3-ethernet") ? "ethernet" : !strcmp (type, "802-11-wireless") ? "wifi" : !strcmp (type, "802-11-olpc-mesh") ? "olpc-mesh" : type;
}

static const char *
nl_line_type (struct nc *n, const struct nl_line *l)
{
    struct nm_conn *c = l->saved ? nk_settings (n->k, l->saved, 0) : NULL;
    const char *type = c ? nm_text (c, "connection", "type") : NULL;
    if (type && nm_section_named (type)) type = nm_section_named (type)->name;
    return type ? type : l->active ? nk_text (l->active, NL_ACTIVE, "Type") : "";
}

static const char *nl_shown_type (struct nc *n, const struct nl_line *l) { const char *type = nl_line_type (n, l); return n->view.terse ? type : nl_short_type (type); }

static int
nl_compare_lines (const void *x, const void *y)
{
    const struct nl_line *a = x, *b = y;

    if (!a->saved != !b->saved) return a->saved ? 1 : -1;
    for (const char *o = nl_order; *o; o++) {
        int r = 0;
        switch (*o | 32) {
        case 'a': r = nl_compare_active (a->active, b->active); break;
        case 'n': r = strcmp (a->name, b->name); break;
        case 't': r = strcmp (nl_shown_type (nl_now, a), nl_shown_type (nl_now, b)); break;
        case 'p': r = a->saved && b->saved ? nk_path_number (a->saved->path) - nk_path_number (b->saved->path) : 0;
        }
        if (r) return *o & 32 ? r : -r;
    }
    if (strcmp (a->uuid, b->uuid)) return strcmp (a->uuid, b->uuid);
    if (a->saved && b->saved && a->saved != b->saved) return nk_path_number (a->saved->path) - nk_path_number (b->saved->path);
    return a->active && b->active ? nk_path_number (a->active->path) - nk_path_number (b->active->path) : 0;
}

static int
nl_take_order (const char *text)
{
    static const char *const word[] = { "active", "name", "type", "path" };
    size_t n = 0;

    for (const char *p = text; *text; ) {
        int up = 1, found = -1;
        size_t k;
        if (*p == ':') { p++; continue; }
        if (!*p) return n ? 0 : -1;
        if (*p == '+' || *p == '-') up = *p++ == '+';
        k = strcspn (p, ":");
        for (int i = 0; i < 4 && k; i++) if (!strncmp (word[i], p, k)) found = i;
        if (found < 0) { nc_error ("--order takes active, name, type and path with : between them and + or - before them, not '%s'", text); return -1; }
        if (n + 1 < sizeof nl_order) nl_order[n++] = up ? *word[found] : *word[found] - 32;
        nl_order[n] = 0;
        p += k;
    }
    nc_error ("--order needs what to order by");
    return -1;
}

static int
nl_connection_list (struct nc *n, int only_active)
{
    struct nl_line *line = calloc (n->k->n + 1, sizeof *line);
    size_t lines = 0;
    struct nt *t;
    int *field = nc_choose (n, NL_CONNECTION_FIELDS, "NAME,UUID,TYPE,DEVICE"), about = 0;

    if (!line) abort ();
    if (!field) { free (line); return NC_USAGE; }
    for (int i = 0; field[i] >= 0; i++) about |= field[i] >= 9 && field[i] <= 12;      /* an active one without a profile is there for these only */
    for (size_t i = 0; i < n->k->n; i++) {
        struct nk_obj *o = n->k->obj[i];
        if (nk_face (o, NL_SAVED)) {
            struct nk_obj *a = nl_active_of (n, o);
            if (nk_settings (n->k, o, 0) && (a || !only_active)) line[lines++] = (struct nl_line) { o, a, nl_id (n, o), nl_uuid (n, o) };
        } else if (nk_face (o, NL_ACTIVE) && !nk_at (n->k, o, NL_ACTIVE, "Connection")) line[lines++] = (struct nl_line) { NULL, o, nk_text (o, NL_ACTIVE, "Id"), nk_text (o, NL_ACTIVE, "Uuid") };
    }
    nl_now = n;
    if (!*nl_order) strcpy (nl_order, "anp");
    if (!about) for (size_t i = 0; i < lines; i++) if (!line[i].saved) line[i--] = line[--lines];
    qsort (line, lines, sizeof *line, nl_compare_lines);
    t = nt_new (NULL, 0, NL_CONNECTION_FIELDS);
    for (size_t i = 0; i < lines; i++) {
        const struct nl_line *l = &line[i];
        nt_row (t, NULL, l->active ? nl_active_colour (l->active) : NULL);
        nt_put (t, 0, l->name);
        nt_put (t, 1, l->saved ? nl_uuid (n, l->saved) : nk_text (l->active, NL_ACTIVE, "Uuid"));
        nt_put (t, 2, nl_shown_type (n, l));
        if (l->saved) {
            const struct nm_conn *c = nk_settings (n->k, l->saved, 0);
            time_t when = (time_t) nm_number (c, "connection", "timestamp");
            char text[128] = "never";
            const char *on = nm_text (c, "connection", "autoconnect");
            if (when) strftime (text, sizeof text, "%c", localtime (&when));
            nt_putf (t, 3, "%lld", (long long) when);
            nt_put (t, 4, text);
            nt_put (t, 5, nl_yes (!on || strcmp (on, "false")));
            nt_putf (t, 6, "%lld", (long long) nm_number (c, "connection", "autoconnect-priority"));
            nt_put (t, 7, "no");
            nt_put (t, 8, l->saved->path);
            nt_put (t, 13, nm_text (c, "connection", "port-type"));
            nt_put (t, 14, nk_text (l->saved, NL_SAVED, "Filename"));
        }
        nt_put (t, 9, nl_yes (l->active != NULL));
        if (l->active) {
            char *devices = nl_device_names (n, l->active, NL_ACTIVE, "Devices", ",", 0);
            nt_put (t, 10, devices);
            nt_put (t, 11, nl_active_word (nk_number (l->active, NL_ACTIVE, "State")));
            nt_put (t, 12, l->active->path);
            free (devices);
        }
    }
    free (line);
    if (t->rows) nt_print (t, field, &n->view, NT_TABULAR, only_active ? "NetworkManager active profiles" : "NetworkManager connection profiles");
    else putchar ('\n');
    nt_free (t);
    free (field);
    return 0;
}

/* --- details: sections of fields ------------------------------------------------- */

/* A request for the fields FIELD of a section: a setting of a connection or one of the names below. */
struct nl_want { int what; const struct nm_section *section; int *field, group; };       /* GROUP: a whole section */
enum { NL_SETTING, NL_GENERAL, NL_CAPS, NL_FLAGS, NL_WIFI, NL_AP, NL_WIRED, NL_WIMAX, NL_NSP, NL_IP4, NL_DHCP4, NL_IP6, NL_DHCP6, NL_BOND, NL_TEAM, NL_BRIDGE, NL_VLAN, NL_BT, NL_CONNECTIONS, NL_VPN };
static const struct { const char *name, *fields; int what; } nl_device_sections[] = {
    { "GENERAL", "DEVICE,TYPE,NM-TYPE,DBUS-PATH,VENDOR,PRODUCT,DRIVER,DRIVER-VERSION,FIRMWARE-VERSION,HWADDR,MTU,STATE,REASON,IP4-CONNECTIVITY,IP6-CONNECTIVITY,UDI,PATH,IP-IFACE,IS-SOFTWARE,NM-MANAGED,AUTOCONNECT,FIRMWARE-MISSING,NM-PLUGIN-MISSING,PHYS-PORT-ID,CONNECTION,CON-UUID,CON-PATH,METERED", NL_GENERAL },
    { "CAPABILITIES", "CARRIER-DETECT,SPEED,IS-SOFTWARE,SRIOV", NL_CAPS }, { "INTERFACE-FLAGS", "UP,LOWER-UP,CARRIER,PROMISC", NL_FLAGS },
    { "WIFI-PROPERTIES", "WEP,WPA,WPA2,TKIP,CCMP,AP,ADHOC,2GHZ,5GHZ,6GHZ,MESH,IBSS-RSN", NL_WIFI }, { "AP", NL_WIFI_COMMON, NL_AP }, { "WIRED-PROPERTIES", "CARRIER,S390-SUBCHANNELS", NL_WIRED },
    { "WIMAX-PROPERTIES", "CTR-FREQ,RSSI,CINR,TX-POW,BSID", NL_WIMAX }, { "NSP", "NAME,SIGNAL,TYPE", NL_NSP },
    { "IP4", "ADDRESS,GATEWAY,ROUTE,DNS,DOMAIN,SEARCHES,WINS", NL_IP4 }, { "DHCP4", "OPTION", NL_DHCP4 }, { "IP6", "ADDRESS,GATEWAY,ROUTE,DNS,DOMAIN,SEARCHES", NL_IP6 }, { "DHCP6", "OPTION", NL_DHCP6 },
    { "BOND", "SLAVES", NL_BOND }, { "TEAM", "SLAVES,CONFIG", NL_TEAM }, { "BRIDGE", "SLAVES", NL_BRIDGE }, { "VLAN", "PARENT,ID", NL_VLAN }, { "BLUETOOTH", "CAPABILITIES", NL_BT },
    { "CONNECTIONS", "AVAILABLE-CONNECTION-PATHS,AVAILABLE-CONNECTIONS", NL_CONNECTIONS }, { NULL, NULL, 0 } };
static const struct { const char *name, *fields; int what; } nl_active_sections[] = {
    { "GENERAL", "NAME,UUID,DEVICES,IP-IFACE,STATE,DEFAULT,DEFAULT6,SPEC-OBJECT,VPN,DBUS-PATH,CON-PATH,ZONE,MASTER-PATH", NL_GENERAL },
    { "IP4", "ADDRESS,GATEWAY,ROUTE,DNS,DOMAIN,SEARCHES,WINS", NL_IP4 }, { "DHCP4", "OPTION", NL_DHCP4 }, { "IP6", "ADDRESS,GATEWAY,ROUTE,DNS,DOMAIN,SEARCHES", NL_IP6 }, { "DHCP6", "OPTION", NL_DHCP6 },
    { "VPN", "TYPE,USERNAME,GATEWAY,BANNER,VPN-STATE,CFG", NL_VPN }, { NULL, NULL, 0 } };

/* The fields offered by completion come from the same tables as the
   reports. The interface flags are a group with no individual columns. */
static void
nl_offer_fields (struct nm_buf *names, const char *list)
{
    char *copy = strdup (list), *save;
    if (!copy) abort ();
    for (char *p = strtok_r (copy, ",", &save); p; p = strtok_r (NULL, ",", &save))
        if (!names->s || !nm_word_in (names->s, p)) nm_buf_printf (names, "%s%s", names->n ? "," : "", p);
    free (copy);
}

void
nl_field_names (struct nm_buf *names)
{
    nl_offer_fields (names, NL_CONNECTION_FIELDS "," NL_DEVICE_FIELDS "," NL_WIFI_FIELDS "," NL_LLDP_FIELDS);
    for (size_t i = 0; nl_device_sections[i].name; i++) {
        nl_offer_fields (names, nl_device_sections[i].name);
        if (nl_device_sections[i].what != NL_FLAGS) nl_offer_fields (names, nl_device_sections[i].fields);
    }
    for (size_t i = 0; nl_active_sections[i].name; i++) {
        nl_offer_fields (names, nl_active_sections[i].name);
        nl_offer_fields (names, nl_active_sections[i].fields);
    }
}

static char *
nl_property_names (const struct nm_section *s)
{
    struct nm_buf b = { 0 };
    for (int i = 0; i < s->count; i++) { if (i) nm_buf_puts (&b, ","); nm_buf_puts (&b, s->prop[i].name); }
    return b.s ? b.s : strdup ("");
}

/* A dictionary entry's value as text; numbers in decimal. */
static void
nl_variant (struct nb_in *in, struct nm_buf *b)
{
    const char *sig = nb_get_sig (in);
    switch (sig[1] ? 0 : *sig) {
    case 's': nm_buf_puts (b, nb_get_text (in)); break;
    case 'b': nm_buf_puts (b, nb_get_u32 (in) ? "true" : "false"); break;
    case 'y': nm_buf_printf (b, "%u", nb_get_u8 (in)); break;
    case 'q': nm_buf_printf (b, "%u", nb_get_u16 (in)); break;
    case 'u': nm_buf_printf (b, "%u", nb_get_u32 (in)); break;
    case 'i': nm_buf_printf (b, "%d", (int) nb_get_u32 (in)); break;
    case 't': nm_buf_printf (b, "%llu", (unsigned long long) nb_get_u64 (in)); break;
    default: nb_skip (in, sig);
    }
}

struct nl_pair { char *key, type; struct nm_buf value; };

static int nl_compare_pairs (const void *a, const void *b) { return strcmp (((const struct nl_pair *) a)->key, ((const struct nl_pair *) b)->key); }

/* Reads a{sv} at IN, sorted by name. */
static size_t
nl_dict (struct nb_in *in, struct nl_pair **pair)
{
    size_t end = nb_get_array (in, '{'), n = 0;
    *pair = NULL;
    while (in->at < end && !in->bad) {
        struct nl_pair *more = realloc (*pair, (n + 1) * sizeof *more);
        struct nb_in look;
        if (!more) abort ();
        *pair = more;
        nb_get_align (in, 8);
        more[n] = (struct nl_pair) { .key = strdup (nb_get_text (in)) };
        look = *in;
        more[n].type = *nb_get_sig (&look);
        nm_buf_add (&more[n].value, "", 0);
        nl_variant (in, &more[n].value);
        n++;
    }
    if (n) qsort (*pair, n, sizeof **pair, nl_compare_pairs);
    return n;
}

static const char *
nl_look_up (const struct nl_pair *p, size_t n, const char *key)
{
    for (size_t i = 0; i < n; i++) if (!strcmp (p[i].key, key)) return p[i].value.s ? p[i].value.s : "";
    return NULL;
}

static void
nl_dict_free (struct nl_pair *p, size_t n)
{
    for (size_t i = 0; i < n; i++) { free (p[i].key); free (p[i].value.s); }
    free (p);
}

static void
nl_route (const struct nl_pair *p, size_t n, int six, struct nm_buf *b)
{
    const char *to = nl_look_up (p, n, "dest"), *prefix = nl_look_up (p, n, "prefix"), *via = nl_look_up (p, n, "next-hop"), *metric = nl_look_up (p, n, "metric");
    int more = 0;

    nm_buf_printf (b, "dst = %s/%s, nh = %s", to ? to : "", prefix ? prefix : "0", via ? via : six ? "::" : "0.0.0.0");
    if (metric) nm_buf_printf (b, ", mt = %s", metric);
    for (size_t i = 0; i < n; i++) {
        if (nm_word_in ("dest,prefix,next-hop,metric", p[i].key)) continue;
        nm_buf_printf (b, "%s%s=%s", more++ ? "," : ", ", p[i].key, p[i].value.s ? p[i].value.s : "");
    }
}

/* The addresses and the rest of an IP4Config or IP6Config C. */
static void
nl_fill_ip (struct nt *t, const struct nk_obj *c, int six)
{
    const char *face = six ? "IP6Config" : "IP4Config", *text;
    struct nb_in in = nk_get (c, face, "AddressData", "aa{sv}");
    size_t end = nb_get_array (&in, 'a'), n;
    struct nl_pair *p;

    for (int i = 0; i < t->columns; i++) if (i != 1) nt_none (t, i);
    while (in.at < end && !in.bad) {
        struct nm_buf b = { 0 };
        n = nl_dict (&in, &p);
        nm_buf_printf (&b, "%s/%s", nl_look_up (p, n, "address") ? nl_look_up (p, n, "address") : "", nl_look_up (p, n, "prefix") ? nl_look_up (p, n, "prefix") : "0");
        nt_item (t, 0, b.s);
        free (b.s);
        nl_dict_free (p, n);
    }
    nt_put (t, 1, nk_text (c, face, "Gateway"));
    in = nk_get (c, face, "RouteData", "aa{sv}");
    end = nb_get_array (&in, 'a');
    while (in.at < end && !in.bad) {
        struct nm_buf b = { 0 };
        n = nl_dict (&in, &p);
        nl_route (p, n, six, &b);
        nt_item (t, 2, b.s);
        free (b.s);
        nl_dict_free (p, n);
    }
    if (six) {
        in = nk_get (c, face, "Nameservers", "aay");
        end = nb_get_array (&in, 'a');
        while (in.at < end && !in.bad) {
            size_t stop = nb_get_array (&in, 'y');
            unsigned char a[16] = { 0 };
            char s[INET6_ADDRSTRLEN];
            for (size_t i = 0; in.at < stop && !in.bad; i++) { unsigned char x = nb_get_u8 (&in); if (i < 16) a[i] = x; }
            nt_item (t, 3, inet_ntop (AF_INET6, a, s, sizeof s));
        }
    } else {
        in = nk_get (c, face, "NameserverData", "aa{sv}");
        end = nb_get_array (&in, 'a');
        while (in.at < end && !in.bad) {
            n = nl_dict (&in, &p);
            if (nl_look_up (p, n, "address")) nt_item (t, 3, nl_look_up (p, n, "address"));
            nl_dict_free (p, n);
        }
    }
    for (size_t i = 0; (text = nk_item (c, face, "Domains", i)); i++) nt_item (t, 4, text);
    for (size_t i = 0; (text = nk_item (c, face, "Searches", i)); i++) nt_item (t, 5, text);
    if (!six) for (size_t i = 0; (text = nk_item (c, face, "WinsServerData", i)); i++) nt_item (t, 6, text);
}

static void
nl_fill_dhcp (struct nt *t, const struct nk_obj *c, int six)
{
    struct nb_in in = nk_get (c, six ? "DHCP6Config" : "DHCP4Config", "Options", "a{sv}");
    struct nl_pair *p = NULL;
    size_t n = in.bad ? 0 : nl_dict (&in, &p);

    nt_none (t, 0);
    for (size_t i = 0; i < n; i++) if (p[i].type == 's') {
        struct nm_buf b = { 0 };
        nm_buf_printf (&b, "%s = %s", p[i].key, p[i].value.s ? p[i].value.s : "");
        nt_item (t, 0, b.s);
        free (b.s);
    }
    nl_dict_free (p, n);
}

/* A text on one line, with the signs C has for the rest. */
static void
nl_escape (const char *s, struct nm_buf *b)
{
    static const char what[] = "\b\f\n\r\t\v\\\"", sign[] = "bfnrtv\\\"";
    for (; *s; s++) {
        const char *is = strchr (what, *s);
        if (is) nm_buf_printf (b, "\\%c", sign[is - what]);
        else if ((unsigned char) *s < 32 || (unsigned char) *s > 126) nm_buf_printf (b, "\\%03o", (unsigned char) *s);
        else nm_buf_add (b, s, 1);
    }
}

/* What the active connection A has in the section WHAT; no row when there is no such thing. */
static void
nl_fill_active (struct nc *n, struct nt *t, struct nk_obj *a, int what)
{
    static const char *const property[][2] = { { "Ip4Config", "Ip6Config" }, { "Dhcp4Config", "Dhcp6Config" } };
    struct nk_obj *saved = nk_at (n->k, a, NL_ACTIVE, "Connection"), *c;
    struct nm_conn *s = saved ? nk_settings (n->k, saved, 0) : NULL;

    if (what == NL_GENERAL) {
        char *names = nl_device_names (n, a, NL_ACTIVE, "Devices", ",", 0), *ip = nl_device_names (n, a, NL_ACTIVE, "Devices", ",", 1);
        const char *path;
        nt_row (t, "GENERAL", NULL);
        nt_put (t, 0, nk_text (a, NL_ACTIVE, "Id"));
        nt_put (t, 1, nk_text (a, NL_ACTIVE, "Uuid"));
        nt_put (t, 2, names);
        nt_put (t, 3, ip);
        nt_put (t, 4, nl_active_word (nk_number (a, NL_ACTIVE, "State")));
        nt_put (t, 5, nl_yes (nk_number (a, NL_ACTIVE, "Default") != 0));
        nt_put (t, 6, nl_yes (nk_number (a, NL_ACTIVE, "Default6") != 0));
        path = nk_text (a, NL_ACTIVE, "SpecificObject");
        nt_put (t, 7, strcmp (path, "/") ? path : NULL);
        nt_put (t, 8, nl_yes (nk_number (a, NL_ACTIVE, "Vpn") != 0));
        nt_put (t, 9, a->path);
        nt_put (t, 10, saved ? saved->path : NULL);
        nt_put (t, 11, s ? nm_text (s, "connection", "zone") : NULL);
        path = nk_text (a, NL_ACTIVE, "Controller");
        nt_put (t, 12, strcmp (path, "/") ? path : NULL);
        free (names); free (ip);
    } else if (what == NL_IP4 || what == NL_IP6) {
        if ((c = nk_at (n->k, a, NL_ACTIVE, property[0][what == NL_IP6]))) { nt_row (t, what == NL_IP6 ? "IP6" : "IP4", NULL); nl_fill_ip (t, c, what == NL_IP6); }
    } else if (what == NL_DHCP4 || what == NL_DHCP6) {
        if ((c = nk_at (n->k, a, NL_ACTIVE, property[1][what == NL_DHCP6]))) { nt_row (t, what == NL_DHCP6 ? "DHCP6" : "DHCP4", NULL); nl_fill_dhcp (t, c, what == NL_DHCP6); }
    } else if (what == NL_VPN && nk_face (a, "VPN.Connection") && s) {
        static const char *const state[] = { "unknown", "VPN connecting (prepare)", "VPN connecting (need authentication)", "VPN connecting", "VPN connecting (getting IP configuration)", "VPN connected", "VPN connection failed", "VPN disconnected" };
        const struct nm_value *data = nm_value_get (s, "vpn", "data");
        const char *type = nm_text (s, "vpn", "service-type"), *user = nm_text (s, "vpn", "user-name"), *gate = NULL, *banner = nk_text (a, "VPN.Connection", "Banner");
        uint64_t v = nk_number (a, "VPN.Connection", "VpnState");
        size_t *name;
        nt_row (t, "VPN", NULL);
        nt_put (t, 0, type && strrchr (type, '.') ? strrchr (type, '.') + 1 : type);
        for (size_t i = 0; data && i < data->n; i++) {
            if (nm_word_in ("remote,gateway,right,IPSec gateway,peer-ip", data->key[i]) && !gate) gate = data->item[i];
            if (nm_word_in ("username,user,Xauth username,leftxauthusername", data->key[i]) && !user) user = data->item[i];
        }
        nt_put (t, 1, user);
        nt_put (t, 2, gate);
        if (*banner) { struct nm_buf b = { 0 }; nl_escape (banner, &b); nt_put (t, 3, b.s); free (b.s); }
        nt_putf (t, 4, "%u - %s", (unsigned) v, state[v < 8 ? v : 0]);
        nt_none (t, 5);
        name = data ? nm_show_names (data) : NULL;
        for (size_t i = 0; data && i < data->n; i++) {
            struct nm_buf b = { 0 };
            nm_buf_printf (&b, "%s = %s", data->key[name[i]], data->item[name[i]]);
            nt_item (t, 5, b.s);
            free (b.s);
        }
        free (name);
    }
}

static void nl_fill_ap (struct nt *t, const struct nk_obj *d, const struct nk_obj *ap, size_t number, int all, int one_only);

static int
nl_compare_paths (const void *a, const void *b)
{
    return nk_path_number ((*(struct nk_obj *const *) a)->path) - nk_path_number ((*(struct nk_obj *const *) b)->path);
}

static void
nl_fill_device (struct nc *n, struct nt *t, struct nk_obj *d, int what)
{
    struct nk_obj *a = nk_at (n->k, d, "Device", "ActiveConnection"), *c;
    const char *colour, *text;
    uint64_t v;
    char *names;

    switch (what) {
    case NL_GENERAL: {
        struct nb_in in = nk_get (d, "Device", "StateReason", "(uu)");
        int kind = nl_kind (d);
        nb_get_align (&in, 8);
        nb_get_u32 (&in);
        v = nb_get_u32 (&in);
        nt_row (t, "GENERAL", NULL);
        nt_put (t, 0, nl_name (d));
        nt_put (t, 1, nl_type (d));
        nt_putf (t, 2, "NMDevice%s", nl_kinds[kind].name);
        nt_put (t, 3, d->path);
        nt_put (t, 4, NULL);
        nt_put (t, 5, NULL);
        text = nk_text (d, "Device", "Driver");
        nt_put (t, 6, *text || n->view.terse ? text : "(unknown)");
        nt_put (t, 7, nk_text (d, "Device", "DriverVersion"));
        nt_put (t, 8, nk_text (d, "Device", "FirmwareVersion"));
        text = nk_text (d, "Device", "HwAddress");
        nt_put (t, 9, *text || n->view.terse ? text : "(unknown)");
        nt_putf (t, 10, "%u", (unsigned) nk_number (d, "Device", "Mtu"));
        nt_putf (t, 11, "%u (%s)", (unsigned) nk_number (d, "Device", "State"), nl_device_state (n, d, &colour));
        nt_putf (t, 12, "%u (%s)", (unsigned) v, nl_reason ((unsigned) v));
        nt_putf (t, 13, "%u (%s)", (unsigned) nk_number (d, "Device", "Ip4Connectivity"), nl_connectivity_word (nk_number (d, "Device", "Ip4Connectivity")));
        nt_putf (t, 14, "%u (%s)", (unsigned) nk_number (d, "Device", "Ip6Connectivity"), nl_connectivity_word (nk_number (d, "Device", "Ip6Connectivity")));
        nt_put (t, 15, nk_text (d, "Device", "Udi"));
        nt_put (t, 16, nk_text (d, "Device", "Path"));
        nt_put (t, 17, nk_text (d, "Device", "IpInterface"));
        nt_put (t, 18, nl_yes (nk_number (d, "Device", "Capabilities") & 4));
        nt_put (t, 19, nl_yes (nk_number (d, "Device", "Managed") != 0));
        nt_put (t, 20, nl_yes (nk_number (d, "Device", "Autoconnect") != 0));
        nt_put (t, 21, nl_yes (nk_number (d, "Device", "FirmwareMissing") != 0));
        nt_put (t, 22, nl_yes (nk_number (d, "Device", "NmPluginMissing") != 0));
        nt_put (t, 23, nk_text (d, "Device", "PhysicalPortId"));
        nt_put (t, 24, a ? nk_text (a, NL_ACTIVE, "Id") : NULL);
        nt_put (t, 25, a ? nk_text (a, NL_ACTIVE, "Uuid") : NULL);
        nt_put (t, 26, a ? a->path : NULL);
        nt_put (t, 27, nl_metered (nk_number (d, "Device", "Metered")));
        break;
    }
    case NL_CAPS:
        v = nk_number (d, "Device", "Capabilities");
        nt_row (t, "CAPABILITIES", NULL);
        nt_put (t, 0, nl_yes (v & 2));
        nt_put (t, 1, "unknown");
        nt_put (t, 2, nl_yes (v & 4));
        nt_put (t, 3, nl_yes (v & 8));
        v = nk_face (d, "Device.Wired") ? nk_number (d, "Device.Wired", "Speed") : nk_number (d, "Device.Wireless", "Bitrate") / 1000;
        if (v) { nt_again (t, 1, NULL); nt_putf (t, 1, "%u Mb/s", (unsigned) v); }
        break;
    case NL_FLAGS:
        v = nk_number (d, "Device", "InterfaceFlags");
        nt_row (t, "INTERFACE-FLAGS", NULL);
        nt_put (t, 0, nl_yes (v & 1));
        nt_put (t, 1, nl_yes (v & 2));
        nt_put (t, 2, nl_yes (v & 0x10000));
        nt_put (t, 3, nl_yes (v & 4));
        break;
    case NL_WIFI: {
        static const unsigned bit[] = { 0x3, 0x10, 0x20, 0x4, 0x8, 0x40, 0x80, 0x200, 0x400, 0x800, 0x1000, 0x2000 };
        if (!nk_face (d, "Device.Wireless")) break;
        v = nk_number (d, "Device.Wireless", "WirelessCapabilities");
        nt_row (t, "WIFI-PROPERTIES", NULL);
        for (int i = 0; i < 12; i++) nt_put (t, i, i >= 7 && i <= 9 && !(v & 0x100) ? "unknown" : nl_yes (v & bit[i]));
        break;
    }
    case NL_AP: {
        size_t count;
        struct nk_obj **ap;
        if (!nk_face (d, "Device.Wireless")) break;
        ap = nl_access_points (n, d, NULL, &count);
        for (size_t i = 0; i < count; i++) nl_fill_ap (t, d, ap[i], i + 1, 0, 0);
        free (ap);
        break;
    }
    case NL_WIRED:
        if (!nk_face (d, "Device.Wired")) break;
        nt_row (t, "WIRED-PROPERTIES", NULL);
        nt_put (t, 0, nk_number (d, "Device.Wired", "Carrier") ? "on" : "off");
        nt_none (t, 1);
        for (size_t i = 0; (text = nk_item (d, "Device.Wired", "S390Subchannels", i)); i++) nt_item (t, 1, text);
        break;
    case NL_IP4: case NL_IP6:
        if (!(c = nk_at (n->k, d, "Device", what == NL_IP6 ? "Ip6Config" : "Ip4Config"))) break;
        nt_row (t, what == NL_IP6 ? "IP6" : "IP4", NULL);
        nl_fill_ip (t, c, what == NL_IP6);
        break;
    case NL_DHCP4: case NL_DHCP6:
        if (!(c = nk_at (n->k, d, "Device", what == NL_DHCP6 ? "Dhcp6Config" : "Dhcp4Config"))) break;
        nt_row (t, what == NL_DHCP6 ? "DHCP6" : "DHCP4", NULL);
        nl_fill_dhcp (t, c, what == NL_DHCP6);
        break;
    case NL_BOND: case NL_TEAM: case NL_BRIDGE:
        if (!nk_face (d, what == NL_BOND ? "Device.Bond" : what == NL_TEAM ? "Device.Team" : "Device.Bridge")) break;
        nt_row (t, what == NL_BOND ? "BOND" : what == NL_TEAM ? "TEAM" : "BRIDGE", NULL);
        names = nl_device_names (n, d, "Device", "Ports", " ", 0);
        nt_put (t, 0, names);
        if (what == NL_TEAM) nt_put (t, 1, nk_text (d, "Device.Team", "Config"));
        free (names);
        break;
    case NL_VLAN:
        if (!nk_face (d, "Device.Vlan")) break;
        nt_row (t, "VLAN", NULL);
        c = nk_at (n->k, d, "Device.Vlan", "Parent");
        nt_put (t, 0, c ? nl_name (c) : NULL);
        nt_putf (t, 1, "%u", (unsigned) nk_number (d, "Device.Vlan", "VlanId"));
        break;
    case NL_BT:
        if (!nk_face (d, "Device.Bluetooth")) break;
        v = nk_number (d, "Device.Bluetooth", "BtCapabilities");
        nt_row (t, "BLUETOOTH", NULL);
        nt_put (t, 0, v & 1 ? v & 2 ? "DUN NAP" : "DUN" : v & 2 ? "NAP" : NULL);
        break;
    case NL_CONNECTIONS: {
        struct nm_buf paths = { 0 };
        size_t all = nk_count (d, "Device", "AvailableConnections"), some = 0;
        struct nk_obj **list = calloc (all + 1, sizeof *list);
        if (!list) abort ();
        for (size_t i = 0; i < all; i++) if ((c = nk_find (n->k, nk_item (d, "Device", "AvailableConnections", i)))) list[some++] = c;
        qsort (list, some, sizeof *list, nl_compare_paths);
        nt_row (t, "CONNECTIONS", NULL);
        nt_none (t, 1);
        for (size_t i = 0; i < some; i++) {
            struct nm_buf b = { 0 };
            c = list[i];
            if (paths.n) nm_buf_puts (&paths, ",");
            nm_buf_puts (&paths, c->path);
            nm_buf_printf (&b, "%s | %s", nl_uuid (n, c), nl_id (n, c));
            nt_item (t, 1, b.s);
            free (b.s);
        }
        nt_put (t, 0, paths.s);
        free (paths.s);
        free (list);
    }
    }
}

static void
nl_want_free (struct nl_want *w, size_t n)
{
    for (size_t i = 0; i < n; i++) free (w[i].field);
    free (w);
}

static void
nl_want_add (struct nl_want **w, size_t *n, struct nl_want one)
{
    if (!(*w = realloc (*w, (*n + 1) * sizeof **w))) abort ();
    (*w)[(*n)++] = one;
}

/* Takes ITEM of a list, SECTION or SECTION.FIELD, as one of the sections of a device or an active connection. */
static int
nl_want_section (const char *item, size_t k, int device, struct nl_want **w, size_t *n)
{
    size_t s = 0;
    char field[64], bad[64];
    const char *name, *fields;

    while (s < k && item[s] != '.') s++;
    for (int i = 0; (name = device ? nl_device_sections[i].name : nl_active_sections[i].name); i++) {
        struct nl_want one = { .what = device ? nl_device_sections[i].what : nl_active_sections[i].what, .group = s == k };
        fields = device ? nl_device_sections[i].fields : nl_active_sections[i].fields;
        if (strlen (name) != s || strncasecmp (name, item, s)) continue;
        if (s < k) {
            snprintf (field, sizeof field, "%.*s", (int) (k - s - 1), item + s + 1);
            if (!(one.field = nt_fields (field, fields, bad, sizeof bad))) return -1;
            if (*one.field < 0) { free (one.field); return -1; }
        }
        nl_want_add (w, n, one);
        return 0;
    }
    return -1;
}

/* An empty line follows a table in columns, unless it is the last one that was wanted. */
static void nl_gap (struct nc *n, size_t i, size_t wants) { if (i + 1 < wants && !n->view.terse && !nt_multi (&n->view, NT_MULTI)) putchar ('\n'); }

/* Prints the wanted sections of a device or an active connection. */
static void
nl_show_sections (struct nc *n, struct nk_obj *o, int device, const struct nl_want *want, size_t wants)
{
    for (size_t i = 0; i < wants; i++) {
        const char *fields = NULL;
        struct nt *t;
        for (int k = 0; device ? nl_device_sections[k].name != NULL : nl_active_sections[k].name != NULL; k++)
            if ((device ? nl_device_sections[k].what : nl_active_sections[k].what) == want[i].what) fields = device ? nl_device_sections[k].fields : nl_active_sections[k].fields;
        if (!fields) continue;
        t = nt_new (!want[i].group ? NULL : !device || want[i].what == NL_IP4 || want[i].what == NL_IP6 || want[i].what == NL_DHCP4 || want[i].what == NL_DHCP6 ? "GROUP" : "NAME", 1, fields);
        if (!device && want[i].what == NL_VPN && t->head) t->head = "NAME";
        if (device) nl_fill_device (n, t, o, want[i].what); else nl_fill_active (n, t, o, want[i].what);
        if (t->rows || (device && want[i].what == NL_AP && nk_face (o, "Device.Wireless") && !nt_multi (&n->view, NT_MULTI))) {
            nt_print (t, want[i].field, &n->view, NT_MULTI, NULL);
            nl_gap (n, i, wants);
        }
        nt_free (t);
    }
}

/* --- connection show NAME ---------------------------------------------------------- */

static int
nl_connection_details (struct nc *n, struct nk_obj *saved, struct nk_obj *active, const struct nl_want *want, size_t wants, const struct nl_want *also, size_t alsos)
{
    char title[256];

    if (saved && wants) {
        struct nm_conn *c = nk_settings (n->k, saved, n->secrets);
        if (!c) { nc_error ("%s: the connection could not be read: %s", saved->path, n->k->error); return NC_FAILED; }
        snprintf (title, sizeof title, "Connection profile details (%s)", nl_id (n, saved));
        nt_title (&n->view, NT_MULTI, title);
        nm_show_open (c);
        for (size_t i = 0; i < wants; i++) {
            const struct nm_section *s = want[i].section;
            struct nt *t;
            char *names;
            int *field, *put, count = 0;
            if (!nm_setting_get (c, s->name)) continue;
            names = nl_property_names (s);
            t = nt_new (want[i].group ? "name" : NULL, 1, names);
            free (names);
            nt_row (t, s->name, NULL);
            if (!(field = put = malloc ((s->count + 1) * sizeof *field))) abort ();
            for (int k = 0; want[i].field ? want[i].field[k] >= 0 : k < s->count; k++) {
                const struct nm_prop *p = &s->prop[want[i].field ? want[i].field[k] : k];
                struct nm_buf b = { 0 };
                if (nm_show_unset (c, s, p)) continue;
                nm_show (c, s, p, !n->view.terse, n->secrets, &b);
                nt_put (t, (int) (p - s->prop), b.n ? b.s : NULL);
                put[count++] = (int) (p - s->prop);
                free (b.s);
            }
            field[count] = -1;
            if (count) nt_print (t, field, &n->view, NT_MULTI, NULL);
            if (count) nl_gap (n, i, wants);
            free (field);
            nt_free (t);
        }
    }
    if (active && alsos) {
        snprintf (title, sizeof title, "Active connection details (%s)", nk_text (active, NL_ACTIVE, "Uuid"));
        nt_title (&n->view, NT_MULTI, title);
        nl_show_sections (n, active, 0, also, alsos);
    }
    return 0;
}

/* Where the service has the saved connection O in its list. */
static size_t
nl_listed (struct nc *n, const struct nk_obj *o)
{
    const struct nk_obj *all = nk_find (n->k, NK_ROOT "/Settings");
    size_t count = all ? nk_count (all, "Settings", "Connections") : 0, i = 0;

    while (i < count && strcmp (nk_item (all, "Settings", "Connections", i), o->path)) i++;
    return i;
}

/* The connections that WORD names, in the order of the service. */
size_t
nl_find (struct nc *n, const char *kind, const char *word, struct nk_obj **found, size_t max)
{
    size_t count = 0;

    for (size_t i = 0; i < n->k->n; i++) {
        struct nk_obj *o = n->k->obj[i], *saved = o;
        const char *file;
        int same = 0;
        if (kind && !strcmp (kind, "apath")) {
            if (!nk_face (o, NL_ACTIVE)) continue;
            same = !strcmp (o->path, word) || (strspn (word, "0123456789") == strlen (word) && *word && nk_path_number (o->path) == atoi (word));
            saved = nk_at (n->k, o, NL_ACTIVE, "Connection");
        } else {
            if (!nk_face (o, NL_SAVED)) continue;
            file = nk_text (o, NL_SAVED, "Filename");
            if (!kind || !strcmp (kind, "id")) same |= !strcmp (nl_id (n, o), word);
            if (!kind || !strcmp (kind, "uuid")) same |= !strcmp (nl_uuid (n, o), word);
            if (!kind || !strcmp (kind, "path")) same |= !strcmp (o->path, word) || (kind && strspn (word, "0123456789") == strlen (word) && *word && nk_path_number (o->path) == atoi (word));
            if (!kind || !strcmp (kind, "filename")) same |= *file && !strcmp (file, word);
        }
        if (same && saved && count < max) found[count++] = saved;
    }
    for (size_t i = 1; i < count; i++)
        for (size_t k = i; k && nl_listed (n, found[k]) < nl_listed (n, found[k - 1]); k--) { struct nk_obj *o = found[k]; found[k] = found[k - 1]; found[k - 1] = o; }
    return count;
}

/* What `connection show NAME` shows after -f. */
static int
nl_connection_wants (struct nc *n, struct nl_want **want, size_t *wants, struct nl_want **also, size_t *alsos)
{
    const char *f = !n->fields ? "profile,active" : strcasecmp (n->fields, "all") && strcasecmp (n->fields, "common") ? n->fields : "profile";
    const struct nm_section *s;
    int whole[2] = { 0 }, one[2] = { 0 };          /* profile and active stand for all of theirs */

    for (const char *p = f; *p; p += strcspn (p, ",")) {
        size_t k, dot = 0;
        char name[64], bad[64];
        p += strspn (p, ", ");
        k = strcspn (p, ",");
        while (k && p[k - 1] == ' ') k--;
        if (!k) continue;
        if (k == 7 && !strncasecmp (p, "profile", 7)) { for (size_t i = 0; (s = nm_show_section (i)); i++) nl_want_add (want, wants, (struct nl_want) { .section = s, .group = 1 }); whole[0]++; one[0]++; continue; }
        if (k == 6 && !strncasecmp (p, "active", 6)) { for (int i = 0; nl_active_sections[i].name; i++) nl_want_add (also, alsos, (struct nl_want) { .what = nl_active_sections[i].what, .group = 1 }); whole[1]++; one[1]++; continue; }
        while (dot < k && p[dot] != '.') dot++;
        for (size_t i = 0; (s = nm_section_at (i)); i++) if (strlen (s->name) == dot && !strncasecmp (s->name, p, dot)) break;
        if (s) {
            struct nl_want w = { .section = s, .group = dot == k };
            char *names = nl_property_names (s);
            if (dot < k) {
                snprintf (name, sizeof name, "%.*s", (int) (k - dot - 1), p + dot + 1);
                w.field = nt_fields (name, names, bad, sizeof bad);
            }
            free (names);
            if (dot == k || (w.field && *w.field >= 0)) { nl_want_add (want, wants, w); one[0]++; continue; }
            free (w.field);
        } else if (!nl_want_section (p, k, 0, also, alsos)) { one[1]++; continue; }
        nc_error ("there is no field '%.*s'; there are profile, active, the settings of a connection such as ipv4 or ipv4.method, and GENERAL, IP4, DHCP4, IP6, DHCP6 and VPN", (int) k, p);
        return -1;
    }
    for (int i = 0; i < 2; i++) if (whole[i] && one[i] > 1) { nc_error ("%s has all of its fields already", i ? "active" : "profile"); return -1; }
    return 0;
}

int
nl_connections (struct nc *n, char **word)
{
    struct nl_want *want = NULL, *also = NULL;
    size_t wants = 0, alsos = 0, shown = 0;
    int active = 0, rc = 0;

    *nl_order = 0;
    for (; *word && **word == '-'; word++) {
        const char *w = *word + 1 + ((*word)[1] == '-');
        if (nc_is (w, "active")) active = 1;
        else if (nc_is (w, "order")) {
            if (!*++word) { nc_error ("--order needs what to order by"); return NC_USAGE; }
            if (nl_take_order (*word)) return NC_USAGE;
        } else break;
    }
    if (!*word) return nl_connection_list (n, active);
    if (nl_connection_wants (n, &want, &wants, &also, &alsos)) { rc = NC_USAGE; goto done; }
    while (*word) {
        const char *kind = NULL;
        struct nk_obj *found[1024];
        size_t count;
        if (nm_word_in ("id,uuid,path,apath,filename", *word)) {
            kind = *word++;
            if (!*word) { nc_error ("%s needs what to look for", kind); rc = NC_USAGE; break; }
        }
        count = nl_find (n, kind, *word, found, 1024);
        if (!count) { nc_error ("%s: there is no such connection", *word); rc = NC_NOT_FOUND; break; }
        qsort (found, count, sizeof *found, nl_compare_paths);
        for (size_t i = 0; i < count; i++) {
            struct nk_obj *a = nl_active_of (n, found[i]);
            if (active && !a) continue;
            if (shown++) putchar ('\n');
            if ((rc = nl_connection_details (n, found[i], a, want, wants, also, alsos))) goto done;
        }
        word++;
    }
done:
    nl_want_free (want, wants);
    nl_want_free (also, alsos);
    return rc;
}

/* --- devices ------------------------------------------------------------------------ */

int
nl_devices (struct nc *n, char **word)
{
    size_t count;
    struct nk_obj **d;
    struct nt *t;
    int rc;

    if (*word) { nc_error ("device status: '%s' is one word too many", *word); return NC_USAGE; }
    d = nl_sorted_devices (n, &count);
    t = nt_new (NULL, 0, NL_DEVICE_FIELDS);
    for (size_t i = 0; i < count; i++) {
        const char *colour, *state = nl_device_state (n, d[i], &colour);
        struct nk_obj *a = nk_at (n->k, d[i], "Device", "ActiveConnection");
        nt_row (t, NULL, colour);
        nt_put (t, 0, nl_name (d[i]));
        nt_put (t, 1, nl_type (d[i]));
        nt_put (t, 2, state);
        nt_put (t, 3, nl_connectivity_word (nk_number (d[i], "Device", "Ip4Connectivity")));
        nt_put (t, 4, nl_connectivity_word (nk_number (d[i], "Device", "Ip6Connectivity")));
        nt_put (t, 5, d[i]->path);
        if (a) { nt_put (t, 6, nk_text (a, NL_ACTIVE, "Id")); nt_put (t, 7, nk_text (a, NL_ACTIVE, "Uuid")); nt_put (t, 8, a->path); }
    }
    free (d);
    if (t->rows) return nc_show (n, t, NL_DEVICE_FIELDS, "DEVICE,TYPE,STATE,CONNECTION", "Status of devices");
    nt_free (t);
    rc = 0;
    { int *field = nc_choose (n, NL_DEVICE_FIELDS, "DEVICE"); if (!field) rc = NC_USAGE; else putchar ('\n'); free (field); }
    return rc;
}

int
nl_device_show (struct nc *n, char **word)
{
    const char *f = !n->fields || !strcasecmp (n->fields, "common") ? "GENERAL.DEVICE,GENERAL.TYPE,GENERAL.HWADDR,GENERAL.MTU,GENERAL.STATE,GENERAL.CONNECTION,GENERAL.CON-PATH,WIRED-PROPERTIES,IP4,IP6" : n->fields;
    struct nl_want *want = NULL;
    size_t wants = 0, count = 1;
    struct nk_obj **d, *one = NULL;
    int rc = 0;

    if (*word && !(one = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_NOT_FOUND; }
    if (*word && word[1]) { nc_error ("device show: '%s' is one word too many", word[1]); return NC_USAGE; }
    if (!strcasecmp (f, "all")) { for (int i = 0; nl_device_sections[i].name; i++) nl_want_add (&want, &wants, (struct nl_want) { .what = nl_device_sections[i].what, .group = 1 }); }
    else for (const char *p = f; *p; p += strcspn (p, ",")) {
        size_t k;
        p += strspn (p, ", ");
        k = strcspn (p, ",");
        while (k && p[k - 1] == ' ') k--;
        if (k && nl_want_section (p, k, 1, &want, &wants)) { nc_error ("there is no field '%.*s' of a device", (int) k, p); rc = NC_USAGE; goto done; }
    }
    d = one ? NULL : nl_sorted_devices (n, &count);
    for (size_t i = 0; i < count; i++) {
        struct nk_obj *o = one ? one : d[i];
        char title[128];
        if (i) putchar ('\n');
        snprintf (title, sizeof title, "Device details (%s)", nl_name (o));
        nt_title (&n->view, NT_MULTI, title);
        nl_show_sections (n, o, 1, want, wants);
    }
    free (d);
done:
    nl_want_free (want, wants);
    return rc;
}

int
nl_lldp (struct nc *n, char **word)
{
    struct nk_obj **d, *one = NULL;
    size_t count = 1, number = 0;
    struct nt *t;
    int *field;

    if (*word && nc_is (*word, "list")) word++;
    else if (*word) { nc_error ("device lldp: '%s' is no command", *word); return NC_USAGE; }
    for (; *word; word++) {
        if (strcmp (*word, "ifname")) { nc_error ("device lldp list: '%s' is one word too many", *word); return NC_USAGE; }
        if (!*++word) { nc_error ("ifname needs the name of a device"); return NC_USAGE; }
        if (!(one = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_NOT_FOUND; }
    }
    if (!(field = nc_choose (n, NL_LLDP_FIELDS, NL_LLDP_COMMON))) return NC_USAGE;
    d = one ? NULL : nl_sorted_devices (n, &count);
    for (size_t i = 0; i < count; i++) {
        struct nk_obj *o = one ? one : d[i];
        struct nb_in in = nk_get (o, "Device", "LldpNeighbors", "aa{sv}");
        size_t end = nb_get_array (&in, 'a');
        char title[96];
        t = nt_new (n->fields && !strcasecmp (n->fields, "all") ? "NAME" : NULL, 1, NL_LLDP_FIELDS);
        while (in.at < end && !in.bad) {
            static const char *const key[] = { NULL, "chassis-id", "port-id", "port-description", "system-name", "system-description", "system-capabilities", "ieee-802-1-pvid", "ieee-802-1-ppvid", "ieee-802-1-ppvid-flags", "ieee-802-1-vid", "ieee-802-1-vlan-name", "destination", "chassis-id-type", "port-id-type" };
            struct nl_pair *p;
            size_t k = nl_dict (&in, &p);
            char group[32];
            snprintf (group, sizeof group, "NEIGHBOR[%zu]", number++);
            nt_row (t, group, NULL);
            nt_put (t, 0, nl_name (o));
            for (int c = 1; c < 15; c++) {
                const char *v = nl_look_up (p, k, key[c]);
                if (v && c == 6) {
                    static const char *const can[] = { "other", "repeater", "mac-bridge", "wlan-access-point", "router", "telephone", "docsis-cable-device", "station-only", "c-vlan-component", "s-vlan-component", "tpmr" };
                    struct nm_buf b = { 0 };
                    unsigned bits = strtoul (v, NULL, 10), some = 0;
                    nm_buf_printf (&b, "%u (", bits);
                    for (int x = 0; x < 11; x++) if (bits & (1u << x)) nm_buf_printf (&b, "%s%s", some++ ? "," : "", can[x]);
                    nm_buf_puts (&b, some ? ")" : "none)");
                    nt_put (t, c, b.s);
                    free (b.s);
                } else nt_put (t, c, v);
            }
            nl_dict_free (p, k);
        }
        snprintf (title, sizeof title, "Device LLDP neighbors (%s)", nl_name (o));
        if (t->rows) nt_print (t, field, &n->view, NT_MULTI, title);
        nt_free (t);
    }
    free (field); free (d);
    return 0;
}

/* --- Wi-Fi --------------------------------------------------------------------------- */

static int nl_wep (const struct nk_obj *ap) { return nk_number (ap, "AccessPoint", "Flags") & 1 && !nk_number (ap, "AccessPoint", "WpaFlags") && !nk_number (ap, "AccessPoint", "RsnFlags"); }

static int
nl_compare_ap (const void *x, const void *y)
{
    const struct nk_obj *a = *(struct nk_obj *const *) x, *b = *(struct nk_obj *const *) y;
    static const struct { const char *name; int down; } by[] = { { "Strength", 1 }, { "Frequency", 0 }, { "MaxBitrate", 1 } };

    if (nl_wep (a) != nl_wep (b)) return nl_wep (a) - nl_wep (b);
    for (int i = 0; i < 3; i++) {
        uint64_t p = nk_number (a, "AccessPoint", by[i].name), q = nk_number (b, "AccessPoint", by[i].name);
        if (p != q) return (p < q) == by[i].down ? 1 : -1;
    }
    return strcmp (a->path, b->path);
}

struct nk_obj **
nl_access_points (struct nc *n, const struct nk_obj *d, const char *bssid, size_t *count)
{
    size_t all = nk_count (d, "Device.Wireless", "AccessPoints");
    struct nk_obj **ap = calloc (all + 1, sizeof *ap);

    if (!ap) abort ();
    *count = 0;
    for (size_t i = 0; i < all; i++) {
        struct nk_obj *o = nk_find (n->k, nk_item (d, "Device.Wireless", "AccessPoints", i));
        if (!o || (bssid && strcasecmp (bssid, nk_text (o, "AccessPoint", "HwAddress")))) continue;
        if (bssid) *count = 0;     /* the last one that is called so */
        ap[(*count)++] = o;
    }
    qsort (ap, *count, sizeof *ap, nl_compare_ap);
    return ap;
}

static unsigned
nl_channel (unsigned f)
{
    if (f == 2484) return 14;
    if (f >= 2412 && f <= 2472 && (f - 2407) % 5 == 0) return (f - 2407) / 5;
    if (f >= 5035 && f <= 5825 && f % 5 == 0) return (f - 5000) / 5;
    if (f >= 4915 && f <= 4980 && f % 5 == 0) return (f - 4000) / 5;
    return 0;
}

static void
nl_ap_flags (unsigned v, struct nm_buf *b)
{
    static const char *const word[] = { "pair_wpe40", "pair_wpe104", "pair_tkip", "pair_ccmp", "group_wpe40", "group_wpe104", "group_tkip", "group_ccmp", "psk", "802.1X", "sae" };
    for (int i = 0; i < 11; i++) if (v & (1u << i)) nm_buf_printf (b, "%s%s", b->n ? " " : "", word[i]);
    if (v & 0x2000) nm_buf_printf (b, "%swpa-eap-suite-b-192", b->n ? " " : "");
    if (v & 0x1800) nm_buf_printf (b, "%sowe", b->n ? " " : "");
    if (!b->n) nm_buf_puts (b, "(none)");
}

static void
nl_fill_ap (struct nt *t, const struct nk_obj *d, const struct nk_obj *ap, size_t number, int all, int one_only)
{
    static const char *const bar[] = { "____", "\xe2\x96\x82___", "\xe2\x96\x82\xe2\x96\x84__", "\xe2\x96\x82\xe2\x96\x84\xe2\x96\x86_", "\xe2\x96\x82\xe2\x96\x84\xe2\x96\x86\xe2\x96\x88" };
    static const char *const star[] = { "    ", "*   ", "**  ", "*** ", "****" };
    static const char *const colour[] = { NT_FAINT, "36", "35", NT_YELLOW, NT_GREEN };
    unsigned strength = nk_number (ap, "AccessPoint", "Strength"), wpa = nk_number (ap, "AccessPoint", "WpaFlags"), rsn = nk_number (ap, "AccessPoint", "RsnFlags"), mode = nk_number (ap, "AccessPoint", "Mode");
    unsigned f = nk_number (ap, "AccessPoint", "Frequency");
    int bars = strength > 80 ? 4 : strength > 55 ? 3 : strength > 30 ? 2 : strength > 5 ? 1 : 0, used = !one_only && nk_number (d, "Device", "State") == 100 && !strcmp (nk_text (d, "Device.Wireless", "ActiveAccessPoint"), ap->path);
    struct nb_in in = nk_get (ap, "AccessPoint", "Ssid", "ay");
    size_t end = nb_get_array (&in, 'y');
    struct nm_buf hex = { 0 }, ssid = { 0 }, safe = { 0 }, w = { 0 }, r = { 0 };
    static const char *const place[2][18] = { { NULL, "2", NULL, "1", "3", "4", NULL, "5", NULL, "6", "7", "8", NULL, NULL, NULL, NULL, "0", NULL }, { "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17" } };
    char group[32], one[32];

    while (in.at < end && !in.bad) nm_buf_printf (&hex, "%02X", nb_get_u8 (&in));
    nm_buf_add (&ssid, "", 0);
    if (hex.s) nm_show_ssid (hex.s, &ssid);
    if (nl_wep (ap)) nm_buf_puts (&safe, "WEP");
    if (wpa) nm_buf_puts (&safe, "WPA1");
    if (rsn & 0x300) nm_buf_printf (&safe, "%sWPA2", safe.n ? " " : "");
    if (rsn & 0x400) nm_buf_printf (&safe, "%sWPA3", safe.n ? " " : "");
    if (rsn & 0x1800) nm_buf_printf (&safe, "%s%s", safe.n ? " " : "", rsn & 0x800 ? "OWE" : "OWE-TM");
    if ((rsn | wpa) & 0x200) nm_buf_printf (&safe, "%s802.1X", safe.n ? " " : "");
    if ((rsn | wpa) & 0x2000) nm_buf_printf (&safe, "%sWPA-EAP-SUITE-B-192", safe.n ? " " : "");
    nl_ap_flags (wpa, &w);
    nl_ap_flags (rsn, &r);
    snprintf (group, sizeof group, "AP[%zu]", number);
    nt_row (t, group, all ? nl_wep (ap) ? NT_FAINT : colour[bars] : NULL);
#define NL_PUT(at, text) do { const char *to = place[all][at]; if (to) nt_put (t, atoi (to), text); } while (0)
#define NL_PUTF(at, ...) do { snprintf (one, sizeof one, __VA_ARGS__); NL_PUT (at, one); } while (0)
    NL_PUT (0, group);
    NL_PUT (1, ssid.s);
    NL_PUT (2, hex.s);
    NL_PUT (3, nk_text (ap, "AccessPoint", "HwAddress"));
    NL_PUT (4, mode == 1 ? "Ad-Hoc" : mode == 2 ? "Infra" : mode == 4 ? "Mesh" : "N/A");
    NL_PUTF (5, "%u", nl_channel (f));
    NL_PUTF (6, "%u MHz", f);
    NL_PUTF (7, "%u Mbit/s", (unsigned) nk_number (ap, "AccessPoint", "MaxBitrate") / 1000);
    NL_PUTF (8, "%u MHz", (unsigned) nk_number (ap, "AccessPoint", "Bandwidth"));
    NL_PUTF (9, "%u", strength > 100 ? 100 : strength);
    NL_PUT (10, nt_plain_signs () ? star[bars] : bar[bars]);
    NL_PUT (11, safe.s);
    NL_PUT (12, w.s);
    NL_PUT (13, r.s);
    NL_PUT (14, nl_name (d));
    NL_PUT (15, nl_yes (used));
    NL_PUT (16, used ? "*" : " ");
    NL_PUT (17, ap->path);
#undef NL_PUT
#undef NL_PUTF
    free (hex.s); free (ssid.s); free (safe.s); free (w.s); free (r.s);
}

/* Asks for a new scan when the last one is older than AGE seconds, and waits for its end. */
static void
nl_scan (struct nc *n, struct nk_obj *d, int age)
{
    struct timespec now;
    struct nb_out a = { 0 };
    int64_t last = (int64_t) nk_number (d, "Device.Wireless", "LastScan"), ms, until;

    clock_gettime (CLOCK_BOOTTIME, &now);
    ms = now.tv_sec * 1000 + now.tv_nsec / 1000000;
    if (last > 0 && ms - last < age * 1000) return;
    nb_end (&a, nb_array (&a, '{'));
    if (nk_do (n->k, d->path, "Device.Wireless.RequestScan", "a{sv}", &a, 25000)) return;
    for (until = ms + 15000; ms < until; ) {
        if ((int64_t) nk_number (d, "Device.Wireless", "LastScan") != last) return;
        if (nk_wait (n->k, (int) (until - ms)) < 0) return;
        clock_gettime (CLOCK_BOOTTIME, &now);
        ms = now.tv_sec * 1000 + now.tv_nsec / 1000000;
    }
}

int
nl_wifi (struct nc *n, char **word)
{
    struct nk_obj **d, *one = NULL;
    const char *bssid = NULL, *again = "auto";
    size_t count = 1, seen = 0, tables = 0;
    int *field;

    for (; *word; word++) {
        const char *w = *word;
        int rescan = *w == '-' && nc_is (w + 1 + (w[1] == '-'), "rescan");
        if (strcmp (w, "ifname") && strcmp (w, "bssid") && !rescan) { nc_error ("device wifi list: '%s' is one word too many", w); return NC_USAGE; }
        if (!*++word) { nc_error ("%s needs a value", w); return NC_USAGE; }
        if (*w == 'b') bssid = *word;
        else if (*w == '-') {
            again = nm_word_in ("auto,yes,no", *word) ? *word : NULL;
            if (!again) { nc_error ("--rescan takes auto, yes or no, not '%s'", *word); return NC_USAGE; }
        } else if (!(one = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_NOT_FOUND; }
        else if (!nk_face (one, "Device.Wireless")) { nc_error ("%s is not a Wi-Fi device", *word); return NC_NOT_FOUND; }
    }
    if (!(field = nc_choose (n, NL_WIFI_FIELDS, NL_WIFI_COMMON))) return NC_USAGE;
    d = one ? NULL : nl_sorted_devices (n, &count);
    if (bssid) {
        for (size_t i = 0; i < count; i++) { size_t points; free (nl_access_points (n, one ? one : d[i], bssid, &points)); seen += points; }
        if (!seen) { nc_error ("there is no access point '%s'", bssid); free (field); free (d); return NC_NOT_FOUND; }
    }
    if (strcmp (again, "no")) for (size_t i = 0; i < count; i++) if (nk_face (one ? one : d[i], "Device.Wireless")) nl_scan (n, one ? one : d[i], *again == 'y' ? 0 : 30);
    for (size_t i = 0; i < count; i++) {
        struct nk_obj *o = one ? one : d[i], **ap;
        size_t points;
        if (!nk_face (o, "Device.Wireless")) continue;
        ap = nl_access_points (n, o, bssid, &points);
        if (points || !bssid) {
            struct nt *t = nt_new (NULL, 0, NL_WIFI_FIELDS);
            char title[64];
            if (tables++) putchar ('\n');
            for (size_t k = 0; k < points; k++) nl_fill_ap (t, o, ap[k], k + 1, 1, bssid != NULL);
            snprintf (title, sizeof title, "Wi-Fi scan list (%s)", nl_name (o));
            nt_print (t, field, &n->view, NT_TABULAR, title);
            nt_free (t);
        } else if (tables++) putchar ('\n');
        free (ap);
    }
    free (field); free (d);
    return 0;
}

/* Name, kind of security and password of the network that the device D is in. */
static int
nl_password (struct nc *n, const struct nk_obj *d)
{
    static const char safe[] = "802-11-wireless-security";
    struct nk_obj *a = nk_at (n->k, d, "Device", "ActiveConnection"), *saved = a ? nk_at (n->k, a, NL_ACTIVE, "Connection") : NULL;
    struct nm_conn *c;
    const char *ssid, *mode, *psk, *security = NULL;
    struct nm_buf name = { 0 };

    if (!(c = nk_applied (n->k, d, NULL))) return -1;
    if (!saved || !(ssid = nm_text (c, "802-11-wireless", "ssid"))) { snprintf (n->k->error, sizeof n->k->error, "it is in no network"); nm_conn_free (c); return -1; }
    if (nk_secrets (n->k, saved, c, safe)) { nm_conn_free (c); return -1; }
    if (!nm_setting_get (c, safe)) { snprintf (n->k->error, sizeof n->k->error, "its network has no password"); nm_conn_free (c); return -1; }
    nm_show_ssid (ssid, &name);
    printf ("SSID: ");
    nt_say (name.s ? name.s : "");
    putchar ('\n');
    mode = nm_text (c, safe, "key-mgmt");
    if (mode && nm_word_in ("none,ieee8021x", mode)) security = "WEP";
    else if (mode && nm_word_in ("wpa-psk,sae", mode)) security = "WPA";
    else if (mode && !strcmp (mode, "owe")) security = "OWE";
    if (security) printf ("Security: %s\n", security);
    if ((psk = nm_text (c, safe, "psk"))) { printf ("Password: "); nt_say (psk); putchar ('\n'); }
    putchar ('\n');
    if (n->view.colour) nq_wifi (security, name.s ? name.s : "", psk, nm_number (c, "802-11-wireless", "hidden"));
    free (name.s);
    nm_conn_free (c);
    return 0;
}

int
nl_wifi_password (struct nc *n, char **word)
{
    struct nk_obj **d, *one = NULL;
    size_t count, shown = 0;

    for (; *word; word++) {
        if (strcmp (*word, "ifname")) { nc_error ("device wifi show-password: '%s' is one word too many", *word); return NC_USAGE; }
        if (!*++word) { nc_error ("ifname needs the name of a device"); return NC_USAGE; }
        if (!(one = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_FAILED; }
        if (!nk_face (one, "Device.Wireless")) { nc_error ("%s is not a Wi-Fi device", *word); return NC_FAILED; }
    }
    if (one) {
        if (!nl_password (n, one)) return 0;
        nc_error ("%s: %s", nl_name (one), n->k->error);
        return NC_FAILED;
    }
    d = nl_sorted_devices (n, &count);
    for (size_t i = 0; i < count; i++) if (nk_face (d[i], "Device.Wireless") && !nl_password (n, d[i])) shown++;
    free (d);
    if (!shown) nc_error ("no Wi-Fi device is in a network with a password");
    return shown ? 0 : NC_FAILED;
}

/* --- everything at a glance ------------------------------------------------------------ */

static void
nl_paint_line (struct nc *n, const char *colour, const char *text)
{
    if (n->view.colour && colour) printf ("\033[%sm", colour);
    nt_say (text);
    puts (n->view.colour && colour ? "\033[0m" : "");
}

/* The lines of the overview with the addresses and routes of an active connection. */
static void
nl_glance_ip (struct nc *n, const struct nk_obj *a, const char *before)
{
    int four = nk_number (a, NL_ACTIVE, "Default") != 0, six = nk_number (a, NL_ACTIVE, "Default6") != 0, vpn = nk_number (a, NL_ACTIVE, "Vpn") != 0;

    if (four || six || vpn) printf ("\t%s%s%s%s%s\n", vpn ? "VPN" : "", vpn && (four || six) ? ", " : "", four ? "ip4 default" : "", four && six ? ", " : "", six ? "ip6 default" : "");
    if (before) printf ("\tcontroller %s\n", before);
    for (int v = 0; v < 2; v++) {
        struct nk_obj *c = nk_at (n->k, a, NL_ACTIVE, v ? "Ip6Config" : "Ip4Config");
        struct nb_in in = nk_get (c, v ? "IP6Config" : "IP4Config", "AddressData", "aa{sv}");
        size_t end = nb_get_array (&in, 'a'), k;
        struct nl_pair *p;
        while (in.at < end && !in.bad) {
            k = nl_dict (&in, &p);
            printf ("\tinet%c %s/%s\n", v ? '6' : '4', nl_look_up (p, k, "address") ? nl_look_up (p, k, "address") : "", nl_look_up (p, k, "prefix") ? nl_look_up (p, k, "prefix") : "0");
            nl_dict_free (p, k);
        }
        in = nk_get (c, v ? "IP6Config" : "IP4Config", "RouteData", "aa{sv}");
        end = nb_get_array (&in, 'a');
        while (in.at < end && !in.bad) {
            const char *to, *prefix, *via, *metric;
            k = nl_dict (&in, &p);
            to = nl_look_up (p, k, "dest"); prefix = nl_look_up (p, k, "prefix"); via = nl_look_up (p, k, "next-hop"); metric = nl_look_up (p, k, "metric");
            printf ("\troute%c ", v ? '6' : '4');
            if (!prefix || !strcmp (prefix, "0")) printf ("default"); else printf ("%s/%s", to ? to : "", prefix);
            if (via) printf (" via %s", via);
            if (metric) printf (" metric %s", metric);
            putchar ('\n');
            nl_dict_free (p, k);
        }
    }
}

static void
nl_glance_dns (struct nc *n)
{
    struct nb_in in = nk_get (nk_find (n->k, NK_ROOT "/DnsManager"), "DnsManager", "Configuration", "aa{sv}");
    size_t end = nb_get_array (&in, 'a');
    int any = 0;

    while (in.at < end && !in.bad) {
        size_t stop = nb_get_array (&in, '{');
        struct nm_buf servers = { 0 }, domains = { 0 };
        char *link = NULL;
        int vpn = 0;
        while (in.at < stop && !in.bad) {
            const char *key, *sig;
            nb_get_align (&in, 8);
            key = nb_get_text (&in);
            sig = nb_get_sig (&in);
            if (!strcmp (sig, "as") && (!strcmp (key, "nameservers") || !strcmp (key, "domains"))) {
                size_t last = nb_get_array (&in, 's');
                struct nm_buf *b = *key == 'n' ? &servers : &domains;
                while (in.at < last && !in.bad) { nm_buf_puts (b, " "); nm_buf_puts (b, nb_get_text (&in)); }
            } else if (!strcmp (sig, "s") && !strcmp (key, "interface")) { free (link); link = strdup (nb_get_text (&in)); }
            else if (!strcmp (sig, "b") && !strcmp (key, "vpn")) vpn = nb_get_u32 (&in) != 0;
            else nb_skip (&in, sig);
        }
        if (servers.n) {
            if (!any++) puts ("DNS configuration:");
            printf ("\tservers:%s\n", servers.s);
            if (domains.n) printf ("\tdomains:%s\n", domains.s);
            if (link) printf ("\tinterface: %s\n", link);
            if (vpn) puts ("\ttype: vpn");
            putchar ('\n');
        }
        free (servers.s); free (domains.s); free (link);
    }
}

static void
nl_glance_bad (struct nc *n, const char *what)
{
    if (n->view.colour) printf (", \033[" NT_RED "m%s\033[0m", what);
    else printf (", %s", what);
}

int
nl_overview (struct nc *n)
{
    size_t count;
    struct nk_obj **d;
    const char *path;

    for (size_t i = 0; (path = nk_item (nl_root (n), "", "ActiveConnections", i)); i++) {
        struct nk_obj *a = nk_find (n->k, path);
        struct nm_buf b = { 0 };
        if (!a || !nk_face (a, "VPN.Connection")) continue;
        nm_buf_printf (&b, "%s VPN connection", nk_text (a, NL_ACTIVE, "Id"));
        nl_paint_line (n, nl_active_colour (a), b.s);
        free (b.s);
        nl_glance_ip (n, a, NULL);
        putchar ('\n');
    }
    d = nl_sorted_devices (n, &count);
    for (size_t i = 0; i < count; i++) {
        struct nk_obj *a = nk_at (n->k, d[i], "Device", "ActiveConnection"), *c = NULL;
        struct nm_buf b = { 0 };
        const char *colour, *state = nl_device_state (n, d[i], &colour), *text = nk_text (d[i], "Device.Bluetooth", "Name"), *type = nl_type (d[i]);
        uint64_t can = nk_number (d[i], "Device", "Capabilities");
        size_t there = nk_count (d[i], "Device", "AvailableConnections");

        nm_buf_printf (&b, "%s: %s", nl_name (d[i]), state);
        if (a) nm_buf_printf (&b, " to %s", nk_text (a, NL_ACTIVE, "Id"));
        nl_paint_line (n, colour, b.s);
        free (b.s);
        if (!*text) text = nl_name (d[i]);
        if (*text) { printf ("\t\""); nt_say (text); puts ("\""); }
        if (nk_number (d[i], "Device", "State") == 30 && there) printf ("\t%zu connection%s available\n", there, there == 1 ? "" : "s");
        printf ("\t%s", type);
        text = nk_text (d[i], "Device", "Driver");
        if (*text && strcmp (text, type)) printf (" (%s)", text);
        text = nk_text (d[i], "Device", "HwAddress");
        if (*text) printf (", %s", text);
        if (!nk_number (d[i], "Device", "Autoconnect")) printf (", autoconnect");      /* the word stands where it is off */
        if (nk_number (d[i], "Device", "FirmwareMissing")) nl_glance_bad (n, "fw missing");
        if (nk_number (d[i], "Device", "NmPluginMissing")) nl_glance_bad (n, "plugin missing");
        if (nm_word_in ("wifi,olpcmesh,wifi-p2p", type)) {
            if (!nk_number (nl_root (n), "", "WirelessEnabled")) nl_glance_bad (n, "sw disabled");
            if (!nk_number (nl_root (n), "", "WirelessHardwareEnabled")) nl_glance_bad (n, "hw disabled");
        }
        printf (", %s", can & 4 ? "sw" : "hw");
        if (can & 8) printf (", sriov");
        text = nk_text (d[i], "Device", "IpInterface");
        if (*text && strcmp (text, nl_name (d[i]))) printf (", iface %s", text);
        text = nk_text (d[i], "Device", "PhysicalPortId");
        if (*text) printf (", port %s", text);
        if (nk_number (d[i], "Device", "Mtu")) printf (", mtu %u", (unsigned) nk_number (d[i], "Device", "Mtu"));
        putchar ('\n');
        if (a) c = nk_at (n->k, a, NL_ACTIVE, "Controller");
        if (a) nl_glance_ip (n, a, c ? nl_name (c) : NULL);
        putchar ('\n');
    }
    free (d);
    nl_glance_dns (n);
    puts ("More about the devices: nmcli device show. The connections: nmcli connection show.\n\nnmcli --help tells what else there is.");
    return 0;
}
