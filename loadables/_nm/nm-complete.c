/* SPDX-License-Identifier: MIT */
/* Completion is a read-only operation. Use a snapshot of the public
   objects only when a candidate actually needs one. */
#define _GNU_SOURCE
#include "nm-cli.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define NCOMP_OPTIONS "--ask,--show-secrets"
#define NCOMP_SWITCH "true,yes,on,false,no,off"
#define NCOMP_FILES 65

struct ncomp {
    struct nc *n;
    const char *prefix;
    int tried, switches;
};

static int
ncomp_open (struct ncomp *f)
{
    struct nc *n = f->n;
    if (n->offline) return 0;
    if (f->tried) return n->k != NULL;
    f->tried = 1;
    n->k = nk_open ();
    if (!n->k || !n->k->owner || nk_load (n->k)) {
        nk_close (n->k);
        n->k = NULL;
    }
    return n->k != NULL;
}

static void
ncomp_put (const char *prefix, const char *name)
{
    if (!name || !*name || strncmp (name, prefix, strlen (prefix))) return;
    /* A value from the service must fit on one line. */
    if (strpbrk (name, "\r\n")) return;
    nt_say (name);
    putchar ('\n');
}

static void
ncomp_csv (const char *prefix, const char *names)
{
    const char *p;
    size_t len = strlen (prefix);
    for (; names && *names; names = p ? p + 1 : NULL) {
        p = strchr (names, ',');
        size_t n = p ? (size_t) (p - names) : strlen (names);
        if (n >= len && !strncmp (names, prefix, len)) printf ("%.*s\n", (int) n, names);
    }
}

static void
ncomp_help (const char *prefix)
{
    ncomp_csv (prefix, *prefix == '-' ? "-help,--help" : "help");
}

int
ncomp_choices (const char *const *list, const char *prefix)
{
    if (*prefix == '-') {
        ncomp_csv (prefix, NCOMP_OPTIONS);
        ncomp_help (prefix);
    } else {
        for (size_t i = 0; list[i]; i++) ncomp_put (prefix, list[i]);
    }
    return 0;
}

static void
ncomp_field (const char *word, const char *value, const char *part, const char *name)
{
    if (strncmp (name, part, strlen (part))) return;
    if (word != value) puts (word);
    else printf ("%.*s%s%s\n", (int) (part - value), value, name, strcmp (name, part) ? "" : ",");
}

static void
ncomp_fields (const char *word, const char *value)
{
    struct nm_buf fields = { 0 };
    const char *part = strrchr (value, ',');
    char *save;
    part = part ? part + 1 : value;
    nl_field_names (&fields);
    for (char *p = strtok_r (fields.s, ",", &save); p; p = strtok_r (NULL, ",", &save))
        ncomp_field (word, value, part, p);
    free (fields.s);
    if (!*part) return;
    for (size_t i = 0; ; i++) {
        const struct nm_section *s = nm_section_at (i);
        if (!s) break;
        if (!strcmp (s->name, "user") || strncmp (s->name, part, strcspn (part, "."))) continue;
        for (int k = 0; k < s->count; k++) {
            char name[160];
            const char *prop = nm_complete_prop (&s->prop[k]);
            if (!prop) continue;
            snprintf (name, sizeof name, "%s.%s", s->name, prop);
            ncomp_field (word, value, part, name);
        }
    }
}

int
ncomp_value (const char *option, const char *word, const char *value)
{
    const char *choices = !strcmp (option, "mode") ? "tabular,multiline" :
                          !strcmp (option, "colors") ? "yes,no,auto" :
                          !strcmp (option, "escape") ? "yes,no" : NULL;
    if (nm_word_in ("fields,get-values", option)) ncomp_fields (word, value);
    else if (choices) {
        char *s = strdup (choices), *save;
        if (!s) abort ();
        for (char *v = strtok_r (s, ",", &save); v; v = strtok_r (NULL, ",", &save))
            if (!strncmp (v, value, strlen (value))) printf ("%.*s%s\n", (int) (value - word), word, v);
        free (s);
    }
    return 0;
}

static void
ncomp_devices (struct ncomp *f, int wireless)
{
    size_t count;
    if (!ncomp_open (f)) return;
    struct nk_obj **d = nl_sorted_devices (f->n, &count);
    for (size_t i = 0; i < count; i++)
        if (!wireless || nk_face (d[i], "Device.Wireless")) ncomp_put (f->prefix, nl_name (d[i]));
    free (d);
}

static void
ncomp_points (struct ncomp *f, const char *ifname, int names)
{
    size_t count;
    if (!ncomp_open (f)) return;
    struct nk *k = f->n->k;
    struct nk_obj **d = nl_sorted_devices (f->n, &count);
    for (size_t i = 0; i < count; i++) {
        if (ifname && strcmp (ifname, nl_name (d[i]))) continue;
        for (size_t j = 0; ; j++) {
            const char *path = nk_item (d[i], "Device.Wireless", "AccessPoints", j);
            if (!path) break;
            struct nk_obj *ap = nk_find (k, path);
            if (!ap) continue;
            ncomp_put (f->prefix, nk_text (ap, "AccessPoint", "HwAddress"));
            if (names) {
                struct nb_in in = nk_get (ap, "AccessPoint", "Ssid", "ay");
                size_t end = nb_get_array (&in, 'y');
                struct nm_buf hex = { 0 }, text = { 0 };
                while (!in.bad && in.at < end) nm_buf_printf (&hex, "%02X", nb_get_u8 (&in));
                if (hex.s && !in.bad) nm_show_ssid (hex.s, &text);
                ncomp_put (f->prefix, text.s);
                free (text.s); free (hex.s);
            }
        }
    }
    free (d);
}

static void
ncomp_wifi (struct ncomp *f, char **word, char **last)
{
    static const struct { const char *name, *keys; } actions[] = {
        { "list", "ifname,hwaddr,bssid,--rescan" },
        { "connect", "ifname,bssid,password,wep-key-type,name,private,hidden" },
        { "hotspot", "ifname,con-name,ssid,band,channel,password" },
        { "rescan", "ifname,ssid" },
        { "show-password", "ifname" }
    };
    const char *p = f->prefix;
    if (word == last) {
        if (*p == '-') { ncomp_csv (p, NCOMP_OPTIONS); f->switches = 1; ncomp_help (p); }
        else {
            for (size_t i = 0; i < sizeof actions / sizeof *actions; i++) ncomp_put (p, actions[i].name);
            ncomp_put (p, "help");
        }
        return;
    }
    for (size_t i = 0; i < sizeof actions / sizeof *actions; i++) {
        if (!nc_is (*word, actions[i].name)) continue;
        word++;
        if (!strcmp (actions[i].name, "connect")) {
            if (word == last) { ncomp_points (f, NULL, 1); return; }
            word++;
        }
        if ((last - word) % 2 == 0) ncomp_csv (p, actions[i].keys);
        else {
            const char *name = last[-1];
            if (!nm_word_in (actions[i].keys, name)) return;
            if (!strcmp (name, "ifname")) ncomp_devices (f, 1);
            if (nm_word_in ("hwaddr,bssid", name)) ncomp_points (f, NULL, 0);
            if (nm_word_in ("private,hidden", name)) ncomp_csv (p, NCOMP_SWITCH);
            if (!strcmp (name, "wep-key-type")) ncomp_csv (p, "key,phrase");
            if (!strcmp (name, "band")) ncomp_csv (p, "a,bg");
            if (!strcmp (name, "--rescan")) ncomp_csv (p, "auto,no,yes");
        }
        return;
    }
}

static void
ncomp_device (struct ncomp *f, const char *cmd, char **word, char **last)
{
    const char *p = f->prefix;
    if (!strcmp (cmd, "wifi")) { ncomp_wifi (f, word, last); return; }
    if (!strcmp (cmd, "lldp")) {
        if (word == last) {
            if (*p == '-') { ncomp_csv (p, NCOMP_OPTIONS); f->switches = 1; ncomp_help (p); }
            else ncomp_csv (p, "list,help");
        } else if (nc_is (*word, "list")) {
            if (word + 1 == last) ncomp_put (p, "ifname");
            else if (word + 2 == last && !strcmp (word[1], "ifname")) ncomp_devices (f, 0);
        }
        return;
    }
    if (!strcmp (cmd, "checkpoint")) {
        if (word != last && !strcmp (*word, "--timeout")) {
            if (word + 1 == last) return;
            word += 2;
        }
        for (char **s = word; s < last; s++) if (!strcmp (*s, "--")) return;
        if (word == last) ncomp_put (p, "--timeout");
        ncomp_devices (f, 0);
        return;
    }
    if (nm_word_in ("status,monitor,help", cmd)) return;
    if (word == last || nm_word_in ("delete,disconnect,down", cmd)) ncomp_devices (f, 0);
    else if (!strcmp (cmd, "set") && ncomp_open (f) && nl_device_named (f->n, *word)) {
        if ((last - word) % 2) ncomp_csv (p, "managed,autoconnect");
        else if (nc_is (last[-1], "managed") || nc_is (last[-1], "autoconnect")) ncomp_csv (p, NCOMP_SWITCH);
    }
}

static void
ncomp_path (const char *prefix, const char *path, int number)
{
    const char *slash = strrchr (path, '/');
    ncomp_put (prefix, path);
    if (number && slash) ncomp_put (prefix, slash + 1);
}

/* Settings.Connections gives the presentation order. Identically named
   profiles stay distinct. Bare numbers are available for both path kinds. */
static void
ncomp_profiles (struct ncomp *f, const char *kind, int active, int apath)
{
    const char *p = f->prefix, *path;
    struct nk *k = f->n->k;
    struct nk_obj *s = nk_find (k, NK_ROOT "/Settings");
    for (size_t i = 0; (path = nk_item (s, "Settings", "Connections", i)); i++) {
        struct nk_obj *o = nk_find (k, path);
        if (!o) continue;
        struct nk_obj *a = active ? nl_active_of (f->n, o) : NULL;
        if (active && !a) continue;
        if (!kind || nm_word_in ("id,uuid", kind)) {
            struct nm_conn *c = nk_settings (k, o, 0);
            if (!c) continue;
            if (!kind || !strcmp (kind, "id")) ncomp_put (p, nm_text (c, "connection", "id"));
            if (kind ? !strcmp (kind, "uuid") : *p != 0) ncomp_put (p, nm_text (c, "connection", "uuid"));
        }
        if (kind ? !strcmp (kind, "path") : *p != 0) ncomp_path (p, path, *p || active);
        if (kind ? !strcmp (kind, "filename") : *p != 0) ncomp_put (p, nk_text (o, "Settings.Connection", "Filename"));
        if (a && (kind ? !strcmp (kind, "apath") : *p != 0)) ncomp_path (p, a->path, 1);
    }
    if (!active && apath && (!kind || !strcmp (kind, "apath"))) {
        struct nk_obj *r = nk_find (k, NK_ROOT);
        for (size_t i = 0; (path = nk_item (r, "", "ActiveConnections", i)); i++) ncomp_path (p, path, 1);
    }
}

static int
ncomp_up (struct ncomp *f, char **word, char **last)
{
    const char *ifname = NULL;
    for (; word < last; word += 2) {
        if (!nm_word_in ("ifname,ap,passwd-file", *word)) return 0;
        if (word + 1 == last) {
            if (!strcmp (*word, "ifname")) ncomp_devices (f, 0);
            if (!strcmp (*word, "ap")) ncomp_points (f, ifname, 0);
            if (!strcmp (*word, "passwd-file")) return NCOMP_FILES;
            return 0;
        }
        if (!strcmp (*word, "ifname")) ifname = word[1];
    }
    ncomp_csv (f->prefix, "ifname,ap,passwd-file");
    return 0;
}

#define NCOMP_VPN "fortisslvpn,iodine,l2tp,libreswan,openconnect,openswan,openvpn,pptp,ssh,strongswan,vpnc"

static void
ncomp_settings (struct ncomp *f, const struct nm_conn *c, int adding, char **word, char **last)
{
    struct nm_buf out = { 0 };
    struct nm_known known = ne_known (f->n);
    /* Global options end at the first assignment. Only consult a live
       profile when a controller has to determine the available settings. */
    while (word < last && (nm_word_in ("--ask,--show-secrets", *word) || (adding && !strcmp (*word, "--")))) word++;
    f->switches = 1;
    if (word == last && **last == '-') ncomp_csv (*last, NCOMP_OPTIONS);
    for (char **arg = word; arg < last; ) {
        if (nm_word_in ("master,controller", *arg)) { ncomp_open (f); break; }
        if (adding && !strcmp (*arg, "--")) { arg++; continue; }
        if (arg + 1 == last) break;
        arg += 2;
    }
    enum nm_hint hint = nm_line_complete (c, adding, f->n->k ? &known : NULL, word, last, &out);
    if (hint == NM_HINT_VPN) ncomp_csv (*last, NCOMP_VPN);
    if ((hint != NM_HINT_DEVICE && hint != NM_HINT_CONTROLLER) || !ncomp_open (f)) goto done;
    struct nk *k = f->n->k;
    int device = hint == NM_HINT_DEVICE;
    struct nk_obj *o = nk_find (k, device ? NK_ROOT : NK_ROOT "/Settings");
    for (size_t i = 0; ; i++) {
        const char *path = nk_item (o, device ? "" : "Settings", device ? "Devices" : "Connections", i);
        if (!path) break;
        struct nk_obj *item = nk_find (k, path);
        if (!item) continue;
        if (device) ncomp_put (*last, nl_name (item));
        else {
            struct nm_conn *profile = nk_settings (k, item, 0);
            if (!profile) continue;
            ncomp_put (*last, nm_text (profile, "connection", "interface-name"));
            if (**last) ncomp_put (*last, nm_text (profile, "connection", "uuid"));
        }
    }
done:
    if (out.s) nt_say (out.s);
    free (out.s);
}

static int
ncomp_cmp (const void *a, const void *b)
{
    const char *const *s = a, *const *t = b;
    return strcmp (*s, *t);
}

static void
ncomp_edit_types (const char *prefix)
{
    /* Two further sections can be named in the editor but have no
       editable properties in the table. */
    size_t n = 0;
    while (nm_section_at (n)) n++;
    const char **names = calloc (n + 2, sizeof *names);
    if (!names) abort ();
    for (size_t i = 0; i < n; i++) names[i] = nm_section_at (i)->name;
    names[n++] = "ovs-external-ids";
    names[n++] = "ovs-other-config";
    qsort (names, n, sizeof *names, ncomp_cmp);
    for (size_t i = 0; i < n; i++) {
        const struct nm_section *s = nm_section_named (names[i]);
        ncomp_put (prefix, names[i]);
        if (s) ncomp_put (prefix, s->alias);
    }
    free (names);
}

static int
ncomp_connection (struct ncomp *f, const char *cmd, char **word, char **last)
{
    const char *p = f->prefix;
    int show = !strcmp (cmd, "show"), down = !strcmp (cmd, "down");
    const char *kinds = show || down ? "id,uuid,path,filename,apath" : "id,uuid,path,filename";
    if (f->n->offline && !nm_word_in ("add,modify", cmd)) return 0;
    if (nm_word_in ("reload,help", cmd)) return 0;
    if (!strcmp (cmd, "load")) return NCOMP_FILES;
    if (nm_word_in ("clone,modify,import", cmd)) {
        if (word == last) ncomp_put (p, "--temporary");
        else if (!strcmp (*word, "--temporary")) word++;
    }
    if (!strcmp (cmd, "import")) {
        if (word == last) ncomp_csv (p, "type,file");
        else if (!strcmp (last[-1], "file")) return NCOMP_FILES;
        else if (!strcmp (last[-1], "type")) ncomp_csv (p, "wireguard," NCOMP_VPN);
        else if (last - word == 2) ncomp_put (p, !strcmp (*word, "type") ? "file" : "type");
        return 0;
    }
    if (!strcmp (cmd, "add") || f->n->offline) {
        ncomp_settings (f, NULL, !strcmp (cmd, "add"), word, last);
        return 0;
    }
    if (!ncomp_open (f)) return 0;
    if (!strcmp (cmd, "edit")) {
        if (word == last) ncomp_csv (p, "type,con-name");
        else if (nm_word_in ("type,con-name", *word)) {
            if (!strcmp (*word, "type") && word + 1 == last) ncomp_edit_types (p);
            return 0;
        }
    }
    if (show) {
        while (word < last) {
            if (!strcmp (*word, "--active")) word++;
            else if (!strcmp (*word, "--order")) {
                if (word + 1 == last) return 0;
                word += 2;
            } else break;
        }
        if (word == last) ncomp_csv (p, "--active,--order");
        if (f->n->fields) return 0;
    }
    if (!strcmp (cmd, "migrate")) {
        if (word < last && !strcmp (*word, "--plugin")) {
            if (word + 1 == last) return 0;
            word += 2;
        }
        if (word == last) ncomp_put (p, "--plugin");
    }
    while (word < last) {
        if (!strcmp (cmd, "up") && !strcmp (*word, "ifname")) return ncomp_up (f, word, last);
        const char *kind = nm_word_in (kinds, *word) ? *word++ : NULL;
        if (word == last) { ncomp_profiles (f, kind, down, show || down); return 0; }
        struct nk_obj *found;
        if (!nm_word_in ("delete,down,migrate", cmd) && !nl_find (f->n, kind, *word, &found, 1)) return 0;
        word++;
        if (!strcmp (cmd, "up")) return ncomp_up (f, word, last);
        if (!strcmp (cmd, "modify")) {
            struct nm_conn *c = nk_settings (f->n->k, found, 0);
            if (c) ncomp_settings (f, c, 0, word, last);
            return 0;
        }
        if (nm_word_in ("clone,export,edit", cmd)) return 0;
    }
    ncomp_csv (p, kinds);
    ncomp_profiles (f, NULL, down, show || down);
    return 0;
}

static void
ncomp_general (const char *p, const char *cmd, char **word, char **last)
{
    if (!strcmp (cmd, "reload") && word == last) ncomp_csv (p, "conf,dns-rc,dns-full");
    if (strcmp (cmd, "logging")) return;
    if ((last - word) % 2 == 0) ncomp_csv (p, "level,domains");
    else {
        char *upper = strdup (p);
        if (!upper) abort ();
        for (char *c = upper; *c; c++) if (*c >= 'a' && *c <= 'z') *c -= 'a' - 'A';
        if (nc_is (last[-1], "level")) ncomp_csv (upper, "TRACE,DEBUG,INFO,WARN,ERR,OFF,KEEP");
        if (nc_is (last[-1], "domains"))
            ncomp_csv (upper, "PLATFORM,RFKILL,ETHER,WIFI,BT,MB,DHCP4,DHCP6,PPP,WIFI_SCAN,IP4,IP6,AUTOIP4,DNS,VPN,"
                       "SHARING,SUPPLICANT,AGENTS,SETTINGS,SUSPEND,CORE,DEVICE,OLPC,INFINIBAND,FIREWALL,ADSL,BOND,"
                       "VLAN,BRIDGE,DBUS_PROPS,TEAM,CONCHECK,DCB,DISPATCH,AUDIT,SYSTEMD,VPN_PLUGIN,PROXY,TC");
        free (upper);
    }
}

int
ncomp_args (struct nc *n, const char *object, const char *cmd, char **word, char **last)
{
    const char *p = *last;
    struct ncomp f = { .n = n, .prefix = p };
    int rc = 0;
    if (!strcmp (cmd, "help")) return 0;
    if (word == last) ncomp_help (p);
    while (word < last && nm_word_in ("--ask,--show-secrets", *word)) word++;
    if (!strcmp (object, "connection")) rc = ncomp_connection (&f, cmd, word, last);
    if (!strcmp (object, "general")) ncomp_general (p, cmd, word, last);
    if (!strcmp (object, "networking") && !strcmp (cmd, "connectivity") && word == last) ncomp_put (p, "check");
    if (!strcmp (object, "radio") && word == last) ncomp_csv (p, NCOMP_SWITCH);
    if (!strcmp (object, "device")) ncomp_device (&f, cmd, word, last);
    if (*p == '-' && !f.switches) ncomp_csv (p, NCOMP_OPTIONS);
    return rc;
}
