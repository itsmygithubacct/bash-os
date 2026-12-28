/* SPDX-License-Identifier: MIT */
/* nmcli device wifi connect, hotspot and rescan. Written from what nmcli 1.52
   does; the numbers are those of the public D-Bus interface. */
#define _GNU_SOURCE
#include "nm-cli.h"
#include "nm-variant.h"
#include <errno.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <sys/utsname.h>
#include <unistd.h>

#define NJ_WIFI "802-11-wireless"
#define NJ_SAFE "802-11-wireless-security"
#define NJ_POINT "AccessPoint"
#define NJ_FACE "Device.Wireless"
#define NJ_PATIENCE 25000
int nm_wifi_channel (const char *band, int64_t channel);               /* in nm-check.c */

/* What an access point can do, in WpaFlags and RsnFlags. */
enum { NJ_PSK = 0x100, NJ_EAP = 0x200, NJ_SAE = 0x400, NJ_OWE = 0x800, NJ_OWE_TM = 0x1000, NJ_EAP_192 = 0x2000 };
/* What a device can do. */
enum { NJ_CAN_WPA = 0x10, NJ_CAN_RSN = 0x20, NJ_CAN_AP = 0x40, NJ_CAN_ADHOC = 0x80 };

static uint64_t nj_safe (const struct nk_obj *ap) { return nk_number (ap, NJ_POINT, "WpaFlags") | nk_number (ap, NJ_POINT, "RsnFlags"); }

static void
nj_hex (const void *data, size_t n, struct nm_buf *b)
{
    nm_buf_puts (b, "");
    for (size_t i = 0; i < n; i++) nm_buf_printf (b, "%02x", ((const unsigned char *) data)[i]);
}

/* The SSID of an access point is what the N bytes at NAME are. */
static int
nj_is_called (const struct nk_obj *ap, const void *name, size_t n)
{
    struct nb_in in = nk_get (ap, NJ_POINT, "Ssid", "ay");
    size_t end = nb_get_array (&in, 'y');
    return !in.bad && end - in.at == n && (!n || !memcmp (in.d + in.at, name, n));
}

/* A saved connection can be used for an access point. */
static int
nj_fits_point (const struct nm_conn *c, const struct nk_obj *ap)
{
    const char *hex = nm_text (c, NJ_WIFI, "ssid"), *mode = nm_text (c, NJ_WIFI, "mode"), *band = nm_text (c, NJ_WIFI, "band"), *bssid = nm_text (c, NJ_WIFI, "bssid"), *how;
    uint64_t safe = nj_safe (ap), frequency = nk_number (ap, NJ_POINT, "Frequency");
    int private = nk_number (ap, NJ_POINT, "Flags") & 1;
    struct nm_buf own = { 0 };
    struct nb_in in = nk_get (ap, NJ_POINT, "Ssid", "ay");
    size_t end = nb_get_array (&in, 'y');
    int same;

    if (in.bad || !hex) return 0;
    nj_hex (in.d + in.at, end - in.at, &own);
    same = !strcasecmp (hex, own.s);
    free (own.s);
    if (!same || (bssid && strcasecmp (bssid, nk_text (ap, NJ_POINT, "HwAddress")))) return 0;
    if (mode && strcmp (mode, nk_number (ap, NJ_POINT, "Mode") == 1 ? "adhoc" : "infrastructure")) return 0;
    if (band && frequency && !strcmp (band, "a") != (frequency > 4900)) return 0;
    if (!nm_setting_get (c, NJ_SAFE)) return !private && !(safe & ~(uint64_t) NJ_OWE_TM);
    if (!(how = nm_text (c, NJ_SAFE, "key-mgmt"))) return 0;
    if (!strcmp (how, "none") || !strcmp (how, "ieee8021x")) return private && !safe;
    if (!strcmp (how, "wpa-psk")) return (safe & NJ_PSK) != 0;
    if (!strcmp (how, "sae")) return (safe & NJ_SAE) != 0;
    if (!strcmp (how, "owe")) return (safe & (NJ_OWE | NJ_OWE_TM)) != 0;
    return (safe & (!strcmp (how, "wpa-eap") ? NJ_EAP : NJ_EAP_192)) != 0;
}

/* The I-th Wi-Fi device by name. */
static struct nk_obj *
nj_device (struct nc *n, size_t i)
{
    size_t count;
    struct nk_obj **d = nl_sorted_devices (n, &count), *found = NULL;

    for (size_t k = 0; k < count; k++) {
        size_t before = 0;
        if (!nk_face (d[k], NJ_FACE)) continue;
        for (size_t j = 0; j < count; j++) before += nk_face (d[j], NJ_FACE) && strcmp (nl_name (d[j]), nl_name (d[k])) < 0;
        if (before == i) found = d[k];
    }
    free (d);
    return found;
}

/* The device called NAME, or the first of its kind: 0, or the exit status after a message. */
static int
nj_which (struct nc *n, const char *name, struct nk_obj **d)
{
    *d = name ? nl_device_named (n, name) : nj_device (n, 0);
    if (*d && nk_face (*d, NJ_FACE)) return 0;
    if (name) nc_error (*d ? "%s is not a Wi-Fi device" : "there is no device '%s'", name);
    else nc_error ("there is no Wi-Fi device");
    return NC_FAILED;
}

static int
nj_ask_scan (struct nc *n, const struct nk_obj *d, char *const *ssid, size_t count)
{
    struct nb_out o = { 0 };
    size_t all = nb_array (&o, '{'), list, one;

    if (count) {
        nv_entry (&o, "ssids", "aay");
        list = nb_array (&o, 'a');
        for (size_t i = 0; i < count; i++) {
            one = nb_array (&o, 'y');
            for (const char *p = ssid[i]; *p; p++) nb_u8 (&o, (unsigned char) *p);
            nb_end (&o, one);
        }
        nb_end (&o, list);
    }
    nb_end (&o, all);
    return nk_do (n->k, d->path, NJ_FACE ".RequestScan", "a{sv}", &o, NJ_PATIENCE);
}

int
nj_rescan (struct nc *n, char **word)
{
    const char *name = NULL;
    char **ssid = calloc (1, sizeof *ssid);
    struct nk_obj *d;
    size_t count = 0;
    int rc = NC_USAGE;

    if (!ssid) abort ();
    for (; *word; word += 2) {
        int is = !strcmp (*word, "ifname") ? 1 : !strcmp (*word, "ssid") ? 2 : 0;
        if (!is) { nc_error ("device wifi rescan: '%s' is one word too many", *word); goto done; }
        if (!word[1]) { nc_error ("%s needs a value", *word); goto done; }
        if (is == 1 && name) { nc_error ("ifname is there twice"); goto done; }
        if (is == 1) name = word[1];
        else if (!(ssid = realloc (ssid, (count + 1) * sizeof *ssid))) abort ();
        else ssid[count++] = word[1];
    }
    if ((rc = nj_which (n, name, &d))) goto done;
    if (nj_ask_scan (n, d, ssid, count)) { nc_error ("%s does not search: %s", nl_name (d), n->k->error); rc = NC_FAILED; }
done:
    free (ssid);
    return rc;
}

/* --- joining a network ---------------------------------------------------------------- */

struct nj_wish { const char *net, *device, *bssid, *password, *key_type, *name, *hidden_word, *private_word; int hidden, private; };

static int
nj_wish (struct nc *n, struct nj_wish *w, char **word)
{
    static const char *const names[] = { "ifname", "bssid", "password", "wep-key-type", "name", "hidden", "private" };
    const char **to[] = { &w->device, &w->bssid, &w->password, &w->key_type, &w->name, &w->hidden_word, &w->private_word };
    unsigned char mac[64];

    (void) n;
    for (; *word; word += 2) {
        size_t i;
        for (i = 0; i < sizeof names / sizeof *names && strcmp (names[i], *word); i++) ;
        if (i == sizeof names / sizeof *names) { nc_error ("device wifi connect: '%s' is one word too many", *word); return -1; }
        if (!word[1]) { nc_error ("%s needs a value", *word); return -1; }
        *to[i] = word[1];
        if (i == 1 && nm_parse_mac (word[1], mac, sizeof mac) != 6) { nc_error ("bssid: '%s' is no address of an access point", word[1]); return -1; }
        if (i == 3 && !nm_word_in ("key,phrase", word[1])) { nc_error ("wep-key-type: '%s' is neither key nor phrase", word[1]); return -1; }
        if (i > 4 && nm_yes_no (word[1], i == 5 ? &w->hidden : &w->private)) { nc_error ("%s: '%s' is neither yes nor no", names[i], word[1]); return -1; }
    }
    return 0;
}

/* The access point for W and the device that has it. */
static struct nk_obj *
nj_point (struct nc *n, const struct nj_wish *w, struct nk_obj **device)
{
    struct nk_obj *found = NULL, *d;

    for (size_t i = 0; !found && (d = nj_device (n, i)); i++) {
        size_t count;
        if (*device && d != *device) continue;
        count = nk_count (d, NJ_FACE, "AccessPoints");
        for (size_t k = 0; k < count && !found; k++) {
            struct nk_obj *ap = nk_find (n->k, nk_item (d, NJ_FACE, "AccessPoints", k));
            const char *address = ap ? nk_text (ap, NJ_POINT, "HwAddress") : "";
            if (!ap || (w->bssid && strcasecmp (w->bssid, address))) continue;
            if (nj_is_called (ap, w->net, strlen (w->net)) || !strcasecmp (w->net, address)) found = ap;
        }
        if (found) *device = d;
    }
    return found;
}

/* The password as a new setting of C, the way AP wants it. The kind of protection that C has
   stays: NetworkManager's nmcli drops it, and the service refuses that. */
static void
nj_put_password (struct nm_conn *c, const struct nj_wish *w, const struct nk_obj *ap)
{
    uint64_t safe = nj_safe (ap);
    char how[32];

    snprintf (how, sizeof how, "%s", nm_text (c, NJ_SAFE, "key-mgmt") ? nm_text (c, NJ_SAFE, "key-mgmt") : "");
    nm_setting_remove (c, NJ_SAFE);
    nm_setting_add (c, nm_section_named (NJ_SAFE));
    if (*how) nm_put (c, NJ_SAFE, "key-mgmt", how);
    if (!safe) {
        nm_put (c, NJ_SAFE, "wep-key0", w->password);
        nm_put (c, NJ_SAFE, "wep-key-type", w->key_type && !strcmp (w->key_type, "phrase") ? "2" : "1");
    } else if (safe & (NJ_PSK | NJ_SAE)) nm_put (c, NJ_SAFE, "psk", w->password);
}

/* A saved connection that the service has for this access point. */
static struct nk_obj *
nj_known (struct nc *n, const struct nj_wish *w, const struct nk_obj *d, const struct nk_obj *ap)
{
    const char *path;

    for (size_t i = 0; (path = nk_item (d, "Device", "AvailableConnections", i)); i++) {
        struct nk_obj *o = nk_find (n->k, path);
        struct nm_conn *c = o ? nk_settings (n->k, o, 0) : NULL;
        const char *id = c ? nm_text (c, "connection", "id") : NULL;
        if (c && nj_fits_point (c, ap) && (!w->name || (id && !strcmp (id, w->name)))) return o;
    }
    return NULL;
}

static struct nm_conn *
nj_new (const struct nj_wish *w)
{
    struct nm_conn *c = nm_conn_new ();

    if (w->name || w->private) nm_setting_add (c, nm_section_named ("connection"));
    if (w->name) nm_put (c, "connection", "id", w->name);
    if (w->private) {
        struct passwd *p = getpwuid (getuid ());
        char text[128];
        snprintf (text, sizeof text, "user:%.100s:", p ? p->pw_name : "");
        if (p) nm_put (c, "connection", "permissions", text);
    }
    if (w->bssid || w->hidden) nm_setting_add (c, nm_section_named (NJ_WIFI));
    if (w->hidden) {
        struct nm_buf hex = { 0 };
        nj_hex (w->net, strlen (w->net), &hex);
        nm_put (c, NJ_WIFI, "ssid", hex.s);
        nm_put (c, NJ_WIFI, "hidden", "true");
        free (hex.s);
    }
    return c;
}

/* Saves C as O, which is not to come up by itself meanwhile, and activates it on D: the exit status. */
static int
nj_again (struct ne *x, struct nk_obj *o, struct nm_conn *c, const char *device, const char *specific)
{
    struct nc *n = x->n;

    if (ne_put (n, o, c, 0x20)) { nc_error ("the connection was not changed: %s", n->k->error); return NC_FAILED; }
    if (ne_activate (x, o->path, device, specific, NULL)) { nc_error ("the connection was not activated: %s", n->k->error); return NC_NO_START; }
    return ne_device_up (x);
}

int
nj_connect (struct nc *n, char **word)
{
    struct nj_wish w = { 0 };
    struct nk_obj *d = NULL, *ap, *known;
    struct nm_conn *c = NULL;
    unsigned char mac[64], other[64];
    char *typed = NULL;
    struct ne x;
    int rc = NC_USAGE;

    ne_begin (&x, n);
    if (*word) w.net = *word++;
    else if (n->ask) w.net = typed = ni_line (&x, "SSID or BSSID: ", NULL, 1);
    if (!w.net || (typed && !*typed)) { nc_error ("device wifi connect: which network is not given"); goto done; }
    if (nj_wish (n, &w, word)) goto done;
    if (w.bssid && nm_parse_mac (w.net, mac, sizeof mac) == 6 && nm_parse_mac (w.bssid, other, sizeof other) == 6 && memcmp (mac, other, 6)) { nc_error ("%s and bssid %s are two access points", w.net, w.bssid); goto done; }
    if (w.device || !nj_device (n, 0)) if ((rc = nj_which (n, w.device, &d))) goto done;
    rc = NC_NOT_FOUND;
    if (w.hidden) {
        char *one[1] = { (char *) w.net };
        struct nk_obj *at = d ? d : nj_device (n, 0);
        if (nj_ask_scan (n, at, one, 1)) { nc_error ("%s does not search: %s", nl_name (at), n->k->error); goto done; }
        nk_handle (n->k);
    }
    if (!(ap = nj_point (n, &w, &d))) { nc_error ("there is no network '%s'", w.net); goto done; }
    ne_agent (&x);
    known = nj_known (n, &w, d, ap);
    c = known ? nk_settings (n->k, known, 0) : nj_new (&w);
    if (w.password && (nk_number (ap, NJ_POINT, "Flags") & 1 || (nj_safe (ap) && !(nj_safe (ap) & (NJ_OWE | NJ_OWE_TM))))) nj_put_password (c, &w, ap);
    if (known) { rc = nj_again (&x, known, c, d->path, ap->path); c = NULL; goto done; }
    if (ne_activate (&x, NULL, d->path, ap->path, c)) { nc_error ("the network was not joined: %s", n->k->error); rc = NC_NO_START; }
    else rc = ne_device_up (&x);
done:
    nm_conn_free (c);
    ne_free (&x);
    free (typed);
    return rc;
}

/* --- being an access point --------------------------------------------------------------- */

/* N signs of FROM that nobody can guess. */
static void
nj_random (char *out, size_t n, const char *from)
{
    unsigned many = strlen (from);
    unsigned char b;

    for (size_t i = 0; i < n; ) {
        if (getrandom (&b, 1, 0) != 1) { if (errno == EINTR) continue; abort (); }
        if (b < 256 / many * many) out[i++] = from[b % many];
    }
    out[n] = 0;
}

/* How the network is protected: 0, or -1 when PASSWORD cannot be one. */
static int
nj_protect (struct nm_conn *c, const char *mode, uint64_t can, const char *password)
{
    char made[16];
    size_t len;
    int rsn = (can & NJ_CAN_RSN) != 0, wpa = !strcmp (mode, "ap") && can & (NJ_CAN_RSN | NJ_CAN_WPA);

    if (!password) {
        if (wpa) nj_random (made, 12, "abcdefghijkmnpqrstuvwxyzACDEFGHJKLMNPQRTUVWXY234679");      /* nothing that looks like another one */
        else nj_random (made, 10, "0123456789abcdef");
    }
    nm_setting_remove (c, NJ_SAFE);
    nm_setting_add (c, nm_section_named (NJ_SAFE));
    if (!wpa) {
        if (password && strlen (password) != 5 && strlen (password) != 13) { nc_error ("password: '%s' has to have 5 or 13 signs, as %s can only do WEP", password, "this device"); return -1; }
        nm_put (c, NJ_SAFE, "key-mgmt", "none");
        nm_put (c, NJ_SAFE, "wep-key0", password ? password : made);
        nm_put (c, NJ_SAFE, "wep-key-type", "1");
        return 0;
    }
    len = password ? strlen (password) : 12;
    if (len < 8 || len > 64 || (len == 64 && strspn (password, "0123456789abcdefABCDEF") != 64)) { nc_error ("password: '%s' has to have 8 to 63 signs, or 64 hexadecimal digits", password); return -1; }
    nm_put (c, NJ_SAFE, "key-mgmt", "wpa-psk");
    nm_put (c, NJ_SAFE, "proto", rsn ? "rsn" : "wpa");
    nm_put (c, NJ_SAFE, "pairwise", rsn ? "ccmp" : "tkip");
    nm_put (c, NJ_SAFE, "group", rsn ? "ccmp" : "tkip");
    nm_put (c, NJ_SAFE, "psk", password ? password : made);
    return 0;
}

/* A hotspot that was there before and is what is wanted now. */
static struct nk_obj *
nj_old_hotspot (struct nc *n, const struct nk_obj *d, const char *hex, const char *band, const char *channel)
{
    for (size_t i = 0; i < n->k->n; i++) {
        struct nk_obj *o = n->k->obj[i];
        struct nm_conn *c = nk_face (o, "Settings.Connection") ? nk_settings (n->k, o, 0) : NULL;
        const char *mode = c ? nm_text (c, NJ_WIFI, "mode") : NULL, *ssid, *b, *ch;
        if (!mode || strcmp (mode, "ap") || !ne_fits (c, d)) continue;
        ssid = nm_text (c, NJ_WIFI, "ssid"); b = nm_text (c, NJ_WIFI, "band"); ch = nm_text (c, NJ_WIFI, "channel");
        if (hex && (!ssid || strcasecmp (ssid, hex))) continue;
        if ((band && (!b || strcmp (b, band))) || (channel && (!ch || strcmp (ch, channel)))) continue;
        return o;
    }
    return NULL;
}

int
nj_hotspot (struct nc *n, char **word)
{
    const char *device = NULL, *name = NULL, *ssid = NULL, *band = NULL, *channel = NULL, *password = NULL, *mode;
    static const char *const names[] = { "ifname", "con-name", "ssid", "band", "channel", "password" };
    const char **to[] = { &device, &name, &ssid, &band, &channel, &password };
    struct nk_obj *d, *old;
    struct nm_conn *c;
    struct nm_buf hex = { 0 };
    char *id = NULL, own[128];
    int64_t number;
    uint64_t can;
    struct utsname u;
    struct ne x;
    int rc;

    for (; *word; word += 2) {
        size_t i;
        for (i = 0; i < 6 && strcmp (names[i], *word); i++) ;
        if (i == 6) { nc_error ("device wifi hotspot: '%s' is one word too many", *word); return NC_USAGE; }
        if (!word[1]) { nc_error ("%s needs a value", *word); return NC_USAGE; }
        *to[i] = word[1];
        if (i == 2 && (!*ssid || strlen (ssid) > 32)) { nc_error ("ssid: '%s' has to have 1 to 32 bytes", ssid); return NC_USAGE; }
        if (i == 3 && !nm_word_in ("a,bg", band)) { nc_error ("band: '%s' is neither a nor bg", band); return NC_USAGE; }
    }
    if (channel && !band) { nc_error ("a channel needs a band too"); return NC_USAGE; }
    if (channel && (nm_parse_dec (channel, 1000, &number) || !nm_wifi_channel (band, number))) { nc_error ("channel: '%s' is not in the band '%s'", channel, band); return NC_USAGE; }
    if ((rc = nj_which (n, device, &d))) return rc;
    can = nk_number (d, NJ_FACE, "WirelessCapabilities");
    if (!(can & (NJ_CAN_AP | NJ_CAN_ADHOC))) { nc_error ("%s can be neither an access point nor in an ad hoc network", nl_name (d)); return NC_FAILED; }
    mode = can & NJ_CAN_AP ? "ap" : "adhoc";
    if (ssid) nj_hex (ssid, strlen (ssid), &hex);
    old = nj_old_hotspot (n, d, hex.s, band, channel);
    if (old) {
        c = nk_settings (n->k, old, 0);
        rc = password && nj_protect (c, mode, can, password);
    } else {
        c = nm_conn_new ();
        nm_setting_add (c, nm_section_named ("connection"));
        nm_put (c, "connection", "id", name ? name : (id = ne_free_id (n, "Hotspot")));
        nm_put (c, "connection", "autoconnect", "false");
        nm_setting_add (c, nm_section_named (NJ_WIFI));
        nm_put (c, NJ_WIFI, "mode", mode);
        if (band) nm_put (c, NJ_WIFI, "band", band);
        if (channel) nm_put (c, NJ_WIFI, "channel", channel);
        if (!ssid) {
            snprintf (own, sizeof own, "Hotspot-%.24s", !uname (&u) ? u.nodename : "");
            nj_hex (own, strlen (own), &hex);
        }
        nm_put (c, NJ_WIFI, "ssid", hex.s);
        rc = nj_protect (c, mode, can, password);
        nm_setting_add (c, nm_section_named ("ipv4"));
        nm_put (c, "ipv4", "method", "shared");
        nm_setting_add (c, nm_section_named ("ipv6"));
        nm_put (c, "ipv6", "method", "ignore");
        nm_put (c, "ipv6", "addr-gen-mode", "3");
        nm_setting_add (c, nm_section_named ("proxy"));
    }
    free (hex.s);
    free (id);
    if (rc) { if (!old) nm_conn_free (c); return NC_FAILED; }
    ne_begin (&x, n);
    ne_agent (&x);
    x.after = "Hint: \"nmcli dev wifi show-password\" shows the Wi-Fi name and password.";
    if (old) rc = nj_again (&x, old, c, d->path, "/");
    else {
        if (ne_activate (&x, NULL, d->path, "/", c)) { nc_error ("%s has not become a hotspot: %s", nl_name (d), n->k->error); rc = NC_NO_START; }
        else rc = ne_device_up (&x);
        nm_conn_free (c);
    }
    ne_free (&x);
    return rc;
}
