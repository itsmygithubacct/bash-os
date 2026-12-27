/* SPDX-License-Identifier: MIT */
/* Wi-Fi: which networks there are, and joining one. The login is the work of wpa_supplicant; each radio has one of its own,
   which is told what to do through its control socket. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/nl80211.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NW_DIR "/run/NetworkManager/wpa"
#define NW_JOIN 25000                              /* ms, to find the network and to log in */
#define NW_LOST 15000                              /* it may come back for so long */
#define NW_MOST 512                                /* networks */
#define NW_SEC "802-11-wireless-security"
#define NW_EAP "802-1x"
#define NW_WIFI "802-11-wireless"
enum { NW_IDLE, NW_ASKING, NW_JOINING, NW_JOINED };
struct nw_ap { struct no_obj *obj; unsigned char mac[6]; char ssid[65]; unsigned flags, wpa, rsn, freq, rate, mode; int level, seen; };
/* WIRED: only for the login of a cable, as long as it is connected. LATE: the login begins as soon as it is up.
   PEER: the device for Wi-Fi Direct. LOOKED: it has seen what there is once. POLL: when to ask for the quality again.
   ASK: for commands and their answers; HEAR: what it tells by itself. PHASE: of the connection. UNTIL: when it has to be there. */
struct nw_radio { pid_t pid; int ask, hear, up, phase, scanning, fresh, wait; int64_t began, next, until, lost; char own[2][108]; struct nw_ap *ap; size_t aps; struct nw_ap *at; int looked, polls, off, wired, late; char link[16]; int64_t poll; struct no_obj *peer; };

/* --- talking to it -------------------------------------------------------- */

static int
nw_socket (struct nw_radio *r, const char *link, int which)
{
    struct sockaddr_un me = { .sun_family = AF_UNIX }, it = { .sun_family = AF_UNIX };
    int s = socket (AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    snprintf (r->own[which], sizeof r->own[which], NW_DIR "/.%s-%d", link, which);
    snprintf (me.sun_path, sizeof me.sun_path, "%s", r->own[which]);
    snprintf (it.sun_path, sizeof it.sun_path, NW_DIR "/%s", link);
    unlink (me.sun_path);
    if (bind (s, (struct sockaddr *) &me, sizeof me) || connect (s, (struct sockaddr *) &it, sizeof it)) { close (s); unlink (me.sun_path); return -1; }
    return s;
}

/* The answer goes to TO. -1: there was none, or it is FAIL. */
static int
nw_say (struct nw_radio *r, const char *what, char *to, size_t max)
{
    char small[256];
    struct pollfd p = { r->ask, POLLIN, 0 };
    ssize_t n;
    if (!to) { to = small; max = sizeof small; }
    *to = 0;
    if (r->ask < 0) return -1;
    while (recv (r->ask, to, max - 1, MSG_DONTWAIT) > 0) ;             /* one that came too late */
    *to = 0;
    if (send (r->ask, what, strlen (what), 0) < 0 || poll (&p, 1, 2000) <= 0 || (n = recv (r->ask, to, max - 1, 0)) < 0) return -1;
    to[n] = 0;
    return !strncmp (to, "FAIL", 4) || !strncmp (to, "UNKNOWN COMMAND", 15) ? -1 : 0;
}

__attribute__ ((format (printf, 2, 3))) static int
nw_tell (struct nw_radio *r, const char *format, ...)
{
    char line[1024];
    va_list a;
    int n, bad;
    va_start (a, format);
    n = vsnprintf (line, sizeof line, format, a);
    va_end (a);
    bad = n >= (int) sizeof line || nw_say (r, line, NULL, 0);
    explicit_bzero (line, sizeof line);
    return bad ? -1 : 0;
}

/* The value of KEY in lines of KEY=VALUE. */
static const char *
nw_line (const char *text, const char *key, char *to, size_t max)
{
    size_t n = strlen (key);
    *to = 0;
    for (const char *p = text; p; p = strchr (p, '\n'), p = p ? p + 1 : NULL)
        if (!strncmp (p, key, n) && p[n] == '=') { snprintf (to, max, "%.*s", (int) strcspn (p + n + 1, "\n"), p + n + 1); return to; }
    return NULL;
}

/* --- the networks --------------------------------------------------------- */

static unsigned
nw_cipher (const unsigned char *s, int pair)
{
    static const unsigned bit[14] = { [1] = 1, [2] = 4, [4] = 8, [5] = 2 };
    return s[3] < 14 ? bit[s[3]] << (pair ? 0 : 4) : 0;
}

/* What an RSN element, or the older one of WPA, asks for: bits as on D-Bus. */
static unsigned
nw_suites (const unsigned char *p, size_t n, int rsn)
{
    unsigned is = 0;
    size_t k;
    if (n < 6) return 0;
    is |= nw_cipher (p + 2, 0) << 0;
    p += 6; n -= 6;
    for (int round = 0; round < 2; round++) {
        if (n < 2) return is;
        k = p[0] | p[1] << 8;
        p += 2; n -= 2;
        for (; k && n >= 4; k--, p += 4, n -= 4) {
            if (!round) { is |= nw_cipher (p, 1); continue; }
            switch (p[3]) {
            case 1: case 3: case 5: is |= 0x200; break;
            case 2: case 4: case 6: is |= 0x100; break;
            case 8: case 9: is |= rsn ? 0x400 : 0; break;
            case 11: case 12: is |= rsn ? 0x2000 : 0; break;
            case 18: is |= rsn ? 0x800 : 0; break;
            }
        }
        if (k) return is;
    }
    return is;
}

static void
nw_elements (struct nw_ap *a, const char *hex)
{
    static const unsigned char wpa[4] = { 0, 0x50, 0xf2, 1 }, owe[4] = { 0x50, 0x6f, 0x9a, 0x1c };
    unsigned char ie[2048];
    size_t n = 0;
    unsigned x;
    while (n < sizeof ie && sscanf (hex, "%2x", &x) == 1 && hex[1]) { ie[n++] = x; hex += 2; }
    for (size_t i = 0; i + 2 <= n && i + 2 + ie[i + 1] <= n; i += 2 + ie[i + 1]) {
        const unsigned char *p = ie + i + 2;
        size_t len = ie[i + 1];
        if (ie[i] == 1 || ie[i] == 50) for (size_t k = 0; k < len; k++) { unsigned rate = (p[k] & 127) * 500; if ((p[k] & 127) < 109 && rate > a->rate) a->rate = rate; }
        if (ie[i] == 48) a->rsn |= nw_suites (p, len, 1);
        if (ie[i] == 221 && len >= 4 && !memcmp (p, wpa, 4)) a->wpa |= nw_suites (p + 4, len - 4, 0);
        if (ie[i] == 221 && len >= 4 && !memcmp (p, owe, 4)) a->rsn |= 0x1000;
    }
}

/* wpa_supplicant writes a name as text, with \xNN and some short forms. */
static void
nw_ssid (const char *s, char to[65])
{
    int n = 0;
    while (*s && n < 32) {
        unsigned x = (unsigned char) *s++;
        if (x == '\\') {
            char c = *s ? *s++ : '\\';
            x = c == 'n' ? '\n' : c == 'r' ? '\r' : c == 't' ? '\t' : c == 'e' ? 27 : (unsigned char) c;
            if (c == 'x' && sscanf (s, "%2x", &x) == 1) s += 2;
        }
        sprintf (to + 2 * n++, "%02x", x);
    }
    to[2 * n] = 0;
}

static int
nw_strength (int level)
{
    int s = (level + 100) * 100 / 60;
    return s < 0 ? 0 : s > 100 ? 100 : s;
}

static void
nw_ap_show (struct nd *d, struct nd_dev *v, struct nw_ap *a, int age)
{
    char text[64];
    struct timespec t;
    if (!a->obj) {
        struct nb_out o = { 0 };
        size_t mark;
        snprintf (text, sizeof text, ND_PATH "/AccessPoint/%d", ++d->next_ap);
        a->obj = no_add (&d->tree, text, ".AccessPoint", v);
        mark = nb_array (&o, 'y');
        for (const char *s = a->ssid; *s; s += 2) { unsigned x; sscanf (s, "%2x", &x); nb_u8 (&o, x); }
        nb_end (&o, mark);
        no_put (a->obj, "Ssid", &o);
        free (o.d);
        snprintf (text, sizeof text, "%02X:%02X:%02X:%02X:%02X:%02X", a->mac[0], a->mac[1], a->mac[2], a->mac[3], a->mac[4], a->mac[5]);
        no_text (a->obj, "HwAddress", text);
    }
    clock_gettime (CLOCK_BOOTTIME, &t);
    no_number (a->obj, "Flags", a->flags); no_number (a->obj, "WpaFlags", a->wpa); no_number (a->obj, "RsnFlags", a->rsn);
    no_number (a->obj, "Frequency", a->freq); no_number (a->obj, "Mode", a->mode); no_number (a->obj, "MaxBitrate", a->rate);
    no_number (a->obj, "Strength", nw_strength (a->level));
    if (age >= 0) no_number (a->obj, "LastSeen", t.tv_sec - age);
}

static void
nw_ap_signal (struct nd *d, struct nd_dev *v, struct no_obj *ap, const char *name)
{
    struct nb_msg *m = no_signal (v->obj, ND_NAME ".Device.Wireless", name, "o");
    nb_text (&m->body, ap->path);
    no_send_all (&d->tree, m);
}

static void
nw_list (struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    char **path = calloc (r->aps + 1, sizeof *path);
    size_t n = 0;
    if (!path) abort ();
    for (size_t i = 0; i < r->aps; i++) if (r->ap[i].obj) path[n++] = r->ap[i].obj->path;
    no_paths (v->obj, "AccessPoints", path, n);
    free (path);
}

static void
nw_ap_drop (struct nd *d, struct nd_dev *v, size_t i)
{
    struct nw_radio *r = v->wifi;
    struct no_obj *o = r->ap[i].obj;
    memmove (r->ap + i, r->ap + i + 1, (--r->aps - i) * sizeof *r->ap);
    if (r->at == r->ap + i) r->at = NULL; else if (r->at > r->ap + i) r->at--;
    nw_list (v);
    if (!o) return;
    if (!d->leaving) nw_ap_signal (d, v, o, "AccessPointRemoved");
    no_remove (&d->tree, o);
}

/* Reads all the networks it knows of now. */
static void
nw_look (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    char what[32] = "BSS FIRST", *text = malloc (16384), word[4096], id[16];
    int any = 0;
    if (!text) abort ();
    r->fresh = 0;
    for (size_t i = 0; i < r->aps; i++) r->ap[i].seen = 0;
    for (int turns = 0; turns < NW_MOST && !nw_say (r, what, text, 16384) && nw_line (text, "id", id, sizeof id); turns++) {
        struct nw_ap a = { 0 }, *to = NULL;
        unsigned can;
        int age;
        size_t at = r->at ? (size_t) (r->at - r->ap) : SIZE_MAX;
        snprintf (what, sizeof what, "BSS NEXT-%s", id);
        if (!nw_line (text, "bssid", word, sizeof word) || nm_parse_mac (word, a.mac, 6) != 6) continue;
        nw_ssid (nw_line (text, "ssid", word, sizeof word) ? word : "", a.ssid);
        can = strtoul (nw_line (text, "capabilities", word, sizeof word) ? word : "0", NULL, 0);
        a.flags = can & 16 ? 1 : 0;
        a.mode = can & 2 ? 1 : 2;
        a.freq = atoi (nw_line (text, "freq", word, sizeof word) ? word : "0");
        a.level = atoi (nw_line (text, "level", word, sizeof word) ? word : "-100");
        age = atoi (nw_line (text, "age", word, sizeof word) ? word : "0");
        if (nw_line (text, "ie", word, sizeof word)) nw_elements (&a, word);
        for (size_t i = 0; i < r->aps && !to; i++) if (!memcmp (r->ap[i].mac, a.mac, 6) && !strcmp (r->ap[i].ssid, a.ssid)) to = r->ap + i;
        if (!to) {
            if (!(r->ap = realloc (r->ap, (r->aps + 1) * sizeof *r->ap))) abort ();
            if (at != SIZE_MAX) r->at = r->ap + at;
            to = r->ap + r->aps++;
            any = 1;
        } else a.obj = to->obj;
        *to = a;
        to->seen = 1;
        nw_ap_show (d, v, to, age);
        if (any == 1) { nw_list (v); no_announce (&d->tree); nw_ap_signal (d, v, to->obj, "AccessPointAdded"); any = 2; }
    }
    for (size_t i = r->aps; i-- > 0; ) if (!r->ap[i].seen && r->ap + i != r->at) { nw_ap_drop (d, v, i); any = 1; }
    free (text);
    if (any) nd_available (d);
}

/* Can C be used with the network A? */
static int
nw_match (const struct nw_ap *a, const struct nm_conn *c)
{
    const char *ssid = nm_text (c, NW_WIFI, "ssid"), *mode = nm_text (c, NW_WIFI, "mode"), *band = nm_text (c, NW_WIFI, "band"), *key = nm_text (c, NW_SEC, "key-mgmt"), *mac = nm_text (c, NW_WIFI, "bssid");
    unsigned char want[6];
    int any = a->wpa | a->rsn;
    if (!ssid || strcasecmp (ssid, a->ssid)) return 0;
    if (mode && ((!strcmp (mode, "adhoc")) != (a->mode == 1))) return 0;
    if (mac && *mac && nm_parse_mac (mac, want, 6) == 6 && memcmp (want, a->mac, 6)) return 0;
    if (band && ((!strcmp (band, "bg") && a->freq > 3000) || (!strcmp (band, "a") && a->freq < 4000))) return 0;
    if (!nm_setting_get (c, NW_SEC)) return !(any & ~0x1000) && !(a->flags & 1);
    if (!key) return 1;
    if (!strcmp (key, "none")) return !any && a->flags & 1;
    if (!strcmp (key, "ieee8021x")) return !any && a->flags & 1;
    if (!strcmp (key, "wpa-psk")) return (any & 0x500) != 0;
    if (!strcmp (key, "sae")) return (any & 0x400) != 0;
    if (!strcmp (key, "owe")) return (any & 0x1800) != 0;
    if (!strcmp (key, "wpa-eap-suite-b-192")) return (any & 0x2000) != 0;
    return (any & 0x200) != 0;
}

static struct nw_ap *
nw_find (const struct nd_dev *v, const struct nm_conn *c)
{
    struct nw_radio *r = v->wifi;
    struct nw_ap *best = NULL;
    for (size_t i = 0; r && i < r->aps; i++) if (nw_match (r->ap + i, c) && (!best || r->ap[i].level > best->level)) best = r->ap + i;
    return best;
}

/* Is C something for now? By itself only what is there, or what makes the network. */
int
nw_there (const struct nd_dev *v, const struct nm_conn *c, int itself)
{
    const char *mode = nm_text (c, NW_WIFI, "mode"), *hidden = nm_text (c, NW_WIFI, "hidden");
    if (!v->wifi || !((struct nw_radio *) v->wifi)->up) return 0;
    if (mode && (!strcmp (mode, "ap") || (!strcmp (mode, "adhoc") && !itself))) return 1;
    return (hidden && !strcmp (hidden, "true")) || nw_find (v, c);
}

/* What is not said in C but follows from the network with the path OBJECT. */
void
nw_complete (struct nm_conn *c, const struct nd_dev *v, const char *object)
{
    struct nw_radio *r = v->wifi;
    struct nw_ap *a = NULL;
    const char *had;
    char name[33];
    int n = 0;
    for (size_t i = 0; r && object && i < r->aps; i++) if (r->ap[i].obj && !strcmp (r->ap[i].obj->path, object)) a = r->ap + i;
    if (a && (!(had = nm_text (c, NW_WIFI, "ssid")) || !*had)) nm_put (c, NW_WIFI, "ssid", a->ssid);
    if (a && !nm_value_get (c, NW_WIFI, "mode")) nm_put (c, NW_WIFI, "mode", a->mode == 1 ? "adhoc" : "infrastructure");
    if (!(had = nm_text (c, "connection", "id")) || !*had) {
        had = nm_text (c, NW_WIFI, "ssid");
        for (; had && had[0] && had[1] && n < 32; had += 2) { unsigned x; sscanf (had, "%2x", &x); name[n++] = x; }
        name[n] = 0;
        if (n && nb_utf8_ok (name, n)) nm_put (c, "connection", "id", name);
    }
    if (!a || !(a->flags & 1 || a->wpa | a->rsn) || a->rsn == 0x1000) return;
    if (!(had = nm_text (c, NW_SEC, "key-mgmt")) || !*had) {
        unsigned any = a->wpa | a->rsn;
        if (any & 0x100) { nm_put (c, NW_SEC, "key-mgmt", "wpa-psk"); if (!nm_value_get (c, NW_SEC, "auth-alg")) nm_put (c, NW_SEC, "auth-alg", "open"); }
        else if (any & 0x400) nm_put (c, NW_SEC, "key-mgmt", "sae");
        else if (any & 0x800) nm_put (c, NW_SEC, "key-mgmt", "owe");
        else if (!any) nm_put (c, NW_SEC, "key-mgmt", "none");
    }
}

/* --- access points a connection has been used with ----------------------- */

#define NW_MET "/var/lib/NetworkManager/seen-bssids"
void
nw_met (struct nd *d, struct nd_conn *c, const char *mac)
{
    char line[4096], *new;
    FILE *f;
    if (!mac) {
        if (!(f = fopen (NW_MET, "re"))) return;
        while (fgets (line, sizeof line, f)) {
            char *eq = strchr (line, '=');
            if (!eq) continue;
            *eq++ = 0;
            eq[strcspn (eq, "\r\n")] = 0;
            if (!(c = nd_conn_find (d, line)) || strspn (eq, "0123456789ABCDEFabcdef:,") != strlen (eq) || strlen (eq) % 18) continue;
            free (c->met);
            if (!(c->met = strdup (eq))) abort ();
        }
        fclose (f);
        return;
    }
    if (c->met && strstr (c->met, mac)) return;
    if (asprintf (&new, "%s,%s", mac, c->met ? c->met : "") < 0) abort ();
    if (strlen (new) > 18 * 30) new[18 * 30] = 0;      /* the latest ones */
    free (c->met);
    c->met = new;
    mkdir ("/var/lib/NetworkManager", 0700);
    if (!(f = fopen (NW_MET ".new", "we"))) return;
    fputs ("[seen-bssids]\n", f);
    for (size_t i = 0; i < d->conns; i++) if (d->conn[i]->met) fprintf (f, "%s=%s\n", nm_text (d->conn[i]->c, "connection", "uuid"), d->conn[i]->met);
    if (fclose (f) || rename (NW_MET ".new", NW_MET)) unlink (NW_MET ".new");
}

/* --- Wi-Fi Direct -------------------------------------------------------- */

struct no_obj *
nw_peer (const struct nd_dev *v)
{
    return v->wifi ? ((struct nw_radio *) v->wifi)->peer : NULL;
}

static void
nw_peer_state (struct nd *d, struct no_obj *o, unsigned state, unsigned reason)
{
    unsigned old = no_get_number (o, "State");
    struct nb_out x = { 0 };
    struct nb_msg *m;
    if (old == state) return;
    no_number (o, "State", state);
    nb_u32 (&x, state); nb_u32 (&x, reason);
    no_put (o, "StateReason", &x);
    free (x.d);
    no_flush (&d->tree);
    m = no_signal (o, ND_NAME ".Device", "StateChanged", "uuu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, old); nb_u32 (&m->body, reason);
    no_send_all (&d->tree, m);
}

static void
nw_peer_new (struct nd *d, struct nw_radio *r, const char *link)
{
    char text[128];
    struct nb_msg *m;
    if (r->peer) { nw_peer_state (d, r->peer, 30, 0); return; }
    snprintf (text, sizeof text, NW_DIR "/p2p-dev-%s", link);
    if (access (text, F_OK)) return;               /* the radio cannot do it */
    snprintf (text, sizeof text, ND_PATH "/Devices/%d", ++d->next_dev);
    r->peer = no_add (&d->tree, text, ".Device|.Device.Statistics|.Device.WifiP2P", NULL);
    no_number (r->peer, "DeviceType", 30); no_number (r->peer, "Autoconnect", 1); no_number (r->peer, "Capabilities", 1); no_number (r->peer, "Managed", 1); no_number (r->peer, "Real", 1);
    no_number (r->peer, "Ip4Connectivity", 1); no_number (r->peer, "Ip6Connectivity", 1); no_number (r->peer, "State", 10);
    snprintf (text, sizeof text, "p2p-dev-%s", link);
    no_text (r->peer, "Interface", text);
    snprintf (text, sizeof text, "/virtual/device/placeholder/%d", ++d->next_virtual);
    no_text (r->peer, "Udi", text);
    nd_list (d);
    no_announce (&d->tree);
    m = no_signal (d->manager, ND_NAME, "DeviceAdded", "o");
    nb_text (&m->body, r->peer->path);
    no_send_all (&d->tree, m);
    nw_peer_state (d, r->peer, 20, 2);
    nw_peer_state (d, r->peer, 30, 0);
}

static void
nw_peer_drop (struct nd *d, struct nw_radio *r)
{
    struct nb_msg *m;
    struct no_obj *o = r->peer;
    if (!o) return;
    nw_peer_state (d, o, 10, 71);
    r->peer = NULL;
    nd_list (d);
    m = no_signal (d->manager, ND_NAME, "DeviceRemoved", "o");
    nb_text (&m->body, o->path);
    no_send_all (&d->tree, m);
    no_remove (&d->tree, o);
}

/* --- the program ---------------------------------------------------------- */

static void
nw_hear (struct nd *d, int fd, int add)
{
    struct epoll_event e = { .events = EPOLLIN, .data.fd = fd };
    epoll_ctl (d->more, add ? EPOLL_CTL_ADD : EPOLL_CTL_DEL, fd, &e);
}

static const char *const nw_certs[] = { "ca_cert", "client_cert", "private_key", "ca_cert2", "client_cert2", "private_key2" };

/* What was written for the supplicant is not needed any more. */
static void
nw_certs_gone (const struct nw_radio *r)
{
    char path[96];
    for (size_t i = 0; i < sizeof nw_certs / sizeof *nw_certs; i++) { snprintf (path, sizeof path, NW_DIR "/.%s.%s", r->link, nw_certs[i]); unlink (path); }
}

static void
nw_close (struct nd *d, struct nw_radio *r)
{
    if (r->hear >= 0) { nw_hear (d, r->hear, 0); close (r->hear); unlink (r->own[1]); }
    if (r->ask >= 0) { close (r->ask); unlink (r->own[0]); }
    r->ask = r->hear = -1;
    r->up = 0;
    nw_certs_gone (r);
}

/* It is there: how it is to work. */
static void
nw_ready (struct nd *d, struct nd_dev *v, const char *link)
{
    struct nw_radio *r = v->wifi;
    if ((r->ask = nw_socket (r, link, 0)) < 0) return;
    if (nw_tell (r, "PING") || (r->hear = nw_socket (r, link, 1)) < 0) { nw_close (d, r); return; }
    if (send (r->hear, "ATTACH", 6, 0) < 0) { nw_close (d, r); return; }
    nw_hear (d, r->hear, 1);
    r->up = 1;
    if (r->wired) { nw_tell (r, "AP_SCAN 0"); return; }
    nw_peer_new (d, r, link);
    nw_tell (r, "SET bss_expiration_age 250");
    nw_tell (r, "SET bss_expiration_scan_count 2");
    nw_tell (r, "SET pmf 1");
    nw_tell (r, "SET sae_pwe 2");
    nw_tell (r, "SET dot11RSNAConfigPMKLifetime 604800");
    r->wait = 3000;
    r->next = nd_now ();
    nw_look (d, v);
}

/* A supplicant for the radio V. -1: there is none on this machine. */
int
nw_start (struct nd *d, struct nd_dev *v, const char *link)
{
    char path[64], old[108];
    char *arg[] = { NULL, (char *) "-i", (char *) link, (char *) "-D", (char *) "nl80211,wext", (char *) "-C", (char *) NW_DIR, (char *) "-qq", NULL };
    struct nw_radio *r = v->wifi;
    struct stat s;

    if (r && !r->off) return 0;
    if (r) nw_stop (d, v);
    if (!nh_program ("wpa_supplicant", path)) return -1;
    if (!(r = calloc (1, sizeof *r))) abort ();
    r->ask = r->hear = -1;
    r->wired = v->type != ND_WIFI;
    snprintf (r->link, sizeof r->link, "%s", link);
    if (r->wired) arg[4] = (char *) "wired";
    v->wifi = r;
    mkdir ("/run/NetworkManager", 0755);
    mkdir (NW_DIR, 0700);
    snprintf (old, sizeof old, NW_DIR "/%s", link);
    if (!stat (old, &s)) {                         /* one that has outlived its service */
        if ((r->ask = nw_socket (r, link, 0)) >= 0) { nw_tell (r, "TERMINATE"); close (r->ask); r->ask = -1; for (int i = 0; i < 100 && !access (old, F_OK); i++) usleep (10000); }
        unlink (old);
    }
    arg[0] = path;
    r->began = nd_now ();
    if ((r->pid = nh_spawn (path, arg, -1)) < 0) { fprintf (stderr, "NetworkManager: %s: %s\n", path, strerror (errno)); r->pid = 0; }
    return 0;
}

void
nw_stop (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    if (!r) return;
    while (r->aps) nw_ap_drop (d, v, r->aps - 1);
    nw_peer_drop (d, r);
    nw_close (d, r);
    if (r->pid > 0) nh_end (r->pid);
    free (r->ap);
    free (r);
    v->wifi = NULL;
    if (v->type == ND_WIFI) no_text (v->obj, "ActiveAccessPoint", "/");
}

void
nw_off (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    if (!r || r->off) return;
    while (r->aps) nw_ap_drop (d, v, r->aps - 1);
    nw_close (d, r);
    if (r->pid > 0) nh_end (r->pid);
    r->pid = 0;
    r->off = 1;
    if (r->peer) nw_peer_state (d, r->peer, 20, 10);
}

/* --- joining a network ---------------------------------------------------- */

static void
nw_at (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    char text[4096], word[64];
    unsigned char mac[6];
    r->at = NULL;
    if (!nw_say (r, "STATUS", text, sizeof text) && nw_line (text, "bssid", word, sizeof word) && nm_parse_mac (word, mac, 6) == 6)
        for (size_t i = 0; i < r->aps; i++) if (!memcmp (r->ap[i].mac, mac, 6) && !strcasecmp (r->ap[i].ssid, nm_text (v->applied, NW_WIFI, "ssid"))) r->at = r->ap + i;
    no_text (v->obj, "ActiveAccessPoint", r->at ? r->at->obj->path : "/");
    if (r->at) no_text (v->active, "SpecificObject", r->at->obj->path);
    if (!nw_say (r, "SIGNAL_POLL", text, sizeof text)) {
        if (nw_line (text, "LINKSPEED", word, sizeof word) && atoi (word) > 0) no_number (v->obj, "Bitrate", strtoul (word, NULL, 10) * 1000);
        if (r->at && nw_line (text, "RSSI", word, sizeof word) && atoi (word) < 0 && atoi (word) > -200) { r->at->level = atoi (word); nw_ap_show (d, v, r->at, -1); }
    }
}

/* The words of LIST, "a;b" or "a,b", in capitals and with blanks between them. */
static void
nw_words (const struct nm_conn *c, const char *prop, char *to, size_t max)
{
    const struct nm_value *x = nm_value_get (c, NW_SEC, prop);
    size_t at = 0;
    *to = 0;
    for (size_t i = 0; x && i < x->n; i++) at += snprintf (to + at, at < max ? max - at : 0, "%s%s", at ? " " : "", x->item[i]);
    for (char *p = to; *p; p++) *p = *p == ',' || *p == ';' ? ' ' : *p >= 'a' && *p <= 'z' ? *p - 32 : *p;
}

static int
nw_channel (const char *band, int64_t channel)
{
    int five = band && !strcmp (band, "a");
    if (channel <= 0) return five ? 5180 : 2437;
    if (!five) return channel == 14 ? 2484 : 2407 + 5 * channel;
    return channel >= 182 ? 4000 + 5 * channel : 5000 + 5 * channel;
}

/* A text that may hold anything goes as hex. Empty: nothing is sent. */
static int
nw_hex (struct nw_radio *r, const char *id, const char *key, const char *text)
{
    size_t n = text ? strlen (text) : 0;
    char *line;
    int bad, at;
    if (!n) return 0;
    if (!(line = malloc (2 * n + 128))) abort ();
    at = sprintf (line, "SET_NETWORK %s %s ", id, key);
    for (size_t i = 0; i < n; i++) at += sprintf (line + at, "%02x", (unsigned char) text[i]);
    bad = nw_say (r, line, NULL, 0);
    explicit_bzero (line, at);
    free (line);
    return bad;
}

/* A certificate or a key: the name of its file, or what is in it, which goes to a file of its own as long as it is used. */
static int
nw_cert (struct nw_radio *r, const char *id, const char *key, const char *text)
{
    static const char data[] = "data:;base64,", digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char path[96];
    unsigned bits = 0, have = 0;
    int fd;
    FILE *f;
    if (!text || !*text) return 0;
    if (!strncmp (text, "file://", 7)) text += 7;
    if (!strncmp (text, "pkcs11:", 7)) { fprintf (stderr, "NetworkManager: certificates in a token cannot be used yet\n"); return -1; }
    if (strncmp (text, data, sizeof data - 1)) return nw_hex (r, id, key, text);
    snprintf (path, sizeof path, NW_DIR "/.%s.%s", r->link, key);
    unlink (path);
    if ((fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) < 0) return -1;
    if (!(f = fdopen (fd, "w"))) { close (fd); return -1; }
    for (const char *b = text + sizeof data - 1, *g; *b && (g = strchr (digits, *b)); b++) { bits = bits << 6 | (g - digits); if ((have += 6) >= 8) fputc (bits >> (have -= 8) & 255, f); }
    if (fclose (f)) return -1;
    return nw_hex (r, id, key, path);
}

static void
nw_upper (const char *from, char *to, size_t max)
{
    size_t n = 0;
    for (; from && from[n] && n + 1 < max; n++) to[n] = from[n] >= 'a' && from[n] <= 'z' ? from[n] - 32 : from[n];
    to[n] = 0;
}

/* The login with a name, 802.1X. */
static int
nw_eap (struct nw_radio *r, const struct nm_conn *c, const char *id)
{
    static const struct { const char *to, *from; int cert; } same[] = {
        { "identity", "identity", 0 }, { "anonymous_identity", "anonymous-identity", 0 }, { "pac_file", "pac-file", 0 }, { "ca_cert", "ca-cert", 1 }, { "ca_path", "ca-path", 0 },
        { "subject_match", "subject-match", 0 }, { "domain_suffix_match", "domain-suffix-match", 0 }, { "domain_match", "domain-match", 0 }, { "client_cert", "client-cert", 1 },
        { "private_key", "private-key", 1 }, { "private_key_passwd", "private-key-password", 0 }, { "ca_cert2", "phase2-ca-cert", 1 }, { "ca_path2", "phase2-ca-path", 0 },
        { "subject_match2", "phase2-subject-match", 0 }, { "domain_suffix_match2", "phase2-domain-suffix-match", 0 }, { "domain_match2", "phase2-domain-match", 0 },
        { "client_cert2", "phase2-client-cert", 1 }, { "private_key2", "phase2-private-key", 1 }, { "private_key2_passwd", "phase2-private-key-password", 0 }, { "pin", "pin", 0 },
        { "openssl_ciphers", "openssl-ciphers", 0 } };
    static const struct { unsigned flag; const char *word; } tls[] = { { 1, "tls_disable_tlsv1_0=1" }, { 2, "tls_disable_tlsv1_1=1" }, { 4, "tls_disable_tlsv1_2=1" }, { 8, "tls_disable_time_checks=1" },
        { 16, "tls_disable_tlsv1_3=1" }, { 32, "tls_disable_tlsv1_0=0" }, { 64, "tls_disable_tlsv1_1=0" }, { 128, "tls_disable_tlsv1_2=0" }, { 256, "tls_disable_tlsv1_3=0" } };
    static const char *const first[][2] = { { "peapver", "phase1-peapver" }, { "peaplabel", "phase1-peaplabel" }, { "fast_provisioning", "phase1-fast-provisioning" } };
    const struct nm_value *x = nm_value_get (c, NW_EAP, "eap");
    unsigned flags = nm_number (c, NW_EAP, "phase1-auth-flags");
    char line[512] = "", word[64];
    const char *t;
    size_t at = 0;
    int bad = 0;

    for (size_t i = 0; x && i < x->n && at < sizeof line - 16; i++) { nw_upper (x->item[i], word, sizeof word); at += snprintf (line + at, sizeof line - at, "%s%s", at ? " " : "", word); }
    if (*line) bad |= nw_tell (r, "SET_NETWORK %s eap %s", id, line);
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) {
        t = nm_text (c, NW_EAP, same[i].from);
        bad |= same[i].cert ? nw_cert (r, id, same[i].to, t) : nw_hex (r, id, same[i].to, t);
    }
    if (nm_number (c, NW_EAP, "system-ca-certs")) { bad |= nw_hex (r, id, "ca_path", "/etc/ssl/certs"); if (nm_value_get (c, NW_EAP, "phase2-auth")) bad |= nw_hex (r, id, "ca_path2", "/etc/ssl/certs"); }
    for (int two = 0; two < 2; two++) {
        x = nm_value_get (c, NW_EAP, two ? "phase2-altsubject-matches" : "altsubject-matches");
        at = 0;
        *line = 0;
        for (size_t i = 0; x && i < x->n && at < sizeof line; i++) at += snprintf (line + at, sizeof line - at, "%s%s", at ? ";" : "", x->item[i]);
        bad |= nw_hex (r, id, two ? "altsubject_match2" : "altsubject_match", line);
    }
    at = 0;
    *line = 0;
    for (int i = 0; i < 3; i++) if ((t = nm_text (c, NW_EAP, first[i][1])) && *t) at += snprintf (line + at, sizeof line - at, "%s%s=%s", at ? " " : "", first[i][0], t);
    for (size_t i = 0; i < sizeof tls / sizeof *tls; i++) if (flags & tls[i].flag) at += snprintf (line + at, sizeof line - at, "%s%s", at ? " " : "", tls[i].word);
    if (*line) bad |= nw_tell (r, "SET_NETWORK %s phase1 \"%s\"", id, line);
    if ((t = nm_text (c, NW_EAP, "phase2-auth")) && *t) { nw_upper (t, word, sizeof word); bad |= nw_tell (r, "SET_NETWORK %s phase2 \"auth=%s\"", id, word); }
    else if ((t = nm_text (c, NW_EAP, "phase2-autheap")) && *t) { nw_upper (t, word, sizeof word); bad |= nw_tell (r, "SET_NETWORK %s phase2 \"autheap=%s\"", id, word); }
    bad |= nw_hex (r, id, "password", nm_text (c, NW_EAP, "password"));
    nw_tell (r, "SET_NETWORK %s fragment_size 1266", id);
    return bad;
}

/* Tells the supplicant all about the network. */
static int
nw_join (struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    const struct nm_conn *c = v->applied;
    const char *key = nm_text (c, NW_SEC, "key-mgmt"), *mode = nm_text (c, NW_WIFI, "mode"), *band = nm_text (c, NW_WIFI, "band"), *psk = nm_text (c, NW_SEC, "psk"), *mac = nm_text (c, NW_WIFI, "bssid"), *t;
    int ap = mode && !strcmp (mode, "ap"), bad, pmf = nm_number (c, NW_SEC, "pmf");
    int64_t channel = nm_number (c, NW_WIFI, "channel");
    char id[32], word[128];

    if (!r || !r->up) return -1;
    if (!r->wired && nw_find (v, c)) no_text (v->active, "SpecificObject", nw_find (v, c)->obj->path);
    nw_tell (r, "REMOVE_NETWORK all");
    if (nw_say (r, "ADD_NETWORK", id, sizeof id)) return -1;
    id[strcspn (id, "\n")] = 0;
#define SET(...) nw_tell (r, "SET_NETWORK " __VA_ARGS__)
    if (r->wired) {
        bad = SET ("%s key_mgmt IEEE8021X", id) | SET ("%s eapol_flags 0", id) | nw_eap (r, c, id);
        if (bad) fprintf (stderr, "NetworkManager: %s: wpa_supplicant does not take this login\n", no_get_text (v->obj, "Interface"));
        r->phase = NW_JOINING;
        r->until = nd_now () + (nm_number (c, NW_EAP, "auth-timeout") > 0 ? nm_number (c, NW_EAP, "auth-timeout") * 1000 : NW_JOIN);
        return bad ? -1 : nw_tell (r, "SELECT_NETWORK %s", id);
    }
    if (nm_number (c, NW_WIFI, "powersave") == 2 || nm_number (c, NW_WIFI, "powersave") == 3) {
        struct nn_info i = { .n = 0 };
        nn_add32 (&i, NL80211_ATTR_IFINDEX, v->index);
        nn_add32 (&i, NL80211_ATTR_PS_STATE, nm_number (c, NW_WIFI, "powersave") == 3 ? NL80211_PS_ENABLED : NL80211_PS_DISABLED);
        nn_tell ("nl80211", NL80211_CMD_SET_POWER_SAVE, 0, &i);          /* not every radio can */
    }
    bad = SET ("%s ssid %s", id, nm_text (c, NW_WIFI, "ssid"));
    if (ap) { bad |= SET ("%s mode 2", id); bad |= SET ("%s frequency %d", id, nw_channel (band, channel)); SET ("%s disable_ht40 1", id); }
    else {
        SET ("%s scan_ssid 1", id);
        if (mode && !strcmp (mode, "adhoc")) { bad |= SET ("%s mode 1", id); bad |= SET ("%s frequency %d", id, nw_channel (band, channel)); }
        else if (band && channel > 0) SET ("%s freq_list %d", id, nw_channel (band, channel));
        if (mac && *mac) bad |= SET ("%s bssid %s", id, mac); else SET ("%s bgscan \"simple:30:%s\"", id, nm_setting_get (c, NW_EAP) ? "-65:300" : "-70:86400");
    }
    if (nm_number (c, NW_WIFI, "ap-isolation") >= 0) nw_tell (r, "SET ap_isolate %d", (int) nm_number (c, NW_WIFI, "ap-isolation"));
    if (!key) bad |= SET ("%s key_mgmt NONE", id);
    else if (!strcmp (key, "none")) {
        const char *alg = nm_text (c, NW_SEC, "auth-alg");
        bad |= SET ("%s key_mgmt NONE", id);
        for (int i = 0; i < 4; i++) {
            snprintf (word, sizeof word, "wep-key%d", i);
            if (!(t = nm_text (c, NW_SEC, word)) || !*t) continue;
            bad |= strlen (t) == 10 || strlen (t) == 26 ? SET ("%s wep_key%d %s", id, i, t) : SET ("%s wep_key%d \"%s\"", id, i, t);
        }
        SET ("%s wep_tx_keyidx %d", id, (int) nm_number (c, NW_SEC, "wep-tx-keyidx"));
        if (alg && !strcmp (alg, "shared")) bad |= SET ("%s auth_alg SHARED", id);
    } else {
        int eap = !strcmp (key, "wpa-eap") || !strcmp (key, "wpa-eap-suite-b-192") || !strcmp (key, "ieee8021x");
        const char *suites = !strcmp (key, "ieee8021x") ? "IEEE8021X" : !strcmp (key, "wpa-eap") ? "WPA-EAP FT-EAP FT-EAP-SHA384 WPA-EAP-SHA256" : eap ? "WPA-EAP-SUITE-B-192" : !strcmp (key, "sae") ? "SAE FT-SAE" : !strcmp (key, "owe") ? "OWE" : ap ? "WPA-PSK WPA-PSK-SHA256 SAE" : "WPA-PSK WPA-PSK-SHA256 FT-PSK SAE FT-SAE";
        if (ap && !strcmp (key, "sae")) suites = "SAE";
        bad |= SET ("%s key_mgmt %s", id, suites);
        nw_words (c, "proto", word, sizeof word); if (*word) bad |= SET ("%s proto %s", id, word);
        nw_words (c, "pairwise", word, sizeof word); if (*word) bad |= SET ("%s pairwise %s", id, word);
        nw_words (c, "group", word, sizeof word); if (*word) bad |= SET ("%s group %s", id, word);
        if ((t = nm_text (c, NW_SEC, "auth-alg")) && !strcmp (t, "open")) SET ("%s auth_alg OPEN", id);
        if (eap) { bad |= nw_eap (r, c, id); SET ("%s proactive_key_caching 1", id); }
        if (!strcmp (key, "wpa-eap-suite-b-192")) { bad |= SET ("%s pairwise GCMP-256", id); bad |= SET ("%s group GCMP-256", id); }
        if (!strcmp (key, "sae") || !strcmp (key, "owe") || !strcmp (key, "wpa-eap-suite-b-192") || pmf == 3) bad |= SET ("%s ieee80211w 2", id);
        else if (pmf == 1) bad |= SET ("%s ieee80211w 0", id);
        if (psk && *psk && !strcmp (key, "sae")) bad |= SET ("%s sae_password \"%s\"", id, psk);
        else if (psk && *psk) bad |= strlen (psk) == 64 ? SET ("%s psk %s", id, psk) : SET ("%s psk \"%s\"", id, psk);
    }
#undef SET
    if (bad) { fprintf (stderr, "NetworkManager: %s: wpa_supplicant does not take this network\n", no_get_text (v->obj, "Interface")); return -1; }
    r->phase = NW_JOINING;
    r->until = nd_now () + NW_JOIN;
    r->lost = 0;
    no_number (v->obj, "Mode", ap ? 3 : mode && !strcmp (mode, "adhoc") ? 1 : 2);
    return nw_tell (r, "SELECT_NETWORK %s", id);
}

/* The name of a secret that is needed and not known; NULL. */
static int
nw_missing (const struct nm_conn *c)
{
    const char *key = nm_text (c, NW_SEC, "key-mgmt"), *t;
    char name[16];
    if (nm_setting_get (c, NW_EAP) && (!key || strcmp (key, "none"))) {
        const struct nm_value *x = nm_value_get (c, NW_EAP, "eap");
        const char *raw = nm_text (c, NW_EAP, "password-raw");
        int cert = x && x->n && !strcmp (x->item[0], "tls");
        const char *secret = cert ? "private-key-password" : x && x->n && !strcmp (x->item[0], "sim") ? "pin" : "password";
        char flags_of[40];
        snprintf (flags_of, sizeof flags_of, "%s-flags", secret);
        return !((t = nm_text (c, NW_EAP, secret)) && *t) && (cert || !raw || !*raw) && !(nm_number (c, NW_EAP, flags_of) & 4);
    }
    if (!key || !strcmp (key, "owe")) return 0;
    if (!strcmp (key, "none")) { snprintf (name, sizeof name, "wep-key%d", (int) nm_number (c, NW_SEC, "wep-tx-keyidx")); return !(t = nm_text (c, NW_SEC, name)) || !*t; }
    return !((t = nm_text (c, NW_SEC, "psk")) && *t) && !(nm_number (c, NW_SEC, "psk-flags") & 4);
}

/* Where its secrets are. */
static const char *
nw_setting (const struct nm_conn *c)
{
    return nm_setting_get (c, NW_EAP) ? NW_EAP : NW_SEC;
}

static void
nw_go (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    if (r && r->wired && !r->up) { r->late = 1; r->phase = NW_JOINING; r->until = nd_now () + NW_JOIN; return; }
    if (nw_join (v)) nd_release (d, v, 30, 10, ND_FAILED);
}

/* V is at 50 and has a connection. */
void
nw_login (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    if (v->type != ND_WIFI && !r) {
        if (nw_start (d, v, no_get_text (v->obj, "Interface"))) { fprintf (stderr, "NetworkManager: 802.1X needs the program wpa_supplicant\n"); nd_release (d, v, 30, 10, ND_FAILED); return; }
        r = v->wifi;
    }
    if (!r || (!r->up && !r->wired)) { nd_release (d, v, 30, 10, ND_FAILED); return; }
    if (!r->wired) if (!nm_setting_get (v->applied, NW_SEC) || !strcmp (nm_text (v->applied, NW_SEC, "key-mgmt") ? nm_text (v->applied, NW_SEC, "key-mgmt") : "", "owe")) { nw_go (d, v); return; }
    nd_state (d, v, 60, 0);
    r->phase = NW_ASKING;
    if (!nw_missing (v->applied)) { nw_secrets (d, v, 1); return; }
    if (ng_ask (d, v, nw_setting (v->applied), v->next_flags & 0x40 ? 0 : 5)) nw_secrets (d, v, 0);
}

/* What was missing is there, or nobody has it. */
void
nw_secrets (struct nd *d, struct nd_dev *v, int found)
{
    struct nw_radio *r = v->wifi;
    if (!v->active || !v->ours || !v->wifi || no_get_number (v->obj, "State") != 60) return;
    if (!found && r->wired && nm_number (v->applied, NW_EAP, "optional") && r->polls++) {          /* it goes without */
        nd_state (d, v, 50, 0);
        r->phase = NW_JOINED;
        r->until = 0;
        nd_linked (d, v);
        return;
    }
    if (!found) { v->conn->blocked = 1; nd_release (d, v, 30, 7, ND_FAILED); return; }
    nd_state (d, v, 40, 0);
    nd_state (d, v, 50, 0);
    nw_go (d, v);
}

/* V has let go of its connection. */
void
nw_leave (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    ng_cancel (d, v);
    if (!r) return;
    if (r->wired) { nw_stop (d, v); return; }
    if (r->phase > NW_ASKING) { nw_tell (r, "DISCONNECT"); nw_tell (r, "REMOVE_NETWORK all"); }
    nw_certs_gone (r);
    r->phase = NW_IDLE;
    r->at = NULL;
    r->poll = 0;
    if (no_get_number (v->obj, "Mode") == 3) while (r->aps) nw_ap_drop (d, v, r->aps - 1);
    r->until = r->lost = 0;
    r->wait = 3000;
    r->next = nd_now ();
    no_text (v->obj, "ActiveAccessPoint", "/");
    no_number (v->obj, "Bitrate", 0);
    no_number (v->obj, "Mode", 2);
}

/* The network that is ours. */
static void
nw_own (struct nd *d, struct nd_dev *v, int freq)
{
    struct nw_radio *r = v->wifi;
    struct nn_link *l = nn_find (&d->net, v->index);
    const char *key = nm_text (v->applied, NW_SEC, "key-mgmt");
    struct nw_ap *a;
    while (r->aps) nw_ap_drop (d, v, r->aps - 1);
    if (!(r->ap = realloc (r->ap, sizeof *r->ap))) abort ();
    a = r->ap;
    memset (a, 0, sizeof *a);
    r->aps = 1;
    if (l && l->mac_len == 6) memcpy (a->mac, l->mac, 6);
    snprintf (a->ssid, sizeof a->ssid, "%s", nm_text (v->applied, NW_WIFI, "ssid"));
    a->flags = key != NULL;
    a->rsn = !key || !strcmp (key, "none") ? 0 : 0x88 | (!strcmp (key, "sae") ? 0x400 : !strcmp (key, "owe") ? 0x800 : 0x100);
    a->freq = freq;
    a->mode = 2;
    a->level = -100;
    r->at = a;
    nw_ap_show (d, v, a, -1);
    no_number (a->obj, "LastSeen", (uint64_t) -1);
    nw_list (v);
    no_announce (&d->tree);
    nw_ap_signal (d, v, a->obj, "AccessPointAdded");
    no_text (v->obj, "ActiveAccessPoint", a->obj->path);
    no_text (v->active, "SpecificObject", a->obj->path);
}

static void
nw_status (struct nd *d, struct nd_dev *v)
{
    struct nw_radio *r = v->wifi;
    char text[4096], word[64];
    int there = !nw_say (r, "STATUS", text, sizeof text) && nw_line (text, "wpa_state", word, sizeof word) && (!strcmp (word, "COMPLETED") || (r->wired && nw_line (text, "suppPortStatus", word, sizeof word) && !strcmp (word, "Authorized")));
    if (r->wired) {
        if (r->phase == NW_JOINING && there) { r->phase = NW_JOINED; r->until = 0; nn_read (&d->net); nd_linked (d, v); }
        return;
    }
    if (r->phase == NW_JOINING && there) {
        const char *mode = nm_text (v->applied, NW_WIFI, "mode");
        r->phase = NW_JOINED;
        r->until = 0;
        r->polls = 0;
        r->poll = nd_now () + 500;
        nw_look (d, v);
        if (mode && !strcmp (mode, "ap")) nw_own (d, v, atoi (nw_line (text, "freq", word, sizeof word) ? word : "0")); else { nw_at (d, v); if (r->at) nw_met (d, v->conn, no_get_text (r->at->obj, "HwAddress")); }
        nn_read (&d->net);
        nd_linked (d, v);
    } else if (r->phase == NW_JOINED) {
        if (!there) { if (!r->lost) r->lost = nd_now (); }
        else { if (r->lost) { r->lost = 0; nu_again (v); } if (no_get_number (v->obj, "Mode") != 3) nw_at (d, v); }
    }
}

static void
nw_event (struct nd *d, struct nd_dev *v, const char *text)
{
    struct nw_radio *r = v->wifi;
    if (*text == '<') { const char *e = strchr (text, '>'); if (e) text = e + 1; }
#define IS(word) !strncmp (text, word, sizeof word - 1)
    if (IS ("CTRL-EVENT-SCAN-STARTED")) r->scanning = 1;
    else if (IS ("CTRL-EVENT-SCAN-RESULTS") || IS ("CTRL-EVENT-SCAN-FAILED")) {
        struct timespec t;
        clock_gettime (CLOCK_BOOTTIME, &t);
        r->scanning = 0;
        r->fresh = r->looked = 1;
        no_number (v->obj, "LastScan", (uint64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000);
    }
    else if (IS ("CTRL-EVENT-BSS-ADDED") || IS ("CTRL-EVENT-BSS-REMOVED")) r->fresh = 1;
    else if (IS ("CTRL-EVENT-CONNECTED") || IS ("CTRL-EVENT-DISCONNECTED") || IS ("AP-ENABLED") || IS ("CTRL-EVENT-STATE-CHANGE") || IS ("AP-DISABLED") || IS ("CTRL-EVENT-EAP-SUCCESS")) nw_status (d, v);
    else if (IS ("CTRL-EVENT-SSID-TEMP-DISABLED") && r->phase == NW_JOINING && nm_setting_get (v->applied, NW_SEC) && !nm_setting_get (v->applied, NW_EAP)
        && (strstr (text, "WRONG_KEY") || (strstr (text, "CONN_FAILED") && nw_find (v, v->applied) && nw_find (v, v->applied)->rsn & 0x400))) {
        nw_tell (r, "DISCONNECT");
        nd_state (d, v, 60, 8);
        r->phase = NW_ASKING;
        r->until = 0;
        if (ng_ask (d, v, NW_SEC, 7)) nw_secrets (d, v, 0);
    }
    else if (IS ("CTRL-EVENT-TERMINATING")) r->up = -1;
#undef IS
}

void
nw_poll (struct nd *d)
{
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        struct nw_radio *r = v->wifi;
        char text[4096];
        ssize_t n;
        while ((r = v->wifi) && r->hear >= 0 && (n = recv (r->hear, text, sizeof text - 1, MSG_DONTWAIT)) > 0) { text[n] = 0; nw_event (d, v, text); }
        if ((r = v->wifi) && r->up > 0 && r->fresh) nw_look (d, v);
    }
}

/* What is due now. */
void
nw_tick (struct nd *d)
{
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        struct nw_radio *r = v->wifi;
        int64_t now = nd_now ();
        int status;
        if (!r || r->off) continue;
        if (r->pid > 0 && waitpid (r->pid, &status, WNOHANG) == r->pid) r->pid = 0;
        if (r->up < 0 || !r->pid) {                /* it has ended; there is a new one after a while */
            if (r->wired) { if (v->active && v->ours) nd_release (d, v, 30, 10, ND_FAILED); if (v->wifi) nw_stop (d, v); continue; }
            if (r->up) { nw_close (d, r); if (r->peer) nw_peer_state (d, r->peer, 20, 10); r->began = now; if (v->active && v->ours) nd_release (d, v, 20, 10, ND_FAILED); else nd_state (d, v, 20, 10); }
            if (now >= r->began + 5000) { nw_stop (d, v); nw_start (d, v, no_get_text (v->obj, "Interface")); }
            continue;
        }
        if (!r->up) {
            nw_ready (d, v, no_get_text (v->obj, "Interface"));
            if (r->up && r->late) { r->late = 0; nw_go (d, v); continue; }
            if (r->up && !v->active && no_get_number (v->obj, "State") == 20) { nd_state (d, v, 30, 42); nd_available (d); }
            if (!r->up && !r->late) continue;
        }
        if (r->wired && r->up && r->phase == NW_JOINING) { nw_status (d, v); if (!v->wifi || r->phase != NW_JOINING) continue; }
        if (r->phase == NW_JOINING && r->until && now >= r->until && nm_setting_get (v->applied, NW_EAP)) {          /* the name or the password may be wrong */
            nw_tell (r, "DISCONNECT");
            nd_state (d, v, 60, 0);
            r->phase = NW_ASKING;
            r->until = 0;
            r->polls = 1;
            if (ng_ask (d, v, NW_EAP, 7)) nw_secrets (d, v, 0);
            continue;
        }
        if (r->phase == NW_JOINING && r->until && now >= r->until) { nd_release (d, v, 30, nw_find (v, v->applied) ? 11 : 53, ND_FAILED); continue; }
        if (r->phase == NW_JOINED && r->lost && now >= r->lost + NW_LOST) { nd_release (d, v, 30, 53, ND_FAILED); continue; }
        if (r->phase == NW_JOINED && !r->lost && r->poll && now >= r->poll) {
            if (!r->wired && no_get_number (v->obj, "Mode") != 3) nw_at (d, v);
            r->poll = now + (r->polls++ < 2 ? 1000 : 6000);
        }
        if (!r->wired && r->phase == NW_IDLE && !v->active && !r->scanning && now >= r->next) {
            nw_tell (r, "SCAN");
            r->next = now + r->wait;
            r->wait = r->wait * 2 > 120000 ? 120000 : r->wait * 2;
        }
    }
}

int64_t
nw_wait (const struct nd *d)
{
    int64_t t = 0, x;
    for (size_t i = 0; i < d->devs; i++) {
        const struct nd_dev *v = d->dev[i];
        const struct nw_radio *r = v->wifi;
        if (!r || r->off) continue;
        x = !r->pid ? r->began + 5000 : !r->up ? nd_now () + 50 : r->phase == NW_JOINING ? r->until : r->phase == NW_JOINED ? r->lost ? r->lost + NW_LOST : r->poll : !r->wired && r->phase == NW_IDLE && !v->active && !r->scanning ? r->next : 0;
        if (x && (!t || x < t)) t = x;
    }
    return t;
}

int
nw_busy (const struct nd *d)
{
    for (size_t i = 0; i < d->devs; i++) {
        const struct nw_radio *r = d->dev[i]->wifi;
        if (r && !r->off && !r->wired && !r->looked && nd_now () < r->began + 10000) return 1;
    }
    return 0;
}

struct nb_msg *
nw_scan (struct nd *d, struct nd_dev *v, struct nb_msg *call, struct nb_in *in)
{
    struct nw_radio *r = v->wifi;
    char what[1024] = "SCAN";
    size_t end = nb_get_array (in, '{'), at = 4;
    (void) d;
    while (in->at < end && !in->bad) {
        const char *key, *type;
        nb_get_align (in, 8);
        key = nb_get_text (in); type = nb_get_sig (in);
        if (strcmp (key, "ssids")) { nb_skip (in, type); continue; }
        if (strcmp (type, "aay")) return ND_REFUSE ("Device.InvalidArgument", "ssids has to be a list of names, each of them bytes");
        for (size_t all = nb_get_array (in, 'a'); in->at < all && !in->bad; ) {
            size_t one = nb_get_array (in, 'y'), n = one - in->at;
            if (n > 32) return ND_REFUSE ("Device.InvalidArgument", "the name of a network has at most 32 bytes");
            if (n && at + 80 < sizeof what) at += sprintf (what + at, " ssid ");
            while (in->at < one && !in->bad) { unsigned x = nb_get_u8 (in); if (at + 3 < sizeof what) at += sprintf (what + at, "%02x", x); }
        }
    }
    if (in->bad) return ND_REFUSE ("Device.InvalidArgument", "the options cannot be read");
    if (!r || r->up <= 0 || no_get_number (v->obj, "State") < 30) return ND_REFUSE ("Device.NotAllowed", "the radio is not ready to look for networks");
    if (!r->scanning) nw_tell (r, "%s", what);
    return nb_answer (call);
}
