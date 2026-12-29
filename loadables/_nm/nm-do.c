/* SPDX-License-Identifier: MIT */
/* The commands of nmcli that change something: they ask the service over D-Bus
   and wait until it is done. Written from what nmcli 1.52 does and prints. */
#define _GNU_SOURCE
#include "nm-cli.h"
#include "nm-variant.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define NE_ACTIVE "Connection.Active"
#define NE_SETTINGS NK_ROOT "/Settings"
#define NE_LONG 90                     /* seconds, for what has to be set up */
#define NE_SHORT 10                    /* and for what ends */
#define NE_PATIENCE 25000              /* ms, for an answer */
#define NE_TURN 120                    /* ms between two pictures of the progress */
#define NE_FOUND 1024
#define NE_LINE "\033[2K\r"            /* empties the line */

/* --- waiting --------------------------------------------------------------------- */

static int64_t
ne_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return (int64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static char *
ne_dup (const char *s)
{
    char *t = strdup (s ? s : "");
    if (!t) abort ();
    return t;
}

void ne_back (const struct nc *n) { if (n->view.pretty) fputs (NE_LINE, stdout); }

/* The state of a device and why it is in it: both change at the same time in this property. */
static unsigned
ne_state (const struct nk_obj *d, unsigned *why)
{
    struct nb_in in = nk_get (d, "Device", "StateReason", "(uu)");
    unsigned state;

    if (in.bad) { *why = 0; return d ? nk_number (d, "Device", "State") : 0; }
    nb_get_align (&in, 8);
    state = nb_get_u32 (&in);
    *why = nb_get_u32 (&in);
    return state;
}

static void
ne_look (struct ne *x)
{
    for (size_t i = 0; i < x->items; i++) if (!x->item[i].ended && x->ends (x, &x->item[i])) x->item[i].ended = 1;
}

/* Every signal of the service comes by here, after the objects have changed. */
static void
ne_heard (void *data, struct nk *k, struct nb_msg *m)
{
    struct ne *x = data;

    (void) k;
    if (m->path && m->member && m->interface && !strcmp (m->member, "StateChanged") && !strcmp (m->interface, NK_NAME "." NE_ACTIVE) && m->sig && !strcmp (m->sig, "uu")) {
        struct nb_in in = nb_read (m);
        unsigned state = nb_get_u32 (&in), why = nb_get_u32 (&in);
        if (!strcmp (m->path, x->active)) { x->state = state; x->reason = why; x->told = 1; }
        for (size_t i = 0; i < x->items; i++) if (!strcmp (m->path, x->item[i].path)) x->item[i].state = state;
    }
    if (x->ends) ne_look (x);
}

static int
ne_same_question (const struct nb_msg *a, const struct nb_msg *b)
{
    struct nb_in p = nb_read (a), q = nb_read (b);
    const char *path, *section;

    if (!a->sig || strcmp (a->sig, "a{sa{sv}}osasu") || !b->sig || strcmp (b->sig, "os")) return 0;
    nb_skip (&p, "a{sa{sv}}");
    path = nb_get_text (&q); section = nb_get_text (&q);
    return !strcmp (nb_get_text (&p), path) && !strcmp (nb_get_text (&p), section);
}

/* The service calls this as an agent. Questions wait until nothing else is being done. */
static void
ne_called (void *data, struct nk *k, struct nb_msg *m)
{
    struct ne *x = data;

    (void) k;
    if (m->member && !strcmp (m->member, "GetSecrets") && x->asks < (int) (sizeof x->ask / sizeof *x->ask)) { x->ask[x->asks++] = m; return; }
    if (m->member && !strcmp (m->member, "CancelGetSecrets"))
        for (int i = 0; i < x->asks; i++) if (ne_same_question (x->ask[i], m)) { nb_free (x->ask[i]); memmove (x->ask + i, x->ask + i + 1, (--x->asks - i) * sizeof *x->ask); i--; }
    ni_answer (x, m);
    if (m && x->asks == 0) x->cancelled = 1;
}

void
ne_begin (struct ne *x, struct nc *n)
{
    memset (x, 0, sizeof *x);
    x->n = n;
    n->k->heard = ne_heard; n->k->called = ne_called; n->k->data = x;
}

void
ne_free (struct ne *x)
{
    struct nk *k = x->n->k;

    k->heard = NULL; k->called = NULL; k->data = NULL;
    for (int i = 0; i < x->asks; i++) nb_free (x->ask[i]);
    for (size_t i = 0; i < x->given.n; i++) { explicit_bzero (x->given.value[i], strlen (x->given.value[i])); free (x->given.name[i]); free (x->given.value[i]); }
    for (size_t i = 0; i < x->items; i++) { free (x->item[i].path); free (x->item[i].id); free (x->item[i].uuid); }
    free (x->given.name); free (x->given.value); free (x->item);
}

/* Waits until OVER, which gives -1 as long as it is not, at most the seconds of -w or USUAL. */
static int
ne_wait (struct ne *x, int usual, int (*over) (struct ne *), int show)
{
    static const char turn[] = "|/-\\";
    long most = x->n->wait < 0 ? usual : x->n->wait;
    int64_t begin = ne_now (), end = begin + most * 1000, next = begin + NE_TURN, now;
    struct nk *k = x->n->k;
    int rc, turns = 0;

    while ((rc = over (x)) < 0) {
        if (x->asks) {
            struct nb_msg *m = x->ask[0];
            memmove (x->ask, x->ask + 1, --x->asks * sizeof *x->ask);
            ni_answer (x, m);
            if (x->stopped) return NC_FAILED;
            continue;
        }
        now = ne_now ();
        if (now >= end) { if (show) ne_back (x->n); nc_error ("this has not happened within %ld second%s", most, most == 1 ? "" : "s"); return NC_LATE; }
        if (show && x->n->view.pretty && now >= next) {
            const char *colour;
            struct nk_obj *d = *x->device ? nk_find (k, x->device) : NULL;
            printf (NE_LINE "%c %s", turn[turns++ % 4], d ? nl_device_state (x->n, d, &colour) : "");
            fflush (stdout);
            next = now + NE_TURN;
        }
        now = (show && x->n->view.pretty && next < end ? next : end) - now;
        if (nk_wait (k, now > INT_MAX ? INT_MAX : (int) now) < 0 && (k->bus->dead || nc_interrupted ())) {
            if (k->bus->dead) nc_error ("the connection to D-Bus is gone");
            return NC_FAILED;
        }
    }
    return rc;
}

static int
ne_all_ended (struct ne *x)
{
    ne_look (x);
    for (size_t i = 0; i < x->items; i++) if (!x->item[i].ended) return -1;
    return 0;
}

/* Waits for the end of all items; RC: what has gone wrong before. */
static int
ne_settle (struct ne *x, int rc)
{
    int late = 0;

    nk_handle (x->n->k);
    if (x->n->wait) late = ne_wait (x, NE_SHORT, ne_all_ended, 0);
    ne_free (x);
    return rc ? rc : late;
}

static struct ne_item *
ne_item (struct ne *x, const char *path, const char *id, const char *uuid)
{
    for (size_t i = 0; i < x->items; i++) if (!strcmp (x->item[i].path, path)) return NULL;
    if (!(x->item = realloc (x->item, (x->items + 1) * sizeof *x->item))) abort ();
    x->item[x->items] = (struct ne_item) { .path = ne_dup (path), .id = ne_dup (id), .uuid = ne_dup (uuid) };
    return &x->item[x->items++];
}

/* --- names ------------------------------------------------------------------------- */

static const char *
ne_text (struct nc *n, struct nk_obj *c, const char *prop)
{
    struct nm_conn *s = nk_settings (n->k, c, 0);
    const char *t = s ? nm_text (s, "connection", prop) : NULL;
    return t ? t : "";
}

/* The next connection that the words name: 1, 0 after the last, -1 when there is a KIND alone. */
static int
ne_next (char ***word, const char *kinds, const char **kind, const char **name)
{
    char **w = *word;

    if (!*w) return 0;
    *kind = nm_word_in (kinds, *w) ? *w++ : NULL;
    if (!*w) { nc_error ("%s has nothing after it", *kind); return -1; }
    *name = *w++;
    *word = w;
    return 1;
}

static int
ne_is_number (const char *word, const char *path)
{
    return *word && strspn (word, "0123456789") == strlen (word) && nk_path_number (path) == atoi (word);
}

static int
ne_is_active (struct nc *n, const struct nk_obj *a, const char *kind, const char *word)
{
    const char *path = nk_text (a, NE_ACTIVE, "Connection"), *file;
    struct nk_obj *saved = nk_at (n->k, a, NE_ACTIVE, "Connection");

    if ((!kind || !strcmp (kind, "id")) && !strcmp (nk_text (a, NE_ACTIVE, "Id"), word)) return 1;
    if ((!kind || !strcmp (kind, "uuid")) && !strcmp (nk_text (a, NE_ACTIVE, "Uuid"), word)) return 1;
    if ((!kind || !strcmp (kind, "path")) && (!strcmp (path, word) || (kind && ne_is_number (word, path)))) return 1;
    if ((!kind || !strcmp (kind, "filename")) && saved && *(file = nk_text (saved, "Settings.Connection", "Filename")) && !strcmp (file, word)) return 1;
    return (!kind || !strcmp (kind, "apath")) && (!strcmp (a->path, word) || (kind && ne_is_number (word, a->path)));
}

static int
ne_taken (void *data, const char *name, int interface)
{
    struct nc *n = data;

    for (size_t i = 0; i < n->k->n; i++)
        if (nk_face (n->k->obj[i], "Settings.Connection") && !strcmp (ne_text (n, n->k->obj[i], interface ? "interface-name" : "id"), name)) return 1;
    return 0;
}

char *
ne_free_id (struct nc *n, const char *id)
{
    char *t = ne_dup (id);

    for (int i = 1; ne_taken (n, t, 0); i++) { free (t); if (asprintf (&t, "%s-%d", id, i) < 0) abort (); }
    return t;
}

/* See struct nm_known. An interface is looked for first. */
static int
ne_controller (void *data, const char *how, const char *name, const char *type, char uuid[37], char is[32])
{
    static const char *const by[][2] = { { "ifname", "interface-name" }, { "uuid", "uuid" }, { "id", "id" } };
    struct nc *n = data;

    for (int k = 0; k < 3; k++) {
        if (how && strcmp (how, by[k][0])) continue;
        for (size_t i = 0; i < n->k->n; i++) {
            struct nk_obj *o = n->k->obj[i];
            if (!nk_face (o, "Settings.Connection") || strcmp (ne_text (n, o, by[k][1]), name) || (type && strcmp (ne_text (n, o, "type"), type))) continue;
            snprintf (uuid, 37, "%s", ne_text (n, o, "uuid"));
            snprintf (is, 32, "%s", ne_text (n, o, "type"));
            return k ? 2 : 1;
        }
    }
    return 0;
}

static int
ne_vpn (void *data, const char *name, char uuid[37])
{
    struct nc *n = data;

    for (size_t i = 0; i < n->k->n; i++) {
        struct nk_obj *o = n->k->obj[i];
        if (!nk_face (o, "Settings.Connection") || (strcmp (ne_text (n, o, "uuid"), name) && strcmp (ne_text (n, o, "id"), name))) continue;
        snprintf (uuid, 37, "%s", ne_text (n, o, "uuid"));
        return strcmp (ne_text (n, o, "type"), "vpn") ? 2 : 1;
    }
    return 0;
}

/* --- setting up ----------------------------------------------------------------------- */

int
ne_fits (const struct nm_conn *c, const struct nk_obj *d)
{
    static const char *const types[] = {
        [1] = "802-3-ethernet,pppoe", [2] = "802-11-wireless", [5] = "bluetooth", [6] = "802-11-olpc-mesh", [8] = "gsm,cdma", [9] = "infiniband", [10] = "bond", [11] = "vlan", [12] = "adsl,pppoe", [13] = "bridge",
        [14] = "generic", [15] = "team", [16] = "tun", [17] = "ip-tunnel", [18] = "macvlan", [19] = "vxlan", [20] = "veth,802-3-ethernet,pppoe", [21] = "macsec", [22] = "dummy", [24] = "ovs-interface", [25] = "ovs-port", [26] = "ovs-bridge",
        [27] = "wpan", [28] = "6lowpan", [29] = "wireguard", [30] = "wifi-p2p", [31] = "vrf", [32] = "loopback", [33] = "hsr", [34] = "ipvlan" };
    const char *type = nm_text (c, "connection", "type"), *interface = nm_text (c, "connection", "interface-name"), *mac, *own;
    uint64_t kind = nk_number (d, "Device", "DeviceType");

    if (!type) return 0;
    if (!strcmp (type, "vpn")) return 1;
    if (kind >= sizeof types / sizeof *types || !types[kind] || !nm_word_in (types[kind], type)) return 0;
    if (interface && *interface && strcmp (interface, nl_name (d)) && strcmp (type, "pppoe")) return 0;
    mac = nm_text (c, type, "mac-address");
    own = nk_text (d, kind == 2 ? "Device.Wireless" : "Device.Wired", "PermHwAddress");
    return !mac || !*mac || !*own || !nm_word_in ("802-3-ethernet,802-11-wireless", type) || !strcasecmp (mac, own);
}

void
ne_agent (struct ne *x)
{
    struct nb_out o = { 0 };

    nb_text (&o, "bash-os.nmcli");
    nb_u32 (&o, 1);                    /* it understands what plugins for VPNs may ask */
    /* without an agent the service has to know the passwords itself */
    nk_do (x->n->k, NK_ROOT "/AgentManager", "AgentManager.RegisterWithCapabilities", "su", &o, NE_PATIENCE);
}

int
ne_activate (struct ne *x, const char *connection, const char *device, const char *specific, const struct nm_conn *add)
{
    struct nk *k = x->n->k;
    struct nb_out o = { 0 };
    struct nk_obj *a;
    struct nb_msg *m;
    struct nb_in in;

    if (add) nv_put (add, nv_all, &o); else nb_text (&o, connection);
    nb_text (&o, device); nb_text (&o, specific);
    if (!(m = nk_call (k, NK_ROOT, add ? "AddAndActivateConnection" : "ActivateConnection", add ? "a{sa{sv}}oo" : "ooo", &o, NE_PATIENCE))) return -1;
    in = nb_read (m);
    if (m->sig && !strcmp (m->sig, "oo")) nb_get_text (&in);
    if (m->sig && *m->sig == 'o') snprintf (x->active, sizeof x->active, "%s", nb_get_text (&in));
    nb_free (m);
    if (strcmp (device, "/")) snprintf (x->device, sizeof x->device, "%s", device);
    nk_handle (k);
    if (!(a = nk_find (k, x->active))) { snprintf (k->error, sizeof k->error, "the service has made nothing of it"); return -1; }
    if (!x->told) x->state = nk_number (a, NE_ACTIVE, "State");
    x->told = 0;
    return 0;
}

/* Why an active connection has ended, after the numbers of the D-Bus interface. */
static const char *
ne_reason (unsigned v)
{
    static const char *const why[] = {
        "the reason is not known", "there is no reason for it", "somebody ended it", "its device was disconnected", "the VPN service ended", "the VPN service gave settings that cannot be used", "it took too long", "the VPN service did not start in time",
        "the VPN service did not start", "a password is needed and nobody gave it", "the password was not accepted", "the connection was deleted", "the connection it depends on failed", "the interface could not be made", "the device is gone" };
    return why[v < sizeof why / sizeof *why ? v : 0];
}

static int
ne_failed (struct ne *x, const char *name, unsigned device_reason)
{
    if (x->state == 4 && x->reason != 3) nc_error ("%s was not activated: %s", name, ne_reason (x->reason));
    else nc_error ("%s was not activated: %s", name, nl_reason (device_reason));
    return NC_NO_START;
}

/* Whether a connection is up. */
static int
ne_up_over (struct ne *x)
{
    struct nk *k = x->n->k;
    struct nk_obj *a = nk_find (k, x->active), *d;
    const char *first = a ? nk_item (a, NE_ACTIVE, "Devices", 0) : NULL, *has;
    unsigned why, state, kind;
    char name[300];
    int waits;

    if (first) snprintf (x->device, sizeof x->device, "%s", first);
    d = *x->device ? nk_find (k, x->device) : NULL;
    state = ne_state (d, &why);
    kind = d ? nk_number (d, "Device", "DeviceType") : 0;
    has = nk_text (d, "Device", "ActiveConnection");
    /* these get no address before there is a port */
    waits = x->state < 2 && (kind == 10 || kind == 13 || kind == 15) && state >= 70 && state <= 100 && (!*has || !strcmp (has, "/") || !strcmp (has, x->active));
    if (x->state == 2 || waits) {
        ne_back (x->n);
        printf ("Connection successfully activated %s(D-Bus active path: %s)\n", waits ? "(controller waiting for ports) " : "", x->active);
        ne_back (x->n);
        return 0;
    }
    if (x->state != 4) return -1;
    ne_back (x->n);
    snprintf (name, sizeof name, "'%.290s'", a ? nk_text (a, NE_ACTIVE, "Id") : "the connection");
    return ne_failed (x, name, why);
}

static int
ne_device_over (struct ne *x)
{
    struct nk *k = x->n->k;
    struct nk_obj *a = nk_find (k, x->active), *d = nk_find (k, x->device);
    unsigned why, state = ne_state (d, &why);
    int told = x->told;

    x->told = 0;
    if (x->state == 2 && state == 100) {
        printf (NE_LINE "Device '%s' successfully activated with '%s'.\n", nl_name (d), a ? nk_text (a, NE_ACTIVE, "Uuid") : "");
        if (x->after) puts (x->after);
        ne_back (x->n);
        return 0;
    }
    if (x->state != 4 && !(told && (!d || state <= 30 || state == 120))) return -1;
    ne_back (x->n);
    return ne_failed (x, d ? nl_name (d) : "the device", why);
}

int
ne_device_up (struct ne *x)
{
    if (x->n->wait) return ne_wait (x, NE_LONG, ne_device_over, 1);
    ne_back (x->n);
    return 0;
}

/* The device, and what of it, that has an access point with this address; ONE: only this device. */
static struct nk_obj *
ne_point (struct nc *n, struct nk_obj *one, const char *bssid, struct nk_obj **device)
{
    struct nk_obj **d = nl_sorted_devices (n, &(size_t) { 0 }), *found = NULL;

    for (size_t i = 0; d && d[i] && !found; i++) {
        const char *path;
        if ((one && d[i] != one) || !nk_face (d[i], "Device.Wireless")) continue;
        for (size_t k = 0; !found && (path = nk_item (d[i], "Device.Wireless", "AccessPoints", k)); k++) {
            struct nk_obj *ap = nk_find (n->k, path);
            if (ap && !strcasecmp (bssid, nk_text (ap, "AccessPoint", "HwAddress"))) { found = ap; *device = d[i]; }
        }
    }
    free (d);
    return found;
}

int
ne_up (struct nc *n, char **word)
{
    const char *kind = NULL, *name = NULL, *interface = NULL, *bssid = NULL, *file = NULL, *specific = "/", *type;
    struct nk_obj *found[NE_FOUND], *c = NULL, *d = NULL, *ap;
    struct ne x;
    int rc;

    if (ni_words (n, &word, "Connection (name, UUID, or path): ", NI_WORDS)) return NC_FAILED;
    if (*word && strcmp (*word, "ifname") && ne_next (&word, "id,uuid,path,filename", &kind, &name) < 0) return NC_USAGE;
    for (; *word; word += 2) {
        const char **to = !strcmp (*word, "ifname") ? &interface : !strcmp (*word, "ap") ? &bssid : !strcmp (*word, "passwd-file") ? &file : NULL;
        if (!to) { nc_error ("connection up: '%s' is one word too many", *word); return NC_USAGE; }
        if (!word[1]) { nc_error ("%s needs a value", *word); return NC_USAGE; }
        *to = word[1];
    }
    if (!name && !interface) { nc_error ("connection up: which connection is not given"); return NC_NOT_FOUND; }
    if (name && !nl_find (n, kind, name, found, NE_FOUND)) { nc_error ("there is no connection '%s'", name); return NC_NOT_FOUND; }
    if (name) c = found[0];
    if (interface && !(d = nl_device_named (n, interface))) { nc_error ("there is no device '%s'", interface); return c ? NC_NO_START : NC_NOT_FOUND; }
    type = c ? ne_text (n, c, "type") : "";
    if (c && d && (!nk_settings (n->k, c, 0) || !ne_fits (nk_settings (n->k, c, 0), d))) { nc_error ("%s cannot have the connection '%s'", interface, ne_text (n, c, "id")); return NC_NO_START; }
    if (c && bssid && !strcmp (type, "802-11-wireless")) {
        if (!(ap = ne_point (n, d, bssid, &d))) { nc_error ("no Wi-Fi device sees the access point '%s'", bssid); return NC_NO_START; }
        specific = ap->path;
    } else if (c && bssid && !d) {
        /* with this word the device is looked up here, whatever kind it is */
        struct nk_obj **all = nl_sorted_devices (n, &(size_t) { 0 });
        for (size_t i = 0; all[i] && !d; i++) if (nk_settings (n->k, c, 0) && ne_fits (nk_settings (n->k, c, 0), all[i])) d = all[i];
        free (all);
    }
    if (d && !strcmp (type, "vpn") && *nk_text (d, "Device", "ActiveConnection")) specific = nk_text (d, "Device", "ActiveConnection");
    ne_begin (&x, n);
    if (file && ni_read (&x, file)) { ne_free (&x); return NC_USAGE; }
    ne_agent (&x);
    if (ne_activate (&x, c ? c->path : "/", d ? d->path : "/", specific, NULL)) {
        ne_back (n);
        nc_error ("%s was not activated: %s", c ? ne_text (n, c, "id") : interface, n->k->error);
        rc = NC_NO_START;
    } else if (n->wait) rc = ne_wait (&x, NE_LONG, ne_up_over, 1);
    else { ne_back (n); rc = 0; }
    ne_free (&x);
    return rc;
}

/* --- ending ------------------------------------------------------------------------------ */

static int
ne_down_ends (struct ne *x, struct ne_item *i)
{
    struct nk_obj *a = nk_find (x->n->k, i->path);

    if (i->state != 4 && !(a && nk_number (a, NE_ACTIVE, "State") == 4)) return 0;
    ne_back (x->n);
    printf ("Connection '%s' successfully deactivated (D-Bus active path: %s)\n", i->id, i->path);
    return 1;
}

int
ne_down (struct nc *n, char **word)
{
    struct ne x;
    const char *kind, *name;
    int rc = 0, more;

    if (ni_words (n, &word, "Connection(s) (name, UUID, path or apath): ", NI_NAMES)) return NC_FAILED;
    if (!*word) { nc_error ("connection down: which connection is not given"); return NC_USAGE; }
    ne_begin (&x, n);
    while ((more = ne_next (&word, "id,uuid,path,filename,apath", &kind, &name)) > 0) {
        int found = 0;
        for (size_t i = 0; i < n->k->n; i++) {
            struct nk_obj *a = n->k->obj[i];
            if (!nk_face (a, NE_ACTIVE) || !ne_is_active (n, a, kind, name)) continue;
            ne_item (&x, a->path, nk_text (a, NE_ACTIVE, "Id"), NULL);
            found = 1;
        }
        if (!found) { nc_error ("'%s' is no active connection", name); rc = NC_NOT_FOUND; }
    }
    if (more < 0) { ne_free (&x); return NC_USAGE; }
    x.ends = ne_down_ends;
    for (size_t i = 0; i < x.items; i++) {
        struct nb_out o = { 0 };
        nb_text (&o, x.item[i].path);
        if (!nk_do (n->k, NK_ROOT, "DeactivateConnection", "o", &o, NE_PATIENCE)) continue;
        printf ("Connection '%s' deactivation failed: %s\n", x.item[i].id, n->k->error);
        x.item[i].ended = 1;
    }
    return ne_settle (&x, rc);
}

static int
ne_delete_ends (struct ne *x, struct ne_item *i)
{
    struct nk_obj *c = nk_find (x->n->k, i->path);

    if (!x->n->k->owner || (c && !c->gone)) return 0;
    printf ("Connection '%s' (%s) successfully deleted.\n", i->id, i->uuid);
    return 1;
}

int
ne_delete (struct nc *n, char **word)
{
    struct nk_obj *found[NE_FOUND];
    struct ne x;
    const char *kind, *name;
    int rc = 0, more;

    if (ni_words (n, &word, "Connection(s) (name, UUID, or path): ", NI_NAMES)) return NC_FAILED;
    if (!*word) { nc_error ("connection delete: which connection is not given"); return NC_NOT_FOUND; }
    ne_begin (&x, n);
    while ((more = ne_next (&word, "id,uuid,path,filename", &kind, &name)) > 0) {
        size_t count = nl_find (n, kind, name, found, NE_FOUND);
        for (size_t i = 0; i < count; i++) ne_item (&x, found[i]->path, ne_text (n, found[i], "id"), ne_text (n, found[i], "uuid"));
        if (!count) { nc_error ("there is no connection '%s'", name); rc = NC_NOT_FOUND; }
    }
    if (more < 0) { ne_free (&x); return NC_USAGE; }
    x.ends = ne_delete_ends;
    for (size_t i = 0; i < x.items; i++) {
        if (!nk_do (n->k, x.item[i].path, "Settings.Connection.Delete", "", NULL, NE_PATIENCE)) continue;
        nc_error ("'%s' was not deleted: %s", x.item[i].id, n->k->error);
        x.item[i].ended = 1;
        rc = NC_NOT_DELETED;
    }
    return ne_settle (&x, rc);
}

/* Update2 with no settings keeps the profile intact. Resolve every
   selector before sending anything, including all profiles of one name. */
int
ne_migrate (struct nc *n, char **word)
{
    struct ne x;
    const char *plugin = "keyfile", *kind, *name;
    struct nm_buf missing = { 0 };
    int rc = 0, more;

    while (*word && !strncmp (*word, "--p", 3) && nc_is (*word, "--plugin")) {
        if (!word[1]) return 0;
        plugin = word[1]; word += 2;
    }
    if (ni_words (n, &word, "Connection(s) (name, UUID, or path): ", NI_NAMES)) return NC_FAILED;
    ne_begin (&x, n);
    if (!*word) {
        struct nk_obj *settings = nk_find (n->k, NE_SETTINGS);
        const char *path;
        for (size_t i = 0; settings && (path = nk_item (settings, "Settings", "Connections", i)); i++) {
            struct nk_obj *c = nk_find (n->k, path);
            if (c && !c->gone) ne_item (&x, c->path, ne_text (n, c, "id"), ne_text (n, c, "uuid"));
        }
    } else {
        size_t limit = n->k->n;
        struct nk_obj **found = calloc (limit + 1, sizeof *found);
        if (!found) abort ();
        while ((more = ne_next (&word, "id,uuid,path,filename", &kind, &name)) > 0) {
            size_t count = nl_find (n, kind, name, found, limit);
            for (size_t i = 0; i < count; i++) {
                struct nk_obj *c = found[i];
                ne_item (&x, c->path, ne_text (n, c, "id"), ne_text (n, c, "uuid"));
            }
            if (!count) {
                nc_error ("there is no connection '%s'", name);
                if (missing.n) nm_buf_puts (&missing, ", ");
                if (kind) nm_buf_printf (&missing, "%s ", kind);
                nm_buf_printf (&missing, "'%s'", name);
            }
        }
        free (found);
        if (more < 0) rc = NC_USAGE;
        else if (missing.n) { nc_error ("cannot migrate unknown connections: %s", missing.s); rc = NC_NOT_FOUND; }
        free (missing.s);
        if (rc) goto done;
    }
    int64_t until = ne_now () + (int64_t) (n->wait < 0 ? NE_SHORT : n->wait) * 1000;
    for (size_t i = 0; i < x.items; i++) {
        struct ne_item *c = x.item + i;
        struct nb_out body = { 0 };
        size_t mark;
        int64_t left = until - ne_now ();
        if (nc_interrupted ()) { rc = NC_FAILED; break; }
        if (n->wait && left <= 0) { rc = NC_LATE; break; }
        nb_end (&body, nb_array (&body, '{'));
        nb_u32 (&body, 0);
        mark = nb_array (&body, '{');
        nb_text (&body, "plugin"); nb_sig (&body, "s"); nb_text (&body, plugin);
        nb_end (&body, mark);
        if (!n->wait) {
            nk_send (n->k, c->path, "Settings.Connection.Update2", "a{sa{sv}}ua{sv}", &body);
            rc = NC_LATE;
        } else if (nk_do (n->k, c->path, "Settings.Connection.Update2", "a{sa{sv}}ua{sv}", &body, left > INT_MAX ? INT_MAX : (int) left)) {
            nc_error ("connection migration failed: %s", n->k->error);
            if (ne_now () >= until) { rc = NC_LATE; break; }
            rc = NC_FAILED;
        } else printf ("Connection '%s' (%s) successfully migrated.\n", c->id, c->uuid);
    }
    if (rc == NC_LATE) nc_error ("timeout expired (%ld seconds)", n->wait < 0 ? NE_SHORT : n->wait);
    else if (rc) nc_error ("not all connections migrated");
done:
    ne_free (&x);
    return rc;
}

/* --- saved connections -------------------------------------------------------------------- */

/* The one connection of `modify` and `clone`, or NULL after a message and *RC. */
static struct nk_obj *
ne_one (struct nc *n, char ***word, int *rc)
{
    struct nk_obj *found[NE_FOUND];
    const char *kind, *name;
    size_t count;

    *rc = NC_USAGE;
    switch (ne_next (word, "id,uuid,path,filename", &kind, &name)) {
    case 0: nc_error ("which connection is not given"); return NULL;
    case -1: return NULL;
    }
    *rc = NC_NOT_FOUND;
    if (!(count = nl_find (n, kind, name, found, NE_FOUND))) { nc_error ("there is no connection '%s'", name); return NULL; }
    if (!nk_settings (n->k, found[0], 0)) { *rc = NC_FAILED; nc_error ("'%s': %s", name, n->k->error); return NULL; }
    if (count > 1) nc_error ("there are %zu connections '%s'; this one is %s", count, name, ne_text (n, found[0], "uuid"));
    return found[0];
}

/* Has the service make C, and tells its name; OLD: what it is a copy of. */
static int
ne_make (struct nc *n, const struct nm_conn *c, int save, const char *old)
{
    struct nb_out o = { 0 };
    struct nb_msg *m;
    struct nb_in in;
    struct nk_obj *made = NULL;
    const char *id = nm_text (c, "connection", "id");
    size_t same = 0;

    nv_put (c, nv_all, &o);
    if ((m = nk_call (n->k, NE_SETTINGS, save ? "Settings.AddConnection" : "Settings.AddConnectionUnsaved", "a{sa{sv}}", &o, NE_PATIENCE))) {
        in = nb_read (m);
        if (m->sig && *m->sig == 'o') { const char *path = nb_get_text (&in); nk_handle (n->k); made = nk_find (n->k, path); }
        if (!made) snprintf (n->k->error, sizeof n->k->error, "the service has made nothing of it");
        nb_free (m);
    }
    if (!made) { nc_error ("'%s' was not added: %s", id ? id : "", n->k->error); return NC_NO_START; }
    if (old) printf ("%s cloned as %s (%s).\n", old, ne_text (n, made, "id"), ne_text (n, made, "uuid"));
    else printf ("Connection '%s' (%s) successfully added.\n", ne_text (n, made, "id"), ne_text (n, made, "uuid"));
    for (size_t i = 0; i < n->k->n; i++) same += nk_face (n->k->obj[i], "Settings.Connection") && !strcmp (ne_text (n, n->k->obj[i], "id"), ne_text (n, made, "id"));
    if (same > 1) nc_error ("another connection is called '%s' as well; this one is %s", ne_text (n, made, "id"), ne_text (n, made, "uuid"));
    return 0;
}

struct nm_known
ne_known (struct nc *n)
{
    return (struct nm_known) { ne_controller, ne_taken, ne_vpn, n, 1 };
}

int
ne_add (struct nc *n, char **word)
{
    struct nm_known known = ne_known (n);
    struct nm_buf say = { 0 };
    struct nm_conn *c = nm_conn_new ();
    char err[512] = "", unused[512];
    int rc = nm_line_add (c, word, &known, &say, err, sizeof err) ? NC_USAGE : 0;

    if (say.n) fwrite (say.s, 1, say.n, stdout);
    if (rc) nc_error ("%s", err);
    else {
        if (nm_conn_check (c, unused, sizeof unused)) {
            /* the service is to say what is wrong with it, so it gets what was typed and no more */
            nm_conn_free (c);
            c = nm_conn_new ();
            nm_line_add (c, word, &known, NULL, unused, sizeof unused);
            nm_value_clear (nm_setting_get (c, "connection"), nm_prop_named (nm_section_named ("connection"), "uuid"));
        }
        rc = ne_make (n, c, known.save, NULL);
    }
    free (say.s);
    nm_conn_free (c);
    return rc;
}

int
ne_put (struct nc *n, const struct nk_obj *o, const struct nm_conn *c, unsigned flags)
{
    struct nb_out a = { 0 };
    struct nb_msg *m;

    nv_put (c, nv_all, &a);
    nb_u32 (&a, flags);
    nb_end (&a, nb_array (&a, '{'));
    m = nk_call (n->k, o->path, "Settings.Connection.Update2", "a{sa{sv}}ua{sv}", &a, NE_PATIENCE);
    nb_free (m);
    return m ? 0 : -1;
}

/* Changes C as the words say: 0, or -1 after a message. */
static int
ne_words (struct nc *n, struct nm_conn *c, char **word)
{
    struct nm_known known = ne_known (n);
    struct nm_buf say = { 0 };
    char err[512] = "";
    int bad;

    c->checked = 1;
    if ((bad = nm_line_modify (c, word, &known, &say, err, sizeof err))) nc_error ("%s", err);
    if (say.n) fwrite (say.s, 1, say.n, stdout);
    free (say.s);
    return bad;
}

int
ne_modify (struct nc *n, char **word, int temporary)
{
    struct nk_obj *o;
    struct nm_conn *c;
    char *id, *uuid;
    int rc;

    if (!(o = ne_one (n, &word, &rc))) return rc;
    c = nk_settings (n->k, o, 0);
    if (!*word) { nc_error ("what to change is not given"); return NC_USAGE; }
    if (ne_words (n, c, word)) return NC_USAGE;
    id = ne_dup (nm_text (c, "connection", "id")); uuid = ne_dup (nm_text (c, "connection", "uuid"));
    if ((rc = ne_put (n, o, c, temporary ? 2 : 1) ? NC_FAILED : 0)) nc_error ("'%s' was not changed: %s", id, n->k->error);
    else if (n->view.pretty) printf ("Connection '%s' (%s) successfully modified.\n", id, uuid);
    free (id); free (uuid);
    return rc;
}

int
ne_clone (struct nc *n, char **word, int temporary)
{
    struct nk_obj *o;
    struct nm_conn *c;
    char *old = NULL, uuid[37];
    int rc;

    if (ni_words (n, &word, "Connection (name, UUID, or path): ", NI_WORDS)) return NC_FAILED;
    if (!(o = ne_one (n, &word, &rc))) return rc;
    if (n->ask && !*word) {
        /* The service may remove the source while the user is typing. */
        char *path = ne_dup (o->path), *uuid_before = ne_dup (ne_text (n, o, "uuid"));
        int failed = ni_words (n, &word, "New connection name: ", NI_LINE);
        o = nk_find (n->k, path);
        if (!o || strcmp (ne_text (n, o, "uuid"), uuid_before)) failed = 1;
        free (uuid_before); free (path);
        if (failed) return NC_FAILED;
        if (!*word) { nc_error ("the new connection needs a name"); return NC_NO_START; }
    }
    if (!*word || word[1]) { if (*word) nc_error ("connection clone: '%s' is one word too many", word[1]); else nc_error ("the name of the new connection is not given"); return NC_USAGE; }
    if (!(c = nk_settings (n->k, o, 2))) { nc_error ("%s", n->k->error); return NC_FAILED; }
    if (asprintf (&old, "%s (%s)", ne_text (n, o, "id"), ne_text (n, o, "uuid")) < 0) abort ();
    o->conn = NULL;                    /* it is another one from now on */
    nm_new_uuid (uuid);
    nm_put (c, "connection", "id", *word);
    nm_put (c, "connection", "uuid", uuid);
    rc = ne_make (n, c, !temporary, old);
    nm_conn_free (c);
    free (old);
    return rc;
}

/* For what may take as long as -w says. */
static int ne_most (const struct nc *n) { return n->wait < 0 ? NE_LONG * 1000 : n->wait > INT_MAX / 1000 ? INT_MAX : (int) n->wait * 1000; }

int
ne_reload (struct nc *n)
{
    if (!nk_do (n->k, NE_SETTINGS, "Settings.ReloadConnections", "", NULL, ne_most (n))) return 0;
    nc_error ("the connection files were not read again: %s", n->k->error);
    return NC_FAILED;
}

int
ne_load (struct nc *n, char **word)
{
    struct nb_out o = { 0 };
    struct nb_msg *m;
    struct nb_in in;
    char dir[PATH_MAX];
    size_t e;

    if (!*word) { nc_error ("connection load: which file is not given"); return NC_USAGE; }
    if (!getcwd (dir, sizeof dir)) strcpy (dir, "/");
    e = nb_array (&o, 's');
    for (; *word; word++) {
        char *full = NULL;
        if (**word != '/' && asprintf (&full, "%s/%s", strcmp (dir, "/") ? dir : "", *word) < 0) abort ();
        nb_text (&o, full ? full : *word);
        free (full);
    }
    nb_end (&o, e);
    if (!(m = nk_call (n->k, NE_SETTINGS, "Settings.LoadConnections", "as", &o, NE_PATIENCE))) { nc_error ("no file was read: %s", n->k->error); return NC_FAILED; }
    in = nb_read (m);
    if (m->sig && !strcmp (m->sig, "bas")) {
        nb_get_u32 (&in);
        for (e = nb_get_array (&in, 's'); in.at < e && !in.bad; ) nc_error ("%s cannot be used", nb_get_text (&in));
    }
    nb_free (m);
    return 0;
}

/* --- the service as a whole ------------------------------------------------------------------ */

int
ne_hostname (struct nc *n, char **word)
{
    struct nb_out o = { 0 };

    if (word[1]) printf ("Warning: ignoring extra garbage after '%s' hostname\n", *word);
    nb_text (&o, *word);
    if (!nk_do (n->k, NE_SETTINGS, "Settings.SaveHostname", "s", &o, NE_PATIENCE)) return 0;
    nc_error ("the name was not changed: %s", n->k->error);
    return NC_FAILED;
}

int
ne_logging (struct nc *n, char **word)
{
    const char *level = "", *domains = "";
    struct nb_out o = { 0 };

    for (; *word; word += 2) {
        const char **to = nc_is (*word, "level") ? &level : nc_is (*word, "domains") ? &domains : NULL;
        if (!to) { nc_error ("general logging: '%s' is neither level nor domains", *word); return NC_USAGE; }
        if (!word[1]) { nc_error ("%s needs a value", *word); return NC_USAGE; }
        *to = word[1];
    }
    nb_text (&o, level); nb_text (&o, domains);
    if (!nk_do (n->k, NK_ROOT, "SetLogging", "ss", &o, NE_PATIENCE)) return 0;
    nc_error ("the messages were not changed: %s", n->k->error);
    return NC_FAILED;
}

int
ne_general_reload (struct nc *n, char **word)
{
    static const char *const names[] = { "conf", "dns-rc", "dns-full" };
    struct nb_out o = { 0 };
    uint32_t flags = 0;

    if (*word && word[1]) { nc_error ("general reload: '%s' is one word too many", word[1]); return NC_USAGE; }
    for (const char *p = *word ? *word : ""; *p; ) {
        size_t k;
        char one[32], *end;
        unsigned long long v = 0;
        int i;
        p += strspn (p, ", \t");
        if (!(k = strcspn (p, ", \t"))) break;
        snprintf (one, sizeof one, "%.*s", (int) (k < 31 ? k : 31), p);
        for (i = 0; i < 3 && strcmp (names[i], one); i++) ;
        errno = 0;
        if (i < 3) v = 1u << i;
        else if (*one < '0' || *one > '9' || (v = strtoull (one, &end, 0), *end) || errno || v > UINT32_MAX) { nc_error ("general reload: '%s' is not conf, dns-rc or dns-full", one); return NC_USAGE; }
        flags |= v;
        p += k;
    }
    nb_u32 (&o, flags);
    if (!nk_do (n->k, NK_ROOT, "Reload", "u", &o, ne_most (n))) return 0;
    nc_error ("the configuration was not read again: %s", n->k->error);
    return NC_FAILED;
}

int
ne_networking (struct nc *n, int on)
{
    struct nb_out o = { 0 };

    nb_u32 (&o, on);
    if (!nk_do (n->k, NK_ROOT, "Enable", "b", &o, NE_PATIENCE) || !strcmp (n->k->error_name, NK_NAME ".AlreadyEnabledOrDisabled")) return 0;
    nc_error ("networking was not switched: %s", n->k->error);
    return NC_FAILED;
}

int
ne_radio (struct nc *n, const char *which, int on)
{
    static const char *const radio[][2] = { { "wifi", "WirelessEnabled" }, { "wwan", "WwanEnabled" } };
    int all = !strcmp (which, "all"), bad = 0;

    for (int i = 0; i < 2; i++) {
        struct nb_out o = { 0 };
        if (!all && strcmp (which, radio[i][0])) continue;
        nb_u32 (&o, on);
        if (nk_set (n->k, NK_ROOT, "", radio[i][1], "b", &o)) { nc_error ("%s was not switched: %s", radio[i][0], n->k->error); bad = 1; }
    }
    return bad && !all ? NC_FAILED : 0;
}

/* --- devices ------------------------------------------------------------------------------------ */

int
ne_device_connect (struct nc *n, char **word)
{
    struct nk_obj *d;
    struct nm_conn *c = NULL;
    struct ne x;
    int rc;

    if (ni_words (n, &word, "Interface: ", NI_LINE)) return NC_FAILED;
    if (!*word) { nc_error ("device connect: which device is not given"); return NC_USAGE; }
    if (!(d = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_NOT_FOUND; }
    if (word[1]) { nc_error ("device connect: '%s' is one word too many", word[1]); return NC_USAGE; }
    ne_begin (&x, n);
    ne_agent (&x);
    rc = ne_activate (&x, "/", d->path, "/", NULL);
    if (rc && !strcmp (n->k->error_name, NK_NAME ".UnknownConnection")) {
        /* no profile is for it, so the service is to make one */
        c = nm_conn_new ();
        nm_setting_add (c, nm_section_named ("connection"));
        nm_put (c, "connection", "id", *word);
        rc = ne_activate (&x, NULL, d->path, "/", c);
    }
    if (rc) { nc_error ("%s was not activated: %s", *word, n->k->error); rc = NC_NO_START; }
    else rc = ne_device_up (&x);
    nm_conn_free (c);
    ne_free (&x);
    return rc;
}

/* The devices that the words name become items; *RC: whether one is not there. */
static void
ne_devices (struct ne *x, char **word, int *rc)
{
    for (; *word; word++) {
        struct nk_obj *d = nl_device_named (x->n, *word);
        if (!d) { nc_error ("there is no device '%s'", *word); *rc = NC_NOT_FOUND; }
        else if (!ne_item (x, d->path, *word, NULL)) nc_error ("'%s' is there twice", *word);
    }
}

/* A checkpoint belongs to the service. It rolls back on its own timer
   when the command or this client disappears. Never accept an empty path
   or "/" here. Destroying "/" would remove every checkpoint. */
int
ne_checkpoint (struct nc *n, char **word)
{
    struct ne x;
    struct nb_out body = { 0 };
    struct nb_msg *reply;
    const char *path;
    char **sep;
    uint32_t seconds = 15;
    int rc = 0;

    while (*word && (!strcmp (*word, "-t") || (!strncmp (*word, "--t", 3) && nc_is (*word, "--timeout")))) {
        char *end;
        if (!word[1]) { nc_error ("%s needs a value", *word); return NC_USAGE; }
        errno = 0;
        unsigned long v = strtoul (word[1], &end, 10);
        if (errno || end == word[1] || *end || *word[1] == '-' || v > UINT32_MAX) {
            nc_error ("'%s' is not a valid timeout", word[1]); return NC_USAGE;
        }
        seconds = v;
        word += 2;
    }
    for (sep = word; *sep && strcmp (*sep, "--"); sep++) ;
    if (!*sep || !sep[1]) { nc_error ("expected a command after '--'"); return NC_USAGE; }
    ne_begin (&x, n);
    char *owner = ne_dup (n->k->owner);
    if (word == sep) {
        struct nk_obj *manager = nk_find (n->k, NK_ROOT);
        for (size_t i = 0; manager && (path = nk_item (manager, "", "Devices", i)); i++)
            ne_item (&x, path, NULL, NULL);
    } else {
        char *end = *sep;
        *sep = NULL;
        ne_devices (&x, word, &rc);
        *sep = end;
        if (!x.items) { rc = NC_USAGE; goto done; }
    }
    size_t mark = nb_array (&body, 'o');
    for (size_t i = 0; i < x.items; i++) nb_text (&body, x.item[i].path);
    nb_end (&body, mark);
    nb_u32 (&body, seconds); nb_u32 (&body, 0);
    reply = nk_call (n->k, NK_ROOT, "CheckpointCreate", "aouu", &body, NE_PATIENCE);
    if (!reply) { nc_error ("could not create a checkpoint: %s", n->k->error); rc = NC_FAILED; goto done; }
    struct nb_in in = nb_read (reply);
    path = nb_get_text (&in);
    if (in.bad || !reply->sig || strcmp (reply->sig, "o") || strncmp (path, NK_ROOT "/Checkpoint/", sizeof NK_ROOT "/Checkpoint/" - 1)) {
        nc_error ("the service did not give a checkpoint path");
        rc = NC_FAILED;
        goto free_reply;
    }
    nk_handle (n->k);
    if (!n->k->owner || strcmp (n->k->owner, owner) || !nk_find (n->k, path)) {
        nc_error ("the checkpoint is gone");
        rc = NC_FAILED;
        goto free_reply;
    }
    int err = nc_child (sep + 1);
    if (err) { nc_error ("could not run '%s': %s", sep[1], strerror (err)); rc = NC_FAILED; goto free_reply; }
    x.checkpoint = path;
    x.checkpoint_owner = owner;
    for (;;) {
        nk_handle (n->k);
        if (nc_interrupted () || !n->k->owner || strcmp (n->k->owner, owner) || !nk_find (n->k, path)) { rc = NC_FAILED; break; }
        char *answer = ni_line (&x, "Type \"Yes\" to commit the changes: ", NULL, 1);
        if (!answer) { rc = NC_FAILED; break; }
        int yes = !strcmp (answer, "Yes");
        free (answer);
        if (!yes) continue;
        fputs ("\b\b\b", stdout);
        nb_text (&body, path);
        if (nk_do (n->k, NK_ROOT, "CheckpointDestroy", "o", &body, NE_PATIENCE)) {
            nc_error ("could not commit the changes: %s", n->k->error);
            rc = NC_FAILED;
        }
        break;
    }
free_reply:
    nb_free (reply);
done:
    free (owner);
    ne_free (&x);
    return rc;
}

static int
ne_disconnect_ends (struct ne *x, struct ne_item *i)
{
    struct nk_obj *d = nk_find (x->n->k, i->path);
    unsigned why;

    if (!x->n->k->owner || (d && !d->gone && ne_state (d, &why) > 30)) return 0;
    printf ("Device '%s' successfully disconnected.\n", i->id);
    return 1;
}

int
ne_device_disconnect (struct nc *n, char **word)
{
    struct ne x;
    int rc = 0;

    if (ni_words (n, &word, "Interface(s): ", NI_WORDS)) return NC_FAILED;
    if (!*word) { nc_error ("device disconnect: which device is not given"); return NC_USAGE; }
    ne_begin (&x, n);
    ne_devices (&x, word, &rc);
    for (size_t i = 0; i < x.items; i++) {
        if (!nk_do (n->k, x.item[i].path, "Device.Disconnect", "", NULL, NE_PATIENCE)) continue;
        nc_error ("%s was not disconnected: %s", x.item[i].id, n->k->error);
        x.item[i].ended = 1;
        rc = NC_STILL_UP;
    }
    if (n->wait) x.ends = ne_disconnect_ends;
    return ne_settle (&x, rc);
}

int
ne_device_delete (struct nc *n, char **word)
{
    struct ne x;
    int rc = 0;

    if (ni_words (n, &word, "Interface(s): ", NI_WORDS)) return NC_FAILED;
    if (!*word) { nc_error ("device delete: which device is not given"); return NC_USAGE; }
    ne_begin (&x, n);
    ne_devices (&x, word, &rc);
    for (size_t i = 0; i < x.items; i++) {
        if (!nk_do (n->k, x.item[i].path, "Device.Delete", "", NULL, NE_PATIENCE)) printf ("Device '%s' successfully removed.\n", x.item[i].id);
        else { nc_error ("%s was not removed: %s", x.item[i].id, n->k->error); rc = NC_FAILED; }
    }
    ne_free (&x);
    return rc;
}

/* Sets up D again with C, or with what its profile has now. */
static int
ne_reapply (struct nc *n, const struct nk_obj *d, const struct nm_conn *c, uint64_t version)
{
    struct nb_out o = { 0 };

    if (c) nv_put (c, nv_all, &o); else nb_end (&o, nb_array (&o, '{'));
    nb_u64 (&o, version);
    nb_u32 (&o, 0);
    if (nk_do (n->k, d->path, "Device.Reapply", "a{sa{sv}}tu", &o, NE_PATIENCE)) { nc_error ("%s was not set up again: %s", nl_name (d), n->k->error); return NC_STILL_UP; }
    ne_back (n);
    printf ("Connection successfully reapplied to device '%s'.\n", nl_name (d));
    return 0;
}

int
ne_device_reapply (struct nc *n, char **word)
{
    struct nk_obj *d;

    if (ni_words (n, &word, "Interface: ", NI_LINE)) return NC_FAILED;
    if (!*word) { nc_error ("device reapply: which device is not given"); return NC_USAGE; }
    if (!(d = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_NOT_FOUND; }
    if (word[1]) { nc_error ("device reapply: '%s' is one word too many", word[1]); return NC_USAGE; }
    return ne_reapply (n, d, NULL, 0);
}

int
ne_device_modify (struct nc *n, char **word)
{
    struct nk_obj *d;
    struct nm_conn *c;
    uint64_t version = 0;
    int rc;

    if (ni_words (n, &word, "Interface: ", NI_LINE)) return NC_FAILED;
    if (!*word) { nc_error ("device modify: which device is not given"); return NC_USAGE; }
    if (!(d = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_NOT_FOUND; }
    if (!(c = nk_applied (n->k, d, &version))) { nc_error ("%s: %s", *word, n->k->error); return NC_FAILED; }
    if (!word[1]) { nc_error ("what to change is not given"); rc = NC_USAGE; }
    else rc = ne_words (n, c, word + 1) ? NC_USAGE : ne_reapply (n, d, c, version);
    nm_conn_free (c);
    return rc;
}

int
ne_device_set (struct nc *n, char **word)
{
    static const char *const names[][2] = { { "autoconnect", "Autoconnect" }, { "managed", "Managed" } };
    int value[2] = { 0 }, order[2], given = 0;
    struct nk_obj *d;

    if (*word && !strcmp (*word, "ifname")) word++;
    if (ni_words (n, &word, "Interface: ", NI_LINE)) return NC_FAILED;
    if (!*word) { nc_error ("device set: which device is not given"); return NC_USAGE; }
    if (!(d = nl_device_named (n, *word))) { nc_error ("there is no device '%s'", *word); return NC_NOT_FOUND; }
    if (!*++word) { nc_error ("device set: neither autoconnect nor managed is given"); return NC_USAGE; }
    for (; *word; word += 2) {
        int is = nc_is (*word, names[0][0]) ? 0 : nc_is (*word, names[1][0]) ? 1 : -1;
        if (is < 0) { nc_error ("device set: '%s' is neither autoconnect nor managed", *word); return NC_USAGE; }
        if (!word[1]) { nc_error ("%s needs yes or no", names[is][0]); return NC_USAGE; }
        if (nm_yes_no (word[1], &value[is])) { nc_error ("%s: '%s' is neither yes nor no", names[is][0], word[1]); return NC_USAGE; }
        if (!given || (given == 1 && *order != is)) order[given++] = is;
    }
    for (int i = 0; i < given; i++) {
        struct nb_out o = { 0 };
        nb_u32 (&o, value[order[i]]);
        if (nk_set (n->k, d->path, "Device", names[order[i]][1], "b", &o)) nc_error ("%s of %s was not changed: %s", names[order[i]][0], nl_name (d), n->k->error);
    }
    return 0;
}
