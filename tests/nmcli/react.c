/* SPDX-License-Identifier: MIT */
/* What the made-up NetworkManager of world.c does when it is told to. Devices
   take a moment to come up and passwords are asked for. The name of a
   connection says how it goes:
     refused...  every change of it and its activation is refused
     fails...    it does not come up
     slow...     it never gets there
     asks...     it needs the password "open sesame" from an agent
   The device "stuck" does not let go. Every call is written to a file. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "nm-object.h"
#include "nm-variant.h"
#include "react.h"

#define NM "/org/freedesktop/NetworkManager"
#define FACE "org.freedesktop.NetworkManager"
#define STEP 40
#define TODO 64

static FILE *record;
static struct { long at; char *active; int step; } todo[TODO];
static char *agent, *asked;
static int actives, saved = 100;

static long
now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* --- what was called ---------------------------------------------------- */

static int
by_text (const void *a, const void *b) { return strcmp (*(char *const *) a, *(char *const *) b); }

/* Writes the value of the first type of SIG; dictionaries in the order of their keys. */
static size_t
dump (struct nb_in *in, const char *sig, FILE *f)
{
    size_t length = nb_type_length (sig);
    char inner[256];

    switch (*sig) {
    case 'y': fprintf (f, "%02x", nb_get_u8 (in)); break;
    case 'q': case 'n': fprintf (f, "%d", nb_get_u16 (in)); break;
    case 'b': fputs (nb_get_u32 (in) ? "true" : "false", f); break;
    case 'i': fprintf (f, "%d", (int) nb_get_u32 (in)); break;
    case 'u': fprintf (f, "%u", nb_get_u32 (in)); break;
    case 'x': case 't': fprintf (f, "%lld", (long long) nb_get_u64 (in)); break;
    case 's': case 'o': {
        const char *s = nb_get_text (in);
        fprintf (f, "\"%s%s\"", !strncmp (s, NM, sizeof NM - 1) ? "~" : "", !strncmp (s, NM, sizeof NM - 1) ? s + sizeof NM - 1 : s);
        break; }
    case 'v':
        snprintf (inner, sizeof inner, "%s", nb_get_sig (in));
        fprintf (f, "%s ", inner);
        dump (in, inner, f);
        break;
    case '(':
        nb_get_align (in, 8);
        for (const char *p = sig + 1; *p != ')'; ) { fputc (p == sig + 1 ? '(' : ' ', f); p += dump (in, p, f); }
        fputc (')', f);
        break;
    case 'a': {
        size_t end = nb_get_array (in, sig[1]), n = 0, size;
        char *part[256], key[2] = { sig[2], 0 };
        while (in->at < end && !in->bad && n < 256) {
            FILE *g = open_memstream (&part[n++], &size);
            if (sig[1] == '{') { nb_get_align (in, 8); dump (in, key, g); fputc ('=', g); dump (in, sig + 3, g); }
            else dump (in, sig + 1, g);
            fclose (g);
        }
        if (sig[1] == '{') qsort (part, n, sizeof *part, by_text);
        fputc (sig[1] == '{' ? '{' : '[', f);
        for (size_t i = 0; i < n; i++) { fprintf (f, "%s%s", i ? ", " : "", part[i]); free (part[i]); }
        fputc (sig[1] == '{' ? '}' : ']', f);
        break; }
    }
    return length;
}

static void
dump_all (const struct nb_msg *m, FILE *f)
{
    struct nb_in in = nb_read (m);
    for (const char *s = m->sig ? m->sig : ""; *s; ) { fputc (' ', f); s += dump (&in, s, f); }
    fputc ('\n', f);
    fflush (f);
}

/* --- the objects ---------------------------------------------------------- */

/* Property NAME of O becomes the list of the objects below UNDER. */
static void
list (struct no_tree *t, struct no_obj *o, const char *name, const char *under)
{
    char *path[256];
    size_t n = 0;
    for (size_t i = 0; i < t->n && n < 256; i++) if (!strncmp (t->obj[i]->path, under, strlen (under))) path[n++] = t->obj[i]->path;
    no_paths (o, name, path, n);
}

static void
tell (struct no_tree *t)
{
    no_announce (t);
    list (t, no_find (t, NM), "ActiveConnections", NM "/ActiveConnection/");
    list (t, no_find (t, NM), "Devices", NM "/Devices/");
    list (t, no_find (t, NM), "AllDevices", NM "/Devices/");
    list (t, no_find (t, NM "/Settings"), "Connections", NM "/Settings/");
    no_flush (t);
}

static void
device_state (struct no_tree *t, struct no_obj *d, unsigned state, unsigned reason)
{
    unsigned old = no_get_number (d, "State");
    struct nb_out b = { 0 };
    struct nb_msg *m;

    if (old == state) return;
    nb_align (&b, 8); nb_u32 (&b, state); nb_u32 (&b, reason);
    no_put (d, "StateReason", &b);
    no_number (d, "State", state);
    no_flush (t);
    m = no_signal (d, FACE ".Device", "StateChanged", "uuu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, old); nb_u32 (&m->body, reason);
    no_send_all (t, m);
}

static void
active_state (struct no_tree *t, struct no_obj *a, unsigned state, unsigned reason)
{
    struct nb_msg *m;

    no_number (a, "State", state);
    no_flush (t);
    m = no_signal (a, FACE ".Connection.Active", "StateChanged", "uu");
    nb_u32 (&m->body, state); nb_u32 (&m->body, reason);
    no_send_all (t, m);
}

static struct no_obj *
device_of (struct no_tree *t, const struct no_obj *a)
{
    for (size_t i = 0; i < t->n; i++)
        if (!strncmp (t->obj[i]->path, NM "/Devices/", sizeof NM "/Devices/" - 1) && !strcmp (no_get_text (t->obj[i], "ActiveConnection"), a->path)) return t->obj[i];
    return NULL;
}

/* A is over. */
static void
end (struct no_tree *t, struct no_obj *a, unsigned why, unsigned device_why)
{
    struct no_obj *d = device_of (t, a);

    if (d) { device_state (t, d, device_why == 7 ? 120 : 110, device_why); no_text (d, "ActiveConnection", "/"); device_state (t, d, 30, device_why); }
    active_state (t, a, 4, why);
    for (int i = 0; i < TODO; i++) if (todo[i].active && !strcmp (todo[i].active, a->path)) { free (todo[i].active); todo[i].active = NULL; }
    no_remove (t, a);
    tell (t);
}

static void
later (const char *active, int step)
{
    for (int i = 0; i < TODO; i++) if (!todo[i].active) { todo[i].active = strdup (active); todo[i].step = step; todo[i].at = now () + STEP; return; }
}

static const char *id_of (const struct no_obj *c) { const char *s = c && c->of ? nm_text (c->of, "connection", "id") : NULL; return s ? s : ""; }
static int is (const struct no_obj *c, const char *how) { return !strncmp (id_of (c), how, strlen (how)); }

static int
knows (const struct no_obj *c)
{
    const char *s = nm_text (c->of, "802-11-wireless-security", "psk");
    return s && !strcmp (s, "open sesame");
}

/* Asks the agent for the passwords of C, which A brings up. */
static void
ask (struct no_obj *a, struct no_obj *c, struct nb_conn *bus)
{
    const char *type = nm_text (c->of, "connection", "type"), *section = !strcmp (type, "802-11-wireless") ? "802-11-wireless-security" : nm_text (c->of, "802-1x", "eap") ? "802-1x" : type;
    struct nb_msg *m = nb_method (agent, NM "/SecretAgent", FACE ".SecretAgent", "GetSecrets");
    size_t none;

    nb_set (&m->sig, "a{sa{sv}}osasu");
    nv_put (c->of, NULL, &m->body);
    nb_text (&m->body, c->path);
    nb_text (&m->body, section);
    none = nb_array (&m->body, 's');
    nb_end (&m->body, none);
    nb_u32 (&m->body, 3);
    nb_send (bus, m);
    nb_free (m);
    free (asked);
    asked = strdup (a->path);
}

long
react_due (struct no_tree *t)
{
    long next = -1;

    for (int i = 0; i < TODO; i++) {
        struct no_obj *a, *d, *c;
        char *path = todo[i].active;
        if (!path || todo[i].at > now ()) continue;
        todo[i].active = NULL;
        if ((a = no_find (t, path))) {
            d = device_of (t, a);
            c = no_find (t, no_get_text (a, "Connection"));
            if (d && no_get_number (d, "DeviceType") == 13) device_state (t, d, 70, 0);     /* a bridge without ports waits */
            else if (todo[i].step == 0) {
                if (d) device_state (t, d, 50, 0);
                if (is (c, "asks") && !knows (c) && agent) ask (a, c, t->conn[0]);
                else if (!is (c, "slow")) later (path, 1);
            } else if (is (c, "fails") || (is (c, "asks") && !knows (c) && todo[i].step != 2)) end (t, a, 9, 7);
            else { if (d) device_state (t, d, 100, 0); active_state (t, a, 2, 1); }
        }
        free (path);
    }
    for (int i = 0; i < TODO; i++) if (todo[i].active && (next < 0 || todo[i].at - now () < next)) next = todo[i].at > now () ? todo[i].at - now () : 0;
    return next;
}

void
react_reply (const struct nb_msg *m)
{
    char *text = NULL;
    size_t size;
    FILE *f;

    if (!asked) return;
    f = open_memstream (&text, &size);
    if (m->type == NB_ERROR) fprintf (f, " %s", m->error);
    else dump_all (m, f);
    fclose (f);
    fprintf (record, "agent%s%s", text, m->type == NB_ERROR ? "\n" : "");
    fflush (record);
    later (asked, strstr (text, "\"open sesame\"") ? 2 : 1);
    free (asked);
    asked = NULL;
    free (text);
}

/* --- the calls ---------------------------------------------------------------- */

static struct no_obj *
new_connection (struct no_tree *t, struct nm_conn *c)
{
    char text[64], unused[256];
    struct no_obj *o;

    ++saved;
    if (!nm_text (c, "connection", "uuid")) { snprintf (text, sizeof text, "%08d-aaaa-4111-8111-111111111111", saved); nm_put (c, "connection", "uuid", text); }
    if (!nm_text (c, "connection", "id")) { snprintf (text, sizeof text, "made %d", saved); nm_put (c, "connection", "id", text); }
    nm_conn_check (c, unused, sizeof unused);
    snprintf (text, sizeof text, NM "/Settings/%d", saved);
    o = no_add (t, text, ".Settings.Connection", c);
    snprintf (text, sizeof text, "/etc/NetworkManager/system-connections/c%d.nmconnection", saved);
    no_text (o, "Filename", text);
    tell (t);
    return o;
}

static struct no_obj *
new_active (struct no_tree *t, struct no_obj *c, struct no_obj *d, const char *of)
{
    const char *had = no_get_text (d, "ActiveConnection");
    struct no_obj *a = strcmp (had, "/") ? no_find (t, had) : NULL;
    char path[64], *devices[1] = { d->path };

    if (a) end (t, a, 3, 60);
    snprintf (path, sizeof path, NM "/ActiveConnection/%d", ++actives + 20);
    a = no_add (t, path, ".Connection.Active", NULL);
    no_text (a, "Connection", c->path);
    no_text (a, "SpecificObject", of);
    no_text (a, "Id", id_of (c));
    no_text (a, "Uuid", nm_text (c->of, "connection", "uuid"));
    no_text (a, "Type", nm_text (c->of, "connection", "type"));
    no_text (a, "Ip4Config", "/"); no_text (a, "Ip6Config", "/"); no_text (a, "Dhcp4Config", "/"); no_text (a, "Dhcp6Config", "/"); no_text (a, "Controller", "/"); no_text (a, "Master", "/");
    no_paths (a, "Devices", devices, 1);
    no_number (a, "State", 1);
    tell (t);
    no_text (d, "ActiveConnection", path);
    device_state (t, d, 40, 0);
    later (path, 0);
    return a;
}

/* The device for C: the one it names, or the first of its kind. */
static struct no_obj *
device_for (struct no_tree *t, const struct nm_conn *c)
{
    static const struct { const char *type; unsigned number; } kinds[] = { { "802-3-ethernet", 1 }, { "802-11-wireless", 2 }, { "bridge", 13 }, { "dummy", 22 } };
    const char *name = nm_text (c, "connection", "interface-name"), *type = nm_text (c, "connection", "type");

    for (size_t i = 0; i < t->n; i++) {
        struct no_obj *d = t->obj[i];
        if (strncmp (d->path, NM "/Devices/", sizeof NM "/Devices/" - 1)) continue;
        for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++)
            if (!strcmp (kinds[k].type, type) && kinds[k].number == no_get_number (d, "DeviceType") && (!name || !strcmp (name, no_get_text (d, "Interface")))) return d;
    }
    return NULL;
}

struct nb_msg *
react (struct no_tree *t, struct no_obj *o, const struct no_member *m, struct nb_msg *call, struct nb_in *in)
{
    static const char *const quiet[] = { "GetSettings", "GetSecrets", "GetPermissions", "GetLogging", "GetAppliedConnection", "Register", "RegisterWithCapabilities", "Unregister" };
    const char *name = m->kind == 'P' ? "Set" : m->name, *kind = NULL, *path;
    struct nb_msg *a;
    struct nm_conn *c;
    struct no_obj *with, *d;
    char err[256];
    size_t i;

    for (i = 0; i < sizeof quiet / sizeof *quiet && strcmp (quiet[i], name); i++) ;
    if (i == sizeof quiet / sizeof *quiet) { fprintf (record, "~%s %s", o->path + sizeof NM - 1, name); dump_all (call, record); }
    if (!strncmp (name, "Register", 8)) { free (agent); agent = strdup (call->sender); return nb_answer (call); }
    if (!strcmp (name, "Unregister")) { free (agent); agent = NULL; return nb_answer (call); }
#define REFUSE return nb_refuse (call, FACE ".Failed", "it does not want to")
    a = nb_answer (call);
    if (m->kind == 'P') {
        if (*m->in == 'b' && !m->in[1]) no_number (o, m->name, nb_get_u32 (in));
        return a;
    }
    if (!strcmp (name, "Update2")) {
        struct nb_in peek = *in;
        size_t end = nb_get_array (&peek, '{');
        if (is (o, "refused")) { nb_free (a); REFUSE; }
        if (peek.at == end && !peek.bad) {
            uint32_t flags = nb_get_u32 (&peek);
            end = nb_get_array (&peek, '{');
            if (flags || peek.at >= end || strcmp (nb_get_text (&peek), "plugin") ||
                strcmp (nb_get_sig (&peek), "s") || strcmp (nb_get_text (&peek), "keyfile") ||
                peek.bad || peek.at != end) { nb_free (a); REFUSE; }
        } else {
            if (!(c = nv_get (in, 1, &kind, err, sizeof err)) || nm_conn_check (c, err, sizeof err)) { nb_free (a); REFUSE; }
            o->of = c;
        }
        no_send_all (t, no_signal (o, FACE ".Settings.Connection", "Updated", ""));
        nb_set (&a->sig, "a{sv}");
        nb_end (&a->body, nb_array (&a->body, '{'));
        return a;
    }
    if (!strcmp (name, "Delete") && strstr (o->path, "/Settings/")) {
        if (is (o, "refused")) { nb_free (a); REFUSE; }
        no_remove (t, o);
        tell (t);
        return a;
    }
    if (!strcmp (name, "Delete")) { no_remove (t, o); tell (t); return a; }
    if (!strcmp (name, "AddConnection")) {
        if (!(c = nv_get (in, 1, &kind, err, sizeof err)) || !strncmp (nm_text (c, "connection", "id"), "refused", 7)) { nb_free (a); REFUSE; }
        nb_set (&a->sig, "o");
        nb_text (&a->body, new_connection (t, c)->path);
        return a;
    }
    if (!strcmp (name, "ActivateConnection")) {
        with = no_find (t, nb_get_text (in));
        d = no_find (t, nb_get_text (in));
        path = nb_get_text (in);
        for (i = 0; !with && d && i < t->n; i++) if (t->obj[i]->of && device_for (t, t->obj[i]->of) == d) with = t->obj[i];
        if (with && !d) d = device_for (t, with->of);
        if (!with) { nb_free (a); return nb_refuse (call, FACE ".UnknownConnection", "there is no connection for it"); }
        if (!d) { nb_free (a); return nb_refuse (call, FACE ".UnknownDevice", "there is no device for it"); }
        if (is (with, "refused")) { nb_free (a); REFUSE; }
        nb_set (&a->sig, "o");
        nb_text (&a->body, new_active (t, with, d, path)->path);
        return a;
    }
    if (!strcmp (name, "AddAndActivateConnection")) {
        if (!(c = nv_get (in, 1, &kind, err, sizeof err))) c = nm_conn_new ();
        d = no_find (t, nb_get_text (in));
        path = nb_get_text (in);
        if (!nm_text (c, "connection", "type")) nm_put (c, "connection", "type", no_get_number (d, "DeviceType") == 2 ? "802-11-wireless" : no_get_number (d, "DeviceType") == 1 ? "802-3-ethernet" : "dummy");
        with = no_find (t, path);
        if (with && !nm_text (c, "802-11-wireless", "ssid")) nm_put (c, "802-11-wireless", "ssid", "added");
        nm_put (c, "connection", "interface-name", no_get_text (d, "Interface"));
        with = new_connection (t, c);
        nb_set (&a->sig, "oo");
        nb_text (&a->body, with->path);
        nb_text (&a->body, new_active (t, with, d, path)->path);
        return a;
    }
    if (!strcmp (name, "DeactivateConnection")) {
        with = no_find (t, nb_get_text (in));
        if (!with || !strcmp (no_get_text (with, "Id"), "refused")) { nb_free (a); REFUSE; }
        end (t, with, 2, 39);
        return a;
    }
    if (!strcmp (name, "Disconnect")) {
        with = no_find (t, no_get_text (o, "ActiveConnection"));
        if (!with || !strcmp (no_get_text (o, "Interface"), "stuck")) { nb_free (a); REFUSE; }
        end (t, with, 3, 39);
        return a;
    }
    if (!strcmp (name, "Reapply")) { if (!strcmp (no_get_text (o, "Interface"), "stuck")) { nb_free (a); REFUSE; } return a; }
    /* Keep one checkpoint. Timeout 99 selects a refusal for the client test. */
    if (!strcmp (name, "CheckpointCreate")) {
        char *list[32];
        size_t n = 0, end = nb_get_array (in, 'o');
        while (!in->bad && in->at < end && n < 32) list[n++] = (char *) nb_get_text (in);
        if (in->bad || in->at != end) { nb_free (a); REFUSE; }
        unsigned seconds = nb_get_u32 (in), flags = nb_get_u32 (in);
        if (in->bad || !n || seconds == 99 || flags || no_find (t, NM "/Checkpoint/1")) { nb_free (a); REFUSE; }
        d = no_add (t, NM "/Checkpoint/1", ".Checkpoint", NULL);
        no_paths (d, "Devices", list, n);
        no_number (d, "Created", now ());
        no_number (d, "RollbackTimeout", seconds);
        no_announce (t);
        no_paths (o, "Checkpoints", (char *[]) {d->path}, 1);
        nb_set (&a->sig, "o");
        nb_text (&a->body, d->path);
        return a;
    }
    if (!strcmp (name, "CheckpointDestroy") || !strcmp (name, "CheckpointRollback")) {
        if (!(d = no_find (t, nb_get_text (in))) || strcmp (d->path, NM "/Checkpoint/1")) { nb_free (a); REFUSE; }
        no_remove (t, d);
        no_paths (o, "Checkpoints", NULL, 0);
        if (!strcmp (name, "CheckpointRollback")) {
            nb_set (&a->sig, "a{su}");
            nb_end (&a->body, nb_array (&a->body, '{'));
        }
        return a;
    }
    if (!strcmp (name, "RequestScan")) { no_number (o, "LastScan", now ()); return a; }
    if (!strcmp (name, "Enable")) {
        unsigned on = nb_get_u32 (in);
        if (on == no_get_number (o, "NetworkingEnabled")) { nb_free (a); return nb_refuse (call, FACE ".AlreadyEnabledOrDisabled", "it is so already"); }
        no_number (o, "NetworkingEnabled", on);
        return a;
    }
    if (!strcmp (name, "SaveHostname")) { no_text (o, "Hostname", nb_get_text (in)); return a; }
    if (!strcmp (name, "ReloadConnections")) { nb_set (&a->sig, "b"); nb_u32 (&a->body, 1); return a; }
    if (!strcmp (name, "LoadConnections")) {
        size_t bad, last = nb_get_array (in, 's');
        nb_set (&a->sig, "bas");
        nb_u32 (&a->body, 0);
        bad = nb_array (&a->body, 's');
        while (in->at < last && !in->bad) { path = nb_get_text (in); if (strstr (path, "bad")) nb_text (&a->body, path); }
        nb_end (&a->body, bad);
        return a;
    }
    if (!strcmp (name, "SetLogging") || !strcmp (name, "Reload")) return a;
    nb_free (a);
    return NULL;
}

int
react_begin (const char *file) { return (record = fopen (file, "w")) ? 0 : -1; }
