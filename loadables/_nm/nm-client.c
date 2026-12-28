/* SPDX-License-Identifier: MIT */
/* The objects of the service, for programs that use it. See nm-client.h. */
#define _GNU_SOURCE
#include "nm-client.h"
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include "nm-variant.h"

#define NK_DBUS "org.freedesktop.DBus"

static void *
nk_need (void *p)
{
    if (!p) { fputs ("out of memory\n", stderr); abort (); }
    return p;
}
static char *nk_dup (const char *s) { return nk_need (strdup (s)); }

static void
nk_face_empty (struct nk_face *f)
{
    for (size_t i = 0; i < f->n; i++) { free (f->prop[i].name); free (f->prop[i].sig); free (f->prop[i].value.d); }
    free (f->prop); free (f->name);
}

static void
nk_free (struct nk_obj *o)
{
    for (size_t i = 0; i < o->n; i++) nk_face_empty (&o->face[i]);
    nm_conn_free (o->conn);
    free (o->face); free (o->path); free (o);
}

struct nk_obj *
nk_find (struct nk *k, const char *path)
{
    for (size_t i = 0; i < k->n; i++) if (!strcmp (k->obj[i]->path, path)) return k->obj[i];
    return NULL;
}

struct nk_face *
nk_face (const struct nk_obj *o, const char *name)
{
    for (size_t i = 0; o && i < o->n; i++) if (!strcmp (o->face[i].name, name)) return &o->face[i];
    return NULL;
}

struct nb_in
nk_get (const struct nk_obj *o, const char *face, const char *name, const char *sig)
{
    struct nk_face *f = nk_face (o, face);
    struct nb_in none = { .bad = 1 };

    for (size_t i = 0; f && i < f->n; i++)
        if (!strcmp (f->prop[i].name, name)) {
            struct nb_in in = { f->prop[i].value.d, f->prop[i].value.n, 0, 0, 0 };
            return !sig || !strcmp (sig, f->prop[i].sig) ? in : none;
        }
    return none;
}

static const char *
nk_sig (const struct nk_obj *o, const char *face, const char *name)
{
    struct nk_face *f = nk_face (o, face);
    for (size_t i = 0; f && i < f->n; i++) if (!strcmp (f->prop[i].name, name)) return f->prop[i].sig;
    return "";
}

const char *
nk_text (const struct nk_obj *o, const char *face, const char *name)
{
    struct nb_in in = nk_get (o, face, name, NULL);
    const char *s = nk_sig (o, face, name);
    return !strcmp (s, "s") || !strcmp (s, "o") ? nb_get_text (&in) : "";
}

uint64_t
nk_number (const struct nk_obj *o, const char *face, const char *name)
{
    struct nb_in in = nk_get (o, face, name, NULL);
    switch (*nk_sig (o, face, name)) {
    case 'y': return nb_get_u8 (&in);
    case 'q': return nb_get_u16 (&in);
    case 'b': case 'u': return nb_get_u32 (&in);
    case 'i': return (uint64_t) (int64_t) (int32_t) nb_get_u32 (&in);
    case 'x': case 't': return nb_get_u64 (&in);
    default: return 0;
    }
}

const char *
nk_item (const struct nk_obj *o, const char *face, const char *name, size_t i)
{
    struct nb_in in = nk_get (o, face, name, NULL);
    const char *s = nk_sig (o, face, name), *t;
    size_t end;

    if (strcmp (s, "as") && strcmp (s, "ao")) return NULL;
    for (end = nb_get_array (&in, s[1]); in.at < end && !in.bad; i--) { t = nb_get_text (&in); if (!i) return in.bad ? NULL : t; }
    return NULL;
}

size_t
nk_count (const struct nk_obj *o, const char *face, const char *name)
{
    size_t n = 0;
    while (nk_item (o, face, name, n)) n++;
    return n;
}

struct nk_obj *
nk_at (struct nk *k, const struct nk_obj *o, const char *face, const char *name)
{
    const char *path = nk_text (o, face, name);
    return *path && strcmp (path, "/") ? nk_find (k, path) : NULL;
}

int
nk_path_number (const char *path)
{
    const char *p = strrchr (path, '/');
    return p ? atoi (p + 1) : 0;
}

/* Puts the entries of a{sv} at IN into the face NAME. */
static void
nk_take (struct nk_obj *o, const char *name, struct nb_in *in)
{
    struct nk_face *f = nk_face (o, name);
    size_t end = nb_get_array (in, '{'), i;

    if (!f) {
        o->face = nk_need (realloc (o->face, (o->n + 1) * sizeof *o->face));
        f = &o->face[o->n++];
        *f = (struct nk_face) { .name = nk_dup (name) };
    }
    while (in->at < end && !in->bad) {
        const char *key, *sig;
        struct nk_prop *p;
        struct nb_out value = { 0 };
        nb_get_align (in, 8);
        key = nb_get_text (in);
        sig = nb_get_sig (in);
        if (in->bad || !*sig) return;
        nb_copy (in, &value, sig);
        if (in->bad) { free (value.d); return; }
        for (i = 0; i < f->n && strcmp (f->prop[i].name, key); i++) ;
        if (i == f->n) {
            f->prop = nk_need (realloc (f->prop, (f->n + 1) * sizeof *f->prop));
            f->prop[f->n++] = (struct nk_prop) { .name = nk_dup (key) };
        }
        p = &f->prop[i];
        free (p->sig); free (p->value.d);
        p->sig = nk_dup (sig);
        p->value = value;
    }
}

/* The name of an interface without the part that all have; NULL for those of others. */
static const char *
nk_short (const char *name)
{
    size_t n = sizeof NK_NAME - 1;
    if (strncmp (name, NK_NAME, n)) return NULL;
    return !name[n] ? "" : name[n] == '.' ? name + n + 1 : NULL;
}

/* An object with a{sa{sv}}, new or with more interfaces. */
static struct nk_obj *
nk_add (struct nk *k, const char *path, struct nb_in *in)
{
    struct nk_obj *o = nk_find (k, path);
    size_t end = nb_get_array (in, '{');

    if (!o) {
        o = nk_need (calloc (1, sizeof *o));
        o->path = nk_dup (path);
        k->obj = nk_need (realloc (k->obj, (k->n + 1) * sizeof *k->obj));
        k->obj[k->n++] = o;
    }
    while (in->at < end && !in->bad) {
        const char *name;
        nb_get_align (in, 8);
        name = nk_short (nb_get_text (in));
        if (name) nk_take (o, name, in); else nb_skip (in, "a{sv}");
    }
    return o;
}

static void
nk_drop_all (struct nk *k)
{
    while (k->n) nk_free (k->obj[--k->n]);
}

static struct nb_msg *
nk_bus (struct nk *k, const char *member, const char *text)
{
    struct nb_msg *m = nb_method (NK_DBUS, "/org/freedesktop/DBus", NK_DBUS, member);
    nb_set (&m->sig, "s");
    nb_text (&m->body, text);
    return nb_call (k->bus, m, 25000);
}

static void
nk_who (struct nk *k)
{
    struct nb_msg *m = nk_bus (k, "GetNameOwner", NK_NAME);
    free (k->owner);
    k->owner = NULL;
    if (m && m->type == NB_RETURN && m->sig && !strcmp (m->sig, "s")) { struct nb_in in = nb_read (m); k->owner = nk_dup (nb_get_text (&in)); }
    nb_free (m);
}

struct nk *
nk_open (void)
{
    const char *address = getenv ("DBUS_SYSTEM_BUS_ADDRESS");
    struct nb_conn *bus = nb_connect (address && *address ? address : "unix:path=/run/dbus/system_bus_socket;unix:path=/var/run/dbus/system_bus_socket", 1);
    struct nk *k;

    if (!bus) return NULL;
    k = nk_need (calloc (1, sizeof *k));
    k->bus = bus;
    nb_free (nk_bus (k, "AddMatch", "type='signal',sender='" NK_NAME "'"));
    nb_free (nk_bus (k, "AddMatch", "type='signal',sender='" NK_DBUS "',member='NameOwnerChanged',arg0='" NK_NAME "'"));
    nk_who (k);
    return k;
}

void
nk_close (struct nk *k)
{
    if (!k) return;
    nk_drop_all (k);
    nb_close (k->bus);
    free (k->obj); free (k->owner); free (k);
}

int
nk_load (struct nk *k)
{
    struct nb_msg *m;
    struct nb_in in;
    size_t end;

    nk_drop_all (k);
    m = nb_call (k->bus, nb_method (NK_NAME, "/org/freedesktop", NK_DBUS ".ObjectManager", "GetManagedObjects"), 25000);
    if (!m || m->type != NB_RETURN || !m->sig || strcmp (m->sig, "a{oa{sa{sv}}}")) { nb_free (m); return -1; }
    in = nb_read (m);
    end = nb_get_array (&in, '{');
    while (in.at < end && !in.bad) {
        const char *path;
        nb_get_align (&in, 8);
        path = nb_get_text (&in);
        nk_add (k, path, &in);
    }
    nb_free (m);
    return in.bad ? -1 : 0;
}

static struct nb_msg *
nk_method (struct nk *k, const char *path, const char *method, const char *sig, struct nb_out *args)
{
    char face[128];
    const char *dot = strrchr (method, '.');
    struct nb_msg *m;

    if (!strncmp (method, NK_DBUS, sizeof NK_DBUS - 1)) snprintf (face, sizeof face, "%.*s", (int) (dot - method), method);
    else snprintf (face, sizeof face, "%s%s%.*s", NK_NAME, dot ? "." : "", dot ? (int) (dot - method) : 0, method);
    m = nb_method (k->owner ? k->owner : NK_NAME, path, face, dot ? dot + 1 : method);
    m->flags = NB_INTERACTIVE;
    if (sig && *sig) nb_set (&m->sig, sig);
    if (args) { free (m->body.d); m->body = *args; *args = (struct nb_out) { 0 }; }
    return m;
}

struct nb_msg *
nk_call (struct nk *k, const char *path, const char *method, const char *sig, struct nb_out *args, int ms)
{
    struct nb_msg *m = nb_call (k->bus, nk_method (k, path, method, sig, args), ms);

    *k->error = *k->error_name = 0;
    if (!m) { snprintf (k->error, sizeof k->error, "%s", errno == ETIMEDOUT ? "the service does not answer" : strerror (errno)); return NULL; }
    if (m->type == NB_ERROR) {
        struct nb_in in = nb_read (m);
        snprintf (k->error, sizeof k->error, "%s", m->sig && *m->sig == 's' ? nb_get_text (&in) : m->error);
        snprintf (k->error_name, sizeof k->error_name, "%s", m->error);
        nb_free (m);
        return NULL;
    }
    return m;
}

int
nk_do (struct nk *k, const char *path, const char *method, const char *sig, struct nb_out *args, int ms)
{
    struct nb_msg *m = nk_call (k, path, method, sig, args, ms);
    nb_free (m);
    return m ? 0 : -1;
}

uint32_t
nk_send (struct nk *k, const char *path, const char *method, const char *sig, struct nb_out *args)
{
    struct nb_msg *m = nk_method (k, path, method, sig, args);
    uint32_t serial = nb_send (k->bus, m);
    nb_free (m);
    return serial;
}

int
nk_set (struct nk *k, const char *path, const char *face, const char *name, const char *sig, struct nb_out *value)
{
    char full[128];
    struct nb_out o = { 0 };
    struct nb_in in = { value->d, value->n, 0, 0, 0 };
    int r;

    snprintf (full, sizeof full, "%s%s%s", NK_NAME, *face ? "." : "", face);
    nb_text (&o, full); nb_text (&o, name); nb_sig (&o, sig);
    nb_copy (&in, &o, sig);
    r = nk_do (k, path, NK_DBUS ".Properties.Set", "ssv", &o, 30000);
    free (value->d);
    *value = (struct nb_out) { 0 };
    return r;
}

/* The settings that METHOD of PATH answers with, or NULL and ERROR. */
static struct nm_conn *
nk_read_settings (struct nk *k, const char *path, const char *method, const char *sig, struct nb_out *args, const char *answer, int part, uint64_t *version)
{
    struct nb_msg *m = nk_call (k, path, method, sig, args, 25000);
    struct nm_conn *c = NULL;
    const char *kind;
    struct nb_in in;

    if (!m) return NULL;
    in = nb_read (m);
    if (m->sig && !strcmp (m->sig, answer)) c = nv_get (&in, part, &kind, k->error, sizeof k->error);
    else snprintf (k->error, sizeof k->error, "the answer has the wrong type");
    if (c && version) *version = nb_get_u64 (&in);
    nb_free (m);
    return c;
}

/* Reads the secrets of SECTION from the saved connection O into C; 0 or -1. */
int
nk_secrets (struct nk *k, const struct nk_obj *o, struct nm_conn *c, const char *section)
{
    struct nb_out a = { 0 };
    struct nm_conn *s;

    nb_text (&a, section);
    if (!(s = nk_read_settings (k, o->path, "Settings.Connection.GetSecrets", "s", &a, "a{sa{sv}}", 1, NULL))) return -1;
    for (size_t x = 0; x < s->n; x++) {
        struct nm_setting *from = &s->setting[x], *to = nm_setting_get (c, from->section->name);
        for (size_t y = 0; to && y < from->n; y++) {
            struct nm_value *v = &from->value[y], *w;
            if (!v->n || (!(v->prop->flags & NM_SECRET) && strcmp (v->prop->name, "secrets"))) continue;
            nm_value_clear (to, v->prop);
            w = nm_value_make (to, v->prop);
            for (size_t z = 0; z < v->n; z++) nm_value_push (w, v->item[z], v->key[z]);
        }
    }
    for (size_t x = 0; x < s->npeers; x++)
        for (size_t y = 0; y < c->npeers; y++)
            if (s->peer[x].psk && !c->peer[y].psk && !strcmp (s->peer[x].key, c->peer[y].key)) c->peer[y].psk = nk_dup (s->peer[x].psk);
    nm_conn_free (s);
    return 0;
}

struct nm_conn *
nk_settings (struct nk *k, struct nk_obj *o, int secrets)
{
    static const char with[] = "802-11-wireless-security,802-1x,adsl,cdma,gsm,macsec,pppoe,vpn,wireguard";
    struct nm_conn *c;

    if (o->conn && !secrets) return o->conn;
    if (!(c = nk_read_settings (k, o->path, "Settings.Connection.GetSettings", "", NULL, "a{sa{sv}}", 1, NULL))) return NULL;
    nm_conn_free (o->conn);
    o->conn = c;
    for (size_t i = 0; secrets && i < c->n; i++) if (nm_word_in (with, c->setting[i].section->name) || (secrets == 1 && !strcmp (c->setting[i].section->name, "802-3-ethernet"))) nk_secrets (k, o, c, c->setting[i].section->name);
    return c;
}

struct nm_conn *
nk_applied (struct nk *k, const struct nk_obj *d, uint64_t *version)
{
    struct nb_out a = { 0 };

    nb_u32 (&a, 0);
    return nk_read_settings (k, d->path, "Device.GetAppliedConnection", "u", &a, "a{sa{sv}}t", 1, version);
}

static void
nk_signal (struct nk *k, struct nb_msg *m)
{
    struct nb_in in = nb_read (m);
    const char *member = m->member ? m->member : "", *sig = m->sig ? m->sig : "", *face = m->interface ? m->interface : "";
    struct nk_obj *o;

    if (!strcmp (face, NK_DBUS) && !strcmp (member, "NameOwnerChanged") && !strcmp (sig, "sss")) {
        const char *name = nb_get_text (&in), *now;
        nb_get_text (&in);
        now = nb_get_text (&in);
        if (in.bad || strcmp (name, NK_NAME) || !m->sender || strcmp (m->sender, NK_DBUS)) return;
        free (k->owner);
        k->owner = *now ? nk_dup (now) : NULL;
        nk_drop_all (k);
        if (k->owner) nk_load (k);
    } else if (!m->sender || !k->owner || strcmp (m->sender, k->owner)) return;
    else if (!strcmp (member, "InterfacesAdded") && !strcmp (sig, "oa{sa{sv}}")) {
        const char *path = nb_get_text (&in);
        nk_add (k, path, &in);
    } else if (!strcmp (member, "InterfacesRemoved") && !strcmp (sig, "oas") && (o = nk_find (k, nb_get_text (&in)))) o->gone = 1;
    else if (!strcmp (member, "PropertiesChanged") && !strcmp (sig, "sa{sv}as") && m->path && (o = nk_find (k, m->path))) {
        const char *name = nk_short (nb_get_text (&in));
        if (name) nk_take (o, name, &in);
    } else if (!strcmp (member, "Updated") && m->path && (o = nk_find (k, m->path))) { nm_conn_free (o->conn); o->conn = NULL; }
    if (k->heard) k->heard (k->data, k, m);
    for (size_t i = 0; i < k->n; i++)
        if (k->obj[i]->gone) { nk_free (k->obj[i]); memmove (k->obj + i, k->obj + i + 1, (--k->n - i) * sizeof *k->obj); i--; }
}

void
nk_handle (struct nk *k)
{
    struct nb_msg *m;
    while ((m = nb_next (k->bus))) {
        if (m->type == NB_CALL && k->called) { k->called (k->data, k, m); continue; }
        if (m->type == NB_SIGNAL) nk_signal (k, m);
        nb_free (m);
    }
}

int
nk_wait (struct nk *k, int ms)
{
    struct pollfd p = { k->bus->fd, POLLIN, 0 };
    int r;

    if (k->bus->queued) { nk_handle (k); return 1; }
    if (nb_flush (k->bus) == 1) p.events |= POLLOUT;
    r = poll (&p, 1, ms);
    if (r < 0) return -1;
    nk_handle (k);
    return k->bus->dead ? -1 : r > 0;
}
