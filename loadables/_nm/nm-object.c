/* SPDX-License-Identifier: MIT */
/* Objects on D-Bus: the standard interfaces Properties, ObjectManager, Introspectable and Peer. */
#include "nm-object.h"
#include "nm-api.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NO_NM "org.freedesktop.NetworkManager"
#define NO_ROOT "/org/freedesktop"
#define NO_PROPERTIES "org.freedesktop.DBus.Properties"
#define NO_MANAGER "org.freedesktop.DBus.ObjectManager"

static void *
no_need (void *p)
{
    if (!p) abort ();
    return p;
}

static void
no_default (struct nb_out *o, const char *sig)
{
    for (size_t k; *sig; sig += k) {
        k = nb_type_length (sig);
        switch (*sig) {
        case 'y': nb_u8 (o, 0); break;
        case 'n': case 'q': nb_u16 (o, 0); break;
        case 'b': case 'i': case 'u': nb_u32 (o, 0); break;
        case 'x': case 't': nb_u64 (o, 0); break;
        case 'd': nb_double (o, 0); break;
        case 's': nb_text (o, ""); break;
        case 'o': nb_text (o, "/"); break;
        case 'a': nb_end (o, nb_array (o, sig[1])); break;
        case '(': { char in[32] = ""; memcpy (in, sig + 1, k - 2 < 31 ? k - 2 : 31); nb_align (o, 8); no_default (o, in); break; }
        }
    }
}

struct no_obj *
no_add (struct no_tree *t, const char *path, const char *faces, void *of)
{
    struct no_obj *o = no_need (calloc (1, sizeof *o));
    o->path = no_need (strdup (path));
    o->of = of;
    for (;;) {
        size_t k = strcspn (faces, "|"), n = 0;
        const struct no_api *a = no_apis;
        while (a->name && (strncmp (a->name + sizeof NO_NM - 1, faces, k) || a->name[sizeof NO_NM - 1 + k])) a++;
        if (!a->name) abort ();
        while (a->member[n].kind) n++;
        o->face = no_need (realloc (o->face, (o->faces + 1) * sizeof *o->face));
        o->face[o->faces].api = a;
        o->face[o->faces].value = no_need (calloc (n + 1, sizeof (struct no_value)));
        for (size_t i = 0; i < n; i++) if (a->member[i].kind == 'P') {
            struct nb_out v = { 0 };
            no_default (&v, a->member[i].in);
            o->face[o->faces].value[i] = (struct no_value) { v.d, v.n, 0 };
        }
        o->faces++;
        if (!faces[k]) break;
        faces += k + 1;
    }
    t->obj = no_need (realloc (t->obj, (t->n + 1) * sizeof *t->obj));
    t->obj[t->n++] = o;
    return o;
}

struct no_obj *
no_find (struct no_tree *t, const char *path)
{
    for (size_t i = 0; i < t->n; i++) if (!strcmp (t->obj[i]->path, path)) return t->obj[i];
    return NULL;
}

void
no_put (struct no_obj *o, const char *property, struct nb_out *v)
{
    int found = 0;
    for (int f = 0; f < o->faces; f++)
        for (int i = 0; o->face[f].api->member[i].kind; i++) {
            const struct no_member *m = &o->face[f].api->member[i];
            struct no_value *to = &o->face[f].value[i];
            if (m->kind != 'P' || strcmp (m->name, property)) continue;
            found = 1;
            if (to->n == v->n && !memcmp (to->d, v->d, v->n)) continue;
            to->d = no_need (realloc (to->d, v->n));
            memcpy (to->d, v->d, v->n);
            to->n = v->n;
            to->changed = 1;
        }
    if (!found) abort ();
    v->n = 0;
}

static const struct no_member *
no_property (struct no_obj *o, const char *name, struct no_value **v)
{
    for (int f = 0; f < o->faces; f++)
        for (int i = 0; o->face[f].api->member[i].kind; i++)
            if (o->face[f].api->member[i].kind == 'P' && !strcmp (o->face[f].api->member[i].name, name)) {
                *v = &o->face[f].value[i];
                return &o->face[f].api->member[i];
            }
    abort ();
}

void
no_text (struct no_obj *o, const char *property, const char *text)
{
    struct nb_out v = { 0 };
    nb_text (&v, text);
    no_put (o, property, &v);
    free (v.d);
}

void
no_number (struct no_obj *o, const char *property, uint64_t n)
{
    struct nb_out v = { 0 };
    struct no_value *old;
    char type = no_property (o, property, &old)->in[0];
    if (type == 't' || type == 'x') nb_u64 (&v, n);
    else if (type == 'q') nb_u16 (&v, n);
    else if (type == 'y') nb_u8 (&v, n);
    else if (type == 'b') nb_u32 (&v, n != 0);
    else nb_u32 (&v, n);
    no_put (o, property, &v);
    free (v.d);
}

uint64_t
no_get_number (struct no_obj *o, const char *property)
{
    struct no_value *v;
    char type = no_property (o, property, &v)->in[0];
    struct nb_in i = { v->d, v->n, 0, 0, 0 };
    return type == 't' || type == 'x' ? nb_get_u64 (&i) : type == 'q' ? nb_get_u16 (&i) : type == 'y' ? nb_get_u8 (&i) : nb_get_u32 (&i);
}

const char *
no_get_text (struct no_obj *o, const char *property)
{
    struct no_value *v;
    no_property (o, property, &v);
    return v->n > 4 ? (const char *) v->d + 4 : "";
}

void
no_paths (struct no_obj *o, const char *property, char *const *path, size_t n)
{
    struct nb_out v = { 0 };
    size_t mark = nb_array (&v, 'o');
    for (size_t i = 0; i < n; i++) nb_text (&v, path[i]);
    nb_end (&v, mark);
    no_put (o, property, &v);
    free (v.d);
}

struct nb_msg *
no_signal (struct no_obj *o, const char *interface, const char *member, const char *sig)
{
    struct nb_msg *m = nb_new (NB_SIGNAL);
    m->flags = NB_NO_REPLY;
    nb_set (&m->path, o ? o->path : NO_ROOT);
    nb_set (&m->interface, interface);
    nb_set (&m->member, member);
    nb_set (&m->sig, *sig ? sig : NULL);
    return m;
}

void
no_send_all (struct no_tree *t, struct nb_msg *m)
{
    for (size_t i = 0; i < t->conns; i++) if (!t->conn[i]->state) nb_send (t->conn[i], m);
    nb_free (m);
}

static void
no_variant (struct nb_out *o, const struct no_member *m, const struct no_value *v)
{
    struct nb_in i = { v->d, v->n, 0, 0, 0 };
    nb_sig (o, m->in);
    nb_copy (&i, o, m->in);
}

/* a{sv} of one interface: all, or only what changed. */
static int
no_values (struct nb_out *o, struct no_face *f, int changed)
{
    size_t mark = nb_array (o, '{');
    int n = 0;
    for (int i = 0; f->api->member[i].kind; i++) {
        if (f->api->member[i].kind != 'P' || (changed && !f->value[i].changed)) continue;
        nb_align (o, 8);
        nb_text (o, f->api->member[i].name);
        no_variant (o, &f->api->member[i], &f->value[i]);
        if (changed) f->value[i].changed = 0;
        n++;
    }
    nb_end (o, mark);
    return n;
}

/* a{sa{sv}} of one object. */
static void
no_all (struct nb_out *o, struct no_obj *obj)
{
    size_t mark = nb_array (o, '{');
    for (int f = 0; f < obj->faces; f++) {
        nb_align (o, 8);
        nb_text (o, obj->face[f].api->name);
        no_values (o, &obj->face[f], 0);
    }
    nb_end (o, mark);
}

void
no_announce (struct no_tree *t)
{
    for (size_t i = 0; i < t->n; i++) {
        struct no_obj *o = t->obj[i];
        struct nb_msg *m;
        if (o->told) continue;
        m = no_signal (NULL, NO_MANAGER, "InterfacesAdded", "oa{sa{sv}}");
        nb_text (&m->body, o->path);
        no_all (&m->body, o);
        no_send_all (t, m);
        o->told = 1;
        for (int f = 0; f < o->faces; f++) for (int k = 0; o->face[f].api->member[k].kind; k++) o->face[f].value[k].changed = 0;
    }
}

void
no_flush (struct no_tree *t)
{
    no_announce (t);
    for (size_t i = 0; i < t->n; i++) {
        struct no_obj *o = t->obj[i];
        for (int f = 0; f < o->faces; f++) {
            struct nb_msg *m;
            int any = 0;
            for (int k = 0; o->face[f].api->member[k].kind; k++) any |= o->face[f].value[k].changed;
            if (!any) continue;
            m = no_signal (o, NO_PROPERTIES, "PropertiesChanged", "sa{sv}as");
            nb_text (&m->body, o->face[f].api->name);
            no_values (&m->body, &o->face[f], 1);
            nb_end (&m->body, nb_array (&m->body, 's'));
            no_send_all (t, m);
        }
    }
}

void
no_remove (struct no_tree *t, struct no_obj *o)
{
    size_t i = 0, mark;
    if (o->told) {
        struct nb_msg *m = no_signal (NULL, NO_MANAGER, "InterfacesRemoved", "oas");
        nb_text (&m->body, o->path);
        mark = nb_array (&m->body, 's');
        for (int f = 0; f < o->faces; f++) nb_text (&m->body, o->face[f].api->name);
        nb_end (&m->body, mark);
        no_send_all (t, m);
    }
    while (t->obj[i] != o) i++;
    memmove (t->obj + i, t->obj + i + 1, (--t->n - i) * sizeof *t->obj);
    for (int f = 0; f < o->faces; f++) {
        for (int k = 0; o->face[f].api->member[k].kind; k++) free (o->face[f].value[k].d);
        free (o->face[f].value);
    }
    free (o->face); free (o->path); free (o);
}

/* Introspection: the interfaces of the object and the next parts of the paths below it. */
static struct nb_msg *
no_introspect (struct no_tree *t, struct no_obj *o, struct nb_msg *call)
{
    static const char *const standard = "<interface name=\"org.freedesktop.DBus.Properties\"><method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"out\"/></method>"
        "<method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"out\"/></method><method name=\"Set\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"in\"/></method>"
        "<signal name=\"PropertiesChanged\"><arg type=\"s\"/><arg type=\"a{sv}\"/><arg type=\"as\"/></signal></interface>"
        "<interface name=\"org.freedesktop.DBus.Introspectable\"><method name=\"Introspect\"><arg type=\"s\" direction=\"out\"/></method></interface>"
        "<interface name=\"org.freedesktop.DBus.Peer\"><method name=\"Ping\"/><method name=\"GetMachineId\"><arg type=\"s\" direction=\"out\"/></method></interface>\n";
    static const char *const manager = "<interface name=\"org.freedesktop.DBus.ObjectManager\"><method name=\"GetManagedObjects\"><arg type=\"a{oa{sa{sv}}}\" direction=\"out\"/></method>"
        "<signal name=\"InterfacesAdded\"><arg type=\"o\"/><arg type=\"a{sa{sv}}\"/></signal><signal name=\"InterfacesRemoved\"><arg type=\"o\"/><arg type=\"as\"/></signal></interface>\n";
    char *text = NULL, *seen = no_need (strdup ("/"));
    size_t size, k = strlen (call->path);
    struct nb_msg *a = nb_answer (call);
    FILE *f = no_need (open_memstream (&text, &size));

    fputs ("<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n<node>\n", f);
    if (o || !strcmp (call->path, NO_ROOT)) fputs (standard, f);
    if (!strcmp (call->path, NO_ROOT)) fputs (manager, f);
    for (int i = 0; o && i < o->faces; i++) {
        fprintf (f, "<interface name=\"%s\">\n", o->face[i].api->name);
        for (const struct no_member *m = o->face[i].api->member; m->kind; m++) {
            if (m->kind == 'P') {
                fprintf (f, " <property name=\"%s\" type=\"%s\" access=\"%s\"", m->name, m->in, m->out[1] == 'w' ? "readwrite" : "read");
                fputs (strchr (m->out, 'd') ? "><annotation name=\"org.freedesktop.DBus.Deprecated\" value=\"true\"/></property>\n" : "/>\n", f);
                continue;
            }
            fprintf (f, " <%s name=\"%s\">", m->kind == 'M' ? "method" : "signal", m->name);
            for (int out = 0; out < 2; out++)
                for (const char *s = out ? m->out : m->in; *s; ) {
                    size_t n = nb_type_length (s);
                    fprintf (f, "<arg type=\"%.*s\"%s/>", (int) n, s, m->kind == 'S' ? "" : out ? " direction=\"out\"" : " direction=\"in\"");
                    s += n;
                }
            fprintf (f, "</%s>\n", m->kind == 'M' ? "method" : "signal");
        }
        fputs ("</interface>\n", f);
    }
    if (k == 1) k = 0;
    for (size_t i = 0; i < t->n; i++) {
        const char *p = t->obj[i]->path;
        char name[256];
        if (strncmp (p, call->path, k) || p[k] != '/' || !p[k + 1]) continue;
        snprintf (name, sizeof name, "/%.*s/", (int) strcspn (p + k + 1, "/"), p + k + 1);
        if (strstr (seen, name)) continue;
        seen = no_need (realloc (seen, strlen (seen) + strlen (name) + 1));
        strcat (seen, name);
        name[strlen (name) - 1] = 0;
        fprintf (f, "<node name=\"%s\"/>\n", name + 1);
    }
    fputs ("</node>\n", f);
    fclose (f);
    nb_set (&a->sig, "s");
    nb_text (&a->body, text);
    free (text); free (seen);
    return a;
}

#define NO_ERR(name, text) nb_refuse (call, "org.freedesktop.DBus.Error." name, text)

static struct nb_msg *
no_properties (struct no_tree *t, struct no_obj *o, struct nb_msg *call)
{
    struct nb_in i = nb_read (call);
    int all = !strcmp (call->member, "GetAll"), set = !strcmp (call->member, "Set");
    const char *face, *name;
    struct nb_msg *a;

    if (!all && !set && strcmp (call->member, "Get")) return NO_ERR ("UnknownMethod", "no such method");
    if (!call->sig || strcmp (call->sig, all ? "s" : set ? "ssv" : "ss")) return NO_ERR ("InvalidArgs", "wrong types of arguments");
    face = nb_get_text (&i);
    name = all ? NULL : nb_get_text (&i);
    for (int f = 0; f < o->faces; f++) {
        const struct no_member *m = o->face[f].api->member;
        if (strcmp (o->face[f].api->name, face)) continue;
        if (all) { a = nb_answer (call); nb_set (&a->sig, "a{sv}"); no_values (&a->body, &o->face[f], 0); return a; }
        while (m->kind && (m->kind != 'P' || strcmp (m->name, name))) m++;
        if (!m->kind) break;
        if (!set) { a = nb_answer (call); nb_set (&a->sig, "v"); no_variant (&a->body, m, &o->face[f].value[m - o->face[f].api->member]); return a; }
        if (m->out[1] != 'w') return NO_ERR ("InvalidArgs", "the property can only be read");
        if (strcmp (nb_get_sig (&i), m->in)) return NO_ERR ("InvalidArgs", "wrong type of the property");
        return t->handler (t->data, o, o->face[f].api, m, call, &i);
    }
    return NO_ERR ("InvalidArgs", "no such interface or property");
}

static struct nb_msg *
no_answer (struct no_tree *t, struct nb_msg *call)
{
    struct no_obj *o = no_find (t, call->path);
    const char *face = call->interface ? call->interface : "";
    struct nb_msg *a;
    struct nb_in in = nb_read (call);

    if (!strcmp (face, "org.freedesktop.DBus.Peer")) {
        char id[64] = "";
        FILE *f;
        if (!strcmp (call->member, "Ping")) return nb_answer (call);
        if (strcmp (call->member, "GetMachineId")) return NO_ERR ("UnknownMethod", "no such method");
        if ((f = fopen ("/etc/machine-id", "r"))) { if (!fgets (id, sizeof id, f)) *id = 0; fclose (f); }
        id[strcspn (id, "\n")] = 0;
        a = nb_answer (call);
        nb_set (&a->sig, "s");
        nb_text (&a->body, id);
        return a;
    }
    if (!strcmp (face, "org.freedesktop.DBus.Introspectable") && !strcmp (call->member, "Introspect")) return no_introspect (t, o, call);
    if (!strcmp (face, NO_MANAGER) && !strcmp (call->path, NO_ROOT) && !strcmp (call->member, "GetManagedObjects")) {
        size_t mark;
        a = nb_answer (call);
        nb_set (&a->sig, "a{oa{sa{sv}}}");
        mark = nb_array (&a->body, '{');
        for (size_t i = 0; i < t->n; i++) { nb_align (&a->body, 8); nb_text (&a->body, t->obj[i]->path); no_all (&a->body, t->obj[i]); }
        nb_end (&a->body, mark);
        return a;
    }
    if (!o) return NO_ERR ("UnknownMethod", "there is no such object");
    if (!strcmp (face, NO_PROPERTIES)) return no_properties (t, o, call);
    for (int f = 0; f < o->faces; f++) {
        if (*face && strcmp (o->face[f].api->name, face)) continue;
        for (const struct no_member *m = o->face[f].api->member; m->kind; m++) {
            if (m->kind != 'M' || strcmp (m->name, call->member)) continue;
            if (strcmp (call->sig ? call->sig : "", m->in)) return NO_ERR ("InvalidArgs", "wrong types of arguments");
            return t->handler (t->data, o, o->face[f].api, m, call, &in);
        }
    }
    return NO_ERR ("UnknownMethod", "no such method");
}

void
no_handle (struct no_tree *t, struct nb_conn *c, struct nb_msg *m)
{
    if (m->type == NB_CALL) {
        struct nb_msg *a;
        t->from = c;
        a = no_answer (t, m);
        t->from = NULL;
        no_flush (t);
        if (a && !(m->flags & NB_NO_REPLY)) nb_send (c, a);
        nb_free (a);
    }
    nb_free (m);
}
