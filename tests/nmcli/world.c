/* SPDX-License-Identifier: MIT */
/* A made-up NetworkManager, for programs that ask it: world ADDRESS FILE [CALLS].
   With CALLS it also does what it is told, see react.c.
   FILE has one thing a line:
     + PATH FACE|FACE       an object, its faces without "org.freedesktop.NetworkManager"
     NAME=VALUE             a property of it
     <tab>LINE              a line of its connection file
     perm NAME VALUE        a permission
   In lists , stands between texts, | between dictionaries and ; between their
   entries; u:1 i:1 b:1 are numbers there, a:x y several texts, y:FF00 bytes. */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nm-object.h"
#include "nm-variant.h"
#include "react.h"

static char *perm[64][2];
static int perms, reacts;

static void
bytes (struct nb_out *o, const char *hex)
{
    size_t a = nb_array (o, 'y');
    for (; hex[0] && hex[1]; hex += 2) { char t[3] = { hex[0], hex[1], 0 }; nb_u8 (o, strtoul (t, NULL, 16)); }
    nb_end (o, a);
}

static void
texts (struct nb_out *o, char *v, char type, const char *between)
{
    size_t a = nb_array (o, type);
    char *s;
    for (char *t = strtok_r (v, between, &s); t; t = strtok_r (NULL, between, &s)) nb_text (o, t);
    nb_end (o, a);
}

static void
entry (struct nb_out *o, const char *key, char *v)
{
    char type = *v && v[1] == ':' ? *v : 0;

    nb_align (o, 8);
    nb_text (o, key);
    if (type && strchr ("uib", type)) { char sig[2] = { type, 0 }; nb_sig (o, sig); nb_u32 (o, strtol (v + 2, NULL, 0)); }
    else if (type == 'a') { nb_sig (o, "as"); texts (o, v + 2, 's', " "); }
    else if (type == 'y') { nb_sig (o, "ay"); bytes (o, v + 2); }
    else { nb_sig (o, "s"); nb_text (o, v); }
}

static void
entries (struct nb_out *o, char *text)
{
    size_t a = nb_array (o, '{');
    char *s, *e;
    for (char *p = strtok_r (text, ";", &s); p; p = strtok_r (NULL, ";", &s)) if ((e = strchr (p, '='))) { *e = 0; entry (o, p, e + 1); }
    nb_end (o, a);
}

static void
property (struct no_obj *o, const char *name, char *v)
{
    const char *type = NULL;
    struct nb_out b = { 0 };
    char *s;
    size_t a;

    for (int f = 0; f < o->faces; f++) for (const struct no_member *m = o->face[f].api->member; m->name; m++) if (m->kind == 'P' && !strcmp (m->name, name)) type = m->in;
    if (!type) { fprintf (stderr, "%s has no %s\n", o->path, name); exit (1); }
    if (!strcmp (type, "s") || !strcmp (type, "o")) { no_text (o, name, v); return; }
    if (!strcmp (type, "y")) nb_u8 (&b, atoi (v));
    else if (!strcmp (type, "x")) nb_u64 (&b, strtoll (v, NULL, 0));
    else if (!type[1]) { no_number (o, name, strtoll (v, NULL, 0)); return; }
    else if (!strcmp (type, "as") || !strcmp (type, "ao")) texts (&b, v, type[1], ",");
    else if (!strcmp (type, "ay")) bytes (&b, v);
    else if (!strcmp (type, "(uu)")) { nb_align (&b, 8); nb_u32 (&b, strtoul (v, &s, 0)); nb_u32 (&b, strtoul (s + 1, NULL, 0)); }
    else if (!strcmp (type, "a{sv}")) entries (&b, v);
    else if (!strcmp (type, "aay")) {
        a = nb_array (&b, 'a');
        for (char *t = strtok_r (v, ",", &s); t; t = strtok_r (NULL, ",", &s)) bytes (&b, t);
        nb_end (&b, a);
    } else if (!strcmp (type, "aa{sv}")) {
        a = nb_array (&b, 'a');
        for (char *t = strtok_r (v, "|", &s); t; t = strtok_r (NULL, "|", &s)) entries (&b, t);
        nb_end (&b, a);
    } else { fprintf (stderr, "%s: no way to write %s\n", name, type); exit (1); }
    no_put (o, name, &b);
}

/* Reads the connection file that was collected for O. */
static void
settings (struct no_obj *o, struct nm_buf *file)
{
    char err[256];
    struct nm_conn *c;

    if (!file->n) return;
    c = nm_file_read (file->s, file->n, "/etc", err, sizeof err);
    if (!c || nm_conn_check (c, err, sizeof err)) { fprintf (stderr, "%s: %s\n", o->path, err); exit (1); }
    o->of = c;
    file->n = 0;
}

static struct nb_msg *
answer (void *data, struct no_obj *o, const struct no_api *api, const struct no_member *m, struct nb_msg *call, struct nb_in *in)
{
    struct nb_msg *a;

    (void) api;
    if (reacts && (a = react (data, o, m, call, in))) return a;
    a = nb_answer (call);
    if (m->kind == 'P') return a;
    if (!strcmp (m->name, "GetSettings") || !strcmp (m->name, "GetSecrets")) { nb_set (&a->sig, "a{sa{sv}}"); nv_put (o->of, m->name[5] == 'c' ? nb_get_text (in) : NULL, &a->body); return a; }
    if (!strcmp (m->name, "GetPermissions")) {
        size_t list;
        nb_set (&a->sig, "a{ss}");
        list = nb_array (&a->body, '{');
        for (int i = 0; i < perms; i++) { nb_align (&a->body, 8); nb_text (&a->body, perm[i][0]); nb_text (&a->body, perm[i][1]); }
        nb_end (&a->body, list);
        return a;
    }
    if (!strcmp (m->name, "GetLogging")) { nb_set (&a->sig, "ss"); nb_text (&a->body, "INFO"); nb_text (&a->body, "PLATFORM,WIFI:DEBUG"); return a; }
    if (!strcmp (m->name, "CheckConnectivity")) { nb_set (&a->sig, "u"); nb_u32 (&a->body, 3); return a; }
    if (!strcmp (m->name, "GetAppliedConnection")) {     /* the settings of its active connection, without secrets */
        struct no_obj *of = no_find (data, no_get_text (o, "ActiveConnection"));
        if (of) of = no_find (data, no_get_text (of, "Connection"));
        if (of && of->of) { nb_set (&a->sig, "a{sa{sv}}t"); nv_put (of->of, NULL, &a->body); nb_u64 (&a->body, 1); return a; }
    }
    if (!*m->out) return a;
    nb_free (a);
    return nb_refuse (call, "org.freedesktop.NetworkManager.Failed", "not in this world");
}

int
main (int argc, char **argv)
{
    static struct no_tree t;
    static char line[1 << 16];
    struct nb_conn *c, *list[1];
    struct nm_buf file = { 0 };
    struct no_obj *o = NULL;
    struct nb_msg *m;
    FILE *f;

    if (argc < 3 || !(f = fopen (argv[2], "r")) || !(c = nb_connect (argv[1], 1))) { perror ("world"); return 1; }
    if (argc > 3) { if (react_begin (argv[3])) { perror (argv[3]); return 1; } reacts = 1; }
    list[0] = c;
    t.conn = list;
    t.conns = 1;
    t.handler = answer;
    t.data = &t;
    while (fgets (line, sizeof line, f)) {
        char *e;
        if (*line == '\t') { nm_buf_puts (&file, line + 1); continue; }
        line[strcspn (line, "\n")] = 0;
        settings (o, &file);
        if (*line == '+') {
            if ((e = strchr (line + 2, ' '))) *e++ = 0;
            if (!(o = no_add (&t, line + 2, e ? e : "", NULL))) { fprintf (stderr, "%s cannot be\n", line + 2); return 1; }
        } else if (!strncmp (line, "perm ", 5) && perms < 64) {
            perm[perms][0] = strdup (strtok (line + 5, " "));
            perm[perms++][1] = strdup (strtok (NULL, " "));
        } else if ((e = strchr (line, '='))) { *e++ = 0; property (o, line, e); }
    }
    settings (o, &file);
    fclose (f);
    no_announce (&t);
    no_flush (&t);
    m = nb_method ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName");
    nb_set (&m->sig, "su");
    nb_text (&m->body, "org.freedesktop.NetworkManager");
    nb_u32 (&m->body, 4);
    m = nb_call (c, m, 5000);
    if (!m || m->type != NB_RETURN) { fputs ("the name could not be had\n", stderr); return 1; }
    nb_free (m);
    puts ("ready");
    fflush (stdout);
    for (;;) {
        struct pollfd p = { c->fd, POLLIN, 0 };
        long wait;
        while ((m = nb_next (c))) {
            if (argc > 4 && !strcmp (argv[4], "readonly") && m->type == NB_CALL &&
                (!m->member || !nm_word_in ("GetManagedObjects,GetSettings,GetAll,Get,Introspect,Ping", m->member))) {
                fputs ("unexpected service request during completion\n", stderr);
                return 1;
            }
            int snapshot = argc > 4 && !strcmp (argv[4], "watch") && m->type == NB_CALL &&
                           m->member && !strcmp (m->member, "GetManagedObjects");
            if (reacts && m->type != NB_CALL) react_reply (m);
            no_handle (&t, c, m);
            if (snapshot) { puts ("snapshot"); fflush (stdout); }
        }
        wait = reacts ? react_due (&t) : -1;
        if (c->dead) return 0;
        if (nb_flush (c) == 1) p.events |= POLLOUT;
        poll (&p, 1, wait);
    }
}
