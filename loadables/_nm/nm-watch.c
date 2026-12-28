/* SPDX-License-Identifier: MIT */
/* Watch the public NetworkManager objects. The service can remove an
   object, or all of them, before the notification reaches the client.
   Keep names and paths here, never pointers into the client's cache. */
#define _GNU_SOURCE
#include "nm-cli.h"
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define NW_SETTINGS NK_ROOT "/Settings"
#define NW_PROFILE "Settings.Connection"
#define NW_ACTIVE "Connection.Active"

struct nw_entry {
    char *path, *name, *active;
    int device, selected;
    uint64_t state;
};

struct nw {
    struct nc *n;
    enum nw_scope scope;
    int limited, running, finished;
    size_t count, selected;
    struct nw_entry *list;
    uint64_t state, connectivity;
    char *primary, *hostname;
};

static int
nw_set (char **where, const char *value)
{
    if (*where && !strcmp (*where, value)) return 0;
    free (*where);
    if (!(*where = strdup (value))) abort ();
    return 1;
}

__attribute__ ((format (printf, 3, 4)))
static void
nw_line (struct nw *w, const char *colour, const char *format, ...)
{
    va_list ap;
    char *line;
    va_start (ap, format);
    if (vasprintf (&line, format, ap) < 0) abort ();
    va_end (ap);
    if (!w->n->view.colour) colour = NULL;
    if (colour) printf ("\033[%sm", colour);
    nt_say (line);
    if (colour) fputs ("\033[0m", stdout);
    free (line);
}

static void
nw_running (struct nw *w)
{
    nw_line (w, w->running ? NT_GREEN : NT_RED, "NetworkManager is %s", w->running ? "running" : "stopped");
    putchar ('\n');
}

static void
nw_general (struct nw *w, int announce)
{
    struct nk *k = w->n->k;
    struct nk_obj *o = nk_find (k, NK_ROOT);
    const char *host = nk_text (nk_find (k, NW_SETTINGS), "Settings", "Hostname");
    uint64_t state = nk_number (o, "", "State"), connectivity = nk_number (o, "", "Connectivity");
    if (nw_set (&w->hostname, host) && announce) nw_line (w, NULL, "Hostname set to '%s'\n", host);
    if (announce && connectivity != w->connectivity)
        nw_line (w, nl_connectivity_colour (connectivity), "Connectivity is now '%s'\n", nl_connectivity_word (connectivity));
    if (announce && state != w->state) {
        const char *colour, *word = nl_manager_state (state, &colour);
        nw_line (w, colour, "Networkmanager is now in the '%s' state\n", word);
    }
    w->state = state;
    w->connectivity = connectivity;
}

static void
nw_primary (struct nw *w, int announce)
{
    struct nk *k = w->n->k;
    struct nk_obj *a = nk_at (k, nk_find (k, NK_ROOT), "", "PrimaryConnection");
    if (a && a->gone) a = NULL;
    if (!a && !w->primary) return;
    if (!nw_set (&w->primary, a ? a->path : "") || !announce) return;
    if (a) nw_line (w, NULL, "'%s' is now the primary connection\n", nk_text (a, NW_ACTIVE, "Id"));
    else nw_line (w, NULL, "There's no primary connection\n");
}

static struct nw_entry *
nw_entry (struct nw *w, const char *path)
{
    for (size_t i = 0; i < w->count; i++)
        if (!strcmp (w->list[i].path, path)) return w->list + i;
    return NULL;
}

static void
nw_device (struct nw *w, struct nw_entry *e, struct nk_obj *d, int announce)
{
    struct nk_obj *active = nk_at (w->n->k, d, "Device", "ActiveConnection");
    uint64_t state = nk_number (d, "Device", "State");
    nw_set (&e->name, nl_name (d));
    if (active && active->gone) active = NULL;
    if (nw_set (&e->active, active ? active->path : "") && active && announce)
        nw_line (w, NULL, "%s: using connection '%s'\n", e->name, nk_text (active, NW_ACTIVE, "Id"));
    if (announce && state != e->state) {
        const char *colour, *word = nl_device_state (w->n, d, &colour);
        nw_line (w, colour, "%s: %s\n", e->name, word);
    }
    e->state = state;
}

static void
nw_profile (struct nw *w, struct nw_entry *e, struct nk_obj *o, int announce)
{
    struct nm_conn *c = nk_settings (w->n->k, o, 0);
    const char *name = c ? nm_text (c, "connection", "id") : NULL;
    if (name) nw_set (&e->name, name);
    if (e->name && announce) nw_line (w, NULL, "%s: connection profile %s\n", e->name, announce == 1 ? "created" : "changed");
}

static void
nw_add (struct nw *w, struct nk_obj *o, int announce)
{
    int device = nk_face (o, "Device") != NULL;
    struct nw_entry *e;
    if (!o || o->gone || (device ? w->scope == NW_CONNECTION || !strcmp (nl_type (o), "unknown")
                                : w->scope == NW_DEVICE || !nk_face (o, NW_PROFILE))) return;
    if (nw_entry (w, o->path)) return;
    if (!(w->list = realloc (w->list, (w->count + 1) * sizeof *w->list))) abort ();
    e = &w->list[w->count++];
    *e = (struct nw_entry) { .device = device, .selected = !w->limited || (announce && !device) };
    nw_set (&e->path, o->path);
    if (device) {
        if (announce) nw_line (w, NULL, "%s: device created\n", nl_name (o));
        nw_device (w, e, o, 0);
    } else nw_profile (w, e, o, announce);
}

static void
nw_remove (struct nw *w, struct nw_entry *e, int announce)
{
    if (e->name && announce) nw_line (w, NULL, "%s: %s removed\n", e->name, e->device ? "device" : "connection profile");
    if (w->limited && e->device && e->selected && w->selected && !--w->selected) w->finished = 1;
    free (e->path); free (e->name); free (e->active);
    w->count--;
    memmove (e, e + 1, (w->count - (size_t) (e - w->list)) * sizeof *e);
}

/* Read the objects in the order of the service. Starting a monitor is
   quiet about existing objects. A restart creates a new set. */
static void
nw_start (struct nw *w, int restart)
{
    struct nk *k = w->n->k;
    struct nk_obj *o = nk_find (k, NK_ROOT), *s = nk_find (k, NW_SETTINGS);
    if (w->scope == NW_ALL) {
        if (w->running) nw_general (w, restart);
        nw_running (w);
    }
    if (!w->running) return;
    if (w->scope != NW_CONNECTION) {
        size_t count = nk_count (o, "", "Devices");
        for (size_t i = 0; i < count; i++) {
            const char *path = nk_item (o, "", "Devices", restart ? count - 1 - i : i);
            nw_add (w, nk_find (k, path), restart);
        }
        if (w->scope == NW_ALL && !restart) nw_primary (w, 0);
    }
    if (w->scope != NW_DEVICE || restart) {
        const char *path;
        size_t devices = w->count;
        struct nk_obj *primary = nk_at (k, o, "", "PrimaryConnection");
        for (size_t i = 0; (path = nk_item (s, "Settings", "Connections", i)); i++) {
            /* On a new service the active connections become visible as
               their profiles arrive. Announce each just before its profile. */
            if (restart && w->scope != NW_CONNECTION) {
                for (size_t j = 0; j < devices; j++) {
                    struct nw_entry *e = w->list + j;
                    struct nk_obj *a = *e->active ? nk_find (k, e->active) : NULL;
                    if (a && !strcmp (nk_text (a, NW_ACTIVE, "Connection"), path))
                        nw_line (w, NULL, "%s: using connection '%s'\n", e->name, nk_text (a, NW_ACTIVE, "Id"));
                }
                if (w->scope == NW_ALL && primary && !strcmp (nk_text (primary, NW_ACTIVE, "Connection"), path))
                    nw_primary (w, 1);
            }
            if (w->scope != NW_DEVICE) nw_add (w, nk_find (k, path), restart);
        }
    }
}

/* The client calls this before freeing removed objects, and after
   applying each change, even when several signals arrive together. */
static void
nw_heard (void *data, struct nk *k, struct nb_msg *m)
{
    struct nw *w = data;
    const char *member = m->member ? m->member : "";
    const char *path = m->path;
    if (!strcmp (member, "NameOwnerChanged")) {
        while (w->count) nw_remove (w, w->list, 1);
        w->state = w->connectivity = 0;
        free (w->primary); w->primary = NULL;
        free (w->hostname); w->hostname = NULL;
        w->running = k->owner != NULL;
        nw_start (w, 1);
        return;
    }
    if (!w->running) return;
    if (!strcmp (member, "InterfacesAdded") || !strcmp (member, "InterfacesRemoved")) {
        struct nb_in in = nb_read (m);
        path = nb_get_text (&in);
        if (in.bad) return;
    }
    if (!path) return;
    struct nk_obj *o = nk_find (k, path);
    struct nw_entry *e = nw_entry (w, path);
    if (e && o && o->gone) nw_remove (w, e, 1);
    else if (!e && o && !strcmp (member, "InterfacesAdded")) nw_add (w, o, 1);
    else if (e && o && e->selected) {
        if (e->device && !strcmp (member, "PropertiesChanged")) nw_device (w, e, o, 1);
        if (!e->device && !strcmp (member, "Updated")) nw_profile (w, e, o, 2);
    }
    if (w->scope == NW_ALL) {
        if (!strcmp (path, NK_ROOT) || !strcmp (path, NW_SETTINGS)) nw_general (w, 1);
        nw_primary (w, 1);
    }
    if (o && nk_face (o, NW_ACTIVE) && !o->gone && !strcmp (member, "InterfacesAdded"))
        for (size_t i = 0; i < w->count; i++) {
            struct nw_entry *d = w->list + i;
            if (d->device && d->selected) nw_device (w, d, nk_find (k, d->path), 1);
        }
}

static int
nw_select (struct nw *w, char **word)
{
    size_t max = w->n->k->n;
    struct nk_obj **found = calloc (max + 1, sizeof *found);
    int rc = 0;
    if (!found) abort ();
    while (*word) {
        size_t count;
        if (w->scope == NW_DEVICE) {
            found[0] = nl_device_named (w->n, *word);
            count = found[0] != NULL;
        } else {
            const char *kind = nm_word_in ("id,uuid,path,filename", *word) ? *word++ : NULL;
            if (!*word) { nc_error ("%s needs a value", kind); rc = NC_USAGE; break; }
            count = nl_find (w->n, kind, *word, found, max);
        }
        if (!count) {
            nc_error ("there is no %s '%s'", w->scope == NW_DEVICE ? "device" : "connection", *word);
            rc = NC_NOT_FOUND;
        }
        for (size_t i = 0; i < count; i++) {
            struct nw_entry *e = nw_entry (w, found[i]->path);
            if (e && !e->selected) { e->selected = 1; w->selected++; }
        }
        word++;
    }
    free (found);
    return rc;
}

int
nw_monitor (struct nc *n, enum nw_scope scope, char **word)
{
    struct nk *k = n->k;
    struct nw w = { .n = n, .scope = scope, .limited = *word != NULL, .running = k->owner != NULL };
    int rc = 0;
    if (w.limited && scope == NW_ALL) { nc_error ("monitor takes no arguments"); return NC_USAGE; }
    nw_start (&w, 0);
    if (w.limited) {
        rc = nw_select (&w, word);
        if (!w.selected || (rc && scope == NW_CONNECTION)) { if (!rc) rc = NC_NOT_FOUND; goto done; }
    }
    k->heard = nw_heard; k->data = &w;
    while (!w.finished && !nc_interrupted ()) {
        if (fflush (stdout) || ferror (stdout)) { rc = NC_FAILED; break; }
        if (nk_wait (k, -1) < 0) {
            if (errno == EINTR && !k->bus->dead) continue;
            rc = NC_FAILED;
            break;
        }
    }
    k->heard = NULL; k->data = NULL;
done:
    while (w.count) nw_remove (&w, w.list + w.count - 1, 0);
    free (w.list); free (w.primary); free (w.hostname);
    return rc;
}
