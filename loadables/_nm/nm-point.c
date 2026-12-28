/* SPDX-License-Identifier: MIT */
/* Checkpoints: what devices had, to go back to it when a change was no good and nobody is left to say so. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* What to do at the end besides: connections and devices that are new go too, and others may have the same devices. */
enum { NP_ALONE = 1, NP_DELETE = 2, NP_DISCONNECT = 4, NP_TOGETHER = 8, NP_ALL = 0x3f };

/* CONN: what it was connected with, if by us, and as it ran in ACTIVE. */
struct np_dev { char *path, *name, *active; int type, managed, level, blocked, own; struct nm_conn *conn; unsigned flags; uint64_t version, applied; };
struct nd_point { struct no_obj *obj; unsigned flags; int64_t end; struct np_dev *dev; size_t devs; char **uuid; size_t uuids; };

static char *
np_dup (const char *s)
{
    char *t = strdup (s ? s : "");
    if (!t) abort ();
    return t;
}

static void
np_free (struct nd_point *p)
{
    for (size_t i = 0; i < p->devs; i++) { free (p->dev[i].path); free (p->dev[i].name); free (p->dev[i].active); if (p->dev[i].conn) nm_conn_free (p->dev[i].conn); }
    for (size_t i = 0; i < p->uuids; i++) free (p->uuid[i]);
    free (p->dev); free (p->uuid); free (p);
}

static void
np_list (struct nd *d)
{
    char **path = calloc (d->points + 1, sizeof *path);
    if (!path) abort ();
    for (size_t i = 0; i < d->points; i++) path[i] = d->point[i]->obj->path;
    no_paths (d->manager, "Checkpoints", path, d->points);
    free (path);
}

/* The manager no longer names it; then the object goes. */
static struct nd_point *
np_take (struct nd *d, size_t i)
{
    struct nd_point *p = d->point[i];
    memmove (d->point + i, d->point + i + 1, (--d->points - i) * sizeof *d->point);
    np_list (d);
    if (d->tree.conns) no_flush (&d->tree);
    no_remove (&d->tree, p->obj);
    p->obj = NULL;
    return p;
}

void np_end (struct nd *d) { while (d->points) np_free (np_take (d, 0)); free (d->point); d->point = NULL; }

static void
np_devices (struct nd_point *p)
{
    char **path = calloc (p->devs + 1, sizeof *path);
    size_t n = 0;
    if (!path) abort ();
    for (size_t i = 0; i < p->devs; i++) if (*p->dev[i].path) path[n++] = p->dev[i].path;
    no_paths (p->obj, "Devices", path, n);
    free (path);
}

/* An object of a device goes: no checkpoint names it any longer. */
void
np_gone (struct nd *d, const char *path)
{
    for (size_t i = 0; i < d->points; i++)
        for (size_t k = 0; k < d->point[i]->devs; k++) if (!strcmp (d->point[i]->dev[k].path, path)) { *d->point[i]->dev[k].path = 0; np_devices (d->point[i]); }
}

static void
np_remember (struct nd_point *p, const struct nd_dev *v)
{
    struct np_dev *x;
    if (!(p->dev = realloc (p->dev, (p->devs + 1) * sizeof *p->dev))) abort ();
    x = &p->dev[p->devs++];
    memset (x, 0, sizeof *x);
    x->path = np_dup (v->obj->path);
    x->name = np_dup (no_get_text (v->obj, "Interface"));
    x->type = v->type; x->managed = v->managed; x->blocked = v->blocked; x->own = v->ours;
    x->level = no_get_number (v->obj, "State");
    x->active = np_dup (v->active ? v->active->path : "");
    if (!v->active || !v->conn) return;
    x->conn = nd_copy (v->conn->c);
    x->flags = v->conn->flags; x->version = v->conn->version; x->applied = v->applied_version;
}

static struct nd_dev *
np_now (struct nd *d, const struct np_dev *x)
{
    for (size_t i = 0; i < d->devs; i++) if (*x->path && !strcmp (d->dev[i]->obj->path, x->path)) return d->dev[i];
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->type == x->type && !strcmp (no_get_text (d->dev[i]->obj, "Interface"), x->name)) return d->dev[i];
    return NULL;
}

/* The connection as it was; *CHANGED when it had to be written again. */
static struct nd_conn *
np_connection (struct nd *d, struct np_dev *x, int *changed)
{
    struct nd_conn *c = nd_conn_find (d, nm_text (x->conn, "connection", "uuid"));
    int how = x->flags & ND_UNSAVED ? NS_MEMORY : NS_DISK;
    *changed = 1;
    if (!c) {
        if ((c = nd_conn_new (d, x->conn, how, 0))) x->conn = NULL;
        return c;
    }
    if (c->version == x->version || c->flags & ND_OTHERS) { *changed = 0; return c; }
    nm_conn_free (c->c);
    c->c = x->conn;
    x->conn = NULL;
    if (!ns_store (d, c, how)) nd_conn_changed (d, c);
    return c;
}

/* 0, or: 1 the device is no more, 2 nobody may touch it, 3 it did not work. */
static unsigned
np_back (struct nd *d, struct np_dev *x)
{
    struct nd_dev *v;
    struct nd_conn *c = NULL;
    const char *why = "";
    int changed = 0;

    if (x->conn && !(c = np_connection (d, x, &changed))) return 3;
    if (c) nd_plans (d);
    if (!(v = np_now (d, x))) return 1;
    if (x->level <= 10 && !c) {
        if (v->index < 0 || no_get_number (v->obj, "State") <= 10) return 0;
        v->managed = v->kept = 0;
        return 0;                                          /* the rest follows from that */
    }
    v->managed = x->managed;
    if (!c) {
        if (v->active && v->index > 0 && nd_leave (d, v, 39, 0)) return 3;
        v->blocked = x->blocked;
        no_number (v->obj, "Autoconnect", !x->blocked);
        return 0;
    }
    v->blocked = x->blocked;
    if (v->active && v->conn == c && !strcmp (v->active->path, x->active) && !changed && v->applied_version == x->applied && !nd_restarts (d, c)) return 0;
    if (nd_begin (d, v, c, &why)) { fprintf (stderr, "NetworkManager: going back: %s: %s\n", x->name, why); return 3; }
    return 0;
}

static void
np_rollback (struct nd *d, struct nd_point *p, struct nb_out *said)
{
    size_t all = said ? nb_array (said, '{') : 0;
    if (p->flags & NP_DELETE)
        for (size_t i = 0; i < d->conns; ) {
            struct nd_conn *c = d->conn[i];
            size_t before = d->conns;
            int known = 0;
            for (size_t k = 0; k < p->uuids; k++) known |= !strcmp (p->uuid[k], nm_text (c->c, "connection", "uuid"));
            if (!known) {
                struct nd_dev *v = NULL;
                for (size_t k = 0; k < d->devs; k++) if (d->dev[k]->conn == c) v = d->dev[k];
                if (v) nd_leave (d, v, 38, 1); else nd_conn_delete (d, c);
            }
            if (d->conns < before) i = 0; else i++;
        }
    for (int ports = 0; ports < 2; ports++)                /* controllers first */
        for (size_t i = 0; i < p->devs; i++) {
            const char *above = p->dev[i].conn ? nm_text (p->dev[i].conn, "connection", "controller") : NULL;
            unsigned rc;
            if (!p->dev[i].name || (above && *above) != ports) continue;
            rc = np_back (d, &p->dev[i]);
            if (said) { nb_align (said, 8); nb_text (said, p->dev[i].path); nb_u32 (said, rc); }
            free (p->dev[i].name);
            p->dev[i].name = NULL;                         /* done: its connection may be there no longer to look at */
        }
    if (said) nb_end (said, all);
    if (p->flags & NP_DISCONNECT)
        for (size_t i = 0; i < d->devs; i++) {
            struct nd_dev *v = d->dev[i];
            int known = v->index < 0 || !v->active || v->type == ND_LOOPBACK;
            for (size_t k = 0; k < p->devs; k++) known |= !strcmp (p->dev[k].path, v->obj->path);
            if (!known && !nd_leave (d, v, 39, 0) && i) i--;
        }
}

int64_t
np_wait (const struct nd *d)
{
    int64_t t = 0;
    for (size_t i = 0; i < d->points; i++) if (d->point[i]->end && (!t || d->point[i]->end < t)) t = d->point[i]->end;
    return t;
}

void
np_tick (struct nd *d)
{
    for (size_t i = 0; i < d->points; i++) if (d->point[i]->end && d->point[i]->end <= nd_now ()) {
        struct nd_point *p = np_take (d, i);
        np_rollback (d, p, NULL);
        np_free (p);
        i = (size_t) -1;
    }
}

static struct nb_msg *
np_create (struct nd *d, struct nb_msg *call, struct nb_in *in)
{
    struct nd_point *p = calloc (1, sizeof *p);
    size_t end = nb_get_array (in, 'o');
    unsigned seconds;
    char path[96];
    struct timespec now;

    if (!p) abort ();
    while (in->at < end && !in->bad) {
        const char *want = nb_get_text (in);
        struct nd_dev *v = NULL;
        for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->index > 0 && !strcmp (d->dev[i]->obj->path, want)) v = d->dev[i];
        if (!v) { np_free (p); return ND_REFUSE ("DeviceNotFound", "there is no such device"); }
        for (size_t i = 0; i < p->devs; i++) if (!strcmp (p->dev[i].path, want)) v = NULL;
        if (v) np_remember (p, v);
    }
    seconds = nb_get_u32 (in);
    p->flags = nb_get_u32 (in);
    if (p->flags & ~(unsigned) NP_ALL) { np_free (p); return ND_REFUSE ("InvalidArguments", "there are flags nobody knows"); }
    if (!p->devs) for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->index > 0) np_remember (p, d->dev[i]);
    if (p->flags & NP_ALONE) while (d->points) np_free (np_take (d, 0));
    else if (!(p->flags & NP_TOGETHER))
        for (size_t i = 0; i < d->points; i++) for (size_t k = 0; k < d->point[i]->devs; k++) for (size_t n = 0; n < p->devs; n++) if (!strcmp (d->point[i]->dev[k].path, p->dev[n].path)) {
            char text[160];
            snprintf (text, sizeof text, "the device %s is in %s already", p->dev[n].name, d->point[i]->obj->path);
            np_free (p);
            return ND_REFUSE ("InvalidArguments", text);
        }
    if (!(p->uuid = calloc (d->conns + 1, sizeof *p->uuid))) abort ();
    for (size_t i = 0; i < d->conns; i++) p->uuid[p->uuids++] = np_dup (nm_text (d->conn[i]->c, "connection", "uuid"));
    snprintf (path, sizeof path, ND_PATH "/Checkpoint/%d", ++d->next_point);
    p->obj = no_add (&d->tree, path, ".Checkpoint", p);
    np_devices (p);
    clock_gettime (CLOCK_BOOTTIME, &now);
    no_number (p->obj, "Created", (uint64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000);
    no_number (p->obj, "RollbackTimeout", seconds);
    p->end = seconds ? nd_now () + (int64_t) seconds * 1000 : 0;
    if (!(d->point = realloc (d->point, (d->points + 1) * sizeof *d->point))) abort ();
    d->point[d->points++] = p;
    if (d->tree.conns) no_announce (&d->tree);
    np_list (d);
    return nd_path_answer (call, p->obj);
}

struct nb_msg *
np_on (struct nd *d, const char *name, struct nb_msg *call, struct nb_in *in)
{
    const char *path;
    size_t i = 0;
    struct nd_point *p;
    struct nb_msg *a;

    ND_ALLOW ("checkpoint-rollback");
    if (!strcmp (name, "CheckpointCreate")) return np_create (d, call, in);
    path = nb_get_text (in);
    if (!strcmp (name, "CheckpointDestroy") && !strcmp (path, "/")) { while (d->points) np_free (np_take (d, 0)); return nb_answer (call); }
    while (i < d->points && strcmp (d->point[i]->obj->path, path)) i++;
    if (i == d->points) return ND_REFUSE ("InvalidArguments", "there is no such checkpoint");
    if (!strcmp (name, "CheckpointDestroy")) { np_free (np_take (d, i)); return nb_answer (call); }
    if (!strcmp (name, "CheckpointAdjustRollbackTimeout")) {
        unsigned seconds = nb_get_u32 (in);
        struct timespec now;
        clock_gettime (CLOCK_BOOTTIME, &now);
        /* The property counts from the beginning, the call from now. */
        d->point[i]->end = seconds ? nd_now () + (int64_t) seconds * 1000 : 0;
        no_number (d->point[i]->obj, "RollbackTimeout", seconds ? seconds + ((uint64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000 - no_get_number (d->point[i]->obj, "Created")) / 1000 : 0);
        return nb_answer (call);
    }
    a = nb_answer (call);
    nb_set (&a->sig, "a{su}");
    p = np_take (d, i);
    np_rollback (d, p, &a->body);
    np_free (p);
    return a;
}
