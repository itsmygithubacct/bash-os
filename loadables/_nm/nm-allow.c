/* SPDX-License-Identifier: MIT */
/* Who may do what: root everything, others what PolicyKit says, and nothing without it. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const nd_names[] = { "checkpoint-rollback", "enable-disable-connectivity-check", "enable-disable-network", "enable-disable-statistics", "enable-disable-wifi",
    "enable-disable-wimax", "enable-disable-wwan", "network-control", "reload", "settings.modify.global-dns", "settings.modify.hostname", "settings.modify.own",
    "settings.modify.system", "sleep-wake", "wifi.scan", "wifi.share.open", "wifi.share.protected" };
#define ND_NAMES (int) (sizeof nd_names / sizeof *nd_names)
#define ND_JOBS 256
#define ND_EACH 16                                 /* of one caller */

/* One permission is asked for a call that waits, all of them for GetPermissions. */
struct nd_job { struct nd_job *next; struct nb_msg *call; struct nb_conn *from; const char *permission; int left; uint32_t serial[ND_NAMES]; const char *word[ND_NAMES]; };

/* The user a call comes from, (uid_t) -1 when nobody can tell. */
static uid_t
nd_caller (struct nd *d, const struct nb_msg *call)
{
    struct nb_conn *c = d->tree.from;
    struct nb_msg *m;
    uid_t uid = -1;

    if (!c) return -1;
    if (c->server) return c->uid;
    if (!call->sender) return -1;
    m = nb_method ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixUser");
    nb_set (&m->sig, "s");
    nb_text (&m->body, call->sender);
    if ((m = nb_call (c, m, 5000)) && m->type == NB_RETURN && m->sig && !strcmp (m->sig, "u")) {
        struct nb_in i = nb_read (m);
        uid = nb_get_u32 (&i);
        if (i.bad) uid = -1;
    }
    nb_free (m);
    return uid;
}

/* Asks PolicyKit about whoever sent CALL. */
static uint32_t
nd_ask (struct nb_conn *c, const struct nb_msg *call, const char *permission, int may_ask_user)
{
    struct nb_msg *m = nb_method ("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization");
    char name[96];
    uint32_t serial;
    size_t k;

    nb_set (&m->sig, "(sa{sv})sa{ss}us");
    nb_align (&m->body, 8);
    nb_text (&m->body, "system-bus-name");
    k = nb_array (&m->body, '{');
    nb_align (&m->body, 8); nb_text (&m->body, "name"); nb_sig (&m->body, "s"); nb_text (&m->body, call->sender);
    nb_end (&m->body, k);
    snprintf (name, sizeof name, ND_NAME ".%s", permission);
    nb_text (&m->body, name);
    nb_end (&m->body, nb_array (&m->body, '{'));
    nb_u32 (&m->body, may_ask_user);
    nb_text (&m->body, "");
    serial = nb_send (c, m);
    nb_free (m);
    return serial;
}

static struct nd_job *
nd_wait (struct nd *d, const struct nb_msg *call)
{
    struct nb_out o = { 0 };
    struct nd_job *j;
    int own = 0;
    for (j = d->job; j; j = j->next) own += j->call && call->sender && !strcmp (j->call->sender, call->sender);
    if (own >= ND_EACH || d->jobs >= ND_JOBS || !d->tree.from || d->tree.from->server || !call->sender || !(j = calloc (1, sizeof *j))) return NULL;
    nb_encode (call, &o);
    j->call = nb_decode (o.d, o.n);
    free (o.d);
    if (!j->call) { free (j); return NULL; }
    j->from = d->tree.from;
    j->next = d->job;
    d->job = j;
    d->jobs++;
    return j;
}

int
nd_allow (struct nd *d, struct nb_msg *call, const char *permission, struct nb_msg **answer)
{
    struct nd_job *j;
    int settings = call->path && !strncmp (call->path, ND_PATH "/Settings", sizeof ND_PATH "/Settings" - 1);

    *answer = NULL;
    if (permission && d->granted && !strcmp (d->granted, permission)) return 1;
    if (!d->granted && nd_caller (d, call) == 0) return 1;
    if (!permission) { *answer = nb_refuse (call, "org.freedesktop.DBus.Error.AccessDenied", "only root may do this"); return 0; }
    if (!d->granted && (j = nd_wait (d, call))) {
        j->permission = permission;
        j->left = 1;
        if ((j->serial[0] = nd_ask (j->from, call, permission, 1))) return 0;
    }
    if (d->granted && *d->granted == '!' && !strncmp (call->path, ND_PATH "/Settings/", sizeof ND_PATH "/Settings/" - 1)) {
        *answer = nb_refuse (call, ND_NAME ".Settings.Failed", "nobody could say whether you may do this");
        return 0;
    }
    *answer = nb_refuse (call, settings ? ND_NAME ".Settings.PermissionDenied" : ND_NAME ".PermissionDenied", "you may not do this");
    return 0;
}

static struct nb_msg *
nd_words (struct nb_msg *call, const char *const *word)
{
    struct nb_msg *a = nb_answer (call);
    size_t mark = nb_array (&a->body, '{');
    char name[96];
    nb_set (&a->sig, "a{ss}");
    for (int i = 0; i < ND_NAMES; i++) {
        snprintf (name, sizeof name, ND_NAME ".%s", nd_names[i]);
        nb_align (&a->body, 8); nb_text (&a->body, name); nb_text (&a->body, word ? word[i] : "yes");
    }
    nb_end (&a->body, mark);
    return a;
}

struct nb_msg *
nd_permissions (struct nd *d, struct nb_msg *call)
{
    const char *none[ND_NAMES];
    struct nd_job *j;
    if (nd_caller (d, call) == 0) return nd_words (call, NULL);
    for (int i = 0; i < ND_NAMES; i++) none[i] = "unknown";
    if (!(j = nd_wait (d, call))) return nd_words (call, none);
    for (int i = 0; i < ND_NAMES; i++) { j->word[i] = "unknown"; if ((j->serial[i] = nd_ask (j->from, call, nd_names[i], 0))) j->left++; }
    return NULL;
}

static void
nd_job_free (struct nd *d, struct nd_job *j)
{
    for (struct nd_job **p = &d->job; *p; p = &(*p)->next) if (*p == j) { *p = j->next; d->jobs--; break; }
    nb_free (j->call);
    free (j);
}

int
nd_reply (struct nd *d, struct nb_msg *m)
{
    struct nd_job *j;
    int i = 0;
    struct nb_in in;

    if (m->type != NB_RETURN && m->type != NB_ERROR) return 0;
    for (j = d->job; j; j = j->next) {
        for (i = 0; i < ND_NAMES && (!j->serial[i] || j->serial[i] != m->reply_to); i++);
        if (i < ND_NAMES) break;
    }
    if (!j) return 0;
    j->serial[i] = 0;
    if (m->type == NB_RETURN && m->sig && !strcmp (m->sig, "(bba{ss})")) {
        int yes, ask;
        in = nb_read (m);
        nb_get_align (&in, 8);
        yes = nb_get_u32 (&in);
        ask = nb_get_u32 (&in);
        if (!in.bad) j->word[i] = yes ? "yes" : ask ? "auth" : "no";
    }
    if (--j->left) return 1;
    if (!j->permission) {
        struct nb_msg *a = nd_words (j->call, j->word);
        nb_send (j->from, a);
        nb_free (a);
    } else {
        struct nb_msg *call = j->call;
        j->call = NULL;
        /* It is answered now as if it had just come. */
        d->granted = !j->word[0] ? "!" : strcmp (j->word[0], "yes") ? "" : j->permission;
        no_handle (&d->tree, j->from, call);
        d->granted = NULL;
    }
    nd_job_free (d, j);
    return 1;
}

void
nd_jobs_free (struct nd *d)
{
    while (d->job) nd_job_free (d, d->job);
}
