/* SPDX-License-Identifier: MIT */
/* Secret agents: programs that know secrets which are not in the file of a connection, or can ask somebody for them. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include "nm-variant.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NG_PATH ND_PATH "/SecretAgent"
#define NG_FACE ND_NAME ".SecretAgent"
#define NG_MOST 64                                 /* agents */
#define NG_PATIENCE 120000                         /* ms, somebody may have to look for a password */
struct ng_agent { char *who, *id; uid_t uid; uint32_t able; };
/* What a device waits for. ASKED: how many of the agents have been. SERIAL: of the call that is out. */
/* A program that waits for the secrets of a connection. */
struct ng_wish { struct ng_wish *next; uid_t uid; struct nb_msg *call; struct nb_conn *from; char setting[40], *path, *who; uint32_t serial; int64_t until; size_t asked; char *tried[NG_MOST]; };
struct ng_ask { char setting[40], *who, *path; uint32_t serial, flags; int64_t until; size_t asked; char *tried[NG_MOST]; int saved; };

static void
ng_match (struct nd *d, const char *who, int add)
{
    struct nb_msg *m = nb_method ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", add ? "AddMatch" : "RemoveMatch");
    char rule[256];
    snprintf (rule, sizeof rule, "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='%s'", who);
    nb_set (&m->sig, "s");
    nb_text (&m->body, rule);
    m->flags |= NB_NO_REPLY;
    if (d->tree.conns) nb_send (d->tree.conn[0], m);
    nb_free (m);
}

static void
ng_ask_free (struct nd_dev *v)
{
    struct ng_ask *q = v->ask;
    if (!q) return;
    for (size_t i = 0; i < q->asked; i++) free (q->tried[i]);
    free (q->who); free (q->path);
    free (q);
    v->ask = NULL;
}

/* The one to ask about C, of the user UID, or of anybody for -1: WANTS if that is an agent, or another one, but none of TRIED. */
static struct ng_agent *
ng_best (struct nd *d, const struct nm_conn *c, uid_t uid, const char *wants, char *const *tried, size_t n)
{
    struct ng_agent *best = NULL;
    int own;
    for (size_t i = 0; i < d->agent_count; i++) {
        struct ng_agent *a = d->agent[i];
        int had = 0;
        for (size_t k = 0; k < n; k++) had |= !strcmp (tried[k], a->who);
        if (had || n == NG_MOST || (uid != (uid_t) -1 && a->uid != uid) || (a->uid && !nt_sees (c, a->uid, &own))) continue;
        if (!best || (wants && !strcmp (wants, a->who))) best = a;
    }
    return best;
}

/* Puts what is held for an agent into the connection, or takes it out. */
static void
ng_lend (const struct nd_conn *c, int in)
{
    for (size_t i = 0; c->held && i < c->held->n; i++) {
        const struct nm_setting *s = &c->held->setting[i];
        struct nm_setting *to = nm_setting_get (c->c, s->section->name);
        for (size_t k = 0; to && k < s->n; k++) {
            char flags[64];
            snprintf (flags, sizeof flags, "%s-flags", strncmp (s->value[k].prop->name, "wep-key", 7) ? s->value[k].prop->name : "wep-key");
            if (!(nm_number (c->c, s->section->name, flags) & 3)) continue;          /* the file has it now */
            if (in) nm_value_set (to, s->value[k].prop, s->value[k].item[0]); else nm_value_clear (to, s->value[k].prop);
        }
    }
}

static void
ng_say (struct nd *d, const struct nb_msg *call, const struct nd_conn *c, const char *path, const char *method)
{
    uid_t uid = nd_caller (d, call);
    struct ng_agent *a = uid == (uid_t) -1 ? NULL : ng_best (d, c->c, uid, call->sender, NULL, 0);
    struct nb_msg *m;
    if (!a || !d->tree.conns) return;
    m = nb_method (a->who, NG_PATH, NG_FACE, method);
    nb_set (&m->sig, "a{sa{sv}}o");
    if (*method == 'S') {
        ng_lend (c, 1);
        nv_put (c->c, nv_owned, &m->body);
        ng_lend (c, 0);
    } else nv_put (c->c, NULL, &m->body);
    nb_text (&m->body, path);
    m->flags |= NB_NO_REPLY;
    nb_send (d->tree.conn[0], m);
    nb_free (m);
}

void ng_keep (struct nd *d, const struct nb_msg *call, const struct nd_conn *c, const char *path) { ng_say (d, call, c, path, "SaveSecrets"); }
void ng_drop (struct nd *d, const struct nb_msg *call, const struct nd_conn *c, const char *path) { ng_say (d, call, c, path, "DeleteSecrets"); }

static struct nd_conn *
ng_conn (struct nd *d, const char *path)
{
    for (size_t i = 0; i < d->conns; i++) if (!strcmp (d->conn[i]->obj->path, path)) return d->conn[i];
    return NULL;
}

static void
ng_wish_free (struct nd *d, struct ng_wish *w)
{
    for (struct ng_wish **p = &d->wish; *p; p = &(*p)->next) if (*p == w) { *p = w->next; break; }
    for (size_t i = 0; i < w->asked; i++) free (w->tried[i]);
    nb_free (w->call);
    free (w->who); free (w->path);
    free (w);
}

/* 0: the next agent was asked. */
static int
ng_wish_next (struct nd *d, struct ng_wish *w)
{
    struct nd_conn *c = ng_conn (d, w->path);
    struct ng_agent *a = c ? ng_best (d, c->c, w->uid, w->call->sender, w->tried, w->asked) : NULL;
    struct nb_msg *m;
    free (w->who); w->who = NULL;
    w->serial = 0;
    if (!a || !d->tree.conns) return -1;
    if (!(w->who = strdup (a->who)) || !(w->tried[w->asked++] = strdup (a->who))) abort ();
    m = nb_method (a->who, NG_PATH, NG_FACE, "GetSecrets");
    nb_set (&m->sig, "a{sa{sv}}osasu");
    nv_put (c->c, NULL, &m->body);
    nb_text (&m->body, w->path);
    nb_text (&m->body, w->setting);
    nb_end (&m->body, nb_array (&m->body, 's'));
    nb_u32 (&m->body, 4);
    w->serial = nb_send (d->tree.conn[0], m);
    w->until = nd_now () + NG_PATIENCE;
    nb_free (m);
    return w->serial ? 0 : -1;
}

/* Nobody else is left. */
static void
ng_wish_end (struct nd *d, struct ng_wish *w)
{
    struct nb_msg *a = nb_refuse (w->call, ND_NAME ".AgentManager.NoSecrets", "no agent has the secrets of this setting");
    nb_send (w->from, a);
    nb_free (a);
    ng_wish_free (d, w);
}

int
ng_get (struct nd *d, const struct nb_msg *call, struct nd_conn *c, const char *setting)
{
    struct ng_wish *w;
    struct nb_out o = { 0 };
    int waits = 0;
    uid_t uid = nd_caller (d, call);
    if (uid == (uid_t) -1) return -1;
    for (w = d->wish; w; w = w->next) waits++;
    if (waits >= 256 || !d->tree.from || d->tree.from->server || !call->sender) return -1;
    if (!(w = calloc (1, sizeof *w)) || !(w->path = strdup (c->obj->path))) abort ();
    nb_encode (call, &o);
    w->call = nb_decode (o.d, o.n);
    free (o.d);
    if (!w->call) { free (w->path); free (w); return -1; }
    w->from = d->tree.from;
    w->uid = uid;
    snprintf (w->setting, sizeof w->setting, "%s", setting);
    w->next = d->wish;
    d->wish = w;
    if (!ng_wish_next (d, w)) return 0;
    ng_wish_free (d, w);
    return -1;
}

/* The agent has answered with M. */
static void
ng_wish_answer (struct nd *d, struct ng_wish *w, struct nb_msg *m)
{
    struct nb_in in = nb_read (m);
    const char *kind;
    char err[256];
    struct nm_conn *got = m->type == NB_RETURN && m->sig && !strcmp (m->sig, "a{sa{sv}}") ? nv_get (&in, 1, &kind, err, sizeof err) : NULL;
    if (got && ns_secret (got, w->setting)) {
        struct nb_msg *a = nb_answer (w->call);
        nb_set (&a->sig, "a{sa{sv}}");
        nv_put (got, w->setting, &a->body);
        nb_send (w->from, a);
        nb_free (a);
        ng_wish_free (d, w);
    } else if (ng_wish_next (d, w)) ng_wish_end (d, w);
    if (got) nm_conn_free (got);
}

/* Asks the next one: first whoever wanted the connection, then the others. 0: somebody was asked. */
static int
ng_next (struct nd *d, struct nd_dev *v)
{
    struct ng_ask *q = v->ask;
    int user = v->asker && !(v->next_flags & 0x40);          /* else it began by itself */
    struct ng_agent *best = user && v->asker_uid == (uid_t) -1 ? NULL : ng_best (d, v->conn->c, user ? v->asker_uid : (uid_t) -1, user ? v->asker : NULL, q->tried, q->asked);
    struct nb_msg *m;

    free (q->who); q->who = NULL;
    q->serial = 0;
    if (!best || !d->tree.conns) return -1;
    if (!(q->who = strdup (best->who)) || !(q->tried[q->asked++] = strdup (best->who))) abort ();
    m = nb_method (best->who, NG_PATH, NG_FACE, "GetSecrets");
    nb_set (&m->sig, "a{sa{sv}}osasu");
    nv_put (v->applied, NULL, &m->body);           /* without those that are known */
    nb_text (&m->body, q->path);
    nb_text (&m->body, q->setting);
    nb_end (&m->body, nb_array (&m->body, 's'));
    nb_u32 (&m->body, q->flags);
    q->serial = nb_send (d->tree.conn[0], m);
    q->until = nd_now () + NG_PATIENCE;
    nb_free (m);
    return q->serial ? 0 : -1;
}

/* Who could have the secrets of SETTING for what V is being connected with? 0: somebody is asked. */
int
ng_ask (struct nd *d, struct nd_dev *v, const char *setting, unsigned flags)
{
    ng_cancel (d, v);
    if (!(v->ask = calloc (1, sizeof *v->ask)) || !(v->ask->path = strdup (v->conn->obj->path))) abort ();
    snprintf (v->ask->setting, sizeof v->ask->setting, "%s", setting);
    v->ask->flags = flags;
    if (!ng_next (d, v)) return 0;
    ng_ask_free (v);
    return -1;
}

void
ng_cancel (struct nd *d, struct nd_dev *v)
{
    struct ng_ask *q = v->ask;
    if (q && q->who && q->serial && d->tree.conns) {
        struct nb_msg *m = nb_method (q->who, NG_PATH, NG_FACE, "CancelGetSecrets");
        nb_set (&m->sig, "os");
        nb_text (&m->body, q->path); nb_text (&m->body, q->setting);
        m->flags |= NB_NO_REPLY;
        nb_send (d->tree.conn[0], m);
        nb_free (m);
    }
    ng_ask_free (v);
}

/* The secrets of SETTING in the answer M. 0: there were some. STORED: one of them is to be kept in the file. */
static int
ng_take (struct nd_dev *v, const char *setting, struct nb_msg *m)
{
    struct nb_in in = nb_read (m);
    const char *kind, *flag;
    char err[256], name[64];
    struct nm_conn *got;
    struct nm_setting *s, *to = nm_setting_get (v->applied, setting), *file = nm_setting_get (v->conn->c, setting);
    int found = 0, stored = 0;

    if (m->type != NB_RETURN || !m->sig || strcmp (m->sig, "a{sa{sv}}") || !to) return -1;
    if (!(got = nv_get (&in, 1, &kind, err, sizeof err))) return -1;
    if ((s = nm_setting_get (got, setting)))
        for (size_t i = 0; i < s->n; i++) {
            const struct nm_prop *p = s->value[i].prop;
            if (!(p->flags & NM_SECRET) || !s->value[i].n || !*s->value[i].item[0]) continue;
            nm_value_set (to, p, s->value[i].item[0]);
            found = 1;
            snprintf (name, sizeof name, "%s-flags", !strncmp (p->name, "wep-key", 7) ? "wep-key" : p->name);
            flag = nm_text (v->conn->c, setting, name);
            if (file && (!flag || !strcmp (flag, "0"))) { nm_value_set (file, p, s->value[i].item[0]); stored = 1; }
        }
    nm_conn_free (got);
    return found ? stored : -1;
}

/* 1: M was for this file. */
int
ng_message (struct nd *d, struct nb_msg *m)
{
    if (m->type == NB_SIGNAL && m->member && !strcmp (m->member, "NameOwnerChanged") && m->sender && !strcmp (m->sender, "org.freedesktop.DBus") && m->sig && !strcmp (m->sig, "sss")) {
        struct nb_in in = nb_read (m);
        const char *who = nb_get_text (&in), *now;
        nb_get_text (&in);
        now = nb_get_text (&in);
        if (!in.bad && !*now) ng_forget (d, who);
        return 1;
    }
    if (m->type != NB_RETURN && m->type != NB_ERROR) return 0;
    for (struct ng_wish *w = d->wish; w; w = w->next)
        if (w->serial && w->serial == m->reply_to && m->sender && (!strcmp (m->sender, w->who) || !strcmp (m->sender, "org.freedesktop.DBus"))) { ng_wish_answer (d, w, m); return 1; }
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        int r;
        if (!v->ask || !v->ask->serial || v->ask->serial != m->reply_to || !m->sender || strcmp (m->sender, v->ask->who)) continue;
        if ((r = ng_take (v, v->ask->setting, m)) < 0) {
            int enough = m->error && !strcmp (m->error, NG_FACE ".UserCanceled");
            if (!enough && !ng_next (d, v)) return 1;
            ng_ask_free (v);
            nw_secrets (d, v, 0);
            return 1;
        }
        ng_ask_free (v);
        if (r > 0) { ns_store (d, v->conn, NS_KEEP); nd_conn_changed (d, v->conn); }
        nw_secrets (d, v, 1);
        return 1;
    }
    return 0;
}

void
ng_tick (struct nd *d)
{
    for (struct ng_wish *w = d->wish, *next; w; w = next) { next = w->next; if (nd_now () >= w->until && ng_wish_next (d, w)) ng_wish_end (d, w); }
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        if (!v->ask || nd_now () < v->ask->until) continue;
        ng_cancel (d, v);
        nw_secrets (d, v, 0);
    }
}

int64_t
ng_wait (const struct nd *d)
{
    int64_t t = 0;
    for (const struct ng_wish *w = d->wish; w; w = w->next) if (!t || w->until < t) t = w->until;
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->ask && (!t || d->dev[i]->ask->until < t)) t = d->dev[i]->ask->until;
    return t;
}

void
ng_forget (struct nd *d, const char *who)
{
    for (size_t i = 0; i < d->agent_count; i++) {
        struct ng_agent *a = d->agent[i];
        if (strcmp (a->who, who)) continue;
        d->agent[i] = d->agent[--d->agent_count];
        ng_match (d, a->who, 0);
        for (size_t k = 0; k < d->devs; k++) {
            struct nd_dev *v = d->dev[k];
            if (!v->ask || !v->ask->who || strcmp (v->ask->who, a->who)) continue;
            if (ng_next (d, v)) { ng_ask_free (v); nw_secrets (d, v, 0); }
        }
        for (struct ng_wish *w = d->wish, *next; w; w = next) { next = w->next; if (w->who && !strcmp (w->who, a->who) && ng_wish_next (d, w)) ng_wish_end (d, w); }
        free (a->who); free (a->id); free (a);
        return;
    }
}

void
ng_free (struct nd *d)
{
    while (d->wish) ng_wish_free (d, d->wish);
    for (size_t i = 0; i < d->agent_count; i++) { free (d->agent[i]->who); free (d->agent[i]->id); free (d->agent[i]); }
    free (d->agent);
    d->agent = NULL; d->agent_count = 0;
}

struct nb_msg *
ng_on (struct nd *d, const char *name, struct nb_msg *call, struct nb_in *in)
{
    struct ng_agent *a;
    const char *id;
    size_t n;
    uid_t uid;

    if (!call->sender) return ND_REFUSE ("AgentManager.PermissionDenied", "nobody can tell who is asking");
    if (!strcmp (name, "Unregister")) {
        for (size_t i = 0; i < d->agent_count; i++) if (!strcmp (d->agent[i]->who, call->sender)) { ng_forget (d, call->sender); return nb_answer (call); }
        return ND_REFUSE ("AgentManager.NotRegistered", "this caller is no agent");
    }
    id = nb_get_text (in);
    n = strlen (id);
    if (n < 3 || n > 255 || *id == '.' || id[n - 1] == '.' || strstr (id, "..") || strspn (id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") != n)
        return ND_REFUSE ("AgentManager.InvalidIdentifier", "the name of an agent has 3 to 255 letters, digits, _, - and single points inside");
    if ((uid = nd_caller (d, call)) == (uid_t) -1) return ND_REFUSE ("AgentManager.PermissionDenied", "nobody can tell who is asking");
    for (size_t i = 0; i < d->agent_count; i++)
        if (!strcmp (d->agent[i]->who, call->sender) || (d->agent[i]->uid == uid && !strcmp (d->agent[i]->id, id))) return ND_REFUSE ("AgentManager.PermissionDenied", "there is such an agent already");
    if (d->agent_count == NG_MOST) return ND_REFUSE ("AgentManager.Failed", "there are too many agents");
    if (!(d->agent = realloc (d->agent, (d->agent_count + 1) * sizeof *d->agent)) || !(a = calloc (1, sizeof *a)) || !(a->who = strdup (call->sender)) || !(a->id = strdup (id))) abort ();
    a->uid = uid;
    a->able = strcmp (name, "Register") ? nb_get_u32 (in) : 0;
    d->agent[d->agent_count++] = a;
    ng_match (d, a->who, 1);
    return nb_answer (call);
}
