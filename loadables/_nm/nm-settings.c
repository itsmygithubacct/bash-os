/* SPDX-License-Identifier: MIT */
/* What can be asked of /Settings and of the connections below it. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include "nm-variant.h"
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Whether the user UID may see C. *OWN: it is for that user alone. */
int
nt_sees (const struct nm_conn *c, uid_t uid, int *own)
{
    const struct nm_value *v = nm_value_get (c, "connection", "permissions");
    int yes = 0;
    *own = 0;
    if (!v || !v->n) return 1;
    for (size_t i = 0; i < v->n; i++) {
        char name[256];
        const struct passwd *pw;
        const char *s = v->item[i];
        if (!strncmp (s, "user:", 5)) s += 5;
        snprintf (name, sizeof name, "%.*s", (int) strcspn (s, ":"), s);
        pw = getpwnam (name);
        yes |= pw && pw->pw_uid == uid;
    }
    *own = yes && v->n == 1;
    return yes || !uid;
}

static struct nb_msg *
nt_error (struct nb_msg *call, const char *kind, const char *text)
{
    char name[128];
    snprintf (name, sizeof name, ND_NAME ".Settings.%s", kind);
    return nb_refuse (call, name, text);
}

/* Would C be the same kind of connection once it is read from its file again? */
static int
nt_keeps (const struct nm_conn *c, char *err, size_t max)
{
    size_t n;
    char *text = nm_file_write (c, &n);
    struct nm_conn *again = strlen (text) == n ? nm_file_read (text, n, "/", err, max) : NULL;
    int ok = again && !nm_conn_check (again, err, max);
    if (again) nm_conn_free (again);
    explicit_bzero (text, n);
    free (text);
    return ok;
}

/* The connection that IN carries, looked at as a whole; NULL and *NO. UUID: the one it has to have. V: the device it is for, which says what is not there. */
struct nm_conn *
nt_read (const struct nd *d, struct nb_msg *call, struct nb_in *in, const char *uuid, const struct nd_dev *v, struct nb_msg **no)
{
    char err[512] = "", name[64];
    const char *kind = "InvalidProperty";
    struct nm_conn *c = nv_get (in, v != NULL, &kind, err, sizeof err);
    if (c && uuid) nm_put (c, "connection", "uuid", uuid);
    if (c && v) nd_complete (d, c, v);
    if (c && nm_conn_check (c, err, sizeof err)) {
        kind = strstr (err, "has to be set") || strstr (err, "'manual' needs") ? "MissingProperty" : "InvalidProperty";
        nm_conn_free (c);
        c = NULL;
    }
    if (c && !nt_keeps (c, err, sizeof err)) { nm_conn_free (c); c = NULL; }
    if (!c) { snprintf (name, sizeof name, "Connection.%s", kind); *no = nt_error (call, name, err); }
    return c;
}

/* May whoever calls change C, into NEW when there is one? 1, or 0 and *NO as nd_allow. */
static int
nt_may (struct nd *d, struct nb_msg *call, const struct nm_conn *c, const struct nm_conn *new, struct nb_msg **no)
{
    uid_t uid = nd_caller (d, call);
    int own, still = 1;
    if (!nt_sees (c, uid, &own) || (new && !nt_sees (new, uid, &still))) { *no = ND_REFUSE ("Settings.PermissionDenied", "the connection is for other users"); return 0; }
    return nd_allow (d, call, own && still ? "settings.modify.own" : "settings.modify.system", no);
}

/* The arguments a{sv} at the end of a call. */
static struct nb_msg *
nt_arguments (struct nb_msg *call, struct nb_in *in, int update, char plugin[32], uint64_t *version)
{
    size_t end = nb_get_array (in, '{');
    *plugin = 0;
    while (in->at < end && !in->bad) {
        const char *key, *type;
        nb_get_align (in, 8);
        key = nb_get_text (in);
        type = nb_get_sig (in);
        if (!strcmp (key, "plugin") && !strcmp (type, "s")) snprintf (plugin, 32, "%s", nb_get_text (in));
        else if (update && !strcmp (key, "version-id") && !strcmp (type, "t")) *version = nb_get_u64 (in);
        else return ND_REFUSE ("Settings.InvalidArguments", "there is an argument nobody knows");
    }
    return NULL;
}

static struct nb_msg *
nt_add (struct nd *d, const char *name, struct nb_msg *call, struct nb_in *in)
{
    struct nb_in at = *in;
    struct nb_msg *a = NULL;
    struct nm_conn *c;
    struct nd_conn *n;
    char plugin[32] = "";
    uint32_t flags = strcmp (name, "AddConnectionUnsaved") ? 1 : 2;
    int second = !strcmp (name, "AddConnection2");

    if (second) {
        nb_skip (in, "a{sa{sv}}");
        flags = nb_get_u32 (in);
        if (flags & ~35u) return ND_REFUSE ("Settings.InvalidArguments", "there are flags nobody knows");
        if ((flags & 3) == 3) return ND_REFUSE ("Settings.InvalidArguments", "it can be kept on disk or in memory, not both");
        if (!(flags & 3)) return ND_REFUSE ("Settings.InvalidArguments", "one of the flags 1 (on disk) and 2 (in memory) is needed");
        if ((a = nt_arguments (call, in, 0, plugin, NULL))) return a;
    }
    if (!(c = nt_read (d, call, &at, NULL, NULL, &a))) return a;
    if (!nt_may (d, call, c, NULL, &a)) { nm_conn_free (c); return a; }
    if (nd_conn_find (d, nm_text (c, "connection", "uuid"))) { nm_conn_free (c); return ND_REFUSE ("Settings.UuidExists", "there is a connection with this UUID already"); }
    if (*plugin && strcmp (plugin, "keyfile")) { nm_conn_free (c); return ND_REFUSE ("Settings.Failed", "there is no such way to keep a connection"); }
    if (!(n = nd_conn_new (d, c, flags & 1 ? NS_DISK : NS_MEMORY, 0))) {
        a = ND_REFUSE ("Settings.Failed", strerror (errno));
        nm_conn_free (c);
        return a;
    }
    ng_keep (d, call, n, n->obj->path);
    a = nb_answer (call);
    nb_set (&a->sig, second ? "oa{sv}" : "o");
    nb_text (&a->body, n->obj->path);
    if (second) nb_end (&a->body, nb_array (&a->body, '{'));
    return a;
}

/* Changes C into what IN carries; nothing there: C as it is, kept elsewhere. */
static struct nb_msg *
nt_update (struct nd *d, struct nd_conn *c, struct nb_msg *call, struct nb_in *in, uint32_t flags, int result)
{
    struct nb_in peek = *in;
    size_t end = nb_get_array (&peek, '{');
    struct nm_conn *new = NULL, *old = c->c;
    struct nb_msg *a = NULL;
    int how = flags & 1 ? NS_DISK : flags & 2 ? NS_MEMORY : flags & 4 ? NS_DETACHED : flags & 8 ? NS_ONLY : NS_KEEP;

    if (peek.at < end && !(new = nt_read (d, call, in, nm_text (old, "connection", "uuid"), NULL, &a))) return a;
    if (!nt_may (d, call, old, new, &a)) { if (new) nm_conn_free (new); return a; }
    if (new) { nd_conn_secrets (new, old); c->c = new; }
    if (ns_store (d, c, how)) {
        a = ND_REFUSE ("Settings.Failed", strerror (errno));
        c->c = old;
        if (new) nm_conn_free (new);
        return a;
    }
    if (new) nm_conn_free (old);
    nd_conn_changed (d, c);
    ng_keep (d, call, c, c->obj->path);
    if (flags & 16) {                              /* it goes when it is not in use */
        int used = 0;
        for (size_t i = 0; i < d->devs; i++) used |= d->dev[i]->conn == c;
        if (used) { c->flags |= ND_GOES; no_number (c->obj, "Flags", c->flags); }
        else nd_conn_delete (d, c);
    }
    a = nb_answer (call);
    if (result) { nb_set (&a->sig, "a{sv}"); nb_end (&a->body, nb_array (&a->body, '{')); }
    return a;
}

/* Whether the file has secrets of this setting: those that nobody is asked for. */
static int
nt_filed (const struct nm_conn *c, const char *setting)
{
    const struct nm_setting *s = nm_setting_get (c, setting);
    char flags[64];
    if (!strcmp (setting, "wireguard") || !strcmp (setting, "vpn")) return ns_secret (c, setting);
    for (size_t i = 0; i < s->n; i++) {
        const char *name = s->value[i].prop->name;
        if (!(s->value[i].prop->flags & NM_SECRET) || !s->value[i].n) continue;
        snprintf (flags, sizeof flags, "%s-flags", strncmp (name, "wep-key", 7) ? name : "wep-key");
        if (!(nm_number (c, setting, flags) & 3)) return 1;
    }
    return 0;
}

struct nb_msg *
nd_on_connection (struct nd *d, struct nd_conn *c, const char *name, struct nb_msg *call, struct nb_in *in)
{
    struct nb_msg *a = NULL;
    int own;

    if (!strcmp (name, "GetSettings")) {
        if (!nt_sees (c->c, nd_caller (d, call), &own)) return ND_REFUSE ("Settings.PermissionDenied", "the connection is for other users");
        a = nb_answer (call);
        nb_set (&a->sig, "a{sa{sv}}");
        if (c->stamp) { char text[24]; snprintf (text, sizeof text, "%llu", (unsigned long long) c->stamp); nm_put (c->c, "connection", "timestamp", text); }
        else if (c->flags == (ND_UNSAVED | ND_MADE)) nm_value_clear (nm_setting_get (c->c, "connection"), nm_prop_named (nm_section_named ("connection"), "timestamp"));      /* that one was only made then */
        if (c->met && nm_setting_get (c->c, "802-11-wireless")) {
            const struct nm_prop *p = nm_prop_named (nm_section_named ("802-11-wireless"), "seen-bssids");
            struct nm_value *x;
            nm_value_clear (nm_setting_get (c->c, "802-11-wireless"), p);
            x = nm_value_make (nm_setting_get (c->c, "802-11-wireless"), p);
            for (const char *s = c->met; strlen (s) >= 18; s += 18) { char mac[18]; snprintf (mac, sizeof mac, "%s", s); nm_value_push (x, mac, NULL); }
        }
        nv_put (c->c, NULL, &a->body);
        return a;
    }
    if (!strcmp (name, "Update2")) {
        struct nb_in at = *in;
        char plugin[32];
        uint32_t flags, kept;
        uint64_t version = 0;
        nb_skip (in, "a{sa{sv}}");
        flags = nb_get_u32 (in);
        kept = flags & 15;
        if (flags & ~127u) return ND_REFUSE ("Settings.InvalidArguments", "there are flags nobody knows");
        if (kept & (kept - 1) || (flags & 16 && !(flags & 14))) return ND_REFUSE ("Settings.InvalidArguments", "these flags do not go together");
        if ((a = nt_arguments (call, in, 1, plugin, &version))) return a;
        if (*plugin && strcmp (plugin, "keyfile")) return ND_REFUSE ("Settings.Failed", "there is no such way to keep a connection");
        if (version && version != c->version) return ND_REFUSE ("Settings.VersionIdMismatch", "the connection has changed since");
        return nt_update (d, c, call, &at, flags, 1);
    }
    if (!strcmp (name, "Update")) return nt_update (d, c, call, in, 1, 0);
    if (!strcmp (name, "UpdateUnsaved")) return nt_update (d, c, call, in, 2, 0);
    if (!nt_may (d, call, c->c, NULL, &a)) return a;
    if (!strcmp (name, "GetSecrets")) {
        const char *setting = nb_get_text (in);
        if (!nm_setting_get (c->c, setting)) return ND_REFUSE ("Settings.Connection.SettingNotFound", "the connection has no such setting");
        if (!nt_filed (c->c, setting) && !ng_get (d, call, c, setting)) return NULL;
        if (!nt_filed (c->c, setting)) return ND_REFUSE ("AgentManager.NoSecrets", "nobody has the secrets of this setting");
        a = nb_answer (call);
        nb_set (&a->sig, "a{sa{sv}}");
        nv_put (c->c, setting, &a->body);
        return a;
    }
    if (!strcmp (name, "Save") || !strcmp (name, "ClearSecrets")) {
        if (*name == 'S' ? ns_store (d, c, NS_DISK) : nd_conn_forget (d, c)) return ND_REFUSE ("Settings.Failed", strerror (errno));
        nd_conn_changed (d, c);
        if (*name == 'S') ng_keep (d, call, c, c->obj->path); else ng_drop (d, call, c, c->obj->path);
        return nb_answer (call);
    }
    if (!strcmp (name, "Delete")) {
        ng_drop (d, call, c, ND_PATH "/Settings");
        for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->conn == c) return nd_deactivate (d, d->dev[i], call, 38, 1);
        nd_no_default (d, c);
        if (nd_conn_delete (d, c)) return ND_REFUSE ("Settings.Failed", strerror (errno));
        return nb_answer (call);
    }
    return ND_REFUSE ("Failed", "this is not written yet");
}

/* --- the name of the machine --------------------------------------------- */

void
nd_hostname (struct nd *d)
{
    char line[256], name[256] = "";
    FILE *f = fopen ("/etc/hostname", "re");
    while (f && !*name && fgets (line, sizeof line, f)) if (*line != '#') sscanf (line, " %255s", name);
    if (f) fclose (f);
    if (!nb_utf8_ok (name, strlen (name))) *name = 0;
    no_text (d->settings, "Hostname", name);
}

static struct nb_msg *
nt_save_name (struct nd *d, struct nb_msg *call, const char *name)
{
    static const char allowed[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.";
    size_t n = strlen (name);
    int fd, ok;
    if (n > 64 || strspn (name, allowed) != n || *name == '.' || (n && name[n - 1] == '.') || strstr (name, "..")) return ND_REFUSE ("Settings.InvalidHostname", "this cannot be the name of a machine");
    ND_ALLOW ("settings.modify.hostname");
    if ((fd = open ("/etc/.hostname.new", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644)) < 0 && errno == EEXIST && !unlink ("/etc/.hostname.new"))
        fd = open ("/etc/.hostname.new", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return ND_REFUSE ("Settings.Failed", strerror (errno));
    ok = !fchmod (fd, 0644) && dprintf (fd, "%s%s", name, n ? "\n" : "") >= 0 && !fsync (fd);
    if (close (fd) || !ok || rename ("/etc/.hostname.new", "/etc/hostname")) { int was = errno; unlink ("/etc/.hostname.new"); return ND_REFUSE ("Settings.Failed", strerror (was)); }
    if (n && sethostname (name, n)) return ND_REFUSE ("Settings.Failed", strerror (errno));
    nd_hostname (d);
    return nb_answer (call);
}

struct nb_msg *
nd_on_settings (struct nd *d, const char *name, struct nb_msg *call, struct nb_in *in)
{
    struct nb_msg *a;

    if (!strcmp (name, "ListConnections")) return nd_copy_answer (call, d->settings, "Connections");
    if (!strcmp (name, "GetConnectionByUuid")) {
        struct nd_conn *c = nd_conn_find (d, nb_get_text (in));
        int own;
        if (!c) return ND_REFUSE ("Settings.InvalidConnection", "no connection has this UUID");
        if (!nt_sees (c->c, nd_caller (d, call), &own)) return ND_REFUSE ("Settings.PermissionDenied", "the connection is for other users");
        return nd_path_answer (call, c->obj);
    }
    if (!strncmp (name, "AddConnection", 13)) return nt_add (d, name, call, in);
    if (!strcmp (name, "SaveHostname")) return nt_save_name (d, call, nb_get_text (in));
    ND_ALLOW (NULL);
    if (!strcmp (name, "ReloadConnections")) {
        nd_conn_load (d, 0);
        a = nb_answer (call);
        nb_set (&a->sig, "b");
        nb_u32 (&a->body, 1);
        return a;
    }
    if (!strcmp (name, "LoadConnections")) {
        size_t end = nb_get_array (in, 's'), mark;
        struct nb_out bad = { 0 };
        int failed = 0;
        mark = nb_array (&bad, 's');
        while (in->at < end && !in->bad) {
            const char *path = nb_get_text (in);
            if (!in->bad && nd_conn_load_file (d, path)) { nb_text (&bad, path); failed = 1; }
        }
        nb_end (&bad, mark);
        a = nb_answer (call);
        nb_set (&a->sig, "bas");
        nb_u32 (&a->body, !failed);
        { struct nb_in from = { bad.d, bad.n, 0, 0, 0 }; nb_copy (&from, &a->body, "as"); }
        free (bad.d);
        return a;
    }
    return ND_REFUSE ("Settings.Failed", "this is not written yet");
}
