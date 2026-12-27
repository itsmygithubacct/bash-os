/* SPDX-License-Identifier: MIT */
/* A card that nobody has a connection for gets one: "Wired connection 1", asking for addresses. Also reads NetworkManager.conf. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <dirent.h>
#include <errno.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NF_NEVER "/var/lib/NetworkManager/no-auto-default.state"

/* --- the configuration ---------------------------------------------------- */

/* TO becomes what FILE says of KEY in [SECTION], if it says something; KEY+= and KEY-= change what is there. */
static void
nf_file (const char *file, const char *section, const char *key, char **to)
{
    FILE *f = fopen (file, "re");
    char *line = NULL;
    size_t size = 0, k = strlen (key);
    int here = 0;
    if (!f) return;
    while (getline (&line, &size, f) > 0) {
        char *p = line + strspn (line, " \t"), *e = p + strlen (p), *new;
        int more = 0;
        while (e > p && strchr (" \t\r\n", e[-1])) *--e = 0;
        if (*p == '[') { if (e[-1] == ']') e[-1] = 0; here = !strcmp (p + 1, section); continue; }
        if (!here || strncmp (p, key, k)) continue;
        p += k; p += strspn (p, " \t");
        if ((*p == '+' || *p == '-') && p[1] == '=') more = *p++;
        if (*p++ != '=') continue;
        p += strspn (p, " \t");
        if (more == '-') {                                 /* out of the list */
            char *at = *to ? strstr (*to, p) : NULL;
            if (at && *p) memmove (at, at + strlen (p), strlen (at + strlen (p)) + 1);
            continue;
        }
        if (asprintf (&new, "%s%s%s", more && *to ? *to : "", more && *to && **to ? "," : "", p) < 0) abort ();
        free (*to);
        *to = new;
    }
    free (line);
    fclose (f);
}

static int nf_conf (const struct dirent *e) { size_t n = strlen (e->d_name); return n > 5 && *e->d_name != '.' && !strcmp (e->d_name + n - 5, ".conf"); }

/* What the configuration says, or NULL; to be freed. A file in /etc or /run hides one of the same name in /usr/lib. */
char *
nd_config (const char *section, const char *key)
{
    static const char *const dirs[] = { "/usr/lib/NetworkManager/conf.d", "/run/NetworkManager/conf.d", "/etc/NetworkManager/conf.d" };
    char *to = NULL, path[PATH_MAX];
    for (int i = 0; i < 3; i++) {
        struct dirent **e;
        int n = scandir (dirs[i], &e, nf_conf, alphasort);
        if (i == 2) nf_file ("/etc/NetworkManager/NetworkManager.conf", section, key, &to);
        for (int k = 0; k < n; k++) {
            int hidden = 0;
            for (int j = i + 1; j < 3; j++) { snprintf (path, sizeof path, "%s/%s", dirs[j], e[k]->d_name); hidden |= !access (path, F_OK); }
            snprintf (path, sizeof path, "%s/%s", dirs[i], e[k]->d_name);
            if (!hidden) nf_file (path, section, key, &to);
            free (e[k]);
        }
        if (n >= 0) free (e);
    }
    return to;
}

/* Is V one of those that LIST names? "*", a MAC, mac:, interface-name:, type:, driver:, except: before any of them. */
int
nd_listed (struct nd_dev *v, const struct nn_link *l, const char *list)
{
    char *all = list ? strdup (list) : NULL, *save = NULL;
    unsigned char mac[32];
    int yes = 0, not = 0;
    if (!all) return 0;
    for (char *w = strtok_r (all, ",; \t", &save); w; w = strtok_r (NULL, ",; \t", &save)) {
        int except = !strncmp (w, "except:", 7), hit = 0, n;
        if (except) w += 7;
        if (!strcmp (w, "*")) hit = 1;
        else if (!strncmp (w, "interface-name:", 15)) { w += 15; hit = *w == '=' ? !strcmp (w + 1, l->name) : !fnmatch (*w == '~' ? w + 1 : w, l->name, 0); }
        else if (!strncmp (w, "type:", 5)) { const char *t = v->type == ND_ETHERNET || v->type == ND_VETH ? "ethernet" : v->type == ND_WIFI ? "wifi" : l->kind; hit = !strcmp (w + 5, t) || (v->type == ND_VETH && !strcmp (w + 5, "veth")); }
        else if (!strncmp (w, "driver:", 7)) hit = !fnmatch (w + 7, no_get_text (v->obj, "Driver"), 0);
        else {
            if (!strncmp (w, "mac:", 4)) w += 4;
            n = nm_parse_mac (w, mac, sizeof mac);
            hit = n > 0 && n == (int) (l->permanent_len ? l->permanent_len : l->mac_len) && !memcmp (mac, l->permanent_len ? l->permanent : l->mac, n);
        }
        if (hit) { if (except) not = 1; else yes = 1; }
    }
    free (all);
    return yes && !not;
}

/* --- the connection --------------------------------------------------------- */

static void nf_mac (const struct nn_link *l, char text[97]) { nn_mac (l->permanent_len ? l->permanent : l->mac, l->permanent_len ? l->permanent_len : l->mac_len, text); }

/* A user has deleted such a connection: the card gets no other. */
void
nd_no_default (struct nd *d, const struct nd_conn *c)
{
    const char *name = nm_text (c->c, "connection", "interface-name");
    char mac[97], line[128];
    int there = 0;
    FILE *f;
    if (!name || (c->flags & (ND_MADE | ND_OTHERS | ND_GOES)) != ND_MADE) return;
    for (size_t i = 0; i < d->net.links; i++) if (!strcmp (d->net.link[i].name, name)) {
        nf_mac (&d->net.link[i], mac);
        if (!*mac) return;
        if ((f = fopen (NF_NEVER, "re"))) { while (fgets (line, sizeof line, f)) { line[strcspn (line, "\r\n")] = 0; there |= !strcasecmp (line, mac); } fclose (f); }
        mkdir ("/var/lib/NetworkManager", 0700);
        if (!there && (f = fopen (NF_NEVER, "ae"))) { fprintf (f, "%s\n", mac); fclose (f); }
    }
}

/* For V, if it has not been looked at yet. */
void
nd_default (struct nd *d, struct nd_dev *v, const struct nn_link *l)
{
    const char *why;
    char *never, mac[97], line[128], text[64], uuid[37];
    unsigned char h[32];
    struct nm_conn *c;
    FILE *f;
    int no = 0, used = 1;

    if (v->defaulted || (v->type != ND_ETHERNET && v->type != ND_VETH)) return;
    v->defaulted = 1;                                  /* asked once for each */
    if (l->controller) return;
    for (size_t k = 0; k < d->conns; k++) no |= !(d->conn[k]->flags & ND_OTHERS) && nd_fits (d->conn[k]->c, v, l, &why);
    nf_mac (l, mac);
    if (no || !*mac) return;
    never = nd_config ("main", "no-auto-default");
    no = nd_listed (v, l, never);
    free (never);
    if ((f = fopen (NF_NEVER, "re"))) { while (fgets (line, sizeof line, f)) { line[strcspn (line, "\r\n")] = 0; no |= !strcasecmp (line, mac); } fclose (f); }
    if (no) return;
    for (int n = 1; used; n++) {
        snprintf (text, sizeof text, "Wired connection %d", n);
        used = 0;
        for (size_t k = 0; k < d->conns; k++) used |= !strcmp (nm_text (d->conn[k]->c, "connection", "id"), text);
    }
    c = nm_conn_new ();
    nm_put (c, "connection", "id", text);
    nd_machine_hash (mac, h);                          /* the same each time on this machine */
    h[6] = (h[6] & 15) | 0x80; h[8] = (h[8] & 63) | 0x80;
    for (int k = 0, at = 0; k < 16; k++) at += sprintf (uuid + at, "%s%02x", k == 4 || k == 6 || k == 8 || k == 10 ? "-" : "", h[k]);
    nm_put (c, "connection", "uuid", uuid);
    nm_put (c, "connection", "type", "802-3-ethernet");
    nm_put (c, "connection", "autoconnect-priority", "-999");
    nm_put (c, "connection", "interface-name", l->name);
    snprintf (text, sizeof text, "%lld", (long long) time (NULL));
    nm_put (c, "connection", "timestamp", text);
    nm_setting_add (c, nm_section_named ("802-3-ethernet"));
    nm_put (c, "ipv4", "method", "auto");
    nm_put (c, "ipv6", "method", "auto");
    nm_put (c, "ipv6", "addr-gen-mode", "3");
    nm_setting_add (c, nm_section_named ("proxy"));
    if (nd_conn_find (d, uuid) || !nd_conn_new (d, c, NS_MEMORY, ND_UNSAVED | ND_MADE)) nm_conn_free (c);
}

void
nd_defaults (struct nd *d)
{
    for (size_t i = 0; i < d->devs; i++) {
        struct nn_link *l = d->dev[i]->index > 0 ? nn_find (&d->net, d->dev[i]->index) : NULL;
        if (l && no_get_number (d->dev[i]->obj, "State") > 10) nd_default (d, d->dev[i], l);
    }
}
