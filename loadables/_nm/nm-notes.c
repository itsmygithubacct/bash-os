/* SPDX-License-Identifier: MIT */
/* Files below /run/NetworkManager: which device has which connection, and what a DHCP server has said. When the service
   starts again it goes on with that, and nothing is disconnected in between. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include "nm-lease.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define NZ_RUN "/run/NetworkManager"
#define NZ_PID NZ_RUN "/NetworkManager.pid"

static const char *
nz_value (const struct nl_said *s, const char *name)
{
    for (size_t i = 0; s && i < s->n; i++) if (!strcmp (s->p[i].name, name)) return s->p[i].value;
    return NULL;
}

static void
nz_device (struct nd *d, struct nd_dev *v)
{
    struct nm_buf b = { 0 };
    struct nn_link *l = nn_find (&d->net, v->index);
    const struct nl_said *said = nu_said (v, 0);
    static const char *const boot[][2] = { { "next-server", "next_server" }, { "root-path", "root_path" }, { "dhcp-bootfile", "filename" } };
    char mac[97], path[64], new[72];
    const char *t;
    FILE *f;
    unsigned state = no_get_number (v->obj, "State");
    int half = state >= 40 && state < 100 && !v->resumed;            /* on its way: the rest is said when it is connected */

    if (!l || (!d->leaving && !v->active && !no_get_number (v->obj, "Managed"))) return;
    nm_buf_puts (&b, "[device]\n");
    if (no_get_number (v->obj, "Managed")) nm_buf_puts (&b, "managed=true\n");
    nn_mac (l->permanent_len ? l->permanent : l->mac, l->permanent_len ? l->permanent_len : l->mac_len, mac);
    if (*mac && !l->permanent_len && !(half && v->made)) nm_buf_printf (&b, "perm-hw-addr-fake=%s\n", mac);
    if (v->conn && v->active && !half) nm_buf_printf (&b, "connection-uuid=%s\n", nm_text (v->conn->c, "connection", "uuid"));
    if (v->type != ND_WIFI && (v->type != ND_ETHERNET || *l->kind)) nm_buf_printf (&b, "nm-owned=%s\n", v->made ? "true" : "false");
    if (!half && (v->ours || (v->active && v->taken))) nm_buf_printf (&b, "route-metric-default-effective=%u\n", v->metric);
    for (size_t i = 0; i < sizeof boot / sizeof *boot; i++) if ((t = nz_value (said, boot[i][1]))) nm_buf_printf (&b, "%s=%s\n", boot[i][0], t);
    for (int six = 0; six < 2; six++) {
        if (!(said = nu_said (v, six))) continue;
        nm_buf_printf (&b, "\n[dhcp%d]\n", six ? 6 : 4);
        for (size_t i = 0; i < said->n; i++) if (strncmp (said->p[i].name, "requested_", 10)) nm_buf_printf (&b, "dhcp%d.%s=%s\n", six ? 6 : 4, said->p[i].name, said->p[i].value);
    }
    if (v->noted && !strcmp (v->noted, b.s)) { free (b.s); return; }
    free (v->noted);
    v->noted = b.s;
    snprintf (path, sizeof path, NZ_RUN "/devices/%d", v->index);
    snprintf (new, sizeof new, "%s.new", path);
    if (!(f = fopen (new, "we"))) return;
    fputs (b.s, f);
    if (fclose (f) || rename (new, path)) unlink (new);
}

void nz_note (struct nd *d) { for (size_t i = 0; i < d->devs; i++) nz_device (d, d->dev[i]); }

/* The device is gone; or only the service. */
void
nz_forget (const struct nd *d, struct nd_dev *v)
{
    char path[64];
    free (v->noted);
    v->noted = NULL;
    if (d->leaving && v->type != ND_WIFI) return;          /* the next one goes on with it */
    snprintf (path, sizeof path, NZ_RUN "/devices/%d", v->index);
    unlink (path);
}

/* The connection it had when the service ended; NULL if there is none like that now. */
struct nd_conn *
nz_before (struct nd *d, const struct nd_dev *v, int *was, int *made)
{
    static const char key[] = "connection-uuid=";
    char path[64], line[512];
    struct nd_conn *c = NULL;
    FILE *f;
    *was = *made = 0;
    snprintf (path, sizeof path, NZ_RUN "/devices/%d", v->index);
    if (!(f = fopen (path, "re"))) return NULL;
    while (fgets (line, sizeof line, f)) {
        line[strcspn (line, "\n")] = 0;
        if (!strcmp (line, "nm-owned=true")) *made = 1;
        if (!strncmp (line, key, sizeof key - 1)) { *was = 1; c = nd_conn_find (d, line + sizeof key - 1); }
    }
    fclose (f);
    return c;
}

void
nz_begin (void)
{
    FILE *f;
    mkdir (NZ_RUN, 0755);
    mkdir (NZ_RUN "/devices", 0755);
    if ((f = fopen (NZ_PID, "we"))) { fprintf (f, "%d", (int) getpid ()); fclose (f); }
}

void nz_end (void) { unlink (NZ_PID); }
