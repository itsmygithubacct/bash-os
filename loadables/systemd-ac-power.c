/* SPDX-License-Identifier: MIT */
/* systemd-ac-power: whether the machine runs on external power. Written for
   bash-os from systemd-ac-power(1) and the kernel's description of
   /sys/class/power_supply. */
#include <config.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"
#include "gnu-longopt.h"

static int
ap_read (const char *supply, const char *what, char *text, size_t room)
{
    char path[512];
    snprintf (path, sizeof path, "/sys/class/power_supply/%s/%s", supply, what);
    FILE *f = fopen (path, "re");
    int good = f && fgets (text, room, f);
    if (f) fclose (f);
    if (!good) *text = 0;
    text[strcspn (text, "\n")] = 0;
    return good;
}

/* 1 for external power; with LOW 1 for a battery that is used and nearly empty. */
static int
ap_state (int low)
{
    int online = 0, offline = 0, used = 0, empty = 0;
    DIR *d = opendir ("/sys/class/power_supply");
    struct dirent *e;
    while (d && (e = readdir (d))) {
        char text[128];
        if (*e->d_name == '.') continue;
        /* The battery of a mouse says nothing about the machine. */
        if (ap_read (e->d_name, "scope", text, sizeof text) && !strcmp (text, "Device")) continue;
        if (!ap_read (e->d_name, "type", text, sizeof text)) continue;
        if (!strcmp (text, "Battery")) {
            if (ap_read (e->d_name, "present", text, sizeof text) && !strcmp (text, "0")) continue;
            if (!ap_read (e->d_name, "status", text, sizeof text) || strcmp (text, "Discharging")) continue;
            used = 1;
            if (ap_read (e->d_name, "capacity", text, sizeof text) && atoi (text) <= 5) empty = 1;
            continue;
        }
        /* A port that gives power to others is no source. */
        if (!strcmp (text, "USB") && ap_read (e->d_name, "power_role", text, sizeof text) && !strstr (text, "[sink]")) continue;
        if (!ap_read (e->d_name, "online", text, sizeof text)) continue;
        if (atoi (text) > 0) online = 1;
        else offline = 1;
    }
    if (d) closedir (d);
    if (low) return !online && used && empty;
    return online || (!used && !offline);
}

int
systemd_ac_power_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 1 }, { "low", BOS_NO_ARG, 2 }, { "verbose", BOS_NO_ARG, 'v' }, { NULL, 0, 0 } };
    bos_getopt g;
    int c, status = -1, low = 0, loud = 0;
    bos_getopt_init (&g, "systemd-ac-power", "hv", longs, list);
    g.no_hint = 1;
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'h': builtin_help (); status = 0; break;
            case 1: puts ("systemd-ac-power (bash-os)"); status = 0; break;
            case 2: low = 1; break;
            case 'v': loud = 1; break;
            default: status = 1; break;
        }
    if (status < 0 && g.noperands) {
        fputs ("systemd-ac-power takes no arguments.\n", stderr);
        status = 1;
    }
    bos_getopt_free (&g);
    if (status < 0) {
        status = !ap_state (low);
        if (loud) puts (status ? "no" : "yes");
    }
    return sh_chkwrite (status);
}

char *systemd_ac_power_doc[] = {
    "Tell whether the machine runs on external power.",
    "",
    "      --low      whether a battery is in use and nearly empty instead",
    "  -v, --verbose  write yes or no",
    "",
    "Exit status: 0 for yes, 1 for no.",
    (char *) NULL
};

struct builtin systemd_ac_power_struct = {
    "systemd-ac-power", systemd_ac_power_builtin, BUILTIN_ENABLED, systemd_ac_power_doc, "systemd-ac-power [-v] [--low]", 0
};
