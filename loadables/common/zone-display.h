/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_ZONE_DISPLAY_H
#define BASHOS_ZONE_DISPLAY_H
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

/* With an unknown named zone musl falls back to UTC. GNU date keeps
   the leading alphabetic abbreviation in that case. Preserve installed
   zone aliases (such as Etc/UTC) and explicit POSIX offsets. */
static const char *
bd_zone_display (const struct tm *tm, int utc, char *buf, size_t size)
{
    if (utc) return "UTC";
    const char *tz = getenv ("TZ");
    if (!tz || !*tz) return NULL;
    if (*tz == ':') tz++;
    size_t n = strspn (tz, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (n < 3 || n >= size || (tz[n] && tz[n] != '/')) return NULL;
    char zone[64], path[PATH_MAX];
    if (!strftime (zone, sizeof zone, "%Z", tm)) return NULL;
    if (strcmp (zone, "UTC") || !strcmp (tz, "UTC")) return NULL;
    static const char *const roots[] = { "/usr/share/zoneinfo", "/share/zoneinfo", "/etc/zoneinfo" };
    for (size_t i = 0; i < sizeof roots / sizeof roots[0]; ++i) {
        struct stat st;
        int len = snprintf (path, sizeof path, "%s/%s", roots[i], tz);
        if (len < 0 || (size_t)len >= sizeof path || stat (path, &st) == 0) return NULL;
    }
    memcpy (buf, tz, n);
    buf[n] = 0;
    return buf;
}

#endif
