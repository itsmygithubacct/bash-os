/* SPDX-License-Identifier: MIT */
/* Wi-Fi radios: what they can do, and the switches that block them. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <dirent.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/nl80211.h>
#include <linux/rfkill.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
nr_wiphy (void *data, const unsigned char *d, int n)
{
    uint32_t *can = data;
    int type, size, t, k, x, y;
    const unsigned char *a, *b, *c, *f;

    d += GENL_HDRLEN; n -= GENL_HDRLEN;
    while ((a = nn_next (&d, &n, &type, &size)))
        if (type == NL80211_ATTR_CIPHER_SUITES)
            for (int i = 0; i + 4 <= size; i += 4) {
                uint32_t suite;
                memcpy (&suite, a + i, 4);
                if (suite == 0x000fac01) *can |= 1;
                if (suite == 0x000fac05) *can |= 2;
                if (suite == 0x000fac02) *can |= 4 | 0x10;     /* TKIP, and with it WPA */
                if (suite == 0x000fac04) *can |= 8 | 0x20;     /* CCMP and WPA2 */
            }
        else if (type == NL80211_ATTR_SUPPORTED_IFTYPES)
            while ((b = nn_next (&a, &size, &t, &k))) {
                if (t == NL80211_IFTYPE_AP) *can |= 0x40;
                if (t == NL80211_IFTYPE_ADHOC) *can |= 0x80;
                if (t == NL80211_IFTYPE_MESH_POINT) *can |= 0x1000;
            }
        else if (type == NL80211_ATTR_SUPPORT_IBSS_RSN) *can |= 0x2000;
        else if (type == NL80211_ATTR_WIPHY_BANDS)
            while ((b = nn_next (&a, &size, &t, &k)))
                while ((c = nn_next (&b, &k, &x, &y))) if (x == NL80211_BAND_ATTR_FREQS) {
                    int fs = y, ft, fk, gs;
                    const unsigned char *g, *freq;
                    while ((f = nn_next (&c, &fs, &ft, &fk)))
                        for (g = f, gs = fk; (freq = nn_next (&g, &gs, &ft, &fk)); ) if (ft == NL80211_FREQUENCY_ATTR_FREQ && fk >= 4) {
                            uint32_t mhz;
                            memcpy (&mhz, freq, 4);
                            *can |= 0x100 | (mhz < 3000 ? 0x200 : mhz >= 4900 && mhz < 5950 ? 0x400 : mhz >= 5950 && mhz < 7200 ? 0x800 : 0);
                        }
                }
}

uint32_t
nr_abilities (int index)
{
    uint32_t can = 0;
    nn_ask ("nl80211", NL80211_CMD_GET_WIPHY, 0, NL80211_ATTR_IFINDEX, index, NL80211_ATTR_SPLIT_WIPHY_DUMP, nr_wiphy, &can);
    return can;
}

int
nr_open (void)
{
    return open ("/dev/rfkill", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
}

static int
nr_word (const char *name, const char *what, char *to, size_t max)
{
    char path[320];
    FILE *f;
    *to = 0;
    snprintf (path, sizeof path, "/sys/class/rfkill/%s/%s", name, what);
    if (!(f = fopen (path, "re"))) return 0;
    if (!fgets (to, max, f)) *to = 0;
    fclose (f);
    to[strcspn (to, "\n")] = 0;
    return *to != 0;
}

void
nr_state (int *found, int *hard, int *soft)
{
    DIR *dir = opendir ("/sys/class/rfkill");
    struct dirent *e;
    char word[32];
    int any = 0, blocked_hard = 0, blocked_soft = 0;
    while (dir && (e = readdir (dir))) {
        if (*e->d_name == '.' || !nr_word (e->d_name, "type", word, sizeof word) || strcmp (word, "wlan")) continue;
        any = 1;
        if (nr_word (e->d_name, "hard", word, sizeof word) && *word == '1') blocked_hard = 1;
        if (nr_word (e->d_name, "soft", word, sizeof word) && *word == '1') blocked_soft = 1;
    }
    if (dir) closedir (dir);
    *found = any; *hard = !blocked_hard; *soft = !blocked_soft;
}

int
nr_switch (int on)
{
    struct rfkill_event e = { .type = RFKILL_TYPE_WLAN, .op = RFKILL_OP_CHANGE_ALL, .soft = !on };
    int fd = open ("/dev/rfkill", O_WRONLY | O_CLOEXEC), rc;
    if (fd < 0) return -1;
    rc = write (fd, &e, RFKILL_EVENT_SIZE_V1) < 0 ? -1 : 0;
    close (fd);
    return rc;
}
