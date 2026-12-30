/* SPDX-License-Identifier: MIT */
/* ext-journal-options.h: sizes and journal options as mke2fs and tune2fs take them. */
#ifndef BASHOS_EXT_JOURNAL_OPTIONS_H
#define BASHOS_EXT_JOURNAL_OPTIONS_H

#include <blkid/blkid.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A number, which counts blocks of BS bytes when a unit follows it and BS is known. */
static inline int
bos_ext_size (const char *text, uint32_t bs, uint64_t *to)
{
    static const char units[] = "skKmMgGtT";
    char *end;
    unsigned long long n = strtoull (text, &end, 0);
    const char *unit = *end ? strchr (units, *end) : NULL;

    if (end == text || (*end && (!unit || end[1])))
        return -1;
    if (unit)
    {
        n <<= unit == units ? 9 : 10 * ((unit - units + 1) / 2);
        if (bs)
            n /= bs;
    }
    *to = n;
    return 0;
}

/* What -J set; the rest stays. With MUST_EXIST a device that is not found is
   an error, and otherwise its name is kept as it was given. */
struct bos_journal_options { int size, fast_size; const char *device, *location; int must_exist; };

static const char bos_journal_options_wrong[] =
    "\nBad journal options specified.\n\n"
    "Journal options are separated by commas, and may take an argument which\n\tis set off by an equals ('=') sign.\n\n"
    "Valid journal options are:\n\tsize=<journal size in megabytes>\n\tdevice=<journal device>\n\tlocation=<journal location>\n\n"
    "The journal size must be between 1024 and 10240000 filesystem blocks.\n\n";

/* Returns -1 when an option of LIST is wrong, after reading them all. */
static inline int
bos_journal_options_read (const char *list, struct bos_journal_options *o)
{
    char *copy = strdup (list), *next = copy, *word;
    int bad = 0;

    while (copy && (word = strsep (&next, ",")) != NULL)
    {
        char *value = strchr (word, '='), *end;

        if (*word == '\0')
            continue;
        if (value)
            *value++ = '\0';
        if (strcmp (word, "device") == 0 && value && *value)
        {
            const char *found = blkid_get_devname (NULL, value, NULL);

            if (!found && o->must_exist)
            {
                fprintf (stderr, "\nCould not find journal device matching %s\n", value);
                bad = 1;
            }
            o->device = found || o->must_exist ? found : value;
        }
        else if ((strcmp (word, "size") == 0 || strcmp (word, "fast_commit_size") == 0) && value && *value)
        {
            long n = strtol (value, &end, 0);

            if (*end || n < 0 || n > INT_MAX)
                bad = 1;
            else if (*word == 's')
                o->size = (int) n;
            else
                o->fast_size = (int) n;
        }
        else if (strcmp (word, "location") == 0 && value && *value)
            o->location = value;
        else if (strcmp (word, "v1_superblock") != 0)
            bad = 1;
    }
    return bad ? -1 : 0;
}
#endif
