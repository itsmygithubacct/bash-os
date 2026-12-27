/* SPDX-License-Identifier: MIT */
#ifndef BOS_EXT_OPTIONS_H
#define BOS_EXT_OPTIONS_H
#include "ext-fs.h"

static void
ext_extended (const char *given, uint64_t *super, uint32_t *blocksize)
{
    char *text = strcpy (xf_alloc (strlen (given) + 1), given), *save, *word, *end;

    for (word = strtok_r (text, ",", &save); word; word = strtok_r (NULL, ",", &save))
    {
        char *value = strchr (word, '=');

        if (value)
            *value++ = '\0';
        if (value && strcmp (word, "superblock") == 0)
        {
            *super = strtoull (value, &end, 0);
            if (*end == '\0' && end != value)
                continue;
            fprintf (stderr, "Invalid superblock parameter: %s\n", value);
            word = "";
        }
        else if (value && strcmp (word, "blocksize") == 0)
        {
            *blocksize = (uint32_t) strtoul (value, &end, 0);
            if (*end == '\0' && end != value)
                continue;
            fprintf (stderr, "Invalid blocksize parameter: %s\n", value);
            word = "";
        }
        fprintf (stderr, "\nBad extended option(s) specified: %s\n\n"
                 "Extended options are separated by commas, and may take an argument which\n"
                 "\tis set off by an equals ('=') sign.\n\nValid extended options are:\n"
                 "\tsuperblock=<superblock number>\n\tblocksize=<blocksize>\n", word);
        _exit (1);
    }
}

#endif
