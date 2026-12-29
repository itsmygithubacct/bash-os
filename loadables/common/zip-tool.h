/* SPDX-License-Identifier: MIT AND Info-ZIP */
/* Tool option handling adapted from Zip 3.0 (zipcloak.c, zipnote.c, zipsplit.c and fileio.c).
   Changed for Bash OS. This is not an Info-ZIP release.

   Copyright (c) 1990-2008 Info-ZIP.  All rights reserved.

Copyright (c) 1990-2007 Info-ZIP.  All rights reserved.

For the purposes of this copyright and license, "Info-ZIP" is defined as
the following set of individuals:

   Mark Adler, John Bush, Karl Davis, Harald Denker, Jean-Michel Dubois,
   Jean-loup Gailly, Hunter Goatley, Ed Gordon, Ian Gorman, Chris Herborth,
   Dirk Haase, Greg Hartwig, Robert Heath, Jonathan Hudson, Paul Kienitz,
   David Kirschbaum, Johnny Lee, Onno van der Linden, Igor Mandrichenko,
   Steve P. Miller, Sergio Monesi, Keith Owens, George Petrov, Greg Roelofs,
   Kai Uwe Rommel, Steve Salisbury, Dave Smith, Steven M. Schweda,
   Christian Spieler, Cosmin Truta, Antoine Verheijen, Paul von Behren,
   Rich Wales, Mike White.

This software is provided "as is," without warranty of any kind, express
or implied.  In no event shall Info-ZIP or its contributors be held liable
for any direct, indirect, incidental, special or consequential damages
arising out of the use of or inability to use this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the above disclaimer and the following restrictions:

    1. Redistributions of source code (in whole or in part) must retain
       the above copyright notice, definition, disclaimer, and this list
       of conditions.

    2. Redistributions in binary form (compiled executables and libraries)
       must reproduce the above copyright notice, definition, disclaimer,
       and this list of conditions in documentation and/or other materials
       provided with the distribution.  The sole exception to this condition
       is redistribution of a standard UnZipSFX binary (including SFXWiz) as
       part of a self-extracting archive; that is permitted without inclusion
       of this license, as long as the normal SFX banner has not been removed
       from the binary or disabled.

    3. Altered versions--including, but not limited to, ports to new operating
       systems, existing ports with new graphical interfaces, versions with
       modified or added functionality, and dynamic, shared, or static library
       versions not from Info-ZIP--must be plainly marked as such and must not
       be misrepresented as being the original source or, if binaries,
       compiled from the original source.  Such altered versions also must not
       be misrepresented as being Info-ZIP releases--including, but not
       limited to, labeling of the altered versions with the names "Info-ZIP"
       (or any variation thereof, including, but not limited to, different
       capitalizations), "Pocket UnZip," "WiZ" or "MacZip" without the
       explicit permission of Info-ZIP.  Such altered versions are further
       prohibited from misrepresentative use of the Zip-Bugs or Info-ZIP
       e-mail addresses or the Info-ZIP URL(s), such as to imply Info-ZIP
       will provide support for the altered versions.

    4. Info-ZIP retains the right to use the names "Info-ZIP," "Zip," "UnZip,"
       "UnZipSFX," "WiZ," "Pocket UnZip," "Pocket Zip," and "MacZip" for its
       own source and binary releases.
*/
/* The words of the commands that change a finished zip archive: zipnote, zipsplit and zipcloak. */
#ifndef BASHOS_ZIP_TOOL_H
#define BASHOS_ZIP_TOOL_H

#include "zip-write.h"

struct zt_long { const char *name; char letter; };

static void
zt_unknown (const char *kind, const char *option)
{
    if (!strcmp (zw.program, "zipnote")) zw_die (ZW_USAGE, 0, "unknown option");
    if (!strcmp (zw.program, "zipsplit")) zw_die (ZW_USAGE, 0, "Use option -h for help.");
    zw_die (ZW_USAGE, 0, "%s option '%s' not supported", kind, option);
}

/* Read the options in LETTERS (one with a ":" behind it has a value) and give them to TAKE. The archive's name. */
static char *
zt_words (int argc, char **argv, const char *letters, const struct zt_long *names, void (*take) (char, const char *), void (*help) (void))
{
    char *archive = NULL;
    int cloak = !strcmp (zw.program, "zipcloak");
    char pending = 0;
    if (argc == 1) {
        help ();
        zw_leave (0);
    }
    for (int i = 1; i < argc; i++) {
        const char *w = argv[i], *known, *value;
        if (!strcmp (w, "-")) zw_die (ZW_USAGE, 0, "zip file cannot be stdin");
        if (w[0] != '-' || (cloak && !strcmp (w, "--"))) {
            if (pending) {
                take (pending, w);
                pending = 0;
                continue;
            }
            if (archive) zw_die (ZW_USAGE, 0, "can only specify one zip file");
            archive = zw_copy (w);
            continue;
        }
        char one[2] = "";
        const char *option = NULL;
        int minus = 0;
        if (w[1] == '-') {
            size_t n = strcspn (w + 2, "=");
            value = w[2 + n] ? w + 3 + n : NULL;
            if (n && w[1 + n] == '-') minus = 1, n--;
            for (const struct zt_long *l = names; n && l->name; l++)
                if (!strncmp (l->name, w + 2, n)) {
                    one[0] = l->letter;
                    option = l->name;
                    break;
                }
            if (!*one) zt_unknown ("long", zw_text ("%.*s", (int) n, w + 2));
            w = one;
        } else {
            w++;
            value = NULL;
        }
        for (; *w; w++) {
            char letter = *w == 'l' ? 'L' : *w;
            if (letter == ':' || !(known = strchr (letters, letter))) {
                one[0] = *w;
                zt_unknown ("short", one);
            }
            const char *desc = letter == 'd' ? "decrypt" : letter == 'O' ? "output to new archive" :
                               letter == 'b' ? "path for temp file" : letter == 'L' ? "license" :
                               letter == 'v' ? "version" : "help";
            if (cloak && (minus || (known[1] != ':' && (w[1] == '-' || value)))) {
                char short_name[2] = { *w, 0 };
                zw_die (ZW_USAGE, 0, "option '%s' (%s) %s", option ? option : short_name, desc,
                        minus || !value ? "not negatable" : "does not allow a value");
            }
            if (*w == 'h') {
                help ();
                zw_leave (0);
            }
            if (letter == 'v' || letter == 'L') {
                printf ("%s 3.0 (bash-os)\nChanged for Bash OS; not a release of Info-ZIP. Under the MIT and Info-ZIP licences.\n", zw.program);
                zw_leave (0);
            }
            if (known[1] != ':') {
                take (*w, NULL);
                continue;
            }
            if (!cloak) {
                if (pending) zw_die (ZW_USAGE, 0, !strcmp (zw.program, "zipnote") ? "use -b before zip file name" :
                                    "options are separate and precede zip file");
                pending = *w;
                continue;
            }
            if (!value && w != one && w[1]) value = w + 1 + (w[1] == '=');
            if (!value && i + 1 < argc) value = argv[++i];
            if (!value) zw_die (ZW_USAGE, 0, "option '%s' (%s) requires a value", option ? option : w, desc);
            take (*w, value);
            break;
        }
    }
    if (!archive) zw_die (ZW_USAGE, 0, "need to specify zip file");
    const char *slash = strrchr (archive, '/');
    return strchr (slash ? slash : archive, '.') ? archive : zw_text ("%s.zip", archive);
}

/* Open the archive; one without entries is as bad as none. */
static void
zt_load (struct zw_archive *a, const char *path, int separate_output)
{
    zw_load (a, path);
    if (!a->there && separate_output) zw_die (ZW_OPEN, ENOENT, "%s", path);
    if ((!a->there || a->file.n_parts) && strcmp (zw.program, "zipcloak")) {
        fprintf (zw.errors, "\n%s error: Interrupted (aborting)\n", zw.program);
        zw_leave (ZW_STOPPED);
    }
    if (!a->n) zw_die (ZW_MISSING, 0, "%s", path);
}

/* What stood in front of the archive stays there. */
static void
zt_front (struct zw_out *o, struct zw_archive *a)
{
    if (a->front && zw_copy_bytes (o, &a->file, 0, a->front)) zw_die (ZW_READ, EIO, "%s", a->path);
}
#endif
