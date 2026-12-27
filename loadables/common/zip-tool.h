/* SPDX-License-Identifier: MIT */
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
    int ended = 0;
    if (argc == 1) {
        help ();
        zw_leave (0);
    }
    for (int i = 1; i < argc; i++) {
        const char *w = argv[i], *known, *value;
        if (ended || w[0] != '-' || !w[1]) {
            if (archive) zw_die (ZW_USAGE, 0, "can only specify one zip file");
            archive = zw_copy (w);
            continue;
        }
        if (!strcmp (w, "--")) {
            ended = 1;
            continue;
        }
        char one[2] = "";
        if (w[1] == '-') {
            size_t n = strcspn (w + 2, "=");
            for (const struct zt_long *l = names; l->name; l++)
                if (n == strlen (l->name) && !strncmp (l->name, w + 2, n)) one[0] = l->letter;
            if (!*one) zt_unknown ("long", w + 2);
            value = w[2 + n] ? w + 3 + n : NULL;
            w = one;
        } else {
            w++;
            value = NULL;
        }
        for (; *w; w++) {
            if (*w == ':' || !(known = strchr (letters, *w))) {
                one[0] = *w;
                zt_unknown ("short", one);
            }
            if (*w == 'h') {
                help ();
                zw_leave (0);
            }
            if (*w == 'v' || *w == 'L') {
                printf ("%s 3.0 (bash-os), under the MIT licence.\n", zw.program);
                zw_leave (0);
            }
            if (known[1] != ':') {
                take (*w, NULL);
                continue;
            }
            if (!value && w != one && w[1]) {
                if (strcmp (zw.program, "zipcloak")) zt_unknown ("short", w);
                value = w + 1 + (w[1] == '=');
            }
            if (!value && i + 1 < argc) value = argv[++i];
            if (!value && strcmp (zw.program, "zipcloak")) break;
            if (!value) zw_die (ZW_USAGE, 0, "option '%c' requires a value", *w);
            take (*w, value);
            break;
        }
    }
    if (archive && !strcmp (archive, "-")) zw_die (ZW_USAGE, 0, "zip file cannot be stdin");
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
