/* SPDX-License-Identifier: MIT */
/* dpkg-tool.h: what the small programs of dpkg that change its database have
   in common: the command line, the folders, the order of paths, and how a
   file is replaced. For programs in a process of their own, with dpkg-db.h.
   Written for bash-os from the manual pages and the observed behaviour of
   dpkg 1.22. */
#ifndef BASHOS_DPKG_TOOL_H
#define BASHOS_DPKG_TOOL_H

#include "dpkg-db.h"

/* ---- the command line ---- */

enum { DO_FLAG, DO_VALUE, DO_REST };    /* --name, --name VALUE, --name-REST */

struct dp_option {
    const char *name;
    int letter, kind;
    int (*action) (char **);            /* it says what to do, or */
    const char **text;                  /* the value goes here, or */
    void (*call) (const char *);        /* this takes the value */
};

static const struct dp_option *dp_action;

static const char *
dp_option_text (const struct dp_option *o)
{
    return o->letter ? dp_text ("-%c (--%s)", o->letter, o->name) : dp_text ("-\b (--%s)", o->name);    /* as dpkg says it */
}

/* Take the options in ARGV and return the place of the first operand. */
static int __attribute__ ((unused))
dp_options (int argc, char **argv, const struct dp_option *list)
{
    const struct dp_option *o;
    int at = 1;

    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        const char *word = argv[at] + 1, *value;
        int is_long = *word == '-';
        if (is_long && !word[1])
            return at + 1;
        do {
            value = NULL;
            if (is_long) {
                size_t n = strcspn (++word, "=");
                for (o = list; o->name; o++) {
                    size_t size = strlen (o->name);
                    if (o->kind == DO_REST ? !strncmp (o->name, word, size) && (word[size] == '-' || !word[size])
                        : size == n && !strncmp (o->name, word, n))
                        break;
                }
                if (!o->name) {
                    /* the name of an option of the last kind is kept with what follows */
                    for (o = list; o->name; o++)
                        if (o->kind == DO_REST && strlen (o->name) == n && !strncmp (o->name, word, n))
                            n = strlen (word);
                    dp_usage ("unknown option --%.*s", (int) n, word);
                }
                if (o->kind == DO_REST) {
                    value = word + strlen (o->name);
                    if (!*value++)
                        dp_usage ("--%s option takes a value", o->name);
                } else {
                    value = word[n] ? word + n + 1 : NULL;
                    if (value && o->kind == DO_FLAG)
                        dp_usage ("--%s option does not take a value", o->name);
                    if (!value && o->kind == DO_VALUE && !(value = argv[++at]))
                        dp_usage ("--%s option takes a value", o->name);
                }
                word = "";
            } else {
                for (o = list; o->name && o->letter != *word; o++)
                    ;
                if (!o->name)
                    dp_usage ("unknown option -%c", *word);
                word++;
                if (o->kind == DO_VALUE) {
                    if (*word)
                        value = word + (*word == '=');
                    else if (!(value = argv[++at]))
                        dp_usage ("-%c option takes a value", o->letter);
                    word = "";
                }
            }
            if (o->text)
                *o->text = value ? value : "1";
            else if (o->call)
                o->call (value);
            else {
                if (dp_action)
                    dp_usage ("conflicting actions %s and %s", dp_option_text (o), dp_option_text (dp_action));
                dp_action = o;
            }
        } while (*word);
    }
    return at;
}

/* ---- the folders ---- */

static const char *dp_admindir, *dp_instdir, *dp_root;

static void __attribute__ ((unused))
dp_set_root (const char *root)
{
    dp_root = dp_instdir = root;
    dp_admindir = NULL;                 /* the last option counts */
}

/* What the environment says about the folders; before the options. */
static void __attribute__ ((unused))
dp_folders_begin (void)
{
    const char *root = bos_exported ("DPKG_ROOT"), *admin = bos_exported ("DPKG_ADMINDIR");

    dp_set_root (savestring (root ? root : ""));
    dp_admindir = admin ? savestring (admin) : NULL;
}

/* PATH as messages name it: without links if it is there. */
static const char *
dp_real_folder (const char *path)
{
    const char *full = *path ? realpath (path, NULL) : NULL;

    return !full ? path : !strcmp (full, "/") ? "" : full;
}

/* And after them. */
static void __attribute__ ((unused))
dp_folders_end (void)
{
    dp_instdir = dp_real_folder (dp_instdir);
    dp_admindir = dp_real_folder (dp_admindir ? dp_admindir : dp_text ("%s/var/lib/dpkg", dp_root));
}

/* ---- the order of paths ---- */

/* dpkg writes what it knows about files in the order of its table of paths. */
enum { DP_PATHS = 262139 };

static unsigned long __attribute__ ((unused))
dp_path_bin (const char *path)
{
    return dp_hash (path + (*path == '/')) % DP_PATHS;
}

/* ---- replacing a file ---- */

static const char *dp_new_name;

/* Write FOLDER/NAME anew: what goes to the stream is there when
   dp_replace_end has been called. */
static __attribute__ ((unused)) FILE *
dp_replace_begin (const char *path)
{
    dp_new_name = dp_text ("%s-new", path);
    FILE *out = fopen (dp_new_name, "we");
    if (!out)
        dp_error ("unable to create new file '%s': %s", dp_new_name, strerror (errno));
    if (fchmod (fileno (out), 0644))
        dp_error ("unable to set mode of new file '%s': %s", dp_new_name, strerror (errno));
    return out;
}

static void __attribute__ ((unused))
dp_replace_end (FILE *out, const char *path)
{
    const char *old = dp_text ("%s-old", path);

    if (ferror (out) || fflush (out))
        dp_error ("unable to write new file '%s': %s", dp_new_name, strerror (errno));
    if (fsync (fileno (out)))
        dp_error ("unable to sync file '%s': %s", dp_new_name, strerror (errno));
    if (fclose (out))
        dp_error ("unable to close new file '%s': %s", dp_new_name, strerror (errno));
    if (unlink (old) && errno != ENOENT)
        dp_error ("error removing old backup file '%s': %s", old, strerror (errno));
    if (link (path, old) && errno != ENOENT)
        dp_error ("error creating new backup file '%s': %s", old, strerror (errno));
    if (rename (dp_new_name, path))
        dp_error ("error installing new file '%s': %s", path, strerror (errno));
    int fd = open (dp_admindir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        fsync (fd);
        close (fd);
    }
}

#endif
