/* SPDX-License-Identifier: MIT */
/* systemd-escape: names of systemd units from any text or path and back.
   Written for bash-os from systemd-escape(1), systemd.unit(5) and the observed
   behaviour of systemd 257. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"
#include "gnu-longopt.h"

#define SE_PLAIN "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz:_."

static int
se_type (const char *s)
{
    static const char *const types[] = { "service", "socket", "device", "mount", "automount", "swap", "target", "path", "timer", "slice", "scope", NULL };
    for (int i = 0; types[i]; i++) if (!strcmp (types[i], s)) return 1;
    return 0;
}

/* KIND of a unit name: p plain, t template, i with an instance, 0 for none. */
static char
se_unit (const char *s)
{
    const char *dot = strrchr (s, '.'), *at = strchr (s, '@');
    if (strlen (s) > 255 || !dot || dot == s || !se_type (dot + 1) || at == s) return 0;
    if (strspn (s, SE_PLAIN "-\\@") != strlen (s)) return 0;
    return !at || at > dot ? 'p' : at + 1 == dot ? 't' : 'i';
}

/* All below write to OUT, which has room for four times the text. */
static char *
se_code (char *out, unsigned char c)
{
    return out + sprintf (out, "\\x%02x", c);
}

static void
se_escape (char *out, const char *s)
{
    if (*s == '.') out = se_code (out, *s++);
    for (; *s; s++)
        if (*s == '/') *out++ = '-';
        else if (strchr (SE_PLAIN, *s)) *out++ = *s;
        else out = se_code (out, *s);
    *out = 0;
}

static int
se_unescape (char *out, const char *s)
{
    for (; *s; s++)
        if (*s == '-') *out++ = '/';
        else if (*s == '\\') {
            char hex[3] = { 0 };
            if (s[1] != 'x' || !isxdigit ((unsigned char) s[2]) || !isxdigit ((unsigned char) s[3])) return 0;
            memcpy (hex, s + 2, 2);
            *out++ = (char) strtoul (hex, NULL, 16);
            s += 3;
        } else *out++ = *s;
    *out = 0;
    return 1;
}

/* PATH without needless slashes and dots; 0 when it goes up or is only a dot. */
static int
se_tidy (char *out, const char *path)
{
    int full = *path == '/', any = 0;
    if (full) *out++ = '/';
    while (*path) {
        size_t n = strcspn (path, "/");
        if (n == 2 && !strncmp (path, "..", 2)) {
            if (!full || any) return 0;         /* above / is / */
        } else if (n && !(n == 1 && *path == '.')) {
            if (any++) *out++ = '/';
            memcpy (out, path, n);
            out += n;
        }
        path += n;
        path += strspn (path, "/");
    }
    *out = 0;
    return any || full;
}

static int
se_path (char *out, char *room, const char *path)
{
    if (!*path) strcpy (out, "-");
    else {
        if (!se_tidy (room, path)) return 0;
        if (!strcmp (room, "/")) strcpy (out, "-");
        else se_escape (out, room + (*room == '/'));
    }
    return 1;
}

static int
se_unpath (char *out, char *room, const char *s)
{
    if (!strcmp (s, "-")) return strcpy (out, "/"), 1;
    *out = '/';
    return *s && se_unescape (out + 1, s) && se_tidy (room, out) && !strcmp (room, out) && out[1];
}

/* What systemctl would make of NAME. */
static int
se_mangle (char *out, char *room, const char *name)
{
    if (!*name || *name == '@') return 0;
    if (se_unit (name)) return strcpy (out, name), 1;
    if (*name == '/' && se_tidy (room, name)) {
        if (!se_path (out, room + strlen (room) + 1, name)) return 0;
        strcat (out, strncmp (room, "/dev/", 5) ? ".mount" : ".device");
        return strlen (out) <= 255;
    }
    char *p = out;
    for (; *name; name++)
        if (*name == '/') *p++ = '-';
        else if (strchr (SE_PLAIN "-\\@", *name)) *p++ = *name;
        else p = se_code (p, *name);
    *p = 0;
    if (!(p = strrchr (out, '.')) || p == out || !se_type (p + 1)) strcat (out, ".service");
    return strlen (out) <= 255;
}

static int
se_wrong (const char *what)
{
    fflush (stdout);
    fprintf (stderr, "Failed to %s: Invalid argument\n", what);
    return 0;
}

static int
se_one (const char *name, const char *suffix, const char *template, int undo, int mangle, int path, int instance, char *out, char *room)
{
    if (undo) {
        char *part = NULL;
        if (instance || template) {
            char kind = se_unit (name);
            if (!kind) return se_wrong ("extract instance");
            if (template && kind != 'p') {
                /* The unit without its instance has to be the template. */
                size_t head = strcspn (name, "@") + 1;
                memcpy (room, name, head);
                strcpy (room + head, strrchr (name, '.'));
                if (strcmp (room, template)) {
                    fflush (stdout);
                    fprintf (stderr, "Unit %s template %s does not match specified template %s.\n", name, room, template);
                    return 0;
                }
            }
            if (kind != 'i') {
                fflush (stdout);
                fprintf (stderr, "Unit %s is missing the instance name.\n", name);
                return 0;
            }
            part = strdup (strchr (name, '@') + 1);
            if (!part) return se_wrong ("extract instance");
            *strrchr (part, '.') = 0;
            name = part;
        }
        int good = path ? se_unpath (out, room, name) : se_unescape (out, name);
        free (part);
        return good ? 1 : se_wrong ("unescape string");
    }
    if (mangle) return se_mangle (out, room, name) ? 1 : se_wrong ("mangle name");
    if (path) {
        int full = *name == '/', good = se_path (room, out, name);
        if (!good || !full) {
            fflush (stdout);
            fprintf (stderr, "Input '%s' is not %s file system path, %s\n", name, !*name ? "a valid" : full ? "a normalized" : "an absolute",
                     good ? "escaping is likely not going to be reversible." : "failed to escape.");
        }
        if (!good) return 0;
    } else se_escape (room, name);
    if (template) {
        size_t head = strcspn (template, "@") + 1;
        if (!*room) return se_wrong ("replace instance");
        sprintf (out, "%.*s%s%s", (int) head, template, room, template + head);
        if (strlen (out) > 255) return se_wrong ("replace instance");
    } else sprintf (out, "%s%s%s", room, suffix ? "." : "", suffix ? suffix : "");
    return 1;
}

int
systemd_escape_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 1 }, { "suffix", BOS_REQ_ARG, 2 }, { "template", BOS_REQ_ARG, 3 },
        { "instance", BOS_NO_ARG, 4 }, { "unescape", BOS_NO_ARG, 'u' }, { "mangle", BOS_NO_ARG, 'm' }, { "path", BOS_NO_ARG, 'p' }, { NULL, 0, 0 } };
    bos_getopt g;
    const char *suffix = NULL, *template = NULL, *wrong = NULL;
    int c, status = -1, undo = 0, mangle = 0, path = 0, instance = 0;
    bos_getopt_init (&g, "systemd-escape", "hump", longs, list);
    g.no_hint = 1;
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'h': builtin_help (); status = 0; break;
            case 1: puts ("systemd-escape (bash-os)"); status = 0; break;
            case 2:
                suffix = g.optarg;
                if (!se_type (suffix)) {
                    fprintf (stderr, "Invalid unit suffix type \"%s\".\n", suffix);
                    status = 1;
                }
                break;
            case 3:
                template = g.optarg;
                if (se_unit (template) != 't') {
                    fprintf (stderr, "Template name %s is not valid.\n", template);
                    status = 1;
                }
                break;
            case 4: instance = 1; break;
            case 'u': undo = 1; break;
            case 'm': mangle = 1; break;
            case 'p': path = 1; break;
            default: status = 1; break;
        }
    if (status < 0) {
        if (!g.noperands) wrong = "Not enough arguments.";
        else if (template && suffix) wrong = "--suffix= and --template= may not be combined.";
        else if ((template || suffix) && mangle) wrong = "--suffix= and --template= are not compatible with --mangle.";
        else if (suffix && undo) wrong = "--suffix is not compatible with --unescape.";
        else if (path && mangle) wrong = "--path may not be combined with --mangle.";
        else if (instance && !undo) wrong = "--instance must be used in conjunction with --unescape.";
        else if (instance && template) wrong = "--instance may not be combined with --template.";
        status = wrong != NULL;
        if (wrong) fprintf (stderr, "%s\n", wrong);
        for (int i = 0; !status && i < g.noperands; i++) {
            size_t room = 4 * strlen (g.operands[i]) + 1024 + (template ? strlen (template) : 0);
            char *out = malloc (room), *more = malloc (2 * room);
            if (!out || !more || !se_one (g.operands[i], suffix, template, undo, mangle, path, instance, out, more)) status = 1;
            else printf ("%s%s", i ? " " : "", out);
            free (out);
            free (more);
        }
        if (!status) putchar ('\n');
    }
    bos_getopt_free (&g);
    QUIT;
    return sh_chkwrite (status);
}

char *systemd_escape_doc[] = {
    "Make names for systemd units from any text, and back.",
    "",
    "A slash becomes -, and what a name cannot have becomes \\xNN.",
    "",
    "  -p, --path           the TEXT is a path: without the first slash",
    "      --suffix=TYPE    a dot and TYPE behind each, as mount",
    "      --template=UNIT  each as the instance of UNIT, as foo@.service",
    "  -m, --mangle         as systemctl reads names: what is one already stays,",
    "                       a path is a mount or a device, the rest a service",
    "  -u, --unescape       back to the text",
    "      --instance       with -u, only from what is behind the @ of a unit",
    "",
    "Exit status: 0, or 1 for a wrong name or option.",
    (char *) NULL
};

struct builtin systemd_escape_struct = {
    "systemd-escape", systemd_escape_builtin, BUILTIN_ENABLED, systemd_escape_doc, "systemd-escape [-mpu] [--suffix=TYPE] [--template=UNIT] [--instance] TEXT...", 0
};
