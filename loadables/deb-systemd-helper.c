/* SPDX-License-Identifier: MIT */
/* deb-systemd-helper: enable, disable and mask units of systemd for the
   scripts of packages, also where systemd does not run. Written for bash-os
   from the manual page and the observed behaviour of init-system-helpers
   1.69. */
#include <config.h>
#include <sys/types.h>
#include <dirent.h>
#include <signal.h>
#include <stdarg.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "dpkg-db.h"

#define DH_NAME "deb-systemd-helper"
#define DH_LIB "/var/lib/systemd/deb-systemd-"

static const char *dh_root, *dh_instance = "system", *dh_etc, *dh_enabled, *dh_masked;
static int dh_quiet, dh_loud, dh_pipe_ignored;

/* A list of texts, or of links: where each one is and where it leads. */
struct dh_list {
    struct dh_link { const char *path, *to; } *at;
    size_t count, room;
};

static void
dh_push (struct dh_list *list, const char *path, const char *to)
{
    if (list->count == list->room)
        list->at = xrealloc (list->at, (list->room = 2 * list->room + 16) * sizeof *list->at);
    list->at[list->count++] = (struct dh_link) { path, to };
}

static int
dh_has (const struct dh_list *list, const char *path)
{
    for (size_t i = 0; i < list->count; i++)
        if (!strcmp (list->at[i].path, path))
            return 1;
    return 0;
}

/* ---- messages ---- */

static void __attribute__ ((format (printf, 1, 2)))
dh_debug (const char *format, ...)
{
    va_list args;

    if (!dh_loud)
        return;
    fflush (stdout);
    fputs ("(" DH_NAME " DEBUG) ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

static void __attribute__ ((format (printf, 2, 3), noreturn))
dh_die (int status, const char *format, ...)
{
    va_list args;

    fflush (stdout);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    dp_end (status);
}

/* The lines of a state file, the way the original shows them. */
static void
dh_debug_state (const char *what, const struct dh_list *state)
{
    if (!dh_loud)
        return;
    fflush (stdout);
    fprintf (stderr, "(" DH_NAME " DEBUG) %s: $VAR1 = [", what);
    for (size_t i = 0; i < state->count; i++) {
        fprintf (stderr, "%s\n          '", i ? "," : "");
        for (const char *s = state->at[i].path; *s; s++) {
            if (*s == '\'' || *s == '\\')
                putc ('\\', stderr);
            putc (*s, stderr);
        }
        putc ('\'', stderr);
    }
    fputs (state->count ? "\n        ];\n\n" : "];\n\n", stderr);
}

/* ---- names and folders ---- */

/* The last part of PATH. */
static const char *
dh_base (const char *path)
{
    size_t end = strlen (path), start;

    if (!end)
        return "./";
    while (end > 1 && path[end - 1] == '/')
        end--;
    for (start = end; start && path[start - 1] != '/'; start--)
        ;
    return start == end ? "/" : dp_text ("%.*s", (int) (end - start), path + start);
}

static int
dh_is (const char *path, mode_t type)
{
    struct stat st;
    return !(type == S_IFLNK ? lstat (path, &st) : stat (path, &st)) && (!type || (st.st_mode & S_IFMT) == type);
}

static int
dh_there (const char *path)
{
    return dh_is (path, 0);
}

/* The file of UNIT, from the root of the system; UNIT itself if it is in none
   of the folders for units. */
static const char *
dh_find (const char *unit)
{
    static const char *const folders[] = { "/etc/systemd", "/lib/systemd", "/usr/lib/systemd" };

    for (size_t i = 0; i < sizeof folders / sizeof *folders; i++) {
        const char *path = dp_text ("%s/%s/%s", folders[i], dh_instance, unit);
        if (dh_is (dp_text ("%s%s", dh_root, path), S_IFREG))
            return path;
    }
    return unit;
}

/* Make the folder that PATH is in, and those above it. */
static void
dh_make_parents (const char *path)
{
    char *s = savestring (path);

    for (size_t n = strlen (s); n > 1 && s[n - 1] == '/'; n--)
        s[n - 1] = '\0';
    for (char *end = s; *end && (end = strchr (end + 1, '/'));) {
        if (end[-1] == '/')
            continue;
        *end = '\0';
        if (mkdir (s, 0777)) {
            int e = errno;
            if (!dh_is (s, S_IFDIR))
                dh_die (e, "mkdir %s: %s", s, strerror (e));
        }
        *end = '/';
    }
    free (s);
}

static void
dh_remove (const char *path)
{
    if (unlink (path)) {
        int e = errno;
        fflush (stdout);
        fprintf (stderr, DH_NAME ": unable to remove '%s': %s\n", path, strerror (e));
    }
}

static int
dh_folder_order (const void *a, const void *b)
{
    const char *x = *(char *const *) a, *y = *(char *const *) b;

    /* as the glob of the original has them: large letters like small ones,
       those above ASCII first */
    for (;; x++, y++) {
        int c = (signed char) *x, d = (signed char) *y;
        c = c > 0 ? tolower (c) : c;
        d = d > 0 ? tolower (d) : d;
        if (c != d || !c)
            return c - d;
    }
}

/* The folders in PATH that are no links and not hidden, sorted. */
static char **
dh_folders (const char *path)
{
    size_t n = 0, room = 16;
    char **list = xmalloc (room * sizeof *list);
    DIR *dir = opendir (path);
    struct dirent *e;

    while (dir && (e = readdir (dir))) {
        struct stat st;
        char *full;
        if (*e->d_name == '.')
            continue;
        full = dp_text ("%s/%s", path, e->d_name);
        if (lstat (full, &st) || !S_ISDIR (st.st_mode)) {
            free (full);
            continue;
        }
        if (n + 1 == room)
            list = xrealloc (list, (room *= 2) * sizeof *list);
        list[n++] = full;
    }
    if (dir)
        closedir (dir);
    list[n] = NULL;
    qsort (list, n, sizeof *list, dh_folder_order);
    return list;
}

/* Remove PATH and the folders below it as far as they are empty. */
static void
dh_remove_empty (const char *path)
{
    dh_debug ("rmdir_if_empty %s", path);
    for (char **sub = dh_folders (path); *sub; sub++)
        dh_remove_empty (*sub);
    if (rmdir (path))
        dh_debug ("rmdir(%s) failed (%s)", path, strerror (errno));
}

static void
dh_tidy (const char *kind)
{
    dh_remove_empty (dp_text ("%s" DH_LIB "helper-%s", dh_root, kind));
    dh_remove_empty (dp_text ("%s" DH_LIB "user-helper-%s", dh_root, kind));
}

/* ---- the state files ---- */

/* Each unit that was enabled once has a file with the links that belong to
   it, one in a line. And for each link there is an empty file, so that a link
   that the administrator has removed is not made again. */
static const char *
dh_state_file (const char *unit)
{
    return dp_text ("%s/%s.dsh-also", dh_enabled, dh_base (unit));
}

static struct dh_list
dh_read_state (const char *unit, const char *what)
{
    const char *path = dh_state_file (unit);
    struct dh_list state = { 0 };

    dh_debug ("Reading state file %s", path);
    char *text = dp_read_file (path, NULL), *line;
    while (text && *text && (line = strsep (&text, "\n")))
        dh_push (&state, dp_text ("%s%s", dh_root, line), NULL);
    dh_debug_state (what, &state);
    return state;
}

/* Put SIZE bytes of TEXT into the state file PATH. */
static void
dh_write_state (const char *path, const char *text, size_t size)
{
    dh_make_parents (path);
    char *folder = dp_text ("%.*s", (int) (strrchr (path, '/') - path), path), *to = folder;
    for (const char *s = folder; *s; s++) {
        while (*s == '/' && (s[1] == '/' || !s[1] || (s[1] == '.' && (s[2] == '/' || !s[2]))))
            s += 1 + (s[1] == '.');
        if (!*s)
            break;
        *to++ = *s;
    }
    *to = '\0';

    char *temp = dp_text ("%s/.stateXXXXXX.tmp", folder);
    int fd = mkostemps (temp, 4, O_CLOEXEC), e = errno;
    if (fd < 0)
        dh_die (e, "Error in tempfile() using template %s: Could not create temp file %s: %s", temp, temp, strerror (e));
    for (size_t done = 0; done < size;) {
        ssize_t n = write (fd, text + done, size - done);
        if (n < 0) {
            e = errno;
            unlink (temp);
            dh_die (1, DH_NAME ": error: unable to write %s: %s", temp, strerror (e));
        }
        done += (size_t) n;
    }
    if (fchmod (fd, 0644) | close (fd)) {
        e = errno;
        unlink (temp);
        dh_die (1, DH_NAME ": error: unable to write %s: %s", temp, strerror (e));
    }
    dh_debug ("Renaming temp file %s to state file %s", temp, path);
    if (rename (temp, path)) {
        unlink (temp);
        dh_die (1, DH_NAME ": error: Unable to move %s to %s", temp, path);
    }
}

/* The empty file for LINK. */
static const char *
dh_marker (const char *link)
{
    size_t n = strlen (dh_etc);
    return !strncmp (link, dh_etc, n) && link[n] == '/' ? dp_text ("%s%s", dh_enabled, link + n)
        : dp_text ("%s/%s", dh_enabled, link);
}

static void
dh_touch (const char *path)
{
    dh_make_parents (path);
    int fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOCTTY, 0666);
    if (fd < 0)
        dh_die (1, DH_NAME ": error: Failed to create/touch %s: %s", path, strerror (errno));
    close (fd);
}

/* ---- the files of units ---- */

static int
dh_blank (int c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

/* What follows "KEY=" in LINE, or NULL. */
static char *
dh_value (char *line, const char *key)
{
    size_t n = strlen (key);

    while (dh_blank (*line))
        line++;
    return !strncasecmp (line, key, n) && line[n] == '=' ? line + n + 1 : NULL;
}

/* The next word of *TEXT. A blank at the start of the text makes an empty
   first word, those at its end make none. */
static char *
dh_word (char **text)
{
    char *word = *text, *s = word;

    if (!word || !word[strspn (word, " \t\n\v\f\r")])
        return NULL;
    while (*s && !dh_blank (*s))
        s++;
    if (!*s)
        *text = NULL;
    else {
        *s++ = '\0';
        while (dh_blank (*s))
            s++;
        *text = s;
    }
    return word;
}

/* Take away the quotes around WORD and return the quote, or 0. */
static int
dh_unquote (char **word)
{
    char *s = *word;
    size_t n = strlen (s);
    int quote = *s;

    if (n < 2 || (quote != '"' && quote != '\'') || s[n - 1] != quote)
        return 0;
    s[n - 1] = '\0';
    ++*word;
    return quote;
}

/* The value of DefaultInstance= in TEXT, or NULL. */
static char *
dh_instance_of (char *text)
{
    size_t n;

    while (dh_blank (*text))
        text++;
    if (*text != '"' && *text != '\'')
        return text;
    for (n = strlen (text); n && dh_blank (text[n - 1]); n--)
        ;
    text[n] = '\0';
    return dh_unquote (&text) ? text : NULL;
}

/* Add the links that UNIT and the units it names with Also= want. SEEN has
   those named before on the way here; a unit that is named on two ways is
   looked at twice. */
static void
dh_collect (const char *unit, struct dh_list *links, struct dh_list *seen)
{
    const char *path = dh_find (unit), *base = dh_base (path), *instance = "";
    const char *full = dp_text ("%s%s", dh_root, path);
    size_t size = 0;
    char *text = dp_read_file (full, &size), *line, *value, *word;
    struct dh_list wants = { 0 };

    if (!text && !dh_is (full, S_IFDIR))
        dh_die (1, DH_NAME ": error: unable to read %s", full);
    if (text && strlen (text) != size)
        dh_die (1, DH_NAME ": error: %s has zero bytes in it", full);
    while (text && *text && (line = strsep (&text, "\n"))) {
        int quote = 0, q;
        if ((value = dh_value (line, "Alias"))) {
            /* The original names the link after the whole value, or after the
               quote as soon as a word had some. */
            const char *whole = savestring (value);
            while ((word = dh_word (&value))) {
                if ((q = dh_unquote (&word)))
                    quote = q;
                if (strcmp (word, base))
                    dh_push (links, quote ? dp_text ("%s/%c", dh_etc, quote) : dp_text ("%s/%s", dh_etc, whole), path);
            }
        } else if ((value = dh_value (line, "Also"))) {
            while ((word = dh_word (&value))) {
                dh_unquote (&word);
                if (!dh_has (seen, word)) {
                    dh_push (seen, word, NULL);
                    size_t known = seen->count;
                    dh_collect (word, links, seen);
                    seen->count = known;
                }
            }
        } else if ((value = dh_value (line, "DefaultInstance"))) {
            char *name = dh_instance_of (value);
            if (name)
                instance = name;
        } else {
            char *start = line + strspn (line, " \t\v\f\r");
            if (!(value = dh_value (line, "WantedBy")) && !(value = dh_value (line, "RequiredBy")))
                continue;
            /* only this spelling of the names has a folder of its own, and
               no word from the first one with quotes on */
            const char *end = !strncmp (start, "WantedBy", 8) ? ".wants"
                : !strncmp (start, "RequiredBy", 10) ? ".requires" : "";
            while ((word = dh_word (&value))) {
                if (dh_unquote (&word))
                    end = "";
                dh_push (&wants, dp_text ("%s%s", word, end), NULL);
            }
        }
    }

    const char *name = base, *at = strrchr (base, '@');
    if (at && at[1] == '.' && at[2] && !at[2 + strspn (at + 2, "abcdefghijklmnopqrstuvwxyz"
                                                       "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")])
        name = dp_text ("%.*s@%s%s", (int) (at - base), base, instance, at + 1);
    for (size_t i = 0; i < wants.count; i++)
        dh_push (links, dp_text ("%s/%s/%s", dh_etc, wants.at[i].path, name), path);
    free (wants.at);
}

static struct dh_list
dh_links (const char *unit)
{
    struct dh_list links = { 0 }, seen = { 0 };

    dh_collect (unit, &links, &seen);
    free (seen.at);
    return links;
}

/* ---- what can be done with a unit ---- */

/* Note LINK in the state file PATH unless it is there. */
static void
dh_note (const char *path, const char *link)
{
    const char *line = dp_text ("%s\n", link + strlen (dh_root));
    size_t size = 0, n = strlen (line);
    char *text = dp_read_file (path, &size);

    if (!text)
        text = savestring ("");
    int found = 0;
    for (const char *s = text; s && *s && !found; s = strchr (s, '\n'), s = s ? s + 1 : s)
        found = !strncmp (s, line, n);
    if (!found) {
        text = xrealloc (text, size + n + 1);
        memcpy (text + size, line, n + 1);
        size += n;
    }
    dh_write_state (path, text, size);
    free (text);
}

static void
dh_enable (const char *unit)
{
    struct dh_list links = dh_links (unit);

    for (size_t i = 0; i < links.count; i++) {
        const char *link = links.at[i].path, *marker = dh_marker (link);
        dh_note (dh_state_file (unit), link);
        if (dh_there (marker))
            continue;
        if (!dh_is (link, S_IFLNK)) {
            dh_make_parents (link);
            if (symlink (links.at[i].to, link))
                dh_die (1, DH_NAME ": error: unable to link %s to %s: %s", link, links.at[i].to, strerror (errno));
        }
        dh_touch (marker);
    }
}

struct dh_chain { const char *path; const struct dh_chain *up; };

/* Remove the links of UNIT and of those it names with Also=; PURGE forgets
   them too. ABOVE has the units that led here. */
static void
dh_disable (const char *unit, int purge, const struct dh_chain *above)
{
    struct dh_chain here = { dh_find (unit), above };
    char *text, *line;

    /* units may name each other */
    for (const struct dh_chain *c = above; c; c = c->up)
        if (!strcmp (c->path, here.path))
            return;
    struct dh_list state = dh_read_state (unit, "Contents");
    if (purge && dh_there (dh_state_file (unit)))
        unlink (dh_state_file (unit));
    for (size_t i = 0; i < state.count; i++) {
        const char *link = state.at[i].path;
        if (dh_is (link, S_IFLNK))
            dh_remove (link);
        else if (!purge)
            continue;
        unlink (dh_marker (link));
    }
    free (state.at);
    text = dp_read_file (dp_text ("%s%s", dh_root, here.path), NULL);
    while (text && *text && (line = strsep (&text, "\n"))) {
        const char *also = dh_value (line, "Also");
        if (also && *also)
            dh_disable (also, purge, &here);
    }
}

static int
dh_is_enabled (const char *unit)
{
    struct dh_list links = dh_links (unit);
    int all = 1;

    for (size_t i = 0; i < links.count && all; i++)
        all = dh_is (links.at[i].path, S_IFLNK);
    free (links.at);
    return all;
}

static int
dh_was_enabled (const char *unit)
{
    struct dh_list state = dh_read_state (unit, "Contents");

    for (size_t i = 0; i < state.count; i++)
        if (!dh_is (state.at[i].path, S_IFLNK)) {
            dh_debug ("Link %s is missing, considering %s was-disabled.", state.at[i].path, unit);
            return 0;
        }
    dh_debug ("All links present, considering %s was-enabled.", unit);
    return 1;
}

static void
dh_update (const char *unit)
{
    struct dh_list links = dh_links (unit);
    char *text;
    size_t size;
    FILE *out = open_memstream (&text, &size);

    dh_read_state (unit, "Old state file contents");
    for (size_t i = 0; i < links.count; i++)
        fprintf (out, "%s\n", links.at[i].path + strlen (dh_root));
    fclose (out);
    dh_write_state (dh_state_file (unit), text, size);
    dh_read_state (unit, "New state file contents");
}

static int
dh_masked_link (const char *path)
{
    char to[16];
    return readlink (path, to, sizeof to) == 9 && !memcmp (to, "/dev/null", 9);
}

static void
dh_mask (const char *unit)
{
    const char *link = dp_text ("%s/%s", dh_etc, dh_base (unit));

    if (dh_there (link)) {
        if (!dh_masked_link (link))
            dh_debug ("%s already exists, not masking.", link);
        return;
    }
    dh_make_parents (link);
    if (dh_is (link, S_IFLNK))
        unlink (link);
    if (symlink ("/dev/null", link))
        dh_die (1, DH_NAME ": error: unable to link %s to /dev/null: %s", link, strerror (errno));
    dh_touch (dp_text ("%s/%s", dh_masked, dh_base (unit)));
}

static void
dh_unmask (const char *unit)
{
    const char *link = dp_text ("%s/%s", dh_etc, dh_base (unit)), *state = dp_text ("%s/%s", dh_masked, dh_base (unit));

    if (!dh_there (link))
        return;
    if (!dh_masked_link (link))
        dh_debug ("Not unmasking %s because it is not a link to /dev/null", link);
    else if (!dh_there (state))
        dh_debug ("Not unmasking %s because the state file %s does not exist", link, state);
    else {
        dh_remove (link);
        unlink (state);
    }
}

/* ---- the command line ---- */

static void __attribute__ ((noreturn))
dh_help (void)
{
    puts ("Usage: " DH_NAME " [OPTION]... ACTION UNIT...\n"
          "Enable, disable and mask units of systemd from the scripts of packages, and\n"
          "keep a record of it.\n\n"
          "Actions:\n"
          "  enable            make the links that the [Install] part of UNIT asks for, but\n"
          "                    none that was made before and has been removed since\n"
          "  disable           remove these links\n"
          "  reenable          remove them and make them anew\n"
          "  purge             disable, and forget all about UNIT\n"
          "  mask, unmask      make UNIT impossible to start; take that back\n"
          "  is-enabled        say whether all links that UNIT asks for are there\n"
          "  was-enabled       the same for the links on record\n"
          "  debian-installed  status 0 if there is a record of any of the units\n"
          "  update-state      take the links that UNIT asks for now into the record\n\n"
          "Options:\n"
          "      --quiet       do not say \"enabled\" or \"disabled\"\n"
          "      --user        units for the systemd of users\n"
          "      --system      units of the system; so it is without options\n"
          "      --help        show this help and exit\n\n"
          "The scripts of packages have $DPKG_MAINTSCRIPT_PACKAGE set; without it nothing is\n"
          "done. $DPKG_ROOT is the folder with the system, $_DEB_SYSTEMD_HELPER_DEBUG=1 shows\n"
          "what is done.");
    fflush (stdout);
    dp_end (0);
}

/* Take the options away from ARGV and return how many words are left. */
static int
dh_options (int argc, char **argv)
{
    static const char *const names[] = { "quiet", "user", "system", NULL };
    int posix = bos_exported ("POSIXLY_CORRECT") != NULL, count = 0, i;

    for (i = 1; i < argc; i++) {
        const char *word = argv[i], *name;
        if (!strcmp (word, "--")) {
            i++;
            break;
        }
        if (!posix && !strcmp (word, "+")) {
            fputs ("Missing option after +\n", stderr);
            continue;
        }
        if (!word[0] || !word[1] || (*word != '-' && (posix || *word != '+'))) {
            if (posix)
                break;
            argv[count++] = argv[i];
            continue;
        }
        name = word + 1 + (word[0] == '-' && word[1] == '-');
        size_t n = strcspn (name, "=");
        int o = 0;
        if (!n)
            n = strlen (name);
        if (n == 4 && !strncmp (word, "--help", 6))
            dh_help ();
        while (names[o] && strncasecmp (names[o], name, n))
            o++;
        if (!names[o]) {
            fputs ("Unknown option: ", stderr);
            for (size_t k = 0; k < n; k++)
                putc (name[k] >= 'A' && name[k] <= 'Z' ? name[k] + 32 : name[k], stderr);
            putc ('\n', stderr);
        } else if (name[n])
            fprintf (stderr, "Option %.*s does not take an argument\n", (int) n, name);
        else if (o == 0)
            dh_quiet = 1;
        else
            dh_instance = names[o];
    }
    while (i < argc)
        argv[count++] = argv[i++];
    argv[count] = NULL;
    return count;
}

static void __attribute__ ((noreturn))
dh_main (int argc, char **argv)
{
    static const char *const actions[] = { "enable", "disable", "purge", "mask", "unmask", "is-enabled", "was-enabled",
        "debian-installed", "update-state", "reenable", NULL };
    enum { ENABLE, DISABLE, PURGE, MASK, UNMASK, IS_ENABLED, WAS_ENABLED, INSTALLED, UPDATE, REENABLE, UNKNOWN };
    const char *text;
    int action, status = 0, yes = 0;

    dp_begin (DH_NAME, dh_pipe_ignored);
    text = bos_exported ("_DEB_SYSTEMD_HELPER_DEBUG");
    dh_loud = text && strtod (text, NULL) == 1;
    if (!(argc = dh_options (argc, argv)))
        dh_die (0, DH_NAME " is a program which should be called by dpkg maintscripts only.\n"
                "Please do not run it interactively, ever. Also see the manpage " DH_NAME "(1).");
    text = bos_exported ("DPKG_MAINTSCRIPT_PACKAGE");
    if (!text || !*text || !strcmp (text, "0"))
        dh_die (1, DH_NAME " was not called from dpkg. Exiting.");

    text = bos_exported ("DPKG_ROOT");
    dh_root = text ? text : "";
    int user = !strcmp (dh_instance, "user");
    dh_etc = dp_text ("%s/etc/systemd/%s", dh_root, dh_instance);
    dh_enabled = dp_text ("%s" DH_LIB "%shelper-enabled", dh_root, user ? "user-" : "");
    dh_masked = dp_text ("%s" DH_LIB "%shelper-masked", dh_root, user ? "user-" : "");
    for (action = 0; actions[action] && strcmp (actions[action], argv[0]); action++)
        ;
    if (user)
        dh_debug ("is user unit = yes");
    dh_debug ("is purge = %s", action == PURGE ? "yes" : "no");
    for (int i = 1; i < argc; i++) {
        const char *unit = argv[i];
        int is = 0;
        dh_debug ("action = %s, scriptname = %s, service_path = %s", action == PURGE ? "disable" : argv[0], unit,
                  dh_find (unit));
        switch (action) {
        case IS_ENABLED:
        case WAS_ENABLED:
            is = action == IS_ENABLED ? dh_is_enabled (unit) : dh_was_enabled (unit);
            if (!dh_quiet)              /* the original says it there too */
                fputs (is ? "enabled\n" : "disabled\n", stderr);
            yes |= is;
            break;
        case INSTALLED:
            yes |= dh_is (dh_state_file (unit), S_IFREG);
            break;
        case UPDATE:
            dh_update (unit);
            break;
        case REENABLE:
            dh_disable (unit, 0, NULL);
            /* FALLTHROUGH */
        case ENABLE:
            dh_enable (unit);
            break;
        case DISABLE:
        case PURGE:
            dh_disable (unit, action == PURGE, NULL);
            dh_tidy ("enabled");
            for (int k = 0; k < 2; k++)
                for (char **sub = dh_folders (dp_text ("%s/etc/systemd/%s", dh_root, k ? "user" : "system")); *sub; sub++)
                    dh_remove_empty (*sub);
            break;
        case MASK:
            dh_mask (unit);
            break;
        case UNMASK:
            dh_unmask (unit);
            dh_tidy ("masked");
            break;
        }
    }
    if (action == IS_ENABLED || action == WAS_ENABLED || action == INSTALLED)
        status = !yes;
    fflush (stdout);
    dp_end (status);
}

int
deb_systemd_helper_builtin (WORD_LIST *list)
{
    struct sigaction now;

    dh_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dh_main);
}

char *deb_systemd_helper_doc[] = {
    "Enable, disable and mask units of systemd from the scripts of packages, and",
    "keep a record of it. ACTION is enable, disable, reenable, purge, mask, unmask,",
    "is-enabled, was-enabled, debian-installed or update-state.",
    "",
    "Options:",
    "      --quiet              do not say \"enabled\" or \"disabled\"",
    "      --user               units for the systemd of users",
    "      --system             units of the system; so it is without options",
    "      --help               show this help",
    "",
    "Nothing is done unless $DPKG_MAINTSCRIPT_PACKAGE is set, as it is for the",
    "scripts of packages. $DPKG_ROOT is the folder with the system.",
    "",
    "Exit Status:",
    "0; 1 if a unit is not enabled or has no record; more for errors.",
    (char *) NULL
};

struct builtin deb_systemd_helper_struct = {
    "deb-systemd-helper", deb_systemd_helper_builtin, BUILTIN_ENABLED, deb_systemd_helper_doc,
    "deb-systemd-helper [OPTION]... ACTION UNIT...", 0
};
