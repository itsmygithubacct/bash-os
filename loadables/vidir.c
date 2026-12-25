/* SPDX-License-Identifier: MIT */
/* vidir: rename and remove files in an editor. Written for bash-os from
   vidir(1) and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include <ctype.h>
#include <dirent.h>

static char **vd_items;         /* by number, from 1; NULL when it is dealt with */
static size_t vd_count, vd_room;
static int vd_verbose, vd_failed;

static void
vd_add (char *name)
{
    for (const char *c = name; *c; c++)
        if (iscntrl ((unsigned char) *c)) mu_die (255, "vidir: control characters in filenames are not supported");
    if (vd_count + 2 > vd_room) vd_items = xrealloc (vd_items, (vd_room = vd_room * 2 + 64) * sizeof *vd_items);
    vd_items[++vd_count] = name;
}

static char *
vd_join (const char *a, const char *b, const char *c)
{
    char *text = xmalloc (strlen (a) + strlen (b) + strlen (c) + 1);
    return strcat (strcat (strcpy (text, a), b), c);
}

static int
vd_order (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static int
vd_there (const char *name)
{
    struct stat s;
    return lstat (name, &s) == 0;
}

static int
vd_folder (const char *name, int links)
{
    struct stat s;
    return (links ? stat (name, &s) : lstat (name, &s)) == 0 && S_ISDIR (s.st_mode);
}

static void
vd_take_folder (const char *name)
{
    DIR *folder = opendir (name);
    if (!folder) mu_die (EXECUTION_FAILURE, "vidir: cannot read %s: %s", name, strerror (errno));
    size_t first = vd_count + 1;
    const char *slash = *name && name[strlen (name) - 1] == '/' ? "" : "/";
    for (struct dirent *e; (e = readdir (folder));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, "..")) vd_add (vd_join (name, slash, e->d_name));
    closedir (folder);
    if (vd_count >= first) qsort (vd_items + first, vd_count + 1 - first, sizeof *vd_items, vd_order);
}

static void
vd_take_input (void)
{
    char *line = NULL;
    size_t room = 0;
    for (ssize_t n; (n = getline (&line, &room, stdin)) > 0;) {
        if (line[n - 1] == '\n') line[n - 1] = 0;
        if (strcmp (line, ".") && strcmp (line, "..")) vd_add (savestring (line));
    }
    /* The editor has the terminal. */
    int terminal = open ("/dev/tty", O_RDWR);
    if (terminal < 0) mu_die (errno, "vidir: cannot open the terminal: %s", strerror (errno));
    mu_move (terminal, STDIN_FILENO);
}

static void
vd_rename (const char *from, const char *to, const char *arrow)
{
    if (rename (from, to) < 0) {
        fprintf (stderr, "vidir: failed to rename %s to %s: %s\n", from, to, strerror (errno));
        vd_failed = 1;
        return;
    }
    if (vd_verbose) printf ("'%s' %s '%s'\n", from, arrow, to);
    /* What the list has of this name, and of the files below it, moved too. */
    size_t size = strlen (from);
    for (size_t i = 1; i <= vd_count; i++) {
        char *item = vd_items[i];
        if (item && !strncmp (item, from, size) && (!item[size] || (item[size] == '/' && vd_folder (to, 0))))
            vd_items[i] = vd_join (to, item + size, "");
    }
}

/* Make the folders that TO needs. */
static void
vd_folders (char *to)
{
    char *last = strrchr (to, '/');
    if (!last || last == to) return;
    *last = 0;
    int have = vd_folder (to, 1);
    *last = '/';
    if (have) return;
    for (char *slash = strchr (to + 1, '/'); slash && slash <= last; slash = strchr (slash + 1, '/')) {
        *slash = 0;
        if (slash[-1] != '/' && !vd_folder (to, 1)) {
            if (mkdir (to, 0777) < 0) mu_die (errno, "vidir: mkdir %s: %s", to, strerror (errno));
            if (vd_verbose) printf ("mkdir %s\n", to);
        }
        *slash = '/';
    }
}

static void
vd_line (char *line)
{
    char *rest;
    if (!*line) return;
    if (!isdigit ((unsigned char) *line)) mu_die (25, "vidir: unable to parse line \"%s\", aborting", line);
    unsigned long number = strtoul (line, &rest, 10);
    if (*rest == '\t') rest++;
    if (number < 1 || number > vd_count || !vd_items[number]) mu_die (25, "vidir: unknown item number %lu", number);
    char *from = vd_items[number];
    if (strcmp (from, rest)) {
        if (!*rest) return;     /* no name: remove it */
        if (!vd_there (from)) {
            fprintf (stderr, "vidir: %s does not exist\n", from);
            vd_items[number] = NULL;
            return;
        }
        if (vd_there (rest)) {
            /* Two names may be swapped: put the other file aside. */
            char *aside = vd_join (rest, "~", ""), digits[24];
            for (unsigned long n = 1; vd_there (aside); n++) {
                snprintf (digits, sizeof digits, "~%lu", n);
                aside = vd_join (rest, digits, "");
            }
            vd_rename (rest, aside, "->");
            from = vd_items[number];
        }
        vd_folders (rest);
        vd_items[number] = NULL;
        vd_rename (from, rest, "=>");
    }
    vd_items[number] = NULL;
}

static void
vd_main (int argc __attribute__ ((unused)), char **argv __attribute__ ((unused)))
{
    static const struct bos_longopt longs[] = { { "verbose", BOS_NO_ARG, 'v' }, { NULL, 0, 0 } };
    bos_getopt g;
    bos_getopt_init (&g, "vidir", "v", longs, mu_list);
    g.silent = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;) {
        if (c != 'v') mu_die (255, "Unknown option: %s\nUsage: vidir [--verbose] [directory|file|-]", g.word + strspn (g.word, "-"));
        vd_verbose = 1;
    }
    if (!g.noperands) vd_take_folder (".");
    for (int i = 0; i < g.noperands; i++) {
        if (!strcmp (g.operands[i], "-")) vd_take_input ();
        else if (vd_folder (g.operands[i], 1)) vd_take_folder (g.operands[i]);
        else vd_add (g.operands[i]);
    }

    const char *folder = mu_temp_folder ();
    char *temp = vd_join (folder, "/dirXXXXXX", "");
    int fd = mu_temp_open (temp, 0);
    FILE *list = fd < 0 ? NULL : fdopen (fd, "w");
    if (!list) mu_die (EXECUTION_FAILURE, "vidir: cannot create %s: %s", temp, strerror (errno));
    for (size_t i = 1; i <= vd_count; i++) fprintf (list, "%04zu\t%s\n", i, vd_items[i]);
    if (ferror (list) | fclose (list)) mu_die (EXECUTION_FAILURE, "vidir: cannot write %s: %s", temp, strerror (errno));
    mu_edit (temp);

    if (!(list = fopen (temp, "re"))) mu_die (errno, "vidir: cannot read %s: %s", temp, strerror (errno));
    char *line = NULL;
    size_t room = 0;
    for (ssize_t n; (n = getline (&line, &room, list)) > 0;) {
        if (line[n - 1] == '\n') line[n - 1] = 0;
        vd_line (line);
    }
    fclose (list);

    /* What was not in the list any more; the files of a folder before it. */
    size_t left = 0;
    for (size_t i = 1; i <= vd_count; i++)
        if (vd_items[i]) vd_items[++left] = vd_items[i];
    if (left) qsort (vd_items + 1, left, sizeof *vd_items, vd_order);
    for (size_t i = left; i; i--) {
        if (vd_folder (vd_items[i], 0) ? rmdir (vd_items[i]) : unlink (vd_items[i])) {
            fflush (stdout);
            fprintf (stderr, "vidir: failed to remove %s: %s\n", vd_items[i], strerror (errno));
            vd_failed = 1;
        } else if (vd_verbose) printf ("removed '%s'\n", vd_items[i]);
    }
    exit (bos_finish_output (vd_failed));
}

int
vidir_builtin (WORD_LIST *list)
{
    return mu_start (list, vd_main);
}

char *vidir_doc[] = {
    "Rename and remove files in a text editor.",
    "",
    "The editor shows the names in the folder (. if none is given), each after a",
    "number. A changed name renames the file and makes the folders that it needs; a",
    "line that is taken away removes the file or the empty folder. The numbers",
    "must stay. Two names can be swapped.",
    "",
    "A FILE stands for itself, and - for the names on stdin:  find | vidir -",
    "",
    "  -v, --verbose   tell what is done",
    "",
    "The editor is $VISUAL, $EDITOR, or editor or vi.",
    "",
    "Exit status: 0, 1 when a file could not be renamed or removed, another one",
    "when the editor failed or the list cannot be understood.",
    (char *) NULL
};

struct builtin vidir_struct = {
    "vidir", vidir_builtin, BUILTIN_ENABLED, vidir_doc, "vidir [--verbose] [FOLDER|FILE|-]...", 0
};
