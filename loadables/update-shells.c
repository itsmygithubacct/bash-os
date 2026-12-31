/* SPDX-License-Identifier: MIT */
/* update-shells: bring /etc/shells up to what the packages have in
   /usr/share/debianutils/shells.d, see common/etc-shells.h. */
#include "etc-shells.h"
#include "free-list.h"
#include "finish-output.h"
#include <dirent.h>

#define US_LIST  "/usr/share/debianutils/shells"
#define US_STATE "/var/lib/shells.state"

/* The shells of one file of a package, each with its other name. */
static int
us_package (const char *root, const char *file, struct es_lines *shells)
{
    struct es_lines lines = { 0 };
    int rc = es_read (file, &lines);
    for (size_t i = 0; !rc && i < lines.n; i++) {
        char *line = lines.v[i];
        line[strcspn (line, "#")] = '\0';
        line += strspn (line, " \t\r");
        size_t n = strlen (line);
        while (n && strchr (" \t\r", line[n - 1])) line[--n] = '\0';
        if (line[0] != '/') continue;
        if (!es_has (shells, line)) es_push (shells, line);
        char *other = es_other_name (root, line);
        if (other && !es_has (shells, other)) es_push (shells, other);
        free (other);
    }
    es_free (&lines);
    return rc;
}

static int
us_not_hidden (const struct dirent *e)
{
    return e->d_name[0] != '.';
}

static int
us_by_byte (const struct dirent **a, const struct dirent **b)
{
    return strcmp ((*a)->d_name, (*b)->d_name);
}

static int
us_update (const char *root, int no_act, int verbose)
{
    struct es_lines have = { 0 }, state = { 0 }, want = { 0 }, keep = { 0 };
    char etc[PATH_MAX], list[PATH_MAX], dir[PATH_MAX], saved[PATH_MAX], lock[PATH_MAX];
    struct dirent **names = NULL;
    int n = -1, rc = EXECUTION_FAILURE, changed = 0, locked = 0;
    const char *wrong = "/etc/shells";

    if (es_path (etc, root, "/etc/shells") < 0 || es_path (list, root, US_LIST) < 0
        || es_path (dir, root, US_LIST ".d") < 0 || es_path (saved, root, US_STATE) < 0)
        goto unreadable;
    if (!no_act) {
        if (es_lock (etc, lock) < 0) return EXECUTION_FAILURE;
        locked = 1;
    }
    if (es_read (etc, &have) < 0) {
        /* A system without the list starts with the one of the package. */
        if (errno != ENOENT) goto unreadable;
        es_free (&have);
        wrong = US_LIST;
        if (es_read (list, &have) < 0) goto unreadable;
        changed = 1;
    }
    wrong = US_STATE;
    if (es_read (saved, &state) < 0 && errno != ENOENT) goto unreadable;
    wrong = US_LIST;
    if (us_package (root, list, &want) < 0 && errno != ENOENT) goto unreadable;
    wrong = US_LIST ".d";
    n = scandir (dir, &names, us_not_hidden, us_by_byte);
    if (n < 0 && errno != ENOENT) goto unreadable;
    for (int i = 0; i < n; i++) {
        char file[PATH_MAX];
        struct stat st;
        if ((size_t) snprintf (file, sizeof file, "%s/%s", dir, names[i]->d_name) >= sizeof file) continue;
        /* Without all of them, shells that are there would be taken out. */
        if (stat (file, &st) < 0 || (S_ISREG (st.st_mode) && us_package (root, file, &want) < 0)) goto unreadable;
    }
    /* Out go the shells that a package had the last time and has no more. */
    for (size_t i = 0; i < have.n; i++)
        if (es_has (&state, have.v[i]) && !es_has (&want, have.v[i])) {
            if (verbose) printf ("removing shell %s\n", have.v[i]);
            changed = 1;
        } else es_push (&keep, have.v[i]);
    /* A shell of the last time that is not in the list was taken out by hand. */
    for (size_t i = 0; i < want.n; i++)
        if (!es_has (&state, want.v[i]) && !es_has (&keep, want.v[i])) {
            if (verbose) printf ("adding shell %s\n", want.v[i]);
            es_push (&keep, want.v[i]);
            changed = 1;
        }
    /* What cannot be said is not done. */
    int lost = bos_output_error ();
    if (lost) {
        clearerr (stdout);
        builtin_error ("write error: %s", strerror (lost));
        goto done;
    }
    /* Status 2 when the files cannot be written; --no-act finds that out too. */
    rc = 2;
    if (no_act) {
        char *slash = strrchr (saved, '/');
        *slash = '\0';
        if (access (saved, W_OK) == 0) rc = EXECUTION_SUCCESS;
        else builtin_error ("cannot write %s%s: %s", root, US_STATE, strerror (errno));
    } else if ((!changed || es_replace (etc, &keep, 0644) == 0) && es_replace (saved, &want, 0644) == 0) rc = EXECUTION_SUCCESS;
    goto done;
unreadable:
    builtin_error ("cannot read %s%s: %s", root, wrong, strerror (errno));
done:
    if (locked) es_unlock (lock);
    bos_free_list (names, n);
    es_free (&have), es_free (&state), es_free (&want), es_free (&keep);
    return rc;
}

int
update_shells_builtin (WORD_LIST *list)
{
    const char *root = es_root ();
    int no_act = 0, verbose = 0;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!strcmp (w, "--no-act")) no_act = 1;
        else if (!strcmp (w, "--verbose")) verbose = 1;
        else if (!strcmp (w, "--help")) {
            puts ("Usage: update-shells [options]\n\n"
                  "  --no-act    change nothing\n"
                  "  --verbose   print what is added and removed\n"
                  "  --root DIR  the folder that has the system in it");
            return EXECUTION_SUCCESS;
        } else if (!strcmp (w, "--root")) {
            if (!(list = list->next)) {
                fputs ("missing argument to --root\n", stderr);
                return EXECUTION_FAILURE;
            }
            root = list->word->word;
        } else {
            fprintf (stderr, "unrecognized option %s\n", w);
            return EXECUTION_FAILURE;
        }
    }
    return us_update (root, no_act, verbose);
}

char *update_shells_doc[] = {
    "Bring /etc/shells, the list of shells for a login, up to the packages.",
    "",
    "  --no-act    change nothing",
    "  --verbose   print the shells that are added and removed",
    "  --root DIR  the folder that has the system in it; DPKG_ROOT without this",
    "",
    "Packages name their shells in files in /usr/share/debianutils/shells.d.",
    "Shells that were added or removed by hand stay so: /var/lib/shells.state",
    "keeps what the packages had the last time.",
    "",
    "Exit status: 0, 1 for an error, or 2 when the list cannot be written.",
    (char *) NULL
};

struct builtin update_shells_struct = {
    "update-shells", update_shells_builtin, BUILTIN_ENABLED, update_shells_doc,
    "update-shells [--no-act] [--verbose] [--root DIR]", 0
};
