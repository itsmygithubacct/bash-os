/* SPDX-License-Identifier: MIT */
/* git-similar.h: what git says, or does, about a command that it does not
   have: the names that look like it, and help.autocorrect. Written for
   bash-os from git-config(1) and the observed behaviour of git 2.47. */
#ifndef BASHOS_GIT_SIMILAR_H
#define BASHOS_GIT_SIMILAR_H

/* What it costs to turn the word that was typed into a name. Letters that
   were left out are the likeliest slip, letters too many the least likely,
   and two neighbours that changed places cost nothing. */
enum { GIT_SLIP_LEFT_OUT = 1, GIT_SLIP_OTHER = 2, GIT_SLIP_TOO_MANY = 3, GIT_SLIP_FAR = 6 };

struct git_near { char *name; int cost; };
struct git_nears { struct git_near *v; size_t n, room; };

static int
git_slip_cost (const char *typed, const char *name)
{
    size_t wide = strlen (name) + 1;
    int *rows = xmalloc (3 * wide * sizeof *rows);
    int *before = rows, *last = rows + wide, *now = rows + 2 * wide;
    for (size_t j = 0; j < wide; j++) last[j] = (int) j * GIT_SLIP_LEFT_OUT;
    for (size_t i = 1; typed[i - 1]; i++) {
        now[0] = (int) i * GIT_SLIP_TOO_MANY;
        for (size_t j = 1; j < wide; j++) {
            int best = last[j - 1] + (typed[i - 1] == name[j - 1] ? 0 : GIT_SLIP_OTHER);
            if (best > now[j - 1] + GIT_SLIP_LEFT_OUT) best = now[j - 1] + GIT_SLIP_LEFT_OUT;
            if (best > last[j] + GIT_SLIP_TOO_MANY) best = last[j] + GIT_SLIP_TOO_MANY;
            if (i > 1 && j > 1 && typed[i - 1] == name[j - 2] && typed[i - 2] == name[j - 1]
                && best > before[j - 2])
                best = before[j - 2];
            now[j] = best;
        }
        int *spare = before;
        before = last;
        last = now;
        now = spare;
    }
    int cost = last[wide - 1];
    free (rows);
    return cost;
}

/* The start of one of the commands that `git help' lists is as good as the
   name: its cost is -1. */
static void
git_near_add (struct git_nears *all, const char *typed, const char *name)
{
    static const char *const listed[] = {
        "add", "bisect", "branch", "clone", "commit", "diff", "fetch", "grep", "init", "log", "merge", "mv",
        "pull", "push", "rebase", "reset", "restore", "rm", "show", "status", "switch", "tag"
    };
    int start = 0;
    for (size_t i = 0; i < sizeof listed / sizeof *listed && !start; i++)
        start = !strcmp (name, listed[i]) && !strncmp (name, typed, strlen (typed));
    if (all->n == all->room) all->v = xrealloc (all->v, (all->room = all->room ? 2 * all->room : 128) * sizeof *all->v);
    all->v[all->n++] = (struct git_near) { savestring (name), start ? -1 : git_slip_cost (typed, name) };
}

static int
git_near_order (const void *a, const void *b)
{
    const struct git_near *x = a, *y = b;
    return x->cost != y->cost ? (x->cost > y->cost) - (x->cost < y->cost) : strcmp (x->name, y->name);
}

/* COMMAND is not there. Returns the name to run in its place, for the caller
   to free, or NULL with *STATUS set when all is said. */
static char *
git_similar (const char *command, int *status)
{
    struct git_nears all = { 0 };
    bgit_repo repo;
    bgit_config cfg;
    char shown[8192], *instead = NULL;
    const char *wrong = NULL;
    long long wait = 0;
    int have = bgit_repo_discover (".", &repo) == 0, ask = 0, never = 0;

    *status = 1;
    if (bgit_config_load (&cfg, have ? &repo : NULL, git_overrides, git_n_overrides) < 0) {
        *status = GIT_EXIT_FATAL;
        goto out;
    }
    for (int i = 0; i < cfg.n; i++) {
        const bgit_config_entry *entry = &cfg.entries[i];
        const char *value = entry->value ? entry->value : "";
        if (!strncmp (entry->key, "alias.", 6)) git_near_add (&all, command, entry->key + 6);
        if (strcmp (entry->key, "help.autocorrect")) continue;
        ask = !strcmp (value, "prompt");
        never = !strcmp (value, "never");
        wait = !strcmp (value, "immediate") ? -1 : 0;
        if (ask || never || wait) continue;
        wrong = *value ? git_config_number (value, INT_MAX, &wait) : "invalid unit";
        if (!wrong) continue;
        *status = entry->origin
            ? git_fatal ("bad numeric config value '%s' for 'help.autocorrect' in file %s: %s", value,
                         bgit_config_shown_path (entry->origin, shown, sizeof shown), wrong)
            : git_fatal ("bad numeric config value '%s' for 'help.autocorrect': %s", value, wrong);
        goto out;
    }
    fflush (stdout);
    if (ask && !(isatty (STDIN_FILENO) && isatty (STDERR_FILENO))) never = 1;
    if (never) {
        fprintf (stderr, "git: '%s' is not a git command. See 'git --help'.\n", command);
        goto out;
    }
    for (int i = 0; git_commands[i].name; i++) git_near_add (&all, command, git_commands[i].name);
    git_near_add (&all, command, "stage");
    qsort (all.v, all.n, sizeof *all.v, git_near_order);

    /* Those that begin with the word, and then all that come nearest. */
    size_t n = 0;
    while (n < all.n && all.v[n].cost < 0) n++;
    int best = n < all.n ? all.v[n].cost : GIT_SLIP_FAR;
    while (n < all.n && all.v[n].cost == best) n++;
    if (best >= GIT_SLIP_FAR) n = 0;

    if (n == 1 && (ask || wait)) {
        const char *name = all.v[0].name;
        int go = 1;
        fprintf (stderr, "WARNING: You called a Git command named '%s', which does not exist.\n", command);
        if (ask) {
            char answer[64] = "";
            FILE *tty = fopen ("/dev/tty", "r+e");
            if (tty) {
                fprintf (tty, "Run '%s' instead [y/N]? ", name);
                fflush (tty);
                if (!fgets (answer, sizeof answer, tty)) *answer = '\0';
                fclose (tty);
            }
            go = !strncasecmp (answer, "y", 1);
        } else if (wait < 0)
            fprintf (stderr, "Continuing under the assumption that you meant '%s'.\n", name);
        else {
            fprintf (stderr, "Continuing in %0.1f seconds, assuming that you meant '%s'.\n", wait / 10.0, name);
            struct timespec left = { wait / 10, wait % 10 * 100000000L };
            while (nanosleep (&left, &left) < 0 && errno == EINTR) QUIT;
        }
        if (go) instead = savestring (name);
        goto out;
    }
    fprintf (stderr, "git: '%s' is not a git command. See 'git --help'.\n", command);
    if (n) fprintf (stderr, "\nThe most similar command%s\n", n == 1 ? " is" : "s are");
    for (size_t i = 0; i < n; i++) fprintf (stderr, "\t%s\n", all.v[i].name);
out:
    for (size_t i = 0; i < all.n; i++) free (all.v[i].name);
    free (all.v);
    bgit_config_release (&cfg);
    if (have) bgit_repo_release (&repo);
    return instead;
}

#endif
