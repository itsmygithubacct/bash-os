/* SPDX-License-Identifier: MIT */
/* pwck, grpck, the commands that move passwords between the files, vipw,
   vigr and expiry; a part of useradd.c. */
#ifndef BASHOS_ACCOUNTS_CHECK_H
#define BASHOS_ACCOUNTS_CHECK_H

/* ---- pwck and grpck ---- */

static int ck_read_only, ck_errors;

/* Ask on the terminal; only an answer that begins with "y" agrees. */
static int
ck_agree (void)
{
    char line[80];
    if (ck_read_only) {
        puts ("No");
        return 0;
    }
    fflush (stdout);
    if (!fgets (line, sizeof line, stdin))
        return 0;
    return *line == 'y' || *line == 'Y';
}

/* Say what is wrong with the line E and ask whether to drop it. */
static int
ck_drop (int which, ac_entry *e, const char *wrong)
{
    printf ("%s\ndelete line '", wrong);
    fwrite (e->text, 1, strlen (e->text), stdout);
    fputs ("'? ", stdout);
    ck_errors++;
    if (!ck_agree ())
        return 0;
    ac_remove (which, e);
    return 1;
}

static int
ck_repeated (int which, const ac_entry *e)
{
    ac_file *d = &ac_db[which];
    for (size_t i = 0; i < d->n; i++)
        if (d->e[i] != e && d->e[i]->valid && !strcmp (d->e[i]->f[0], e->f[0]))
            return 1;
    return 0;
}

static void
ck_users (int badname, int quiet)
{
    int shadowed = ac_db[AC_SHADOW].exists;
    const char *nowhere = ac_get ("NONEXISTENT");
    for (size_t i = 0; i < ac_db[AC_PASSWD].n; i++) {
        ac_entry *e = ac_db[AC_PASSWD].e[i];
        if (*e->text == '+' || *e->text == '-')
            continue;
        if (!e->valid) {
            i -= (size_t) ck_drop (AC_PASSWD, e, "invalid password file entry");
            continue;
        }
        if (ck_repeated (AC_PASSWD, e) && ck_drop (AC_PASSWD, e, "duplicate password entry")) {
            i--;
            continue;
        }
        const char *name = e->f[PW_NAME];
        if (!badname && !ac_good_name (name, AC_USER_MAX)) {
            printf ("invalid user name '%s': use --badname to ignore\n", name);
            ck_errors++;
        }
        if (ac_id (e, PW_UID) == AC_NONE) {
            printf ("invalid user ID '%lu'\n", ac_id (e, PW_UID));
            ck_errors++;
        }
        if (!quiet) {
            if (!ac_find_id (AC_GROUP, ac_id (e, PW_GID))) {
                printf ("user '%s': no group %lu\n", name, ac_id (e, PW_GID));
                ck_errors++;
            }
            if (*e->f[PW_DIR] && !(nowhere && !strcmp (nowhere, e->f[PW_DIR])) && access (e->f[PW_DIR], F_OK) < 0) {
                printf ("user '%s': directory '%s' does not exist\n", name, e->f[PW_DIR]);
                ck_errors++;
            }
            if (*e->f[PW_SHELL] && access (e->f[PW_SHELL], F_OK) < 0) {
                printf ("user '%s': program '%s' does not exist\n", name, e->f[PW_SHELL]);
                ck_errors++;
            }
        }
        if (!shadowed)
            continue;
        if (!ac_find (AC_SHADOW, name)) {
            printf ("no matching password file entry in %s\nadd user '%s' in %s? ", ac_db[AC_SHADOW].path, name,
                    ac_db[AC_SHADOW].path);
            ck_errors++;
            if (ck_agree ()) {
                ac_new_shadow (name, e->f[PW_PASS], 1);
                ac_set (AC_PASSWD, e, PW_PASS, "x");
            }
        } else if (strcmp (e->f[PW_PASS], "x")) {
            printf ("user %s has an entry in %s, but its password field in %s is not set to 'x'\n", name,
                    ac_db[AC_SHADOW].path, ac_db[AC_PASSWD].path);
            ck_errors++;
        }
    }
    for (size_t i = 0; shadowed && i < ac_db[AC_SHADOW].n; i++) {
        ac_entry *e = ac_db[AC_SHADOW].e[i];
        long last;
        if (*e->text == '+' || *e->text == '-')
            continue;
        if (!e->valid) {
            i -= (size_t) ck_drop (AC_SHADOW, e, "invalid shadow password file entry");
            continue;
        }
        if ((ck_repeated (AC_SHADOW, e) && ck_drop (AC_SHADOW, e, "duplicate shadow password entry"))
            || (!ac_find (AC_PASSWD, e->f[SP_NAME])
                && ck_drop (AC_SHADOW, e, ac_text ("no matching password file entry in %s", ac_db[AC_PASSWD].path)))) {
            i--;
            continue;
        }
        if (!quiet && ac_days (e->f[SP_LAST], &last) && last > ac_today ()) {
            printf ("user %s: last password change in the future\n", e->f[SP_NAME]);
            ck_errors++;
        }
    }
}

/* Name the members of a list that are no users. */
static void
ck_members (int which, ac_entry *e, int field, const char *wrong, const char *ask)
{
    char *word;
    for (const char *at = *e->f[field] ? e->f[field] : NULL; (word = ac_list_next (&at));) {
        if (ac_find (AC_PASSWD, word))
            continue;
        printf (wrong, e->f[0], word);
        printf (ask, word);
        ck_errors++;
        if (ck_agree ())
            ac_set (which, e, field, ac_list_drop (e->f[field], word));
    }
}

static void
ck_groups (int silent, int shadowed)
{
    for (size_t i = 0; i < ac_db[AC_GROUP].n; i++) {
        ac_entry *e = ac_db[AC_GROUP].e[i], *s;
        if (*e->text == '+' || *e->text == '-')
            continue;
        if (!e->valid) {
            i -= (size_t) ck_drop (AC_GROUP, e, "invalid group file entry");
            continue;
        }
        if (ck_repeated (AC_GROUP, e) && ck_drop (AC_GROUP, e, "duplicate group entry")) {
            i--;
            continue;
        }
        const char *name = e->f[GR_NAME];
        if (!ac_good_name (name, AC_GROUP_MAX)) {
            printf ("invalid group name '%s'\n", name);
            ck_errors++;
        }
        if (ac_id (e, GR_GID) == AC_NONE) {
            printf ("invalid group ID '%lu'\n", ac_id (e, GR_GID));
            ck_errors++;
        }
        ck_members (AC_GROUP, e, GR_MEMBERS, "group %s: no user %s\n", "delete member '%s'? ");
        if (!shadowed)
            continue;
        if (!(s = ac_find (AC_GSHADOW, name))) {
            printf ("no matching group file entry in %s\nadd group '%s' in %s? ", ac_db[AC_GSHADOW].path, name,
                    ac_db[AC_GSHADOW].path);
            ck_errors++;
            if (ck_agree ()) {
                s = ac_new (AC_GSHADOW);
                ac_set (AC_GSHADOW, s, SG_NAME, name);
                ac_set (AC_GSHADOW, s, SG_PASS, e->f[GR_PASS]);
                ac_set (AC_GSHADOW, s, SG_MEMBERS, e->f[GR_MEMBERS]);
                ac_set (AC_GROUP, e, GR_PASS, "x");
            }
            continue;
        }
        char *word;
        for (const char *at = !silent && *e->f[GR_MEMBERS] ? e->f[GR_MEMBERS] : NULL; (word = ac_list_next (&at));)
            if (!ac_list_has (s->f[SG_MEMBERS], word))
                printf ("'%s' is a member of the '%s' group in %s but not in %s\n", word, name,
                        ac_db[AC_GROUP].path, ac_db[AC_GSHADOW].path);
        if (strcmp (e->f[GR_PASS], "x")) {
            printf ("group %s has an entry in %s, but its password field in %s is not set to 'x'\n", name,
                    ac_db[AC_GSHADOW].path, ac_db[AC_GROUP].path);
            ck_errors++;
        }
    }
    for (size_t i = 0; shadowed && i < ac_db[AC_GSHADOW].n; i++) {
        ac_entry *e = ac_db[AC_GSHADOW].e[i], *with;
        if (*e->text == '+' || *e->text == '-')
            continue;
        if (!e->valid) {
            i -= (size_t) ck_drop (AC_GSHADOW, e, "invalid shadow group file entry");
            continue;
        }
        if ((ck_repeated (AC_GSHADOW, e) && ck_drop (AC_GSHADOW, e, "duplicate shadow group entry"))
            || (!(with = ac_find (AC_GROUP, e->f[SG_NAME]))
                && ck_drop (AC_GSHADOW, e, ac_text ("no matching group file entry in %s", ac_db[AC_GROUP].path)))) {
            i--;
            continue;
        }
        char *word;
        for (const char *at = with && !silent && *e->f[SG_MEMBERS] ? e->f[SG_MEMBERS] : NULL;
             (word = ac_list_next (&at));)
            if (!ac_list_has (with->f[GR_MEMBERS], word))
                printf ("'%s' is a member of the '%s' group in %s but not in %s\n", word, e->f[SG_NAME],
                        ac_db[AC_GSHADOW].path, ac_db[AC_GROUP].path);
        ck_members (AC_GSHADOW, e, SG_ADMINS, "shadow group %s: no administrative user %s\n",
                    "delete administrative member '%s'? ");
        ck_members (AC_GSHADOW, e, SG_MEMBERS, "shadow group %s: no user %s\n", "delete member '%s'? ");
    }
}

/* Lines that ask other sources, and broken ones, stay behind the others. */
static int
ck_by_id (const void *a, const void *b)
{
    const ac_entry *x = *(ac_entry *const *) a, *y = *(ac_entry *const *) b;
    if (x->valid != y->valid)
        return y->valid - x->valid;
    if (x->valid) {
        unsigned long i = ac_id (x, 2), k = ac_id (y, 2);
        if (i != k)
            return i < k ? -1 : 1;
    }
    /* Otherwise as they were; the C library's sort need not keep that. */
    return x->length < y->length ? -1 : x->length > y->length;
}

static void
ck_sort (int main, int secret)
{
    ac_file *d = &ac_db[main], *s = &ac_db[secret];
    size_t at = 0;
    /* The position takes the place of the length, which nothing needs once
       a line is marked as changed or is written from its text. */
    size_t *length = calloc (d->n + 1, sizeof *length);
    if (!length)
        ac_die (1, "%s", strerror (ENOMEM));
    for (size_t i = 0; i < d->n; i++) {
        length[i] = d->e[i]->length;
        d->e[i]->length = i;
    }
    if (d->n)
        qsort (d->e, d->n, sizeof *d->e, ck_by_id);
    for (size_t i = 0; i < d->n; i++)
        d->e[i]->length = length[d->e[i]->length];
    free (length);
    d->dirty = d->exists;
    for (size_t i = 0; s->exists && i < d->n; i++) {
        ac_entry *e = d->e[i]->valid ? ac_find (secret, d->e[i]->f[0]) : NULL;
        size_t from = at;
        while (e && from < s->n && s->e[from] != e)
            from++;
        if (!e || from == s->n)
            continue;
        memmove (s->e + at + 1, s->e + at, (from - at) * sizeof *s->e);
        s->e[at++] = e;
        s->dirty = 1;
    }
}

static void
ac_check (WORD_LIST *list)
{
    static const struct bos_longopt users[] = {
        { "badname", BOS_NO_ARG, 'b' }, { "help", BOS_NO_ARG, 'h' }, { "quiet", BOS_NO_ARG, 'q' },
        { "read-only", BOS_NO_ARG, 'r' }, { "root", BOS_REQ_ARG, 'R' }, { "sort", BOS_NO_ARG, 's' }, { NULL, 0, 0 }
    }, groups[] = {
        { "help", BOS_NO_ARG, 'h' }, { "quiet", BOS_NO_ARG, 'q' }, { "read-only", BOS_NO_ARG, 'r' },
        { "root", BOS_REQ_ARG, 'R' }, { "sort", BOS_NO_ARG, 's' }, { "silence-warnings", BOS_NO_ARG, 'S' }, { NULL, 0, 0 }
    };
    int group = !strcmp (ac_prog, "grpck"), c, sort = 0, quiet = 0, badname = 0, silent = 0;
    const ac_options options = { group ? "hqrR:sS" : "behqrR:s", group ? groups : users, 'R', 0 };
    int main = group ? AC_GROUP : AC_PASSWD, secret = main + 1;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'b': badname = 1; break;
        case 'q': quiet = 1; break;
        case 'r': ck_read_only = 1; break;
        case 's': sort = 1; break;
        case 'S': silent = 1; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (1);
        }
    if (sort && ck_read_only)
        ac_die (1, "-s and -r are incompatible");
    if (g.noperands > 2)
        ac_usage (1);
    ac_db[main].fail = ac_db[secret].fail = 3;
    if (g.noperands)
        ac_db[main].path = g.operands[0];
    if (g.noperands == 2)
        ac_db[secret].path = g.operands[1];
    /* A file named alone is checked alone. */
    int shadowed = g.noperands == 2 || (!g.noperands && ac_present (secret));
    if (g.noperands && (!group || ck_read_only) && access (ac_db[main].path, F_OK) < 0)
        ac_die (3, "cannot open %s", g.operands[0]);
    if (g.noperands == 2 && (!group || ck_read_only) && access (ac_db[secret].path, F_OK) < 0)
        ac_die (3, "cannot open %s", g.operands[1]);
    if (!ck_read_only) {
        ac_db[main].fail = ac_db[secret].fail = 4;
        ac_lock (main);
        if (shadowed)
            ac_lock (secret);
        ac_db[main].fail = ac_db[secret].fail = 3;
    }
    ac_open (main);
    if (shadowed)
        ac_open (secret);
    ac_peek (group ? AC_PASSWD : AC_GROUP);
    ac_db[main].fail = ac_db[secret].fail = 5;
    if (sort) {
        ck_sort (main, secret);
        ac_commit ();
        return;
    }
    if (group)
        ck_groups (silent, shadowed);
    else
        ck_users (badname, quiet);
    int changed = ac_db[main].dirty || ac_db[secret].dirty;
    if (changed)
        ac_commit ();
    if (ck_errors)
        printf (changed ? "%s: the files have been updated\n" : "%s: no changes\n", ac_prog);
    ac_exit (ck_errors ? 2 : 0);
}

/* ---- pwconv, pwunconv, grpconv, grpunconv ---- */

static void
ac_convert (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "root", BOS_REQ_ARG, 'R' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "hR:", longs, 'R', 0 };
    int group = *ac_prog == 'g', back = strstr (ac_prog, "un") != NULL, c;
    int main = group ? AC_GROUP : AC_PASSWD, secret = main + 1;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        if (c == 'h')
            ac_usage (0);
        else if (c == BOS_OPT_ERROR)
            ac_usage (2);
    if (g.noperands)
        ac_usage (2);
    ac_db[main].fail = ac_db[secret].fail = 5;
    if (back && !ac_present (secret))
        return;
    ac_lock (main);
    ac_lock (secret);
    ac_db[main].fail = ac_db[secret].fail = 1;
    ac_open (main);
    ac_open (secret);
    ac_db[main].fail = ac_db[secret].fail = 3;
    if (back) {
        for (size_t i = 0; i < ac_db[main].n; i++) {
            ac_entry *e = ac_db[main].e[i], *s = e->valid ? ac_find (secret, e->f[0]) : NULL;
            if (s)
                ac_set (main, e, 1, s->f[1]);
        }
        ac_db[main].dirty = 1;
        ac_db[secret].dirty = 0;
        if (ac_store (main) < 0)
            ac_die (3, "failure while writing changes to %s", ac_db[main].path);
        if (unlink (ac_db[secret].path) < 0)
            ac_die (3, "cannot delete %s", ac_db[secret].path);
        return;
    }
    for (size_t i = 0; i < ac_db[secret].n; i++) {
        ac_entry *s = ac_db[secret].e[i];
        if (s->valid && *s->text != '+' && *s->text != '-' && !ac_find (main, s->f[0])) {
            ac_remove (secret, s);
            i--;
        }
    }
    for (size_t i = 0; i < ac_db[main].n; i++) {
        ac_entry *e = ac_db[main].e[i], *s;
        if (!e->valid || *e->text == '+' || *e->text == '-')
            continue;
        s = ac_find (secret, e->f[0]);
        if (!s && !group)
            ac_new_shadow (e->f[0], e->f[1], 1);
        else if (!s) {
            s = ac_new (secret);
            ac_set (secret, s, SG_NAME, e->f[0]);
            ac_set (secret, s, SG_PASS, e->f[1]);
        } else if (strcmp (e->f[1], "x")) {
            ac_set (secret, s, 1, e->f[1]);
            if (!group)
                ac_set_number (secret, s, SP_LAST, ac_today ());
        }
        if (group && strcmp (s->f[SG_MEMBERS], e->f[GR_MEMBERS]))
            ac_set (secret, s, SG_MEMBERS, e->f[GR_MEMBERS]);
        if (strcmp (e->f[1], "x") || !ac_db[secret].exists)
            ac_set (main, e, 1, "x");
    }
    ac_db[main].dirty |= group && ac_db[main].exists;
    ac_db[secret].dirty |= group || !ac_db[secret].exists;
    ac_commit ();
}

/* ---- vipw and vigr ---- */

static char *
vp_read (const char *path, size_t *size)
{
    FILE *in = fopen (path, "re");
    char *text = NULL;
    size_t cap = 0, n = 0, got;
    if (!in)
        return NULL;
    do {
        if (n + 1 >= cap && !(text = realloc (text, cap = cap * 2 + 65536)))
            ac_die (1, "%s", strerror (ENOMEM));
        got = fread (text + n, 1, cap - n - 1, in);
        n += got;
    } while (got);
    fclose (in);
    *size = n;
    return text;
}

static void vp_end (const char *, const char *, int) __attribute__ ((noreturn));
static void
vp_end (const char *path, const char *edit, int status)
{
    if (edit)
        unlink (edit);
    printf ("%s: %s is unchanged\n", ac_prog, path);
    ac_exit (status);
}

static void
ac_vipw (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "group", BOS_NO_ARG, 'g' }, { "help", BOS_NO_ARG, 'h' }, { "passwd", BOS_NO_ARG, 'p' },
        { "quiet", BOS_NO_ARG, 'q' }, { "root", BOS_REQ_ARG, 'R' }, { "shadow", BOS_NO_ARG, 's' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "ghpqR:s", longs, 'R', 0 };
    int c, group = !strcmp (ac_prog, "vigr"), secret = 0, quiet = 0, status;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'g': group = 1; break;
        case 'p': group = 0; break;
        case 'q': quiet = 1; break;
        case 's': secret = 1; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (g.noperands)
        ac_usage (2);
    int which = (group ? AC_GROUP : AC_PASSWD) + secret;
    ac_file *d = &ac_db[which];
    struct stat st;
    size_t before, after;
    ac_present (which);
    if (stat (d->path, &st) < 0) {
        ac_say ("%s: %s", d->path, strerror (errno));
        vp_end (d->path, NULL, 1);
    }
    if (!ac_lock_all (d->path) || !ac_lock_file (d->path, &d->lock)) {
        ac_say ("Couldn't lock file: %s", strerror (errno));
        vp_end (d->path, NULL, 5);
    }
    char *edit = ac_text ("%s.edit", d->path), *old = vp_read (d->path, &before);
    FILE *out = old ? ac_create (edit, &st) : NULL;
    if (!out) {
        ac_say ("Couldn't make backup: %s", strerror (errno));
        vp_end (d->path, NULL, 1);
    }
    fwrite (old, 1, before, out);
    if (ac_finish (out) < 0) {
        ac_say ("%s: %s", edit, strerror (errno));
        vp_end (d->path, edit, 1);
    }
    struct stat first, last;
    if (stat (edit, &first) < 0)
        first = st;
    const char *editor = getenv ("VISUAL");
    if (!editor)
        editor = getenv ("EDITOR");
    if (!editor)
        editor = find_user_command ("sensible-editor") ? "sensible-editor" : "vi";
    fflush (stdout);
    pid_t pid = fork ();
    if (!pid) {
        /* The editor may be a command with options, or one of this shell. */
        for (int i = 0; i < AC_FILES; i++)
            ac_db[i].lock = NULL;
        bos_pipe_as_given ();
        char *line = savestring (ac_text ("%s %s", editor, edit));
        subshell_environment |= SUBSHELL_FORK;
        status = parse_and_execute (line, ac_prog, SEVAL_NOHIST);
        fflush (stdout);
        _exit (status);
    }
    if (pid < 0) {
        ac_say ("fork: %s", strerror (errno));
        vp_end (d->path, edit, 1);
    }
    signal (SIGINT, SIG_IGN);
    signal (SIGQUIT, SIG_IGN);
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (WIFSIGNALED (status)) {
        ac_say ("%s killed by signal %d", editor, WTERMSIG (status));
        vp_end (d->path, edit, 1);
    }
    if (WEXITSTATUS (status)) {
        ac_say ("%s returned with status %d", editor, WEXITSTATUS (status));
        vp_end (d->path, edit, WEXITSTATUS (status));
    }
    char *new = vp_read (edit, &after);
    if (!new) {
        ac_say ("%s: %s", edit, strerror (errno));
        vp_end (d->path, NULL, 1);
    }
    if (stat (edit, &last) == 0 && before == after && !memcmp (old, new, before)
        && first.st_mtim.tv_sec == last.st_mtim.tv_sec && first.st_mtim.tv_nsec == last.st_mtim.tv_nsec) {
        if (quiet) {
            unlink (edit);
            ac_exit (0);
        }
        vp_end (d->path, edit, 0);
    }
    /* An editor may have made the file anew: it gets its owner and mode. */
    if (ac_backup (d->path, &st) < 0 || !(out = ac_create (ac_text ("%s+", d->path), &st))) {
        ac_say ("can't restore %s: %s (your changes are in %s)", d->path, strerror (errno), edit);
        ac_exit (1);
    }
    fwrite (new, 1, after, out);
    if (ac_finish (out) < 0 || rename (ac_text ("%s+", d->path), d->path) < 0) {
        ac_say ("can't restore %s: %s (your changes are in %s)", d->path, strerror (errno), edit);
        unlink (ac_text ("%s+", d->path));
        ac_exit (1);
    }
    unlink (edit);
    printf ("You have modified %s.\nYou may need to modify %s for consistency.\n"
            "Please use the command '%s%s' to do so.\n",
            d->path, ac_db[secret ? which - 1 : which + 1].path ? ac_db[secret ? which - 1 : which + 1].path
                                                               : ac_db[secret ? which - 1 : which + 1].name,
            group ? "vigr" : "vipw", secret ? "" : " -s");
}

/* ---- expiry ---- */

static void
ac_expiry (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "check", BOS_NO_ARG, 'c' }, { "force", BOS_NO_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "cfh", longs, 0, 0 };
    extern int passwd_builtin (WORD_LIST *) __attribute__ ((weak));
    int c, check = 0, force = 0, state = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'c': check = 1; break;
        case 'f': force = 1; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (check && force)
        ac_usage_die (2, "options %s and %s conflict", "-c", "-f");
    if (!check && !force)
        ac_usage (2);
    if (g.noperands)
        ac_usage_die (2, "unexpected argument: %s", g.operands[0]);
    ac_peek (AC_PASSWD);
    ac_peek (AC_SHADOW);
    ac_entry *e = ac_find_id (AC_PASSWD, getuid ()), *s;
    if (!e)
        ac_die (10, "Cannot determine your user name.");
    if (!(s = ac_find (AC_SHADOW, e->f[PW_NAME])))
        return;
    long f[9], today = ac_today ();
    for (int k = SP_LAST; k <= SP_EXPIRE; k++)
        ac_days (s->f[k], &f[k]);
    int ages = f[SP_LAST] > 0 && f[SP_MAX] >= 0 && f[SP_MAX] < 10000;
    if (f[SP_EXPIRE] >= 0 && today >= f[SP_EXPIRE])
        state = 3;
    else if (f[SP_LAST] == 0)
        state = 1;
    else if (ages && f[SP_INACT] >= 0 && today > f[SP_LAST] + f[SP_MAX] + f[SP_INACT])
        state = 2;
    else if (ages && today > f[SP_LAST] + f[SP_MAX])
        state = 1;
    if (check) {
        if (f[SP_LAST] == 0 && state == 1)
            puts ("You must change your password.");
        long left = f[SP_LAST] + f[SP_MAX] - today;
        if (!state && ages && f[SP_WARN] >= 0 && left <= f[SP_WARN]) {
            if (left > 1)
                printf ("Your password will expire in %ld days.\n", left);
            else
                puts (left ? "Your password will expire tomorrow." : "Your password will expire today.");
        }
        ac_exit (state);
    }
    if (!state)
        return;
    static const char *const words[] = { "", "Your password has expired.", "Your password is inactive.",
                                         "Your login has expired." };
    fputs (words[state], stdout);
    if (state > 1) {
        puts ("  Contact the system administrator.");
        ac_exit (1);
    }
    puts ("  Choose a new password.");
    fflush (stdout);
    if (!passwd_builtin)
        ac_exit (1);
    this_command_name = "passwd";
    ac_exit (passwd_builtin (NULL) ? 1 : 0);
}

#endif
