/* SPDX-License-Identifier: MIT */
/* groupadd, groupmod, groupdel, gpasswd, chpasswd and chgpasswd; a part of
   useradd.c. */
#ifndef BASHOS_ACCOUNTS_GROUPS_H
#define BASHOS_ACCOUNTS_GROUPS_H

#include <termios.h>

/* The members of -U: each must be a user. */
static void
ag_check_members (const char *members)
{
    char *word;
    ac_peek (AC_PASSWD);
    for (const char *at = members; (word = ac_list_next (&at));)
        if (!ac_find (AC_PASSWD, word)) {
            fflush (stdout);
            fprintf (stderr, "Invalid member username %s\n", word);
            ac_exit (10);
        }
}

static void
ac_groupadd (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "force", BOS_NO_ARG, 'f' }, { "gid", BOS_REQ_ARG, 'g' }, { "help", BOS_NO_ARG, 'h' },
        { "key", BOS_REQ_ARG, 'K' }, { "non-unique", BOS_NO_ARG, 'o' }, { "password", BOS_REQ_ARG, 'p' },
        { "system", BOS_NO_ARG, 'r' }, { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' },
        { "users", BOS_REQ_ARG, 'U' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "fg:hK:op:rR:P:U:", longs, 'R', 1 };
    const char *password = NULL, *members = NULL;
    unsigned long gid = AC_NONE;
    int c, force = 0, same = 0, system = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'f': force = 1; break;
        case 'g':
            if (!ac_number (g.optarg, &gid))
                ac_die (3, "invalid group ID '%s'", g.optarg);
            break;
        case 'K': ac_setting_option (g.optarg); break;
        case 'o': same = 1; break;
        case 'p': password = g.optarg; break;
        case 'r': system = 1; break;
        case 'U': members = g.optarg; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (g.noperands != 1 || (same && gid == AC_NONE))
        ac_usage (2);
    const char *name = g.operands[0];
    if (!ac_good_name (name, AC_GROUP_MAX))
        ac_die (3, "'%s' is not a valid group name", name);
    ac_peek (AC_GROUP);
    if (ac_find (AC_GROUP, name)) {
        if (force)
            ac_exit (0);
        ac_die (9, "group '%s' already exists", name);
    }
    if (gid != AC_NONE && !same && ac_find_id (AC_GROUP, gid)) {
        if (!force)
            ac_die (4, "GID '%lu' already exists", gid);
        gid = AC_NONE;
    }
    if (members)
        ag_check_members (members);
    ac_forget ();
    ac_take_all (0, 0, 10, 10, 0, 0);
    if (ac_find (AC_GROUP, name))
        ac_die (9, "group '%s' already exists", name);
    if (gid == AC_NONE && !ac_free_id (AC_GROUP, system, AC_NONE, &gid))
        ac_exit (4);
    ac_entry *e = ac_new (AC_GROUP);
    ac_set (AC_GROUP, e, GR_NAME, name);
    ac_set (AC_GROUP, e, GR_PASS, "x");
    ac_set (AC_GROUP, e, GR_GID, ac_text ("%lu", gid));
    if (members)
        ac_set (AC_GROUP, e, GR_MEMBERS, members);
    if (ac_db[AC_GSHADOW].exists) {
        e = ac_new (AC_GSHADOW);
        ac_set (AC_GSHADOW, e, SG_NAME, name);
        ac_set (AC_GSHADOW, e, SG_PASS, password ? password : "!");
        if (members)
            ac_set (AC_GSHADOW, e, SG_MEMBERS, members);
    }
    ac_log ("new group: name=%s, GID=%lu", name, gid);
    ac_commit ();
}

static void
ac_groupmod (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "append", BOS_NO_ARG, 'a' }, { "gid", BOS_REQ_ARG, 'g' }, { "help", BOS_NO_ARG, 'h' },
        { "new-name", BOS_REQ_ARG, 'n' }, { "non-unique", BOS_NO_ARG, 'o' }, { "password", BOS_REQ_ARG, 'p' },
        { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' }, { "users", BOS_REQ_ARG, 'U' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "ag:hn:op:R:P:U:", longs, 'R', 1 };
    const char *password = NULL, *members = NULL, *new = NULL;
    unsigned long gid = AC_NONE;
    int c, same = 0, append = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': append = 1; break;
        case 'g':
            if (!ac_number (g.optarg, &gid))
                ac_die (3, "invalid group ID '%s'", g.optarg);
            break;
        case 'n': new = g.optarg; break;
        case 'o': same = 1; break;
        case 'p': password = g.optarg; break;
        case 'U': members = g.optarg; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (g.noperands != 1 || (same && gid == AC_NONE))
        ac_usage (2);
    const char *name = g.operands[0];
    ac_peek (AC_GROUP);
    ac_entry *e = ac_find (AC_GROUP, name);
    if (!e)
        ac_die (6, "group '%s' does not exist", name);
    unsigned long old = ac_id (e, GR_GID);
    if (gid == old)
        gid = AC_NONE;
    if (new && !strcmp (new, name))
        new = NULL;
    if (gid != AC_NONE && !same && ac_find_id (AC_GROUP, gid))
        ac_die (4, "GID '%lu' already exists", gid);
    if (new && !ac_good_name (new, AC_GROUP_MAX))
        ac_die (3, "invalid group name '%s'", new);
    if (new && ac_find (AC_GROUP, new))
        ac_die (9, "group '%s' already exists", new);
    if (members)
        ag_check_members (members);
    ac_forget ();
    ac_take_all (gid != AC_NONE ? 1 : 0, 0, 10, 10, 0, 0);
    if (!ac_find (AC_GROUP, name))
        ac_die (6, "group '%s' does not exist", name);
    if (!(e = ac_only (AC_GROUP, name))) {
        if (new)
            ac_die (10, "cannot remove entry '%s' from %s", new, ac_db[AC_GROUP].path);
        ac_die (10, "failed to prepare the new %s entry '%s'", ac_db[AC_GROUP].path, name);
    }
    ac_entry *s = ac_find (AC_GSHADOW, name);
    if (s)
        s = ac_change (AC_GSHADOW, name);
    if (password && ac_db[AC_GSHADOW].exists && !s && !strcmp (e->f[GR_PASS], "x")) {
        s = ac_new (AC_GSHADOW);
        ac_set (AC_GSHADOW, s, SG_NAME, name);
        ac_set (AC_GSHADOW, s, SG_MEMBERS, e->f[GR_MEMBERS]);
    }
    if (password) {
        if (s)
            ac_set (AC_GSHADOW, s, SG_PASS, password);
        if (!s || strcmp (e->f[GR_PASS], "x"))
            ac_set (AC_GROUP, e, GR_PASS, password);
    }
    if (members) {
        const char *text = members;
        if (append) {
            char *word;
            text = e->f[GR_MEMBERS];
            for (const char *at = members; (word = ac_list_next (&at));)
                if (!ac_list_has (text, word))
                    text = ac_list_add (text, word);
        }
        ac_set (AC_GROUP, e, GR_MEMBERS, text);
        if (s)
            ac_set (AC_GSHADOW, s, SG_MEMBERS, text);
    }
    if (new) {
        ac_set (AC_GROUP, e, GR_NAME, new);
        if (s)
            ac_set (AC_GSHADOW, s, SG_NAME, new);
    }
    if (gid != AC_NONE) {
        char *number = ac_text ("%lu", gid);
        ac_set (AC_GROUP, e, GR_GID, number);
        for (size_t i = 0; i < ac_db[AC_PASSWD].n; i++) {
            ac_entry *u = ac_db[AC_PASSWD].e[i];
            if (u->valid && ac_id (u, PW_GID) == old)
                ac_set (AC_PASSWD, u, PW_GID, number);
        }
    }
    ac_db[AC_GROUP].dirty = 1;
    ac_log ("group changed in %s (group %s/%lu)", ac_db[AC_GROUP].path, name, old);
    ac_commit ();
}

static void
ac_groupdel (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' },
        { "force", BOS_NO_ARG, 'f' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "hfR:P:", longs, 'R', 1 };
    int c, force = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'f': force = 1; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (g.noperands != 1)
        ac_usage (2);
    const char *name = g.operands[0];
    ac_peek (AC_GROUP);
    ac_peek (AC_PASSWD);
    ac_entry *e = ac_find (AC_GROUP, name), *user;
    if (!e)
        ac_die (6, "group '%s' does not exist", name);
    if (!force && (user = ac_primary_of_any (ac_id (e, GR_GID))))
        ac_die (8, "cannot remove the primary group of user '%s'", user->f[PW_NAME]);
    ac_forget ();
    ac_take_all (0, 0, 10, 10, 0, 0);
    if (!ac_find (AC_GROUP, name))
        ac_die (6, "group '%s' does not exist", name);
    for (int which = AC_GROUP; which <= AC_GSHADOW; which++)
        if (ac_find (which, name)) {
            if (!(e = ac_only (which, name)))
                ac_die (10, "cannot remove entry '%s' from %s", name, ac_db[which].path);
            ac_remove (which, e);
        }
    ac_log ("group '%s' removed", name);
    ac_commit ();
}

/* ---- gpasswd ---- */

static struct termios gp_before;

static void
gp_restore (int sig)
{
    tcsetattr (0, TCSAFLUSH, &gp_before);
    ac_unlock ();
    signal (sig, SIG_DFL);
    raise (sig);
}

/* A line from the terminal, not shown. */
static char *
gp_ask (const char *prompt)
{
    struct termios quiet;
    char line[4096];
    if (tcgetattr (0, &gp_before) < 0) {
        fputs (prompt, stderr);
        return NULL;
    }
    signal (SIGINT, gp_restore);
    signal (SIGTERM, gp_restore);
    signal (SIGHUP, gp_restore);
    signal (SIGQUIT, gp_restore);
    quiet = gp_before;
    quiet.c_lflag &= ~(tcflag_t) (ECHO | ECHOE | ECHOK);
    quiet.c_lflag |= ECHONL;
    tcsetattr (0, TCSAFLUSH, &quiet);
    /* Asked once nothing typed is shown or thrown away any more. */
    fputs (prompt, stderr);
    fflush (stderr);
    char *got = NULL;
    size_t n = 0;
    ssize_t k = 0;
    while (n < sizeof line - 1 && (k = read (0, line + n, 1)) == 1 && line[n] != '\n')
        n++;
    tcsetattr (0, TCSAFLUSH, &gp_before);
    if (k == 1) {
        line[n] = 0;
        got = ac_text ("%s", line);
    }
    explicit_bzero (line, sizeof line);
    return got;
}

static void
ac_gpasswd (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "add", BOS_REQ_ARG, 'a' }, { "administrators", BOS_REQ_ARG, 'A' }, { "delete", BOS_REQ_ARG, 'd' },
        { "help", BOS_NO_ARG, 'h' }, { "members", BOS_REQ_ARG, 'M' }, { "root", BOS_REQ_ARG, 'Q' },
        { "remove-password", BOS_NO_ARG, 'r' }, { "restrict", BOS_NO_ARG, 'R' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "a:A:d:hM:Q:rR", longs, 'Q', 0 };
    const char *user = NULL, *admins = NULL, *members = NULL, *password = NULL;
    int c, action = 0, exclusive = 0;
    char *word;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    ac_peek (AC_PASSWD);
    if (!ac_find_id (AC_PASSWD, getuid ()))
        ac_die (1, "Cannot determine your user name.");
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': case 'd':
            user = g.optarg;
            if (c == 'a' && !ac_find (AC_PASSWD, user))
                ac_die (3, "user '%s' does not exist", user);
            /* fall through */
        case 'r': case 'R':
            action = c;
            exclusive++;
            break;
        case 'A': case 'M':
            for (const char *at = *g.optarg ? g.optarg : NULL; (word = ac_list_next (&at));)
                if (!ac_find (AC_PASSWD, word))
                    ac_die (3, "user '%s' does not exist", word);
            if (c == 'A') {
                if (!ac_present (AC_GSHADOW))
                    ac_die (17, "shadow group passwords required for -A");
                admins = g.optarg;
            } else
                members = g.optarg;
            break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (exclusive + (admins || members) > 1 || g.noperands != 1)
        ac_usage (2);
    const char *name = g.operands[0];
    ac_db[AC_GROUP].fail = ac_db[AC_GSHADOW].fail = 1;
    ac_open (AC_GROUP);
    ac_entry *e = ac_find (AC_GROUP, name), *s;
    if (!e)
        ac_die (3, "group '%s' does not exist in %s", name, ac_db[AC_GROUP].path);
    if (ac_present (AC_GSHADOW) && ac_read (AC_GSHADOW) < 0)
        ac_die (1, getuid () ? "Permission denied." : "cannot open %s", ac_db[AC_GSHADOW].path);
    if (getuid ()) {
        /* Its administrators may do all but -A and -M. */
        ac_entry *me = ac_find_id (AC_PASSWD, getuid ());
        s = ac_find (AC_GSHADOW, name);
        if (admins || members || !me || !s || !ac_list_has (s->f[SG_ADMINS], me->f[PW_NAME]))
            ac_die (1, "Permission denied.");
    }
    if (action == 'a')
        printf ("Adding user %s to group %s\n", user, name);
    if (action == 'd') {
        printf ("Removing user %s from group %s\n", user, name);
        s = ac_find (AC_GSHADOW, name);
        if (!ac_list_has (e->f[GR_MEMBERS], user) && !(s && ac_list_has (s->f[SG_MEMBERS], user)))
            ac_die (3, "user '%s' is not a member of '%s'", user, name);
    }
    if (!action && !admins && !members) {
        if (!isatty (0) || !isatty (1))
            ac_die (1, "Not a tty");
        printf ("Changing the password for group %s\n", name);
        fflush (stdout);
        for (int tries = 0; !password; tries++) {
            char *first = gp_ask ("New Password: "), *again;
            if (!first)
                ac_exit (1);
            if (!(again = gp_ask ("Re-enter new password: ")))
                ac_exit (1);
            if (!strcmp (first, again))
                password = ac_hash (first);
            explicit_bzero (first, strlen (first));
            explicit_bzero (again, strlen (again));
            if (!password) {
                if (tries == 2)
                    ac_die (1, "Try again later");
                puts ("They don't match; try again");
            }
        }
    }
    ac_forget ();
    ac_lock (AC_GROUP);
    int shadowed = ac_present (AC_GSHADOW);
    if (shadowed)
        ac_lock (AC_GSHADOW);
    ac_open (AC_GROUP);
    if (shadowed)
        ac_open (AC_GSHADOW);
    if (!ac_find (AC_GROUP, name))
        ac_die (3, "group '%s' does not exist in %s", name, ac_db[AC_GROUP].path);
    e = ac_change (AC_GROUP, name);
    if (shadowed) {
        if ((s = ac_find (AC_GSHADOW, name)))
            s = ac_change (AC_GSHADOW, name);
        else {
            s = ac_new (AC_GSHADOW);
            ac_set (AC_GSHADOW, s, SG_NAME, name);
            ac_set (AC_GSHADOW, s, SG_PASS, e->f[GR_PASS]);
            ac_set (AC_GSHADOW, s, SG_MEMBERS, e->f[GR_MEMBERS]);
            ac_set (AC_GROUP, e, GR_PASS, "x");
        }
    } else
        s = NULL;
    if (action == 'a')
        ac_join (e, user);
    else if (action == 'd') {
        ac_set (AC_GROUP, e, GR_MEMBERS, ac_list_drop (e->f[GR_MEMBERS], user));
        if (s)
            ac_set (AC_GSHADOW, s, SG_MEMBERS, ac_list_drop (s->f[SG_MEMBERS], user));
    } else if (action || password) {
        const char *new = password ? password : action == 'r' ? "" : "!";
        if (s)
            ac_set (AC_GSHADOW, s, SG_PASS, new);
        else
            ac_set (AC_GROUP, e, GR_PASS, new);
    }
    if (admins)
        ac_set (AC_GSHADOW, s, SG_ADMINS, admins);
    if (members) {
        ac_set (AC_GROUP, e, GR_MEMBERS, members);
        if (s)
            ac_set (AC_GSHADOW, s, SG_MEMBERS, members);
    }
    ac_db[AC_GROUP].dirty = 1;
    ac_db[AC_GSHADOW].dirty |= s != NULL;
    ac_log ("group %s changed", name);
    ac_commit ();
}

/* ---- chpasswd and chgpasswd ---- */

static void
ac_chpasswd (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "crypt-method", BOS_REQ_ARG, 'c' }, { "encrypted", BOS_NO_ARG, 'e' }, { "help", BOS_NO_ARG, 'h' },
        { "md5", BOS_NO_ARG, 'm' }, { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' },
        { "sha-rounds", BOS_REQ_ARG, 's' }, { NULL, 0, 0 }
    };
    int group = !strcmp (ac_prog, "chgpasswd");
    struct bos_longopt own[8];
    int k = 0;
    for (int i = 0; i < 8; i++)
        if (!group || !longs[i].name || longs[i].val != 'P')
            own[k++] = longs[i];
    const ac_options options = { group ? "c:ehmR:s:" : "c:ehmR:P:s:", own, 'R', !group };
    const char *method = NULL;
    long rounds = 0;
    int c, given = 0, plain = 0, counted = 0, bad = 0, line = 0;
    char *text = NULL;
    size_t size = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'c': method = g.optarg; given |= 1; break;
        case 'e': plain = 1; given |= 2; break;
        case 'm': given |= 4; break;
        case 's':
            if (group && !method)
                ac_usage_die (2, "no crypt method defined");
            counted = 1;
            if (!ac_days (g.optarg, &rounds))
                rounds = 0;
            break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (counted && !(given & 1))
        ac_usage_die (2, "-s flag is only allowed with the -c flag");
    if (given & (given - 1))
        ac_usage_die (2, "the -c, -e, and -m flags are exclusive");
    if (method && !ac_method_known (method))
        ac_usage_die (2, "unsupported crypt method: %s", method);
    if (given & 4)
        method = "MD5";
    /* Without a kind of hash a line is a change of its own, as it is with
       PAM: the good ones are made whatever the others hold. */
    int alone = !group && !given, entries = group ? AC_GROUP : AC_PASSWD, secret = entries + 1;
    if (!alone || geteuid () == 0) {
        ac_db[entries].fail = ac_db[secret].fail = 1;
        if (!alone) {
            ac_take (entries);
            ac_take (secret);
        }
    }
    while (getline (&text, &size, stdin) >= 0) {
        char *password = strchr (text, ':'), *hash;
        line++;
        text[strcspn (text, "\n")] = 0;
        if (!password || !(password = strchr (text, ':'))) {
            ac_say ("line %d: missing new password", line);
            bad = 1;
            continue;
        }
        *password++ = 0;
        if (alone && !ac_db[entries].open && geteuid () == 0) {
            ac_take (entries);
            ac_take (secret);
        }
        ac_entry *e = ac_find (entries, text), *s;
        if (alone && (!e || !*password || geteuid ())) {
            fflush (stdout);
            for (int i = 0; e && !*password && i < 3; i++)
                fputs ("No password has been supplied.\n", stderr);
            ac_say ("(user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error", text);
            ac_say ("(line %d, user %s) password not changed", line, text);
            bad = 1;
            continue;
        }
        if (!e) {
            ac_say ("line %d: %s '%s' does not exist", line, group ? "group" : "user", text);
            bad = 1;
            continue;
        }
        if (plain)
            hash = password;
        else if (alone || (group && !given))
            hash = ac_hash (password);
        else if (!(hash = ac_crypt (password, method, rounds)))
            ac_die (1, "failed to crypt password with method %s", method);
        s = ac_find (secret, text);
        if (!s && ac_db[secret].exists && !strcmp (e->f[1], "x")) {
            if (group) {
                s = ac_new (secret);
                ac_set (secret, s, SG_NAME, text);
                ac_set (secret, s, SG_MEMBERS, e->f[GR_MEMBERS]);
            } else
                s = ac_new_shadow (text, "", 1);
        } else if (s && !(s = ac_only (secret, text))) {
            ac_say ("line %d: failed to prepare the new %s entry '%s'", line, ac_db[secret].path, text);
            bad = 1;
            continue;
        }
        if (s) {
            ac_set (secret, s, 1, hash);
            if (!group)
                ac_set_number (secret, s, SP_LAST, ac_today ());
        }
        if (!s || strcmp (e->f[1], "x")) {
            if (!(e = ac_only (entries, text))) {
                ac_say ("line %d: failed to prepare the new %s entry '%s'", line, ac_db[entries].path, text);
                bad = 1;
                continue;
            }
            ac_set (entries, e, 1, hash);
        }
        if (hash != password)
            explicit_bzero (password, strlen (password));
    }
    if (text)
        explicit_bzero (text, size);
    if (bad && !alone)
        ac_die (1, "error detected, changes ignored");
    ac_commit ();
    ac_exit (bad);
}

#endif
