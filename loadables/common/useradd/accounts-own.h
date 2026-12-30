/* SPDX-License-Identifier: MIT */
/* chsh and chfn; a part of useradd.c.

   Root's changes are made here. An ordinary user can change only their own
   entry, and only through the service of `passwd serve', whose client is
   `passwd chsh' and `passwd chfn' (docs/password-service.md). */

enum { AO_NAME, AO_ROOM, AO_WORK, AO_HOME, AO_OTHER, AO_FIELDS };
#define AO_LONGEST 80

/* The entry that is to change: that of the operand, or the caller's own. */
static ac_entry *
ao_entry (const char *name)
{
    if (name && !ac_good_name (name, AC_USER_MAX))
        ac_die (1, "Provided user name is not a valid name");
    ac_peek (AC_PASSWD);
    ac_entry *e = name ? ac_find (AC_PASSWD, name) : ac_find_id (AC_PASSWD, getuid ());
    if (!e && name)
        ac_die (1, "user '%s' does not exist", name);
    if (!e)
        ac_die (1, "Cannot determine your user name.");
    return e;
}

/* Leave the rest to the client of the service. */
static void ao_ask_service (WORD_LIST *) __attribute__ ((noreturn));
static void
ao_ask_service (WORD_LIST *words)
{
    extern int passwd_builtin (WORD_LIST *) __attribute__ ((weak));
    if (!passwd_builtin)
        ac_die (1, "Permission denied.");
    this_command_name = "passwd";
    ac_exit (passwd_builtin (make_word_list (make_word (ac_prog), words)));
}

/* -1: TEXT holds a character of WRONG or a control character; 1: one outside
   ASCII. */
static int
ao_kind (const char *text, const char *wrong)
{
    int kind = 0;
    for (const unsigned char *p = (const unsigned char *) text; *p; p++)
        if (*p < 32 || *p == 127 || strchr (wrong, *p))
            return -1;
        else if (*p > 127)
            kind = 1;
    return kind;
}

/* Ask for a new value. A line that is empty or not complete leaves the old
   one, a line of blanks makes it empty. */
static void
ao_ask (const char *prompt, const char **value)
{
    char line[200], *end, *start = line;
    printf ("\t%s [%s]: ", prompt, *value);
    fflush (stdout);
    if (!fgets (line, sizeof line, stdin) || !(end = strchr (line, '\n')) || end == line)
        return;
    while (end > start && isspace ((unsigned char) end[-1]))
        end--;
    *end = '\0';
    while (isspace ((unsigned char) *start))
        start++;
    *value = ac_text ("%s", start);
}

/* Lock the file and give field FIELD of the user NAME its new value. */
static void
ao_change (const char *name, int field, const char *value)
{
    ac_forget ();
    ac_take (AC_PASSWD);
    if (!ac_find (AC_PASSWD, name))
        ac_die (1, "user '%s' does not exist in %s", name, ac_db[AC_PASSWD].path);
    ac_set (AC_PASSWD, ac_change (AC_PASSWD, name), field, value);
    ac_db[AC_PASSWD].dirty = 1;
    ac_commit ();
}

/* Whether SHELL is in /etc/shells: on each line the text from the first "/" to
   a blank or "#". Without the file there is only /bin/sh. */
static int
ao_shell_listed (const char *shell)
{
    FILE *in = fopen ("/etc/shells", "re");
    char *line = NULL;
    size_t size = 0;
    int found = !in && !strcmp (shell, "/bin/sh");
    while (in && !found && getline (&line, &size, in) >= 0) {
        char *start = line + strcspn (line, "/#");
        start[strcspn (start, " \t\r\n\v\f#")] = '\0';
        found = *start && !strcmp (start, shell);
    }
    if (in)
        fclose (in);
    free (line);
    return found;
}

/* Whether an ordinary user may have it. */
static int
ao_shell_usable (const char *shell)
{
    return access (shell, X_OK) == 0 && ao_shell_listed (shell);
}

static void
ac_chsh (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "root", BOS_REQ_ARG, 'R' }, { "shell", BOS_REQ_ARG, 's' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "hR:s:", longs, 'R', 0 };
    const char *shell = NULL;
    int c;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 's': shell = g.optarg; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (g.noperands > 1)
        ac_usage (2);
    ac_db[AC_PASSWD].fail = 1;
    ac_entry *e = ao_entry (g.noperands ? g.operands[0] : NULL);
    const char *name = ac_text ("%s", e->f[PW_NAME]);
    if (getuid ()) {
        if (ac_id (e, PW_UID) != getuid () || !ao_shell_usable (e->f[PW_SHELL])) {
            fprintf (stderr, "You may not change the shell for '%s'.\n", name);
            ac_exit (1);
        }
        ao_ask_service (shell ? make_word_list (make_word (shell), NULL) : NULL);
    }
    if (!shell) {
        shell = e->f[PW_SHELL];
        printf ("Changing the login shell for %s\nEnter the new value, or press ENTER for the default\n", name);
        ao_ask ("Login Shell", &shell);
    }
    if (ao_kind (shell, ":,=") != 0)
        ac_die (1, "Invalid entry: %s", shell);
    if (*shell && !ao_shell_usable (shell))
        ac_say ("Warning: %s is an invalid shell", shell);
    if (*shell && access (shell, F_OK) < 0)
        ac_say ("Warning: %s does not exist", shell);
    else if (*shell && access (shell, X_OK) < 0)
        ac_say ("Warning: %s is not executable", shell);
    ao_change (name, PW_SHELL, shell);
    ac_log ("changed user '%s' shell to '%s'", name, shell);
}

/* Split TEXT at its commas into four fields. A part with a "=" among them
   goes to KEPT, what follows them to REST. */
static void
ao_split (const char *text, const char *field[AO_FIELDS], const char **kept, const char **rest)
{
    char *left = ac_text ("%s", text);
    int have = 0;
    *kept = *rest = "";
    while (left && have < AO_OTHER) {
        char *part = strsep (&left, ",");
        if (strchr (part, '='))
            *kept = **kept ? ac_text ("%s,%s", *kept, part) : part;
        else
            field[have++] = part;
    }
    while (have < AO_OTHER)
        field[have++] = "";
    if (left)
        *rest = left;
}

/* Whether an ordinary user may change the field of OPTION. */
static int
ao_allowed (int option)
{
    const char *may = ac_get ("CHFN_RESTRICT");
    may = !may ? "" : !strcmp (may, "yes") ? "rwh" : !strcmp (may, "no") ? "frwh" : may;
    return option != 'o' && strchr (may, option);
}

static void
ac_chfn (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "full-name", BOS_REQ_ARG, 'f' }, { "home-phone", BOS_REQ_ARG, 'h' }, { "other", BOS_REQ_ARG, 'o' },
        { "room", BOS_REQ_ARG, 'r' }, { "root", BOS_REQ_ARG, 'R' }, { "help", BOS_NO_ARG, 'u' },
        { "work-phone", BOS_REQ_ARG, 'w' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "f:h:o:r:R:uw:", longs, 'R', 0 };
    static const struct { char option; const char *prompt, *name; } part[AO_FIELDS] = {
        { 'f', "Full Name", "name" }, { 'r', "Room Number", "room number" }, { 'w', "Work Phone", "work phone" },
        { 'h', "Home Phone", "home phone" }, { 'o', "Other", NULL },
    };
    const char *new[AO_FIELDS] = { NULL }, *old[AO_FIELDS], *kept, *rest;
    int c, given = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1) {
        if (c == 'u')
            ac_usage (0);
        if (c == BOS_OPT_ERROR)
            ac_usage (2);
        for (int i = 0; i < AO_FIELDS; i++)
            if (part[i].option == c) {
                if (getuid () && !ao_allowed (c))
                    ac_die (1, "Permission denied.");
                new[i] = g.optarg;
                given = 1;
            }
    }
    ac_db[AC_PASSWD].fail = 1;
    ac_entry *e = ao_entry (g.noperands ? g.operands[0] : NULL);
    const char *name = ac_text ("%s", e->f[PW_NAME]);
    if (getuid ()) {
        WORD_LIST *words = NULL;
        if (ac_id (e, PW_UID) != getuid ())
            ac_die (1, "Permission denied.");
        for (int i = AO_OTHER; i-- > 0;)
            if (new[i])
                words = make_word_list (make_word ((char[]) { part[i].option, 0 }),
                                        make_word_list (make_word (new[i]), words));
        ao_ask_service (words);
    }
    ao_split (e->f[PW_GECOS], old, &kept, &rest);
    old[AO_OTHER] = *kept && *rest ? ac_text ("%s,%s", kept, rest) : *kept ? kept : rest;
    if (new[AO_OTHER] && *kept)
        new[AO_OTHER] = *new[AO_OTHER] ? ac_text ("%s,%s", new[AO_OTHER], kept) : kept;
    for (int i = 0; i < AO_FIELDS; i++)
        if (!new[i])
            new[i] = old[i];
    if (!given) {
        printf ("Changing the user information for %s\nEnter the new value, or press ENTER for the default\n", name);
        for (int i = 0; i < AO_FIELDS; i++)
            ao_ask (part[i].prompt, &new[i]);
    }
    size_t length = 0;
    for (int i = 0; i < AO_FIELDS; i++) {
        int kind = ao_kind (new[i], i == AO_OTHER ? ":" : ":,="), phone = i == AO_WORK || i == AO_HOME;
        length += strlen (new[i]);
        if (i == AO_OTHER && kind)
            ac_say (kind < 0 ? "'%s' contains illegal characters" : "'%s' contains non-ASCII characters", new[i]);
        else if (kind > 0 && !phone)
            ac_say ("%s with non-ASCII characters: '%s'", part[i].name, new[i]);
        else if (kind)
            ac_say ("invalid %s: '%s'", part[i].name, new[i]);
        if (kind < 0 || (kind && phone))
            ac_exit (1);
    }
    if (length > AO_LONGEST)
        ac_die (1, "fields too long");
    ao_change (name, PW_GECOS, ac_text ("%s,%s,%s,%s%s%s", new[AO_NAME], new[AO_ROOM], new[AO_WORK], new[AO_HOME],
                                        *new[AO_OTHER] ? "," : "", new[AO_OTHER]));
    ac_log ("changed user '%s' information", name);
}
