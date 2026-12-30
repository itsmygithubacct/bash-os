/* SPDX-License-Identifier: MIT */
/* git-by-menu.h - choosing files by hand from a menu: `git add -i` and
 * `git commit --interactive`.
 *
 * Included by git.c behind git-by-hand.h. What stands in the lists comes from
 * git commands run in children, and so does all that is done: nothing is locked
 * while a question is open, and the names chosen are handed on as they are, never
 * as patterns.
 */
#ifndef BASH_OS_GIT_BY_MENU_H
#define BASH_OS_GIT_BY_MENU_H

struct git_menu_file {
    char *path;
    char staged[48], changed[48];       /* "+1/-2" or "binary", or empty */
    int unmerged, chosen;
    size_t prefix;                      /* how much of the path is enough to name it */
};

struct git_menu_list { struct git_menu_file *files; size_t n; };

struct git_menu {
    struct git_hand hand;
    const char *const *paths;
    int n_paths;
};

static void
git_menu_free (struct git_menu_list *list)
{
    for (size_t i = 0; i < list->n; i++) free (list->files[i].path);
    free (list->files);
    memset (list, 0, sizeof *list);
}

/* The entry for PATH, made if there is none. LIST is in the order of the names. */
static struct git_menu_file *
git_menu_file (struct git_menu_list *list, const char *path)
{
    size_t low = 0, high = list->n;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        int order = strcmp (list->files[middle].path, path);
        if (!order) return &list->files[middle];
        if (order < 0) low = middle + 1;
        else high = middle;
    }
    if (!(list->n & (list->n + 1)))
        list->files = xrealloc (list->files, (2 * list->n + 2) * sizeof *list->files);
    memmove (&list->files[low + 1], &list->files[low], (list->n - low) * sizeof *list->files);
    list->n++;
    memset (&list->files[low], 0, sizeof *list->files);
    list->files[low].path = savestring (path);
    return &list->files[low];
}

/* Run WORDS with the paths behind it, and hand each NUL-ended piece it writes to
   LIST: a line of --numstat for the staged side or the other, one of ls-files -u, or
   a name. Returns its status. */
enum git_menu_piece { MENU_STAGED, MENU_CHANGED, MENU_UNMERGED, MENU_NAME };

static int
git_menu_ask (struct git_menu *menu, const char *const *words, enum git_menu_piece kind,
              struct git_menu_list *list)
{
    int n = 0;
    while (words[n]) n++;
    const char **all = xmalloc ((size_t) (n + menu->n_paths + 3) * sizeof *all);
    memcpy (all, words, (size_t) n * sizeof *all);
    all[n++] = "--";
    for (int i = 0; i < menu->n_paths; i++) all[n++] = menu->paths[i];
    if (!menu->n_paths && kind == MENU_NAME) all[n++] = ":(top)";
    all[n] = NULL;
    char *text = NULL;
    size_t len = 0;
    int status = git_hand_run (all, NULL, &text, &len);
    free (all);
    for (size_t at = 0; !status && at < len; at += strlen (text + at) + 1) {
        char *piece = text + at, *path = piece;
        if (kind != MENU_NAME) {
            /* A tab can be in the name too, so the fields are counted. */
            char *field = strchr (piece, '\t');
            if (field && kind != MENU_UNMERGED) field = strchr (field + 1, '\t');
            path = field ? field + 1 : NULL;
        }
        if (!path || !*path) continue;
        struct git_menu_file *file = git_menu_file (list, path);
        if (kind == MENU_UNMERGED) file->unmerged = 1;
        else if (kind != MENU_NAME) {
            char *side = kind == MENU_STAGED ? file->staged : file->changed;
            char *gone = strchr (piece, '\t') + 1;
            if (*piece == '-') strcpy (side, "binary");
            else snprintf (side, sizeof file->staged, "+%.*s/-%.*s", (int) strcspn (piece, "\t"), piece,
                           (int) strcspn (gone, "\t"), gone);
        }
    }
    free (text);
    return status;
}

static int git_menu_do (const char *const *words, const struct git_menu_list *list, char **out,
                        size_t *len);

/* Find out what is staged and what has changed. */
static int
git_menu_look (struct git_menu *menu, struct git_menu_list *list)
{
    static const char *const other[] = { "diff-files", "--numstat", "-z",
                                         "--ignore-submodules=dirty", NULL };
    static const char *const left[] = { "ls-files", "-u", "-z", "--full-name", NULL };
    char id[41];
    int born = bgit_ref_resolve (&menu->hand.ctx->repo, "HEAD", id, NULL) == 0;
    const char *const staged[] = { "diff-index", "--cached", "--numstat", "-z",
                                   "--ignore-submodules=dirty",
                                   born ? "HEAD" : "4b825dc642cb6eb9a060e54bf8d69288fbee4904", NULL };
    git_hand_refresh (1);
    memset (list, 0, sizeof *list);
    if (git_menu_ask (menu, staged, MENU_STAGED, list) || git_menu_ask (menu, other, MENU_CHANGED, list))
        return -1;
    struct git_menu_list open = { NULL, 0 };
    int rc = git_menu_ask (menu, left, MENU_UNMERGED, &open);
    for (size_t i = 0; i < open.n; i++) git_menu_file (list, open.files[i].path)->unmerged = 1;
    git_menu_free (&open);
    /* An empty file announced with add -N counts as unchanged here, as with git. */
    for (size_t i = 0; !rc && i < list->n; i++) {
        struct git_menu_file *file = &list->files[i];
        if (strcmp (file->staged, "+0/-0") || strcmp (file->changed, "+0/-0") || file->unmerged) continue;
        static const char *const words[] = { "diff-files", "--raw", "--", NULL };
        struct git_menu_list one = { file, 1 };
        char *text = NULL;
        size_t len = 0;
        file->chosen = 1;
        rc = git_menu_do (words, &one, &text, &len);
        file->chosen = 0;
        if (!rc && len > 7 && !strncmp (text, ":000000", 7)) *file->changed = '\0';
        free (text);
    }
    return rc;
}

/* Keep in LIST only what WANTED says. */
static void
git_menu_keep (struct git_menu_list *list, int (*wanted) (const struct git_menu_file *))
{
    size_t kept = 0;
    for (size_t i = 0; i < list->n; i++)
        if (wanted (&list->files[i])) list->files[kept++] = list->files[i];
        else free (list->files[i].path);
    list->n = kept;
}

static int git_menu_is_staged (const struct git_menu_file *file) { return *file->staged != 0; }
static int git_menu_is_changed (const struct git_menu_file *file) { return *file->changed != 0; }

/* How many letters of each path are enough to name it, if four at the most are, and
   nothing in them would be read as something else. */
static void
git_menu_prefixes (struct git_menu_list *list)
{
    for (size_t i = 0; i < list->n; i++) {
        const char *path = list->files[i].path;
        size_t need = 1;
        for (int side = -1; side <= 1; side += 2) {
            if (side < 0 ? !i : i + 1 == list->n) continue;
            const char *other = list->files[i + (size_t) side].path;
            size_t same = 0;
            while (path[same] && path[same] == other[same]) same++;
            if (same + 1 > need) need = same + 1;
        }
        int fits = need <= 4 && need <= strlen (path) && !strchr ("-*?0123456789", *path);
        for (size_t at = 0; fits && at < need; at++)
            fits = (unsigned char) path[at] < 0x80 && !strchr (" \t\r\n\v\f,", path[at]);
        list->files[i].prefix = fits ? need : 0;
    }
}

/* TEXT with its first N letters marked. */
static void
git_menu_marked (const struct git_hand *hand, const char *text, size_t n)
{
    if (!n) printf ("%s", text);
    else if (*hand->prompt) printf ("%s%.*s%s%s", hand->prompt, (int) n, text, hand->reset, text + n);
    else printf ("[%.*s]%s", (int) n, text, text + n);
}

/* What was not understood: said beside the lists, as with git. */
static void
git_menu_error (const struct git_hand *hand, const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fputs (hand->error, stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fprintf (stderr, "%s\n", *hand->error ? hand->reset : "");
}

static void
git_menu_header (const struct git_hand *hand, const char *text)
{
    printf ("%s%s%s\n", hand->header, text, *hand->header ? hand->reset : "");
}

static void
git_menu_show (const struct git_hand *hand, const struct git_menu_list *list, int names_only)
{
    git_menu_header (hand, "           staged     unstaged path");
    for (size_t i = 0; i < list->n; i++) {
        const struct git_menu_file *file = &list->files[i];
        printf ("%c%2zu: ", file->chosen ? '*' : ' ', i + 1);
        if (!names_only)
            printf ("%12s %12s ", *file->staged ? file->staged : "unchanged",
                    *file->changed ? file->changed : "nothing");
        git_menu_marked (hand, file->path, file->prefix);
        putchar ('\n');
    }
}

/* The next word of an answer, ended in place, or NULL. */
static char *
git_menu_word (char **at)
{
    char *word = *at + strspn (*at, " \t\r\n\v\f,");
    if (!*word) return NULL;
    char *end = word + strcspn (word, " \t\r\n\v\f,");
    *at = *end ? end + 1 : end;
    *end = '\0';
    return word;
}

/* A whole number of 1 or more that ends at STOP, or 0. One too large is the largest. */
static size_t
git_menu_number (const char *text, char stop, const char **end)
{
    size_t number = 0;
    const char *at = text;
    for (; isdigit ((unsigned char) *at); at++)
        number = number > (SIZE_MAX - 9) / 10 ? SIZE_MAX : number * 10 + (size_t) (*at - '0');
    if (at == text || *at != stop) return 0;
    if (end) *end = at;
    return number;
}

/* Choose, or drop, what WORD says. Returns 0 when it says nothing. */
static int
git_menu_pick (struct git_menu_list *list, const char *word, int chosen)
{
    const char *end;
    size_t from = 1, to = 0, place;
    if (!strcmp (word, "*")) to = list->n;
    else if ((place = git_menu_number (word, '\0', NULL))) {
        from = to = place;
    } else if ((place = git_menu_number (word, '-', &end))) {
        from = place;
        to = end[1] ? git_menu_number (end + 1, '\0', NULL) : list->n;
        if (end[1] && !to && strspn (end + 1, "0") != strlen (end + 1)) from = 0;
    } else from = 0;
    if (from) {
        if (from > list->n && strcmp (word, "*")) return 0;
        for (size_t i = from; i <= to && i <= list->n; i++) list->files[i - 1].chosen = chosen;
        return 1;
    }
    /* A name, whole or as much of it as nothing else begins with; of a single one, that is
       nothing at all. */
    struct git_menu_file *found = NULL;
    size_t len = strlen (word), several = 0;
    for (size_t i = 0; i < list->n; i++) {
        struct git_menu_file *file = &list->files[i];
        if (strncmp (file->path, word, len)) continue;
        if (!file->path[len]) { found = file; several = 1; break; }
        found = file;
        several++;
    }
    if (several != 1) return 0;
    found->chosen = chosen;
    return 1;
}

static void
git_menu_pick_help (const struct git_hand *hand, int several)
{
    static const char *const many[] = {
        "1          - select a single item", "3-5        - select a range of items",
        "2-3,6-9    - select multiple ranges", "foo        - select item based on unique prefix",
        "-...       - unselect specified items", "*          - choose all items",
        "           - (empty) finish selecting", NULL
    }, *const one[] = {
        "1          - select a numbered item", "foo        - select item based on unique prefix",
        "           - (empty) select nothing", NULL
    };
    const char *off = *hand->help ? hand->reset : "";
    printf ("%sPrompt help:%s\n", hand->help, off);
    for (const char *const *line = several ? many : one; *line; line++)
        printf ("%s%s%s\n", hand->help, *line, off);
}

/* Let files be chosen from LIST. With ONCE, one answer is enough. Returns how many
   there are. */
static size_t
git_menu_choose (struct git_hand *hand, struct git_menu_list *list, const char *prompt, int names_only,
                 int once)
{
    git_menu_prefixes (list);
    for (int done = 0; !done;) {
        git_menu_show (hand, list, names_only);
        printf ("%s%s%s>> ", hand->prompt, prompt, *hand->prompt ? hand->reset : "");
        char *answer = git_hand_answer (hand);
        if (!answer) { putchar ('\n'); break; }
        if (!strcmp (answer, "?")) git_menu_pick_help (hand, 1);
        else {
            done = once || !*answer;
            char *at = answer, *word;
            for (int first = 1; (word = git_menu_word (&at)); first = 0) {
                int drop = *word == '-';
                if (first && !strcmp (word, "*")) done = 1;
                if (git_menu_pick (list, word + drop, !drop)) continue;
                git_menu_error (hand, "Huh (%s)?", word + drop);
                break;
            }
        }
        free (answer);
    }
    size_t n = 0;
    for (size_t i = 0; i < list->n; i++) n += list->files[i].chosen;
    return n;
}

/* The words WORDS and the files of LIST that were chosen, each to be taken as it is. The
   array and the names are the caller's. */
static const char **
git_menu_words (const char *const *words, const struct git_menu_list *list, size_t *n_words)
{
    size_t n = 0;
    while (words && words[n]) n++;
    const char **all = xmalloc ((n + list->n + 1) * sizeof *all);
    if (n) memcpy (all, words, n * sizeof *all);
    for (size_t i = 0; i < list->n; i++) {
        if (!list->files[i].chosen) continue;
        char *spec = xmalloc (strlen (list->files[i].path) + 16);
        sprintf (spec, ":(top,literal)%s", list->files[i].path);
        all[n++] = spec;
    }
    all[n] = NULL;
    *n_words = n;
    return all;
}

/* Run WORDS for what was chosen. */
static int
git_menu_do (const char *const *words, const struct git_menu_list *list, char **out, size_t *len)
{
    size_t n, own = 0;
    while (words[own]) own++;
    const char **all = git_menu_words (words, list, &n);
    int status = git_hand_run (all, NULL, out, len);
    while (n > own) free ((char *) all[--n]);
    free (all);
    return status;
}

static void
git_menu_done (const char *what, size_t n)
{
    printf ("%s %zu path%s\n", what, n, n == 1 ? "" : "s");
}

static void
git_menu_status (struct git_menu *menu)
{
    struct git_menu_list list;
    if (git_menu_look (menu, &list) == 0 && list.n) git_menu_show (&menu->hand, &list, 0);
    putchar ('\n');
    git_menu_free (&list);
}

static void
git_menu_update (struct git_menu *menu)
{
    static const char *const words[] = { "add", "-u", "--", NULL };
    struct git_menu_list list;
    int bad = git_menu_look (menu, &list);
    git_menu_keep (&list, git_menu_is_changed);
    size_t n = !bad && list.n ? git_menu_choose (&menu->hand, &list, "Update", 0, 0) : 0;
    if (n && git_menu_do (words, &list, NULL, NULL) == 0) git_menu_done ("updated", n);
    putchar ('\n');
    git_menu_free (&list);
}

static void
git_menu_revert (struct git_menu *menu)
{
    static const char *const words[] = { "reset", "-q", "--", NULL };
    static const char *const left[] = { "ls-files", "-z", "--full-name", "--", NULL };
    struct git_menu_list list;
    int bad = git_menu_look (menu, &list);
    git_menu_keep (&list, git_menu_is_staged);
    size_t n = !bad && list.n ? git_menu_choose (&menu->hand, &list, "Revert", 0, 0) : 0;
    char *text = NULL;
    size_t len = 0;
    if (n && git_menu_do (words, &list, NULL, NULL) == 0 && git_menu_do (left, &list, &text, &len) == 0) {
        /* Both are in the order of the names. */
        size_t at = 0;
        for (size_t i = 0; i < list.n; i++) {
            if (!list.files[i].chosen) continue;
            while (at < len && strcmp (text + at, list.files[i].path) < 0) at += strlen (text + at) + 1;
            if (at >= len || strcmp (text + at, list.files[i].path))
                printf ("note: %s is untracked now.\n", list.files[i].path);
        }
        git_menu_done ("reverted", n);
    }
    free (text);
    putchar ('\n');
    git_menu_free (&list);
}

static void
git_menu_add (struct git_menu *menu)
{
    static const char *const look[] = { "ls-files", "--others", "--exclude-standard", "--full-name",
                                        "-z", NULL };
    static const char *const words[] = { "add", "--", NULL };
    struct git_menu_list list = { NULL, 0 };
    int bad = git_menu_ask (menu, look, MENU_NAME, &list);
    size_t n = 0;
    if (!bad && !list.n) printf ("No untracked files.\n");
    else if (!bad) n = git_menu_choose (&menu->hand, &list, "Add untracked", 1, 0);
    if (n && git_menu_do (words, &list, NULL, NULL) == 0) git_menu_done ("added", n);
    putchar ('\n');
    git_menu_free (&list);
}

static void
git_menu_patch (struct git_menu *menu)
{
    struct git_menu_list list;
    int bad = git_menu_look (menu, &list), binary = 0;
    git_menu_keep (&list, git_menu_is_changed);
    size_t kept = 0;
    for (size_t i = 0; i < list.n; i++) {
        struct git_menu_file *file = &list.files[i];
        int is_binary = !strcmp (file->changed, "binary");
        if (file->unmerged) git_menu_error (&menu->hand, "ignoring unmerged: %s", file->path);
        else if (!is_binary) { list.files[kept++] = *file; continue; }
        else binary = 1;
        free (file->path);
    }
    list.n = kept;
    if (!bad && !kept) {
        fflush (stdout);
        fprintf (stderr, "%s\n", binary ? "Only binary files changed." : "No changes.");
    }
    else if (!bad && git_menu_choose (&menu->hand, &list, "Patch update", 0, 0)) {
        size_t n;
        const char **specs = git_menu_words (NULL, &list, &n);
        git_hand_answers = menu->hand.in;
        git_by_hand (menu->hand.ctx, HAND_ADD, NULL, specs, (int) n);
        git_hand_answers = NULL;
        while (n) free ((char *) specs[--n]);
        free (specs);
    }
    git_menu_free (&list);
}

static void
git_menu_diff (struct git_menu *menu)
{
    static const char *const words[] = { "diff", "-p", "--cached", "--", NULL };
    struct git_menu_list list;
    int bad = git_menu_look (menu, &list);
    git_menu_keep (&list, git_menu_is_staged);
    if (!bad && list.n && git_menu_choose (&menu->hand, &list, "Review diff", 0, 1))
        git_menu_do (words, &list, NULL, NULL);
    putchar ('\n');
    git_menu_free (&list);
}

static const struct { const char *name, *text; void (*run) (struct git_menu *); } git_menu_commands[] = {
    { "status", "show paths with changes", git_menu_status },
    { "update", "add working tree state to the staged set of changes", git_menu_update },
    { "revert", "revert staged set of changes back to the HEAD version", git_menu_revert },
    { "add untracked", "add contents of untracked files to the staged set of changes", git_menu_add },
    { "patch", "pick hunks and update selectively", git_menu_patch },
    { "diff", "view diff between HEAD and index", git_menu_diff },
    { "quit", NULL, NULL },
    { "help", NULL, NULL },
};
enum { MENU_QUIT = 6, MENU_HELP, MENU_COMMANDS };

static void
git_menu_help (const struct git_hand *hand)
{
    static const int order[] = { 0, 1, 2, 4, 5, 3 };    /* as git has them */
    const char *off = *hand->help ? hand->reset : "";
    for (size_t i = 0; i < sizeof order / sizeof *order; i++)
        printf ("%s%-13s - %s%s\n", hand->help, git_menu_commands[order[i]].name,
                git_menu_commands[order[i]].text, off);
}

/* Start what COLOR and the settings say for the questions, and take the answers from
   the standard input. */
static int
git_hand_open (struct git_hand *hand, git_context *ctx)
{
    memset (hand, 0, sizeof *hand);
    hand->ctx = ctx;
    int status = git_paint_start (ctx, "interactive", -1);
    if (status) return status;
    hand->asking = git_painting;
    hand->prompt = git_painting ? git_hand_color (ctx, "prompt", "\033[1;34m") : savestring ("");
    hand->header = git_painting ? git_hand_color (ctx, "header", "\033[1m") : savestring ("");
    hand->help = git_painting ? git_hand_color (ctx, "help", "\033[1;31m") : savestring ("");
    hand->error = git_painting ? git_hand_color (ctx, "error", "\033[1;31m") : savestring ("");
    hand->reset = "\033[m";
    int fd = fcntl (0, F_DUPFD_CLOEXEC, 3);
    hand->in = fd < 0 ? NULL : fdopen (fd, "r");
    if (!hand->in) hand->in = fopen ("/dev/null", "r");         /* without answers, there are none */
    return hand->in ? 0 : git_fatal ("cannot read the answers: %s", strerror (errno));
}

static void
git_hand_close (struct git_hand *hand)
{
    if (hand->in) fclose (hand->in);
    free (hand->prompt);
    free (hand->header);
    free (hand->help);
    free (hand->error);
}

/* Ask what to do with the changes in PATHS until that is all. Returns a status. */
static int
git_by_menu (git_context *ctx, const char *const *paths, int n_paths)
{
    struct git_menu menu;
    memset (&menu, 0, sizeof menu);
    menu.paths = paths;
    menu.n_paths = n_paths;
    int kept = git_index_kept;
    if (git_hand_index) git_index_kept = 1;
    else git_index_drop ();
    struct git_hand *hand = &menu.hand;
    int status = git_hand_open (hand, ctx);
    if (!status) {
        git_hand_refresh (0);
        git_menu_status (&menu);
    }
    while (!status) {
        git_menu_header (hand, "*** Commands ***");
        for (int i = 0; i < MENU_COMMANDS; i++) {
            printf ("  %d: ", i + 1);
            git_menu_marked (hand, git_menu_commands[i].name, 1);
            putchar (i % 4 == 3 ? '\n' : '\t');
        }
        printf ("%sWhat now%s> ", hand->prompt, *hand->prompt ? hand->reset : "");
        char *answer = git_hand_answer (hand);
        int over = !answer, chosen = -1;
        if (over) putchar ('\n');
        else if (!strcmp (answer, "?")) git_menu_pick_help (hand, 0);
        else {
            char *at = answer, *word = git_menu_word (&at);
            if (word && *word == '-') word++;
            size_t number = word ? git_menu_number (word, '\0', NULL) : 0;
            const char *dash;
            if (word && !number && (number = git_menu_number (word, '-', &dash)) &&
                number != (dash[1] ? git_menu_number (dash + 1, '\0', NULL) : MENU_COMMANDS)) number = 0;
            if (number && number <= MENU_COMMANDS) chosen = (int) number - 1;
            for (int i = 0; word && *word && i < MENU_COMMANDS; i++)
                if (!strncmp (git_menu_commands[i].name, word, strlen (word))) chosen = i;
            if (word && chosen < 0) git_menu_error (hand, "Huh (%s)?", word);
        }
        free (answer);
        if (chosen == MENU_HELP) git_menu_help (hand);
        else if (chosen >= 0 && chosen != MENU_QUIT) git_menu_commands[chosen].run (&menu);
        if (over || chosen == MENU_QUIT) {
            printf ("Bye.\n");
            break;
        }
    }
    git_hand_close (hand);
    git_index_kept = kept;
    return status;
}

#endif
