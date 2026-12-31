/* SPDX-License-Identifier: MIT */
/* git-by-hand.h - choosing changes by hand, hunk by hunk: `git add -p` and the
 * others with -p.
 *
 * Included by git.c. The patch between the two sides is made as text by a git
 * command run in a child, cut into files and hunks, and asked about. What was
 * chosen in a file is put together to a patch again and applied by git apply,
 * in a child too, when that file is done. So nothing is locked while a question
 * is open, nothing is written before it, and whatever changed in the meantime
 * is found out by apply, which then changes nothing at all.
 */
#ifndef BASH_OS_GIT_BY_HAND_H
#define BASH_OS_GIT_BY_HAND_H

#include <poll.h>
#include "regex-any.h"
#include <termios.h>

static int git_run (WORD_LIST *list);
static FILE *git_hand_answers;          /* where the answers come from, when a menu reads them already */
static pid_t git_exit_owner;

/* What is asked, where the changes come from and where they go. */
struct git_hand_way {
    const char *verb[4];        /* a mode change, a deletion, an addition, a hunk: what y does */
    const char *does;           /* "stage this hunk", as the help has it */
    const char *rest;           /* and of what is left out: "stage" */
    const char *marked;         /* "staging" */
    const char *diff[6];        /* the command for the changes */
    int reverse;                /* they are taken back */
    int index, tree;            /* they go into the index, into the files */
};

#define GIT_HAND_VERBS(does, end) { does " mode change" end, does " deletion" end, \
                                    does " addition" end, does " this hunk" end }
static const struct git_hand_way git_hand_ways[] = {
    [HAND_ADD] = { GIT_HAND_VERBS ("Stage", ""), "stage this hunk", "stage", "staging",
        { "diff-files" }, 0, 1, 0 },
    [HAND_STASH] = { GIT_HAND_VERBS ("Stash", ""), "stash this hunk", "stash", "stashing",
        { "diff-index", "HEAD" }, 0, 1, 0 },
    [HAND_UNSTAGE] = { GIT_HAND_VERBS ("Unstage", ""), "unstage this hunk", "unstage", "unstaging",
        { "diff-index", "--cached" }, 1, 1, 0 },
    [HAND_TO_INDEX] = { GIT_HAND_VERBS ("Apply", " to index"), "apply this hunk to index",
        "apply", "applying", { "diff-index", "-R", "--cached" }, 0, 1, 0 },
    [HAND_DISCARD] = { GIT_HAND_VERBS ("Discard", " from worktree"),
        "discard this hunk from worktree", "discard", "discarding",
        { "diff-files" }, 1, 0, 1 },
    [HAND_DISCARD_BOTH] = { GIT_HAND_VERBS ("Discard", " from index and worktree"),
        "discard this hunk from index and worktree", "discard", "discarding",
        { "diff-index" }, 1, 1, 1 },
    [HAND_TO_BOTH] = { GIT_HAND_VERBS ("Apply", " to index and worktree"),
        "apply this hunk to index and worktree", "apply", "applying",
        { "diff-index", "-R" }, 0, 1, 1 },
    [HAND_DISCARD_HEAD] = { GIT_HAND_VERBS ("Discard", " from worktree"),
        "discard this hunk from worktree", "discard", "discarding",
        { "diff-index" }, 1, 0, 1 },
    [HAND_TO_TREE] = { GIT_HAND_VERBS ("Apply", " to worktree"), "apply this hunk to worktree",
        "apply", "applying", { "diff-index", "-R" }, 0, 0, 1 },
};

/* A piece of text that belongs to somebody else. */
struct git_hand_text { const char *s; size_t n; };

struct git_hand_hunk {
    long at[2], count[2];               /* the lines of either side */
    struct git_hand_text heading, painted_heading;
    struct git_hand_text body, painted; /* without the @@ line */
    int parts;                          /* that it can be split into */
    int is_mode;                        /* the two lines of a mode change */
    int use;                            /* 0 not decided, 1 yes, -1 no */
};

struct git_hand_file {
    struct git_hand_text head, painted_head;    /* down to the first hunk, without the modes */
    size_t modes_at;                    /* where in the head they were */
    struct git_hand_hunk *hunks;
    size_t n;
    int is_new, is_gone, is_binary, has_mode;
    int is_merge;                       /* with a conflict: nothing to choose from yet */
};

struct git_hand {
    git_context *ctx;
    const struct git_hand_way *way;
    FILE *in;                           /* the answers */
    struct git_hand_file *files;
    size_t n_files;
    char **held;                        /* texts to be freed at the end */
    size_t n_held;
    char *prompt, *header, *help, *error, *reset;       /* colours */
    int painted, asking, single, told;
};

static char *
git_hand_keep (struct git_hand *hand, char *text)
{
    hand->held = xrealloc (hand->held, (hand->n_held + 1) * sizeof *hand->held);
    return hand->held[hand->n_held++] = text;
}

/* ---- commands within ---------------------------------------------------- */

/* Run the git command WORDS in a child, IN on its standard input, if any. What
   it writes goes into OUT when that is given. Returns its status, or -1. */
static int
git_hand_run (const char *const *words, FILE *in, char **out, size_t *len)
{
    FILE *kept = out ? tmpfile () : NULL;
    if (out && !kept) return -1;
    /* No object is to be waiting for its name in both of them. */
    if (bgit_loose_settle () < 0) {
        if (kept) fclose (kept);
        return -1;
    }
    fflush (stdout);
    fflush (stderr);
    pid_t child = fork ();
    if (child < 0) {
        if (kept) fclose (kept);
        return -1;
    }
    if (!child) {
        git_exit_owner = getpid ();
        bgit_lock_disown ();
        memset (&git_index_held, 0, sizeof git_index_held);
        git_index_held.fd = -1;
        if (in && (lseek (fileno (in), 0, SEEK_SET) < 0 || dup2 (fileno (in), 0) < 0)) _exit (127);
        if (kept && dup2 (fileno (kept), 1) < 0) _exit (127);
        WORD_LIST *list = NULL, **end = &list;
        for (int i = 0; words[i]; i++) {
            *end = make_word_list (make_word (words[i]), NULL);
            end = &(*end)->next;
        }
        git_index_locks = 0;
        clearerr (stdout);      /* an earlier loss is not this command's */
        git_apply_top = git_apply_synced = 1;
        if (git_hand_index) git_child_variable ("GIT_INDEX_FILE", git_hand_index);
        int status = git_run (list);
        bgit_lock_release_all ();
        git_convert_finish ();
        if (fflush (stdout) == EOF || ferror (stdout)) status = GIT_EXIT_FATAL;
        fflush (stderr);
        _exit (status);
    }
    int status = 0;
    while (bos_waitpid (child, &status, 0) < 0)
        if (errno != EINTR) { status = -1; break; }
    if (kept) {
        unsigned char *text = NULL;
        *out = NULL;
        if (lseek (fileno (kept), 0, SEEK_SET) < 0 ||
            bgit_slurp_fd (fileno (kept), &text, len) < 0) status = -1;
        else *out = (char *) text;
        fclose (kept);
    }
    return status == -1 || !WIFEXITED (status) ? -1 : WEXITSTATUS (status);
}

/* What the index says of files that were only touched is made good first. Those with a
   conflict are named, unless QUIETLY. */
static void
git_hand_refresh (int quietly)
{
    char *text = NULL;
    size_t len;
    static const char *const words[] = { "update-index", "-q", "--refresh", NULL };
    fflush (stderr);
    int said = fcntl (2, F_DUPFD_CLOEXEC, 3), nowhere = open ("/dev/null", O_WRONLY | O_CLOEXEC);
    /* Whoever has the index now is met again when it matters. */
    if (said >= 0 && nowhere >= 0) dup2 (nowhere, 2);
    git_hand_run (words, NULL, quietly ? &text : NULL, &len);
    free (text);
    if (said >= 0) { dup2 (said, 2); close (said); }
    if (nowhere >= 0) close (nowhere);
}

/* Let the shell run COMMAND, the LEN bytes at TEXT on its standard input. What it
   writes goes into OUT when that is given. Returns its status, or -1. */
static int
git_hand_shell (const char *command, const char *text, size_t len, char **out, size_t *out_len)
{
    FILE *in = tmpfile (), *kept = out ? tmpfile () : NULL;
    int status = -1;
    if (!in || (out && !kept) || (len && fwrite (text, 1, len, in) != len) || fflush (in)) goto done;
    fflush (stdout);
    fflush (stderr);
    pid_t child = fork ();
    if (child < 0) goto done;
    if (!child) {
        git_restore_caller_pipe ();
        if (lseek (fileno (in), 0, SEEK_SET) < 0 || dup2 (fileno (in), 0) < 0 ||
            (kept && dup2 (fileno (kept), 1) < 0)) _exit (127);
        array_needs_making = 1;
        maybe_make_export_env ();
        const char *argv[] = { "bash", "--noprofile", "--norc", "-c", command, NULL };
        execve ("/proc/self/exe", (char *const *) argv, export_env);
        _exit (127);
    }
    while (bos_waitpid (child, &status, 0) < 0)
        if (errno != EINTR) { status = -1; goto done; }
    status = WIFEXITED (status) ? WEXITSTATUS (status) : -1;
    if (kept) {
        unsigned char *back = NULL;
        *out = NULL;
        if (lseek (fileno (kept), 0, SEEK_SET) < 0 ||
            bgit_slurp_fd (fileno (kept), &back, out_len) < 0) status = -1;
        else *out = (char *) back;
    }
done:
    if (in) fclose (in);
    if (kept) fclose (kept);
    return status;
}

/* ---- reading the patch --------------------------------------------------- */

/* The line at AT of TEXT with its newline; its end is the start of the next. */
static struct git_hand_text
git_hand_line (const char *text, size_t len, size_t at)
{
    const char *nl = at < len ? memchr (text + at, '\n', len - at) : NULL;
    return (struct git_hand_text) { text + at, at >= len ? 0 : nl ? (size_t) (nl - text) + 1 - at : len - at };
}

static int
git_hand_begins (struct git_hand_text line, const char *word)
{
    size_t n = strlen (word);
    return line.n >= n && !memcmp (line.s, word, n);
}

/* Count the lines of HUNK, and into how many parts it can go: as many as it
   has groups of changes. */
static void
git_hand_count (struct git_hand_hunk *hunk)
{
    int changing = 0;
    hunk->count[0] = hunk->count[1] = hunk->parts = 0;
    for (size_t at = 0; at < hunk->body.n;) {
        struct git_hand_text line = git_hand_line (hunk->body.s, hunk->body.n, at);
        at += line.n;
        if (*line.s == '\\') continue;
        int change = *line.s == '-' || *line.s == '+';
        if (*line.s != '+') hunk->count[0]++;
        if (*line.s != '-') hunk->count[1]++;
        if (change && !changing) hunk->parts++;
        changing = change;
    }
}

/* The numbers of an "@@ -1,2 +3,4 @@ heading" line. Returns 0, or -1. */
static int
git_hand_range (struct git_hand_text line, struct git_hand_hunk *hunk)
{
    char text[128], *at = text;
    if (!git_hand_begins (line, "@@ -")) return -1;
    snprintf (text, sizeof text, "%.*s", (int) (line.n < 127 ? line.n : 127), line.s);
    at += 3;
    for (int side = 0; side < 2; side++) {
        if (*at++ != (side ? '+' : '-') || !isdigit ((unsigned char) *at)) return -1;
        hunk->at[side] = strtol (at, &at, 10);
        if (*at == ',') strtol (at + 1, &at, 10);
        if (*at++ != ' ') return -1;
    }
    if (strncmp (at, "@@", 2)) return -1;
    at += 2;
    size_t used = (size_t) (at - text);
    hunk->heading = (struct git_hand_text) { line.s + used, line.n - used };
    if (hunk->heading.n && hunk->heading.s[hunk->heading.n - 1] == '\n') hunk->heading.n--;
    return 0;
}

static struct git_hand_hunk *
git_hand_hunk_new (struct git_hand_file *file)
{
    file->hunks = xrealloc (file->hunks, (file->n + 1) * sizeof *file->hunks);
    struct git_hand_hunk *hunk = &file->hunks[file->n++];
    memset (hunk, 0, sizeof *hunk);
    return hunk;
}

/* Cut the patch into files and hunks. PAINTED is the same in colours, line by
   line, or NULL. Returns 0, or -1 when the two do not go together. */
static int
git_hand_parse (struct git_hand *hand, const char *text, size_t len, const char *painted,
                size_t painted_len)
{
    struct git_hand_file *file = NULL;
    struct git_hand_hunk *hunk = NULL;
    size_t other = 0;
    for (size_t at = 0; at < len;) {
        struct git_hand_text line = git_hand_line (text, len, at);
        struct git_hand_text shown = painted ? git_hand_line (painted, painted_len, other) : line;
        if (!shown.n) return -1;
        at += line.n;
        other += shown.n;
        if (git_hand_begins (line, "diff ")) {
            hand->files = xrealloc (hand->files, (hand->n_files + 1) * sizeof *hand->files);
            file = &hand->files[hand->n_files++];
            memset (file, 0, sizeof *file);
            file->head = (struct git_hand_text) { line.s, 0 };
            file->painted_head = (struct git_hand_text) { shown.s, 0 };
            file->is_merge = !git_hand_begins (line, "diff --git ");
            hunk = NULL;
        }
        if (!file || file->is_merge) continue;
        if (git_hand_begins (line, "@@ ")) {
            hunk = git_hand_hunk_new (file);
            if (git_hand_range (line, hunk) < 0) return -1;
            hunk->body = (struct git_hand_text) { text + at, 0 };
            hunk->painted = (struct git_hand_text) { (painted ? painted : text) + other, 0 };
            hunk->painted_heading = hunk->heading;
            const char *end = shown.s + shown.n;
            for (const char *p = shown.s, *seen = NULL; painted && p + 1 < end; p++)
                if (p[0] == '@' && p[1] == '@') {
                    if (seen) {
                        hunk->painted_heading = (struct git_hand_text) { p + 2, (size_t) (end - p - 2) };
                        if (end[-1] == '\n') hunk->painted_heading.n--;
                        break;
                    }
                    seen = p++;
                }
            continue;
        }
        if (hunk && !hunk->is_mode) {
            hunk->body.n += line.n;
            hunk->painted.n += shown.n;
            continue;
        }
        if (git_hand_begins (line, "new file mode ")) file->is_new = 1;
        else if (git_hand_begins (line, "deleted file mode ")) file->is_gone = 1;
        else if (git_hand_begins (line, "Binary files ") ||
                 git_hand_begins (line, "GIT binary patch")) file->is_binary = 1;
        else if (git_hand_begins (line, "old mode ")) {
            /* These two lines are a hunk of their own. */
            struct git_hand_text second = git_hand_line (text, len, at);
            struct git_hand_text also = painted ? git_hand_line (painted, painted_len, other) : second;
            if (!git_hand_begins (second, "new mode ")) return -1;
            hunk = git_hand_hunk_new (file);
            hunk->is_mode = file->has_mode = 1;
            hunk->body = (struct git_hand_text) { line.s, line.n + second.n };
            hunk->painted = (struct git_hand_text) { shown.s, shown.n + also.n };
            file->modes_at = file->head.n;
            at += second.n;
            other += also.n;
            continue;
        }
        file->head.n += line.n;
        file->painted_head.n += shown.n;
    }
    if (painted && other < painted_len) return -1;
    for (size_t i = 0; i < hand->n_files; i++) {
        file = &hand->files[i];
        /* An empty file that is new or gone. */
        if (!file->n && (!file->is_binary || file->is_gone) && !file->is_merge) git_hand_hunk_new (file);
        for (size_t j = 0; j < file->n; j++)
            if (!file->hunks[j].is_mode) git_hand_count (&file->hunks[j]);
    }
    return 0;
}

/* The head without the mode lines, which stand in the middle of the text. */
static void
git_hand_head (const struct git_hand_file *file, int painted, struct git_text *out)
{
    struct git_hand_text head = painted ? file->painted_head : file->head;
    if (!file->has_mode) {
        git_text_add (out, head.s, head.n);
        return;
    }
    const struct git_hand_text *modes = painted ? &file->hunks->painted : &file->hunks->body;
    size_t before = (size_t) (modes->s - head.s);
    git_text_add (out, head.s, before);
    git_text_add (out, modes->s + modes->n, head.n - before);
}

/* ---- showing ------------------------------------------------------------- */

static void
git_hand_span (struct git_text *out, const long at[2], const long count[2], int whole)
{
    for (int side = 0; side < 2; side++) {
        git_text_printf (out, "%s%c%ld", side ? " " : "", side ? '+' : '-', at[side]);
        if (whole || count[side] != 1) git_text_printf (out, ",%ld", count[side]);
    }
}

static void
git_hand_show (struct git_hand *hand, const struct git_hand_hunk *hunk, struct git_text *out)
{
    if (!hunk->is_mode && hunk->body.n) {
        const char *color = hand->painted && hand->asking ? git_paint (PAINT_FRAG) : "";
        git_text_put (out, color);
        git_text_put (out, "@@ ");
        git_hand_span (out, hunk->at, hunk->count, 0);
        git_text_put (out, " @@");
        const struct git_hand_text *heading = hand->painted ? &hunk->painted_heading : &hunk->heading;
        git_text_add (out, heading->s, heading->n);
        if (*color && !heading->n) git_text_put (out, "\033[m");
        git_text_put (out, "\n");
    }
    if (hand->painted) git_text_add (out, hunk->painted.s, hunk->painted.n);
    else git_text_add (out, hunk->body.s, hunk->body.n);
}

static void
git_hand_print (struct git_hand *hand, const struct git_hand_hunk *hunk)
{
    struct git_text text = { 0 };
    git_hand_show (hand, hunk, &text);
    if (text.n) fwrite (text.s, 1, text.n, stdout);
    free (text.s);
}

static void
git_hand_error (const struct git_hand *hand, const char *format, ...)
{
    va_list args;
    fputs (hand->error, stdout);
    va_start (args, format);
    vprintf (format, args);
    va_end (args);
    printf ("%s\n", *hand->error ? hand->reset : "");
}

/* One line of the list to go to: the ranges, and the first line that changes. */
static void
git_hand_list (const struct git_hand_file *file, size_t i)
{
    const struct git_hand_hunk *hunk = &file->hunks[i];
    struct git_text text = { 0 };
    printf ("%c%2zu: ", hunk->use > 0 ? '+' : hunk->use < 0 ? '-' : ' ', i + 1);
    if (!hunk->is_mode) {
        git_text_put (&text, " ");
        git_hand_span (&text, hunk->at, hunk->count, 1);
        while (text.n < 20) git_text_put (&text, " ");
    }
    size_t at = 0;
    struct git_hand_text line = git_hand_line (hunk->body.s, hunk->body.n, 0);
    while (!hunk->is_mode && line.n && *line.s != '-' && *line.s != '+') {
        at += line.n;
        line = git_hand_line (hunk->body.s, hunk->body.n, at);
    }
    git_text_add (&text, line.s, line.n && line.s[line.n - 1] == '\n' ? line.n - 1 : line.n);
    printf ("%.80s\n", text.s);
    free (text.s);
}

/* ---- answers ------------------------------------------------------------- */

/* How the terminal was, for a signal that ends us while it waits for a key. */
static struct termios git_hand_terminal;
static const int git_hand_ending[] = { SIGINT, SIGQUIT, SIGTERM, SIGHUP };
static struct sigaction git_hand_before[4];

static void
git_hand_ended (int sig)
{
    tcsetattr (0, TCSANOW, &git_hand_terminal);
    /* Whoever had this signal before has something to put away, too. */
    for (int i = 0; i < 4; i++)
        if (git_hand_ending[i] == sig) sigaction (sig, &git_hand_before[i], NULL);
    raise (sig);
}

/* One key of a terminal, or all that a special key sends. */
static char *
git_hand_key (void)
{
    struct sigaction said = { .sa_handler = git_hand_ended };
    char *key = xmalloc (32);
    size_t n = 0;
    fflush (stdout);
    if (tcgetattr (0, &git_hand_terminal) < 0) { free (key); return NULL; }
    struct termios now = git_hand_terminal;
    for (int i = 0; i < 4; i++) {
        sigaction (git_hand_ending[i], NULL, &git_hand_before[i]);
        if (git_hand_before[i].sa_handler != SIG_IGN) sigaction (git_hand_ending[i], &said, NULL);
    }
    now.c_lflag &= ~(tcflag_t) (ICANON | ECHO);
    now.c_cc[VMIN] = 1;
    now.c_cc[VTIME] = 0;
    tcsetattr (0, TCSANOW, &now);
    ssize_t got;
    while ((got = read (0, key, 1)) < 0 && errno == EINTR) ;
    if (got == 1) {
        n = 1;
        /* What belongs to it comes at once. */
        while (*key == '\033' && n < 31) {
            struct pollfd wait = { .fd = 0, .events = POLLIN };
            if (poll (&wait, 1, 500) <= 0 || read (0, key + n, 1) != 1) break;
            n++;
            if (n > 2 && key[n - 1] >= '@' && key[n - 1] <= '~') break;
            if (n == 2 && key[1] != '[' && key[1] != 'O') break;
        }
    }
    tcsetattr (0, TCSANOW, &git_hand_terminal);
    for (int i = 0; i < 4; i++) sigaction (git_hand_ending[i], &git_hand_before[i], NULL);
    if (!n) { free (key); return NULL; }
    key[n] = '\0';
    return key;
}

/* A line of the answers without its newline, or NULL at the end. */
static char *
git_hand_answer (struct git_hand *hand)
{
    char *line = NULL;
    size_t size = 0;
    fflush (stdout);
    ssize_t n = getline (&line, &size, hand->in);
    if (n < 0) { free (line); return NULL; }
    if (n && line[n - 1] == '\n') line[--n] = '\0';
    return line;
}

/* The same for the letters, where a single key can be enough. */
static char *
git_hand_letter (struct git_hand *hand)
{
    if (!hand->single) return git_hand_answer (hand);
    char *key;
    if (isatty (0)) key = git_hand_key ();
    else {
        if (!hand->told++) {
            fflush (stdout);
            fprintf (stderr, "warning: reading single keystrokes not supported on this platform; "
                             "reading line instead\n");
        }
        key = git_hand_answer (hand);
    }
    printf ("%s\n", key ? key : "");
    return key;
}

static void
git_hand_ask (const struct git_hand *hand, const char *question)
{
    printf ("%s%s%s", hand->prompt, question, *hand->prompt ? hand->reset : "");
}

/* Yes or no: 1, 0, or -1 at the end of the answers. */
static int
git_hand_yes (struct git_hand *hand, const char *question)
{
    for (;;) {
        git_hand_ask (hand, question);
        char *answer = git_hand_letter (hand);
        if (!answer) return -1;
        char first = (char) tolower ((unsigned char) *answer);
        free (answer);
        if (first == 'y' || first == 'n') return first == 'y';
    }
}

/* ---- the patch of what was chosen ---------------------------------------- */

/* How far the first COUNT lines of BODY that side P has go, if they are all
   context; 0 otherwise. */
static size_t
git_hand_context (struct git_hand_text body, long count)
{
    size_t at = 0;
    while (count > 0) {
        struct git_hand_text line = git_hand_line (body.s, body.n, at);
        if (!line.n || (*line.s != ' ' && *line.s != '\n')) return 0;
        at += line.n;
        count--;
    }
    return at;
}

static void
git_hand_emit (struct git_text *out, const long at[2], const long count[2], int p, long *moved,
               const struct git_text *body)
{
    long real[2], side[2];
    side[0] = count[0];
    side[1] = count[1];
    /* Where the lines stand on the other side follows from what was chosen before. */
    long first = at[p] + (count[p] ? 0 : 1);
    real[p] = at[p];
    real[!p] = first + *moved - (count[!p] ? 0 : 1);
    *moved += count[!p] - count[p];
    git_text_put (out, "@@ ");
    git_hand_span (out, real, side, 0);
    git_text_put (out, " @@\n");
    git_text_add (out, body->s, body->n);
}

/* The patch of the hunks of FILE that are to be used. Two parts
   of a hunk that was split have lines in common: they become one again. */
static void
git_hand_patch (const struct git_hand *hand, const struct git_hand_file *file,
                struct git_text *out)
{
    int p = hand->way->reverse;
    long at[2] = { 0, 0 }, count[2] = { 0, 0 }, moved = 0;
    struct git_text body = { 0 };
    int open = 0;                       /* is there a hunk not written yet? */
    git_text_put (out, "");
    if (file->has_mode && file->hunks->use > 0) {
        size_t before = file->modes_at;
        git_text_add (out, file->head.s, before);
        git_text_add (out, file->hunks->body.s, file->hunks->body.n);
        git_text_add (out, file->hunks->body.s + file->hunks->body.n, file->head.n - before);
    } else git_hand_head (file, 0, out);
    for (size_t i = 0; i < file->n; i++) {
        const struct git_hand_hunk *hunk = &file->hunks[i];
        if (hunk->is_mode || !hunk->body.s || hunk->use <= 0) continue;
        struct git_hand_text rest = hunk->body;
        long over = open ? at[p] + count[p] - hunk->at[p] : 0;
        size_t shared = over > 0 ? git_hand_context (rest, over) : 0;
        if (shared) {
            rest.s += shared;
            rest.n -= shared;
            count[0] += hunk->count[0] - over;
            count[1] += hunk->count[1] - over;
        } else {
            if (open) git_hand_emit (out, at, count, p, &moved, &body);
            body.n = 0;
            open = 1;
            memcpy (at, hunk->at, sizeof at);
            memcpy (count, hunk->count, sizeof count);
        }
        git_text_add (&body, rest.s, rest.n);
    }
    if (open) git_hand_emit (out, at, count, p, &moved, &body);
    free (body.s);
}

/* Give the patch TEXT to git apply. Returns 0 when it did it, or could do it with
   CHECK. */
static int
git_hand_apply (const struct git_hand *hand, const struct git_text *text, int cached, int check)
{
    const char *words[8];
    int n = 0;
    FILE *in = tmpfile ();
    if (!in || fwrite (text->s, 1, text->n, in) != text->n || fflush (in)) {
        if (in) fclose (in);
        git_fatal ("cannot write the patch");
        return -1;
    }
    words[n++] = "apply";
    if (cached) words[n++] = "--cached";
    if (hand->way->reverse) words[n++] = "-R";
    if (check) words[n++] = "--check";
    words[n] = NULL;
    int status = git_hand_run (words, in, NULL, NULL);
    fclose (in);
    return status ? -1 : 0;
}

/* Both the index and the files, or neither: unless the user wants the files alone. */
static int
git_hand_apply_both (struct git_hand *hand, const struct git_text *text)
{
    int index = !git_hand_apply (hand, text, 1, 1), tree = !git_hand_apply (hand, text, 0, 1);
    if (index && tree) return git_hand_apply (hand, text, 1, 0) || git_hand_apply (hand, text, 0, 0);
    if (!index) {
        git_hand_error (hand, "The selected hunks do not apply to the index!");
        if (git_hand_yes (hand, "Apply them to the worktree anyway? ") > 0)
            return git_hand_apply (hand, text, 0, 0);
        git_hand_error (hand, "Nothing was applied.\n");
        return 0;
    }
    return -1;
}

/* ---- splitting and editing ----------------------------------------------- */

/* Put the parts of hunk I in its place. Two neighbours both have the lines
   between their changes. */
static void
git_hand_split (struct git_hand_file *file, size_t i)
{
    struct git_hand_hunk whole = file->hunks[i];
    size_t n = (size_t) whole.parts, made = 0;
    if (n < 2) return;
    struct git_hand_hunk *parts = calloc (n, sizeof *parts);
    if (!parts) return;
    /* Where the context before the part at hand begins, and the one behind it. */
    size_t from = 0, painted_from = 0, at = 0, painted_at = 0, gap = 0, painted_gap = 0;
    long start[2] = { whole.at[0], whole.at[1] }, line_at[2], gap_at[2];
    memcpy (line_at, start, sizeof line_at);
    memcpy (gap_at, start, sizeof gap_at);
    int changing = 0, changed = 0;
    while (at <= whole.body.n && made < n) {
        struct git_hand_text line = git_hand_line (whole.body.s, whole.body.n, at);
        struct git_hand_text shown = git_hand_line (whole.painted.s, whole.painted.n, painted_at);
        int change = line.n && (*line.s == '-' || *line.s == '+');
        if (line.n && *line.s == '\\') {
            at += line.n;
            painted_at += shown.n;
            continue;
        }
        if ((change && !changing && changed) || !line.n) {
            struct git_hand_hunk *part = &parts[made++];
            memcpy (part->at, start, sizeof start);
            part->heading = whole.heading;
            part->painted_heading = whole.painted_heading;
            if (made > 1) part->heading.n = part->painted_heading.n = 0;
            part->use = whole.use;
            part->body = (struct git_hand_text) { whole.body.s + from, at - from };
            part->painted = (struct git_hand_text) { whole.painted.s + painted_from,
                                                     painted_at - painted_from };
            git_hand_count (part);
            from = gap;
            painted_from = painted_gap;
            memcpy (start, gap_at, sizeof start);
            if (!line.n) break;
        }
        if (!change && changing) {
            gap = at;
            painted_gap = painted_at;
            memcpy (gap_at, line_at, sizeof gap_at);
        }
        changing = change;
        changed |= change;
        if (*line.s != '+') line_at[0]++;
        if (*line.s != '-') line_at[1]++;
        at += line.n;
        painted_at += shown.n;
    }
    file->hunks = xrealloc (file->hunks, (file->n + n) * sizeof *file->hunks);
    memmove (file->hunks + i + made, file->hunks + i + 1, (file->n - i - 1) * sizeof *file->hunks);
    memcpy (file->hunks + i, parts, made * sizeof *parts);
    file->n += made - 1;
    free (parts);
}

/* The colours of lines that somebody wrote just now. */
static void
git_hand_repaint (struct git_hand *hand, struct git_hand_hunk *hunk)
{
    hunk->painted = hunk->body;
    if (!hand->painted) return;
    struct git_text text = { 0 };
    git_text_put (&text, "");
    for (size_t at = 0; at < hunk->body.n;) {
        struct git_hand_text line = git_hand_line (hunk->body.s, hunk->body.n, at);
        size_t end = line.n && line.s[line.n - 1] == '\n' ? line.n - 1 : line.n;
        const char *color = git_paint (*line.s == '-' ? PAINT_OLD : *line.s == '+' ? PAINT_NEW
                                                                                   : PAINT_CONTEXT);
        git_text_put (&text, color);
        git_text_add (&text, line.s, end);
        git_text_put (&text, "\033[m\n");
        at += line.n;
    }
    hunk->painted = (struct git_hand_text) { git_hand_keep (hand, text.s), text.n };
}

/* Let the user write HUNK anew. Returns 1 when that applies, and 0 when all stays
   as it was. */
static int
git_hand_edit (struct git_hand *hand, struct git_hand_file *file, struct git_hand_hunk *hunk)
{
    const struct git_hand_way *way = hand->way;
    char path[4200];
    if (git_state_file (hand->ctx, "addp-hunk-edit.diff", path, sizeof path) < 0) return 0;
    const struct git_hand_hunk before = *hunk;
    /* git names it as seen from the top. */
    const char *shown = path, *top = hand->ctx->repo.work_tree;
    size_t above = strlen (top);
    if (!strncmp (path, top, above) && path[above] == '/') shown += above + 1;
    for (;;) {
        struct git_text text = { 0 };
        int painted = hand->painted;
        hand->painted = 0;
        git_text_put (&text, "# Manual hunk edit mode -- see bottom for a quick guide.\n");
        git_hand_show (hand, &before, &text);
        hand->painted = painted;
        git_text_printf (&text, "# ---\n"
                         "# To remove '%c' lines, make them ' ' lines (context).\n"
                         "# To remove '%c' lines, delete them.\n"
                         "# Lines starting with # will be removed.\n"
                         "# If the patch applies cleanly, the edited hunk will immediately be "
                         "marked for %s.\n"
                         "# If it does not apply cleanly, you will be given an opportunity to\n"
                         "# edit again.  If all lines of the hunk are removed, then the edit is\n"
                         "# aborted and the hunk is left unchanged.\n",
                         way->reverse ? '+' : '-', way->reverse ? '-' : '+', way->marked);
        int fd = open (path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
        int bad = fd < 0;
        for (size_t at = 0; !bad && at < text.n;) {
            ssize_t put = write (fd, text.s + at, text.n - at);
            if (put > 0) at += (size_t) put;
            else if (errno != EINTR) bad = 1;
        }
        if (fd >= 0 && close (fd) < 0) bad = 1;
        free (text.s);
        if (bad) {
            fflush (stdout);
            fprintf (stderr, "error: could not write '%s': %s\n", shown, strerror (errno));
            unlink (path);
            return 0;
        }
        unsigned char *data = NULL;
        size_t len = 0;
        int fits = git_edit_file (hand->ctx, path, 0) == 0 && bgit_slurp_file (path, &data, &len) == 0;
        if (!fits) {
            fflush (stdout);
            fprintf (stderr, "error: could not edit '%s': Success\n", shown);
        }
        unlink (path);
        if (fits) {
            struct git_text body = { 0 };
            int left = 0;
            git_text_put (&body, "");
            for (size_t at = 0; at < len;) {
                struct git_hand_text line = git_hand_line ((char *) data, len, at);
                /* The numbers follow from the lines. */
                int numbers = !body.n && git_hand_begins (line, "@@ ");
                left |= *line.s != '#';
                if (*line.s != '#' && !numbers) git_text_add (&body, line.s, line.n);
                at += line.n;
            }
            free (data);
            if (!left) {
                free (body.s);
                *hunk = before;
                return 0;
            }
            if (body.n && body.s[body.n - 1] != '\n') git_text_put (&body, "\n");
            hunk->body = (struct git_hand_text) { git_hand_keep (hand, body.s), body.n };
            git_hand_count (hunk);
            hunk->parts = 1;
            /* Where a side has no lines, its number is that of the line before. */
            for (int side = 0; side < 2; side++)
                hunk->at[side] = before.at[side] + !before.count[side] - !hunk->count[side];
            hunk->use = 1;
            struct git_text patch = { 0 };
            git_hand_patch (hand, file, &patch);
            fits = git_hand_apply (hand, &patch, !way->tree, 1) == 0;
            free (patch.s);
            if (fits) {
                git_hand_repaint (hand, hunk);
                return 1;
            }
            fflush (stdout);
            fprintf (stderr, "error: 'git apply --cached' failed\n");
        }
        *hunk = before;
        if (git_hand_yes (hand, "Your edited hunk does not apply. Edit again "
                                "(saying \"no\" discards!) [y/n]? ") <= 0) return 0;
    }
}

/* ---- asking -------------------------------------------------------------- */

/* Show TEXT in the pager. */
static void
git_hand_page (struct git_hand *hand, const struct git_text *text)
{
    const char *pager = getenv ("GIT_PAGER");
    if (!pager) pager = bgit_config_get (&hand->ctx->cfg, "core.pager");
    if (!pager) pager = getenv ("PAGER");
    if (!pager) pager = "less";
    if (!*pager || !strcmp (pager, "cat") || !isatty (1)) {
        fwrite (text->s, 1, text->n, stdout);
        return;
    }
    char command[4200];
    snprintf (command, sizeof command, "LESS=${LESS-FRX} LV=${LV--c} %s", pager);
    git_hand_shell (command, text->s, text->n, NULL, NULL);
}

static void
git_hand_help (const struct git_hand *hand, const char *keys)
{
    static const struct { const char *key, *text; } more[] = {
        { "j", "leave this hunk undecided, see next undecided hunk" },
        { "J", "leave this hunk undecided, see next hunk" },
        { "k", "leave this hunk undecided, see previous undecided hunk" },
        { "K", "leave this hunk undecided, see previous hunk" },
        { "g", "select a hunk to go to" },
        { "/", "search for a hunk matching the given regex" },
        { "s", "split the current hunk into smaller hunks" },
        { "e", "manually edit the current hunk" },
        { "p", "print the current hunk, 'P' to use the pager" },
        { "?", "print help" },
    };
    const struct git_hand_way *way = hand->way;
    const char *off = *hand->help ? hand->reset : "";
    printf ("%sy - %s\n", hand->help, way->does);
    printf ("n - do not %s\n", way->does);
    printf ("q - quit; do not %s this hunk or any of the remaining ones\n", way->rest);
    printf ("a - %s this hunk and all later hunks in the file\n", way->rest);
    printf ("d - do not %s this hunk or any of the later hunks in the file\n%s", way->rest, off);
    for (size_t i = 0; i < sizeof more / sizeof *more; i++)
        if (*more[i].key == '?' || strchr (keys, *more[i].key))
            printf ("%s%s - %s%s\n", hand->help, more[i].key, more[i].text, off);
}

/* Where g is to go: the number behind the letter, or what is answered to the
   list. Returns the place, or -1. */
static long
git_hand_goto (struct git_hand *hand, const struct git_hand_file *file, size_t now, const char *answer)
{
    char *said = savestring (answer);
    size_t next = now > 10 ? now - 10 : (size_t) file->has_mode;    /* a mode change is not listed */
    while (!*said) {
        size_t end = next + 20 < file->n ? next + 20 : file->n;
        for (; next < end; next++) git_hand_list (file, next);
        printf (next < file->n ? "go to which hunk (<ret> to see more)? " : "go to which hunk? ");
        free (said);
        said = git_hand_answer (hand);
        if (!said) { said = savestring (""); break; }
        char *from = said + strspn (said, " \t"), *to = from + strlen (from);
        while (to > from && isspace ((unsigned char) to[-1])) to--;
        *to = '\0';
        memmove (said, from, strlen (from) + 1);
    }
    char *end = said;
    errno = 0;
    unsigned long number = strtoul (said, &end, 10);
    long place = -1;
    if (end == said || *end) git_hand_error (hand, "Invalid number: '%s'", said);
    else if (!errno && number >= 1 && number <= file->n) place = (long) number - 1;
    else git_hand_error (hand, file->n == 1 ? "Sorry, only %zu hunk available."
                                            : "Sorry, only %zu hunks available.", file->n);
    free (said);
    return place;
}

/* The next hunk that ANSWER, a regular expression, finds, from hunk NOW on. */
static long
git_hand_search (struct git_hand *hand, const struct git_hand_file *file, size_t now, const char *answer)
{
    char *said = savestring (answer);
    if (!*said) {
        printf ("search for regex? ");
        free (said);
        said = git_hand_answer (hand);
        if (!said) return -1;
        if (!*said) { free (said); return -1; }
    }
    regex_t wanted;
    int rc = regcomp (&wanted, said, REG_EXTENDED | REG_NOSUB | REG_NEWLINE);
    if (rc) {
        char why[256];
        regerror (rc, &wanted, why, sizeof why);
        git_hand_error (hand, "Malformed search regexp %s: %s", said, why);
        free (said);
        return -1;
    }
    free (said);
    long found = -1;
    int painted = hand->painted;
    hand->painted = 0;
    for (size_t i = 0; i < file->n && found < 0; i++) {
        size_t at = (now + i) % file->n;
        struct git_text text = { 0 };
        git_text_put (&text, "");
        git_hand_show (hand, &file->hunks[at], &text);
        if (regexec (&wanted, text.s, 0, NULL, 0) == 0) found = (long) at;
        free (text.s);
    }
    hand->painted = painted;
    regfree (&wanted);
    if (found < 0) git_hand_error (hand, "No hunk matches the given pattern");
    return found;
}

/* Ask about the hunks of FILE, and apply what was chosen. Returns 1 when that was
   all, at q. */
static int
git_hand_file (struct git_hand *hand, struct git_hand_file *file)
{
    enum { PREVIOUS = 1, PREVIOUS_OPEN = 2, NEXT = 4, NEXT_OPEN = 8, SEVERAL = 16, SPLIT = 32, EDIT = 64 };
    struct git_text text = { 0 };
    int allowed = 0, over = 0;          /* what was allowed once stays so, as with git */
    long now = 0, shown = -1;
    git_hand_head (file, hand->painted, &text);
    fwrite (text.s, 1, text.n, stdout);
    free (text.s);
    for (;;) {
        if (now < 0 || (size_t) now >= file->n) now = 0;
        long before = now - 1, behind = now + 1;
        while (before >= 0 && file->hunks[before].use) before--;
        while ((size_t) behind < file->n && file->hunks[behind].use) behind++;
        if ((size_t) behind == file->n) behind = -1;
        struct git_hand_hunk *hunk = &file->hunks[now];
        if (hunk->use && before < 0 && behind < 0) break;
        if (shown != now) {
            git_hand_print (hand, hunk);
            shown = now;
        }
        char keys[40] = "";
#define GIT_HAND_OFFER(when, what, key) \
        if (when) { allowed |= what; strcat (keys, "," key); }
        GIT_HAND_OFFER (before >= 0, PREVIOUS_OPEN, "k")
        GIT_HAND_OFFER (now > 0, PREVIOUS, "K")
        GIT_HAND_OFFER (behind >= 0, NEXT_OPEN, "j")
        GIT_HAND_OFFER ((size_t) now + 1 < file->n, NEXT, "J")
        GIT_HAND_OFFER (file->n > 1, SEVERAL, "g,/")
        GIT_HAND_OFFER (hunk->parts > 1, SPLIT, "s")
        GIT_HAND_OFFER (!hunk->is_mode && !file->is_gone && hunk->body.n, EDIT, "e")
        GIT_HAND_OFFER (hunk->body.n || file->is_gone, 0, "p")
#undef GIT_HAND_OFFER
        char question[200];
        int kind = hunk->is_mode ? 0 : file->is_gone ? 1 : file->is_new ? 2 : 3;
        snprintf (question, sizeof question, "(%ld/%zu) %s [y,n,q,a,d%s,?]? ", now + 1, file->n,
                  hand->way->verb[kind], keys);
        git_hand_ask (hand, question);
        char *answer = git_hand_letter (hand);
        if (!answer) break;
        int letter = tolower ((unsigned char) *answer);
        if (!letter) ;
        else if (answer[1] && letter != 'g' && letter != '/')
            git_hand_error (hand, "Only one letter is expected, got '%s'", answer);
        else if (letter == 'y' || letter == 'n') {
            hunk->use = letter == 'y' ? 1 : -1;
            now = behind < 0 ? (long) file->n : behind;
        } else if (letter == 'a' || letter == 'd') {
            for (; (size_t) now < file->n; now++)
                if (!file->hunks[now].use) file->hunks[now].use = letter == 'a' ? 1 : -1;
        } else if (letter == 'q') {
            over = 1;
            free (answer);
            break;
        } else if (*answer == 'K' || *answer == 'k') {
            if (!(allowed & (*answer == 'K' ? PREVIOUS : PREVIOUS_OPEN)))
                git_hand_error (hand, "No previous hunk");
            else now = *answer == 'K' ? now - 1 : before;
        } else if (*answer == 'J' || *answer == 'j') {
            if (!(allowed & (*answer == 'J' ? NEXT : NEXT_OPEN)))
                git_hand_error (hand, "No next hunk");
            else now = *answer == 'J' ? now + 1 : behind;
        } else if (letter == 'g') {
            if (!(allowed & SEVERAL)) git_hand_error (hand, "No other hunks to goto");
            else {
                char *from = answer + 1 + strspn (answer + 1, " \t"), *to = from + strlen (from);
                while (to > from && isspace ((unsigned char) to[-1])) to--;
                *to = '\0';
                long place = git_hand_goto (hand, file, (size_t) now, from);
                if (place >= 0) now = place;
            }
        } else if (letter == '/') {
            if (!(allowed & SEVERAL)) git_hand_error (hand, "No other hunks to search");
            else {
                long place = git_hand_search (hand, file, (size_t) now, answer + 1);
                if (place >= 0) now = place;
            }
        } else if (letter == 's') {
            if (!(allowed & SPLIT)) git_hand_error (hand, "Sorry, cannot split this hunk");
            else {
                printf ("%sSplit into %d hunks.%s\n", hand->header, hunk->parts,
                        *hand->header ? hand->reset : "");
                git_hand_split (file, (size_t) now);
                shown = -1;
            }
        } else if (letter == 'e') {
            if (!(allowed & EDIT) || hunk->is_mode || !hunk->body.n)
                git_hand_error (hand, "Sorry, cannot edit this hunk");
            else if (git_hand_edit (hand, file, hunk)) {
                now = behind < 0 ? (long) file->n : behind;
            }
        } else if (letter == 'p') {
            struct git_text page = { 0 };
            git_text_put (&page, "");
            if (file->is_gone) {
                /* That it is gone belongs to the hunk. */
                struct git_hand_text head = hand->painted ? file->painted_head : file->head;
                size_t first = git_hand_line (head.s, head.n, 0).n;
                git_text_add (&page, head.s + first, head.n - first);
            }
            git_hand_show (hand, hunk, &page);
            if (*answer == 'P') git_hand_page (hand, &page);
            else fwrite (page.s, 1, page.n, stdout);
            free (page.s);
        } else if (letter == '?') git_hand_help (hand, keys);
        else git_hand_error (hand, "Unknown command '%s' (use '?' for help)", answer);
        free (answer);
    }
    int any = 0;
    for (size_t i = 0; i < file->n; i++) any |= file->hunks[i].use > 0;
    if (any) {
        struct git_text patch = { 0 };
        git_hand_patch (hand, file, &patch);
        if (hand->way->index && hand->way->tree) git_hand_apply_both (hand, &patch);
        else if (git_hand_apply (hand, &patch, hand->way->index, 0)) {
            fflush (stdout);
            fprintf (stderr, "error: 'git apply' failed\n");
        }
        free (patch.s);
        git_hand_refresh (0);
    }
    putchar ('\n');
    return over;
}

/* A colour of color.interactive, as the settings have it. */
static char *
git_hand_color (git_context *ctx, const char *name, const char *normal)
{
    char key[64];
    snprintf (key, sizeof key, "color.interactive.%s", name);
    const char *value = bgit_config_get (&ctx->cfg, key);
    char *read = value ? git_color_text (value) : NULL;
    if (value && !read) {
        fflush (stdout);
        fprintf (stderr, "error: invalid color value: %s\n", value);
    }
    return read ? read : savestring (normal);
}

/* Ask about all changes in PATHS, WAY saying what for, TREE being the other side
   where it is no fixed one. Returns a status. */
static int
git_by_hand (git_context *ctx, enum git_hand_kind kind, const char *tree, const char *const *paths,
             int n_paths)
{
    struct git_hand hand;
    memset (&hand, 0, sizeof hand);
    hand.ctx = ctx;
    hand.way = &git_hand_ways[kind];
    /* The editor must not make us let go of the index a commit or a stash holds. */
    int kept = git_index_kept;
    if (git_hand_index) git_index_kept = 1;
    else git_index_drop ();
    git_hand_refresh (0);
    const char **words = xmalloc ((size_t) (n_paths + 14) * sizeof *words);
    int n = 0, color_at;
    for (int i = 0; i < 6 && hand.way->diff[i]; i++) words[n++] = hand.way->diff[i];
    color_at = n;
    words[n++] = "--no-color";
    words[n++] = "--ignore-submodules=dirty";
    words[n++] = "-p";
    if (tree) words[n++] = tree;
    words[n++] = "--";
    for (int i = 0; i < n_paths; i++) words[n++] = paths[i];
    words[n] = NULL;
    char *text = NULL, *painted = NULL;
    size_t len = 0, painted_len = 0;
    int status = git_hand_run (words, NULL, &text, &len);
    if (status) {
        git_index_kept = kept;
        free (text);
        free (words);
        fflush (stdout);
        fprintf (stderr, "error: could not parse diff\n");
        return 1;
    }
    /* The questions and the patch can each have colours or not. */
    /* Only add and commit go by color.ui, as with git. */
    int by_ui = kind == HAND_ADD;
    status = git_paint_start (ctx, "interactive",
                              by_ui || bgit_config_get (&ctx->cfg, "color.interactive") ? -1 : 2);
    int asking = hand.asking = git_painting;
    if (!status) status = git_paint_start (ctx, "ui", by_ui ? -1 : 2);
    hand.painted = !status && git_painting;
    hand.prompt = asking ? git_hand_color (ctx, "prompt", "\033[1;34m") : savestring ("");
    hand.header = asking ? git_hand_color (ctx, "header", "\033[1m") : savestring ("");
    hand.help = asking ? git_hand_color (ctx, "help", "\033[1;31m") : savestring ("");
    hand.error = asking ? git_hand_color (ctx, "error", "\033[1;31m") : savestring ("");
    hand.reset = "\033[m";
    hand.single = bgit_config_bool (&ctx->cfg, "interactive.singleKey", 0);
    if (!status && hand.painted && len) {
        words[color_at] = "--color";
        const char *filter = bgit_config_get (&ctx->cfg, "interactive.diffFilter");
        if (git_hand_run (words, NULL, &painted, &painted_len)) status = 1;
        else if (filter && *filter) {
            char *through = NULL;
            size_t through_len = 0;
            /* One that fails is found out by its lines. */
            git_hand_shell (filter, painted, painted_len, &through, &through_len);
            free (painted);
            painted = through;
            painted_len = through_len;
        }
    }
    int fd = git_hand_answers ? -1 : fcntl (0, F_DUPFD_CLOEXEC, 3);
    hand.in = git_hand_answers ? git_hand_answers : fd < 0 ? NULL : fdopen (fd, "r");
    if (!status && git_hand_parse (&hand, text, len, painted, painted_len) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: mismatched output from interactive.diffFilter\n"
                         "hint: Your filter must maintain a one-to-one correspondence\n"
                         "hint: between its input and output lines.\n");
        status = 1;
    }
    size_t binary = 0;
    for (size_t i = 0, over = 0; hand.in && !status && i < hand.n_files; i++) {
        /* Of one that is no text, the mode or that it is gone can be chosen. */
        if (hand.files[i].is_binary && !hand.files[i].n) { binary++; continue; }
        if (!over && !hand.files[i].is_merge) over = (size_t) git_hand_file (&hand, &hand.files[i]);
    }
    if (!status && binary == hand.n_files) {
        git_hand_error (&hand, binary ? "Only binary files changed." : "No changes.");
    }
    for (size_t i = 0; i < hand.n_files; i++) free (hand.files[i].hunks);
    for (size_t i = 0; i < hand.n_held; i++) free (hand.held[i]);
    if (hand.in && !git_hand_answers) fclose (hand.in);
    else if (fd >= 0) close (fd);
    free (hand.files);
    free (hand.held);
    free (hand.prompt);
    free (hand.header);
    free (hand.help);
    free (hand.error);
    free (text);
    free (painted);
    free (words);
    git_index_kept = kept;
    return status;
}

#endif
