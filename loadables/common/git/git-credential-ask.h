/* SPDX-License-Identifier: MIT */
/* common/git/git-credential-ask.h: who is asked for a name and password.
 *
 * The helpers of credential.helper come first: `store` and `cache` are done
 * here, any other is a program that is told what to do (get, store, erase) as
 * its last word, reads lines of NAME=VALUE and answers with such lines. Then
 * the program of GIT_ASKPASS, core.askPass or SSH_ASKPASS, and at last the
 * terminal. Then `git credential`, `git credential-store` and
 * `git credential-cache`, which do the same for scripts.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_CREDENTIAL_ASK_H
#define BASH_OS_GIT_CREDENTIAL_ASK_H

#include <termios.h>

/* Read lines of NAME=VALUE into CRED, up to an empty one. A name that is not
   known is passed over. Returns -1 at a line that is none, -2 with a message for
   an address that is none. */
static int
git_credential_take (struct git_credential *cred, char *text)
{
    for (char *line = text, *next; line && *line; line = next) {
        size_t len = strcspn (line, "\n");
        next = line[len] ? line + len + 1 : NULL;
        line[len] = '\0';
        if (len && line[len - 1] == '\r') line[--len] = '\0';
        if (!len) return 0;
        char *value = strchr (line, '=');
        if (!value) {
            fflush (stdout);
            fprintf (stderr, "warning: invalid credential line: %s\n", line);
            return -1;
        }
        *value++ = '\0';
        static const char *const names[] = {
            "username", "password", "protocol", "host", "path", "password_expiry_utc",
            "oauth_refresh_token"
        };
        char **const into[] = { &cred->username, &cred->password, &cred->protocol, &cred->host,
                                &cred->path, &cred->expiry, &cred->refresh };
        for (size_t i = 0; i < sizeof names / sizeof *names; i++)
            if (!strcmp (line, names[i])) {
                free (*into[i]);
                *into[i] = savestring (value);
            }
        if (!strcmp (line, "quit")) cred->quit = git_credential_truth (value) > 0;
        else if (!strcmp (line, "wwwauth[]")) {
            struct git_text more = { NULL, 0, 0 };
            git_text_printf (&more, "%swwwauth[]=%s\n", cred->asked ? cred->asked : "", value);
            free (cred->asked);
            cred->asked = more.s;
        } else if (!strcmp (line, "url")) {
            struct git_credential from;
            const char *bad = NULL;
            if (git_credential_split (&from, value, 0, &bad) < 0) {
                git_credential_clear (&from);
                fflush (stdout);
                if (bad) fprintf (stderr, "warning: url contains a newline in its %s component: %s\n",
                                  bad, git_url_shown (value));
                else fprintf (stderr, "warning: url has no scheme: %s\n", git_url_shown (value));
                git_fatal ("credential url cannot be parsed: %s", git_url_shown (value));
                return -2;
            }
            if (cred->ready && !cred->with_path) {
                free (from.path);
                from.path = NULL;
            }
            char **const old[] = { &cred->username, &cred->password, &cred->protocol,
                                   &cred->host, &cred->path };
            char *const new[] = { from.username, from.password, from.protocol, from.host, from.path };
            for (size_t i = 0; i < 5; i++) {
                free (*old[i]);
                *old[i] = new[i];
            }
        }
    }
    return 0;
}

/* CRED as such lines, with what the far end asked when ASKED. A value with an
   end of line in it would be read as two, so that ends the command. */
static char *
git_credential_text (const struct git_credential *cred, int asked)
{
    const char *const names[] = { "protocol", "host", "path", "username", "password",
                                  "oauth_refresh_token", "password_expiry_utc" };
    const char *const values[] = { cred->protocol, cred->host, cred->path, cred->username,
                                   cred->password, cred->refresh, cred->expiry };
    struct git_text out = { NULL, 0, 0 };
    git_text_put (&out, "");
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        if (!values[i]) continue;
        if (strchr (values[i], '\n'))
            exit (git_fatal ("credential value for %s contains newline", names[i]));
        if (strchr (values[i], '\r') && !cred->allow_cr)
            exit (git_fatal ("credential value for %s contains carriage return\n"
                             "If this is intended, set `credential.protectProtocol=false`", names[i]));
        git_text_printf (&out, "%s=%s\n", names[i], values[i]);
    }
    if (asked && cred->asked) git_text_put (&out, cred->asked);
    return out.s;
}

/* Take TEXT apart into WORDS as the shell would. Returns how many there are,
   or -1 when it takes a shell to say. */
static int
git_credential_words (const char *text, char **words, int most)
{
    int n = 0;
    for (const char *p = text; ; ) {
        p += strspn (p, " \t");
        if (!*p) return n;
        if (n == most) goto shell;
        struct git_text word = { NULL, 0, 0 };
        git_text_put (&word, "");
        const char *home = p[0] == '~' ? getenv ("HOME") : NULL;
        if (home && p[1] == '/') {
            git_text_put (&word, home);
            p++;
        }
        words[n++] = word.s;
        for (char quote = 0; *p && (quote || (*p != ' ' && *p != '\t')); p++) {
            if (quote ? *p == quote : *p == '\'' || *p == '"') {
                quote = quote ? 0 : *p;
                if (quote && !strchr (p + 1, quote)) goto shell;
                continue;
            }
            if (strchr (quote == '"' ? "$`" : quote ? "" : "$`;|&<>()*?[]{}#~!\n", *p)) goto shell;
            if (*p == '\\' && p[1] && (!quote || (quote == '"' && strchr ("\\\"$`", p[1])))) p++;
            git_text_add (&word, p, 1);
            words[n - 1] = word.s;
        }
    }
shell:
    while (n) free (words[--n]);
    return -1;
}

/* Where the program of the helper NAME is: with Git's own, or in PATH. */
static char *
git_credential_program (const char *name, size_t len)
{
    char *made = NULL;
    const char *value = getenv ("GIT_EXEC_PATH");
    struct git_text places = { NULL, 0, 0 };
    if (value && *value) git_text_printf (&places, "%s:", value);
    git_text_put (&places, "/usr/lib/git-core:/usr/libexec/git-core:");
    value = getenv ("PATH");
    git_text_put (&places, value ? value : "/usr/bin:/bin");
    for (const char *p = places.s; ; ) {
        size_t n = strcspn (p, ":");
        struct stat st;
        if (asprintf (&made, "%.*s/git-credential-%.*s", n ? (int) n : 1, n ? p : ".",
                      (int) len, name) < 0) made = NULL;
        else if (stat (made, &st) == 0 && S_ISREG (st.st_mode) && access (made, X_OK) == 0) break;
        free (made);
        made = NULL;
        if (!p[n]) break;
        p += n + 1;
    }
    free (places.s);
    return made;
}

/* In the child that becomes a program: the variables as the shell has them. */
static void
git_credential_child (void)
{
    git_restore_caller_pipe ();
    git_settings_environment ();
    array_needs_making = 1;
    maybe_make_export_env ();
    environ = export_env;
}

/* Run COMMAND in a shell, at the top of the working tree, with INPUT to read. Returns what it says, or NULL
   without WANTED. How it ends is its own business. */
static char *
git_credential_run (git_context *ctx, const char *command, const char *input, int wanted)
{
    int to[2], from[2] = { -1, -1 };
    char *said = NULL;
    fflush (stdout);
    fflush (stderr);
    if (pipe2 (to, O_CLOEXEC) < 0) return NULL;
    if (wanted ? pipe2 (from, O_CLOEXEC) < 0 : (from[1] = open ("/dev/null", O_WRONLY | O_CLOEXEC)) < 0) {
        close (to[0]);
        close (to[1]);
        return NULL;
    }
    pid_t child = fork ();
    if (!child) {
        if (dup2 (to[0], 0) < 0 || dup2 (from[1], 1) < 0 ||
            (ctx->repo.work_tree && chdir (ctx->repo.work_tree) < 0)) _exit (127);
        git_credential_child ();
        const char *argv[] = { "bash", "--noprofile", "--norc", "-c", command, command, NULL };
        execve ("/proc/self/exe", (char *const *) argv, export_env);
        _exit (127);
    }
    close (to[0]);
    close (from[1]);
    for (size_t left = strlen (input); child > 0 && left; ) {
        ssize_t put = write (to[1], input, left);
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) break;            /* it need not read it */
        input += put;
        left -= (size_t) put;
    }
    close (to[1]);
    if (wanted) {
        if (child > 0) said = git_cache_read (from[0], 1 << 24);
        close (from[0]);
    }
    int status = 0;
    if (child > 0) while (waitpid (child, &status, 0) < 0 && errno == EINTR) ;
    if (child > 0 && WIFSIGNALED (status))
        fprintf (stderr, "error: %s died of signal %d\n", command, WTERMSIG (status));
    return said;
}

/* Have HELPER do OP for CRED, and with `get` complete CRED from what it says. */
static void
git_credential_helper (git_context *ctx, const char *helper, const char *op, struct git_credential *cred)
{
    int get = !strcmp (op, "get"), failed = 0;
    /* Without the name and the password that were refused, a helper would take out
       every login of the host. Only the user may ask for that. */
    if (!strcmp (op, "erase") && !cred->by_user && !(cred->username && cred->password)) return;
    char *words[8], *said = NULL;
    size_t first = strcspn (helper, " \t");
    int store = first == 5 && !strncmp (helper, "store", 5);
    int cache = first == 5 && !strncmp (helper, "cache", 5);
    int n = store || cache ? git_credential_words (helper, words, 8) : -1;
    struct git_credential_options opts;
    if (n > 0 && git_credential_options (words + 1, (size_t) n - 1, cache, &opts, NULL) < 0)
        while (n) free (words[--n]);
    char *text = git_credential_text (cred, strcmp (op, "store") != 0);
    if (n > 0 && store) git_credential_store (&opts, op, cred);
    else if (n > 0) said = git_credential_cache (&opts, op, text, &failed);
    else {
        struct git_text command = { NULL, 0, 0 };
        if (*helper == '!') git_text_put (&command, helper + 1);
        else if (*helper == '/') git_text_put (&command, helper);
        else if (store || cache) git_text_printf (&command, "git credential-%s", helper);
        else {
            char *program = git_credential_program (helper, first);
            if (!program) {
                fflush (stdout);
                fprintf (stderr, "git: 'credential-%.*s' is not a git command. See 'git --help'.\n",
                         (int) first, helper);
                free (text);
                return;
            }
            git_text_put (&command, "'");
            for (const char *p = program; *p; p++)
                if (*p == '\'') git_text_put (&command, "'\\''");
                else git_text_add (&command, p, 1);
            git_text_printf (&command, "'%s", helper + first);
            free (program);
        }
        git_text_printf (&command, " %s", op);
        said = git_credential_run (ctx, command.s, text, get);
        free (command.s);
    }
    while (n > 0) free (words[--n]);
    int wrong = get && said ? git_credential_take (cred, said) : 0;
    free (said);
    free (text);
    if (wrong == -2) exit (GIT_EXIT_FATAL);
}

/* A part of an address as a question shows it. It may come from far away, so
   that nothing in it can move the cursor or look like the question's end. */
static void
git_credential_show (struct git_text *out, const struct git_credential *cred,
                     const char *text, const char *plain)
{
    if (cred->raw_prompt) {
        git_text_put (out, text);
        return;
    }
    for (; *text; text++) {
        unsigned char c = (unsigned char) *text;
        if ((c < 0x80 && isalnum (c)) || strchr ("-_.~", c) || strchr (plain, c))
            git_text_add (out, text, 1);
        else git_text_printf (out, "%%%02X", c);
    }
}

/* What CRED is for, as a question and a message show it. */
static char *
git_credential_where (const struct git_credential *cred)
{
    struct git_text out = { NULL, 0, 0 };
    git_text_printf (&out, "%s://", cred->protocol);
    if (cred->username && *cred->username) {
        git_credential_show (&out, cred, cred->username, "");
        git_text_put (&out, "@");
    }
    if (cred->host) git_credential_show (&out, cred, cred->host, ":[]");
    if (cred->path) {
        git_text_put (&out, "/");
        git_credential_show (&out, cred, cred->path, "/");
    }
    return out.s;
}

/* The first line of what PROGRAM says to QUESTION, or NULL. */
static char *
git_credential_askpass (const char *program, const char *question)
{
    int from[2], told[2];
    fflush (stdout);
    fflush (stderr);
    if (pipe2 (from, O_CLOEXEC) < 0) return NULL;
    if (pipe2 (told, O_CLOEXEC) < 0) {
        close (from[0]);
        close (from[1]);
        return NULL;
    }
    pid_t child = fork ();
    if (!child) {
        if (dup2 (from[1], 1) < 0) _exit (127);
        git_credential_child ();
        const char *argv[] = { program, question, NULL };
        execvp (program, (char *const *) argv);
        int why = errno;
        if (write (told[1], &why, sizeof why) < 0) _exit (126);
        _exit (127);
    }
    close (from[1]);
    close (told[1]);
    char *said = child > 0 ? git_cache_read (from[0], 1 << 20) : NULL;
    int why = 0, status = -1;
    if (child > 0 && read (told[0], &why, sizeof why) != sizeof why) why = 0;
    close (from[0]);
    close (told[0]);
    if (child > 0) while (waitpid (child, &status, 0) < 0 && errno == EINTR) ;
    if (!said || !WIFEXITED (status) || WEXITSTATUS (status)) {
        if (why) fprintf (stderr, "error: cannot run %s: %s\n", program, strerror (why));
        else fprintf (stderr, "error: unable to read askpass response from '%s'\n", program);
        free (said);
        return NULL;
    }
    said[strcspn (said, "\r\n")] = '\0';
    return said;
}

/* The terminal while it does not show what is typed. */
static struct {
    int fd;
    struct termios before, quiet;
} git_terminal = { .fd = -1 };

static const int git_terminal_signals[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP };
#define GIT_TERMINAL_SIGNALS (sizeof git_terminal_signals / sizeof *git_terminal_signals)
static struct sigaction git_terminal_before[GIT_TERMINAL_SIGNALS];

/* Whatever stops this must not leave a terminal that shows nothing. */
static void
git_terminal_signalled (int sig)
{
    int saved = errno;
    tcsetattr (git_terminal.fd, TCSANOW, &git_terminal.before);
    if (sig == SIGTSTP) {
        raise (SIGSTOP);
        tcsetattr (git_terminal.fd, TCSANOW, &git_terminal.quiet);
    } else {
        for (size_t i = 0; i < GIT_TERMINAL_SIGNALS; i++)
            if (git_terminal_signals[i] == sig) sigaction (sig, &git_terminal_before[i], NULL);
        raise (sig);
    }
    errno = saved;
}

/* Ask QUESTION at the terminal, whatever standard input is. Returns the line,
   or NULL with WHY saying what was wrong. */
static char *
git_credential_terminal (const char *question, int show, const char **why)
{
    int fd = open ("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        *why = strerror (errno);
        return NULL;
    }
    int hidden = 0;
    if (!show && tcgetattr (fd, &git_terminal.before) == 0) {
        git_terminal.fd = fd;
        git_terminal.quiet = git_terminal.before;
        git_terminal.quiet.c_lflag &= ~(tcflag_t) ECHO;
        for (size_t i = 0; i < GIT_TERMINAL_SIGNALS; i++) {
            struct sigaction now = { .sa_handler = git_terminal_signalled, .sa_flags = SA_RESTART };
            sigaction (git_terminal_signals[i], NULL, &git_terminal_before[i]);
            if (git_terminal_before[i].sa_handler != SIG_IGN)
                sigaction (git_terminal_signals[i], &now, NULL);
        }
        hidden = 1;
        tcsetattr (fd, TCSAFLUSH, &git_terminal.quiet);
    }
    fflush (stdout);
    fflush (stderr);
    dprintf (fd, "%s", question);
    char *line = xmalloc (4096);
    size_t n = 0, room = 4096;
    int ended = 0;
    *why = "nothing was typed";
    while (!ended) {
        ssize_t got = read (fd, line + n, 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) *why = strerror (errno);
        if (got <= 0) break;
        if (line[n] == '\n') ended = 1;
        else if (++n == room) line = xrealloc (line, room *= 2);
    }
    if (hidden) {
        dprintf (fd, "\n");
        tcsetattr (fd, TCSAFLUSH, &git_terminal.before);
        for (size_t i = 0; i < GIT_TERMINAL_SIGNALS; i++)
            sigaction (git_terminal_signals[i], &git_terminal_before[i], NULL);
    }
    close (fd);
    if (!ended && !n) {
        free (line);
        return NULL;
    }
    line[n] = '\0';
    return line;
}

/* Ask somebody for the "Username" or the "Password" of CRED. */
static char *
git_credential_ask (git_context *ctx, const struct git_credential *cred, const char *what, int show)
{
    char *where = git_credential_where (cred), *program = NULL, *answer = NULL;
    struct git_text question = { NULL, 0, 0 };
    git_text_printf (&question, "%s for '%s': ", what, where);
    /* The first that is set counts, and set to nothing it is no program. */
    const char *value = getenv ("GIT_ASKPASS");
    if (!value) value = bgit_config_get (&ctx->cfg, "core.askPass");
    if (!value) value = getenv ("SSH_ASKPASS");
    if (value && *value) program = savestring (value);
    if (program) answer = git_credential_askpass (program, question.s);
    if (!answer) {
        const char *why = "terminal prompts disabled";
        value = getenv ("GIT_TERMINAL_PROMPT");
        int may = value ? git_credential_truth (value) : 1;
        if (may < 0)
            git_fatal ("bad boolean environment value '%s' for 'GIT_TERMINAL_PROMPT'", value);
        else {
            if (may) answer = git_credential_terminal (question.s, show, &why);
            if (!answer) git_fatal ("could not read %s for '%s': %s", what, where, why);
        }
    }
    free (program);
    free (question.s);
    free (where);
    return answer;
}

/* Whether the password was only good until some time that is past. */
static int
git_credential_expired (const struct git_credential *cred)
{
    return cred->expiry && strtoll (cred->expiry, NULL, 10) < (long long) time (NULL);
}

/* Complete CRED from the helpers, or else by asking. Returns -1 when that does
   not work, with the reason said. */
static int
git_credential_fill (git_context *ctx, struct git_credential *cred)
{
    if (cred->username && cred->password) return 0;
    git_credential_settle (ctx, cred);
    for (size_t i = 0; i < cred->n_helpers && !(cred->username && cred->password); i++) {
        git_credential_helper (ctx, cred->helpers[i], "get", cred);
        if (git_credential_expired (cred)) {
            free (cred->password);
            free (cred->expiry);
            cred->password = cred->expiry = NULL;
        }
        if (cred->quit && !(cred->username && cred->password)) {
            git_fatal ("credential helper '%s' told us to quit", cred->helpers[i]);
            return -1;
        }
    }
    if (cred->username && cred->password) return 0;
    if (cred->not_asking) {
        git_fatal ("no password for this address, and credential.interactive says not to ask");
        return -1;
    }
    if (!cred->username && !(cred->username = git_credential_ask (ctx, cred, "Username", 1))) return -1;
    if (!cred->password && !(cred->password = git_credential_ask (ctx, cred, "Password", 0))) return -1;
    return 0;
}

/* Tell the helpers that the far end took CRED, or refused it. */
static void
git_credential_tell (git_context *ctx, struct git_credential *cred, int accepted)
{
    if (cred->settled) return;
    if (accepted && (!cred->username || !cred->password || git_credential_expired (cred))) return;
    git_credential_settle (ctx, cred);
    for (size_t i = 0; i < cred->n_helpers; i++)
        git_credential_helper (ctx, cred->helpers[i], accepted ? "store" : "erase", cred);
    cred->settled = 1;
}

/* ---- the commands ------------------------------------------------------- */

static char *
git_credential_input (struct git_credential *cred)
{
    memset (cred, 0, sizeof *cred);
    char *text = git_cache_read (0, 1 << 24);
    int wrong = text ? git_credential_take (cred, text) : -1;
    if (wrong) {
        free (text);
        if (wrong == -1) git_fatal ("unable to read credential from stdin");
        return NULL;
    }
    return text;
}

static int
git_cmd_credential (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git credential (fill | approve | reject)";
    if (!args || args->next) return git_usage (usage);
    const char *op = args->word->word;
    if (!strcmp (op, "capability")) {
        puts ("version 0");
        return 0;
    }
    int fill = !strcmp (op, "fill"), accepted = !strcmp (op, "approve");
    if (!fill && !accepted && strcmp (op, "reject")) return git_usage (usage);
    bgit_repo here;
    if (bgit_repo_discover (".", &here) == 0) {
        bgit_repo_release (&here);
        if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    } else if (bgit_config_load (&ctx->cfg, NULL, git_overrides, git_n_overrides) < 0)
        return GIT_EXIT_FATAL;
    struct git_credential cred;
    char *text = git_credential_input (&cred);
    if (!text) return GIT_EXIT_FATAL;
    free (text);
    int status = 0;
    if (!cred.protocol || !cred.host)
        status = git_fatal ("refusing to work with credential missing %s field",
                            cred.host ? "protocol" : "host");
    else if (!fill) {
        cred.by_user = 1;
        git_credential_tell (ctx, &cred, accepted);
    }
    else if (git_credential_fill (ctx, &cred) < 0) status = GIT_EXIT_FATAL;
    else {
        text = git_credential_text (&cred, 0);
        fputs (text, stdout);
        free (text);
    }
    git_credential_clear (&cred);
    return status;
}

/* `store` and `cache` as commands: what a script or another git calls. */
static int
git_credential_command (WORD_LIST *args, int cache, const char *usage)
{
    struct git_credential_options opts;
    const char *op = NULL;
    int n = git_words (args), failed = 0;
    char *words[n + 1];
    n = 0;
    for (; args; args = args->next) words[n++] = args->word->word;
    if (git_credential_options (words, (size_t) n, cache, &opts, &op) < 0 || !op)
        return git_usage (usage);
    int known = !strcmp (op, "get") || !strcmp (op, "store") || !strcmp (op, "erase");
    if (cache && !strcmp (op, "exit")) {
        free (git_credential_cache (&opts, op, "", &failed));
        return 0;
    }
    if (!known) return 0;               /* one of a later version */
    struct git_credential cred;
    char *text = git_credential_input (&cred);
    if (!text) return GIT_EXIT_FATAL;
    free (text);
    cred.allow_cr = 1;
    if (cache) {
        text = git_credential_text (&cred, 0);
        char *said = git_credential_cache (&opts, op, text, &failed);
        if (said && !strcmp (op, "get")) fputs (said, stdout);
        free (said);
        free (text);
    } else {
        int get = !strcmp (op, "get");
        if (get) {
            /* What the caller has already is not what is asked for. */
            free (cred.password);
            cred.password = NULL;
        }
        git_credential_store (&opts, op, &cred);
        if (get && cred.username && cred.password)
            printf ("username=%s\npassword=%s\n", cred.username, cred.password);
    }
    git_credential_clear (&cred);
    return failed ? GIT_EXIT_FATAL : 0;
}

static int
git_cmd_credential_store (git_context *ctx, WORD_LIST *args)
{
    (void) ctx;
    return git_credential_command (args, 0, "git credential-store [--file <path>] (get | store | erase)");
}

static int
git_cmd_credential_cache (git_context *ctx, WORD_LIST *args)
{
    (void) ctx;
    return git_credential_command (args, 1, "git credential-cache [--timeout <seconds>] "
                                            "[--socket <path>] (get | store | erase | exit)");
}

#endif
