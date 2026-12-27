/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "git-service.h"
#include "run-apart.h"
#include <string.h>
#include <stdlib.h>

/* A service takes exactly one single-quoted path. Never give client text
   to a shell, including for an administrator-installed extension. */
static int
shell_service (const char *line)
{
    static const char *const services[] = { "upload-pack", "receive-pack", "upload-archive" };
    if (strncmp (line, "git-", 4) && strncmp (line, "git ", 4)) return -1;
    line += 4;
    for (size_t i = 0; i < sizeof services / sizeof *services; i++) {
        size_t n = strlen (services[i]);
        if (strncmp (line, services[i], n) || (line[n] && line[n] != ' ')) continue;
        const char *arg = line + n;
        if (*arg) arg++;
        char *path = git_setting_unquoted (&arg);
        if (!path || *arg || *path == '-') {
            fputs ("fatal: bad argument\n", stderr);
            return 128;
        }
        WORD_DESC word = { .word = path };
        WORD_LIST list = { .word = &word };
        return bos_git_command (services[i], &list);
    }
    return -1;
}

static int
shell_custom (const char *line, int interactive)
{
    const char *wrong = NULL;
    WORD_LIST *words = git_alias_words (line, &wrong);
    const char *name = words ? words->word->word : "";
    int rc = 128;
    const char *prefix = interactive ? "" : "fatal: ";
    if (wrong) fprintf (stderr, "%sinvalid command format '%s': %s\n", prefix, line, wrong);
    else if (!*name || strchr (name, '/') || !strcmp (name, ".") || !strcmp (name, "..")) {
        if (*line || !interactive)
            fprintf (stderr, "%s%s '%s'\n", prefix,
                     interactive ? "invalid command format" : "unrecognized command", line);
    } else {
        size_t count = 0;
        for (WORD_LIST *p = words; p; p = p->next) count++;
        char **args = xmalloc ((count + 1) * sizeof *args);
        count = 0;
        for (WORD_LIST *p = words; p; p = p->next) args[count++] = p->word->word;
        args[count] = NULL;
        char *file = NULL;
        if (asprintf (&file, "git-shell-commands/%s", name) >= 0) {
            if (access (file, X_OK) < 0)
                fprintf (stderr, "%sunrecognized command '%s'\n", prefix, interactive ? name : line);
            else {
                pid_t pid = fork ();
                if (!pid) {
                    bos_pipe_as_given ();
                    args[0] = file;
                    execv (file, args);
                    fprintf (stderr, "fatal: cannot exec '%s': %s\n", file, strerror (errno));
                    _exit (128);
                }
                int status;
                if (pid > 0 && bos_wait_program (pid, &status) >= 0)
                    rc = WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
            }
            free (file);
        }
        free (args);
    }
    dispose_words (words);
    return rc;
}

static void
git_shell_main (int argc, char **argv)
{
    if (argc != 1 && (argc != 3 || strcmp (argv[1], "-c"))) {
        fputs ("fatal: Run with no arguments or with -c cmd\n", stderr);
        _exit (128);
    }
    if (argc == 3) {
        int rc = shell_service (argv[2]);
        if (rc >= 0) _exit (rc);
    }
    const char *home = getenv ("HOME");
    if (!home || chdir (home) || access ("git-shell-commands", R_OK | X_OK)) {
        if (argc == 3) fprintf (stderr, "fatal: unrecognized command '%s'\n", argv[2]);
        else fputs ("fatal: Interactive git shell is not enabled.\n"
                    "hint: ~/git-shell-commands should exist and have read and execute access.\n", stderr);
        _exit (128);
    }
    if (argc == 3) _exit (shell_custom (argv[2], 0));
    if (!access ("git-shell-commands/no-interactive-login", F_OK))
        _exit (shell_custom ("no-interactive-login", 1));
    if (!access ("git-shell-commands/help", X_OK)) shell_custom ("help", 1);
    char line[65536];
    for (;;) {
        fputs ("git> ", stderr);
        fflush (stderr);
        if (!fgets (line, sizeof line, stdin)) { fputc ('\n', stderr); break; }
        size_t n = strcspn (line, "\n");
        if (!line[n] && !feof (stdin)) _exit (128);
        line[n] = 0;
        if (!strcmp (line, "exit") || !strcmp (line, "quit") || !strcmp (line, "logout")) break;
        shell_custom (line, 1);
    }
}

int
git_shell_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, git_shell_main);
}

char *git_shell_doc[] = {
    "Restrict login commands to Git services and local extensions.",
    NULL
};

struct builtin git_shell_struct = {
    "git-shell", git_shell_builtin, BUILTIN_ENABLED, git_shell_doc,
    "git-shell [-c COMMAND]", 0
};
