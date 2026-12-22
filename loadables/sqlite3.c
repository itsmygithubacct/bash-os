/* SPDX-License-Identifier: MIT */
/* sqlite3 - the command-line shell of SQLite, as a builtin.
   The shell itself is SQLite's own shell.c (_sqlite_shell), which is in the
   public domain. It runs in a child process, so its streams, folder,
   signals and connections never touch the calling shell. */
#include <config.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <readline/readline.h>
#include <readline/history.h>
#include "loadables.h"
#include "bashtypes.h"
#include "command-run.h"
#include "child-wait.h"
#include "run-apart.h"
#include "_sqlite_sqlite3.h"

int bos_sqlite_shell (int, char **);

void
bos_sqlite_exit (int status)
{
    fflush (NULL);
    _exit (status);
}

/* What the calling shell set for its own command line. */
static void
sq_fresh_line_editor (void)
{
    clear_history ();
    rl_attempted_completion_function = NULL;
    rl_completion_entry_function = NULL;
    rl_basic_word_break_characters = rl_completer_word_break_characters = " \t\n\"\\'`@$><=;|&{(";
    rl_completer_quote_characters = NULL;
    rl_char_is_quoted_p = NULL;
    rl_filename_quote_characters = NULL;
    rl_directory_rewrite_hook = NULL;
    rl_ignore_some_completions_function = NULL;
    rl_completion_display_matches_hook = NULL;
    rl_startup_hook = NULL;
    rl_pre_input_hook = NULL;
    rl_event_hook = NULL;
    rl_signal_event_hook = NULL;
    rl_getc_function = rl_getc;
    rl_instream = stdin;
    rl_outstream = stdout;
}

static void
sq_main (int argc, char **argv)
{
    if (!signal_is_hard_ignored (SIGPIPE))
        signal (SIGPIPE, SIG_DFL);
    if (isatty (STDIN_FILENO))
        sq_fresh_line_editor ();
    bos_stdout_block ("sqlite3");
    /* A database of the sqlite builtin may be open in the calling shell. */
    sqlite3_shutdown ();
    bos_sqlite_exit (bos_sqlite_shell (argc, argv));
}

int
sqlite3_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, sq_main);
}

char *sqlite3_doc[] = {
    "Run SQL and dot commands on an SQLite database.",
    "",
    "Opens DATABASE, which is made when it does not exist, or one in memory.",
    "Runs each COMMAND, or else the commands of standard input. sqlite3 -help",
    "lists the options, and the command .help the dot commands.",
    (char *) NULL
};

struct builtin sqlite3_struct = {
    "sqlite3", sqlite3_builtin, BUILTIN_ENABLED, sqlite3_doc,
    "sqlite3 [OPTION]... [DATABASE [COMMAND]...]", 0
};
