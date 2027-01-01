/* SPDX-License-Identifier: MIT */
/* Child-side dispatch for commands run by env, nice, nohup, xargs and find.
   Arguments are already split: never send them through the shell parser. */
#ifndef BASHOS_COMMAND_RUN_H
#define BASHOS_COMMAND_RUN_H

#include "runtime.h"
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include "findcmd.h"
#include "execute_cmd.h"
#include "jobs.h"
#include "trap.h"
#include "flags.h"
#include "unwind_prot.h"
#include "stdout-block.h"
#include "child-wait.h"
#include "shim-prog-name.h"

/* Set by patches/builtin-sole-child.patch in the child bash forks for one
   simple command (`CMD &`, a pipeline element). Weak, so a harness linked
   without that shell patch still links and simply never sees one. */
extern sh_builtin_func_t *bashos_sole_builtin;
extern int bashos_sole_depth;
#pragma weak bashos_sole_builtin
#pragma weak bashos_sole_depth
/* What the wrapper has set for the signals holds for the command. */
extern void bashos_signals_at_entry (void) __attribute__ ((weak));
/* What the shell says and returns when the output of a command is lost. */
extern int bashos_lost_output (const char *, int) __attribute__ ((weak));
extern int bashos_write_failure_status (const char *) __attribute__ ((weak));

BOS_SHARED int bos_owns_process (void);

BOS_SHARED void bos_prepare_child (void);

BOS_SHARED void bos_builtin_environment (char **envp);

/* For a builtin that runs one program and waits for it: a process for that. 0
   is the side of the program, -1 comes after a message. LAST: nothing is left
   to do afterwards. The builtin that is a command of its own, or all that this
   process is for, then becomes the program, as Debian's do, and a signal for
   the one reaches the other. */
BOS_SHARED pid_t bos_program_start (bos_child_wait *guard, int last);

/* It cannot be run: "BEFORE NAME: reason" and the end of this process with 127
   or 126, or with FAIL when that could not be written. */
BOS_SHARED void bos_program_missed (const char *before, const char *name, int fail)
    __attribute__ ((noreturn));

/* Wait for it: its status as the shell gives it, or FAIL after a message. */
BOS_SHARED int bos_program_end (const bos_child_wait *guard, pid_t pid, int fail);

/* Free the vector after use. The words still belong to the shell. */
BOS_SHARED char **bos_program_argv (WORD_LIST *list);

BOS_SHARED int bos_program_builtin (const char *program);

/* bos_program_builtin, and PATH also leads to the builtin: a file named
   PROGRAM earlier in PATH than the system's own entry (a wrapper, a test
   double, a newer tool) runs instead, as GNU xargs, find -exec and flock
   execvp it. The shell decides the same way for its own commands
   (bashos_utility_lookup, findcmd.c); a PATH with no PROGRAM at all on an
   image that installs it is "not found", as for the program. */
#ifdef BASHOS_UTIL_BUILTIN
#pragma weak bashos_utility_lookup
#endif
BOS_SHARED int bos_path_builtin (const char *program);

BOS_SHARED void bos_run_builtin (const char *program, char **argv, char **envp);

BOS_SHARED void bos_run_program (const char *program, char **argv, char **envp);

BOS_SHARED void bos_exec_file (const char *file, char **argv, char **envp);

BOS_SHARED void bos_exec_program (const char *program, char **argv, char **envp, int allow_builtin);

/* The child of a util-linux command. BEFORE introduces the name on error. */
BOS_SHARED void bos_exec_utility (char **argv, const char *before)
    __attribute__ ((noreturn));

#ifdef BOS_BODIES
/* True, once, when the running builtin is the whole job of this process:
   it is the command bash forked a child for, at that command's own depth
   (not reached through eval, source, command or a function). A wrapper may
   then run its child side here instead of forking, so the command replaces
   this process exactly as GNU env/nice/nohup exec it. */
BOS_SHARED int
bos_owns_process (void)
{
    if (!&bashos_sole_builtin || !&bashos_sole_depth || !bashos_sole_builtin)
        return 0;
    if (bashos_sole_builtin != this_shell_builtin || executing_builtin != bashos_sole_depth)
        return 0;
    bashos_sole_builtin = 0;
    return 1;
}

/* A raw fork must not let a builtin jump into the caller's function, loop,
   trap or cleanup stack. Run this before applying child-specific signals. */
BOS_SHARED void
bos_prepare_child (void)
{
    /* Without a job of its own ("builtin nice CMD") the child is in the
       process group of a shell at a prompt, which waits for it and could not
       take the terminal back after ^Z. */
    int with_shell = interactive_shell && job_control && getpgrp () == shell_pgrp;
    interactive = interactive_shell = login_shell = 0;
    function_trace_mode = error_trace_mode = 0;
    /* bash ignores SIGQUIT for itself, not for a program. */
    int quits = signal_is_ignored (SIGQUIT) == 0 && signal_is_hard_ignored (SIGQUIT) == 0
                && signal_is_async_ignored (SIGQUIT) == 0;
    reset_terminating_signals ();
    restore_original_signals ();
    if (quits)
        signal (SIGQUIT, SIG_DFL);
    without_job_control ();
    if (with_shell)
        signal (SIGTSTP, SIG_IGN);
    clear_unwind_protect_list (0);
    subshell_environment |= SUBSHELL_FORK;
    subshell_level++;
    return_catch_flag = loop_level = running_trap = 0;
    funcnest = evalnest = sourcenest = 0;
}

BOS_SHARED pid_t
bos_program_start (bos_child_wait *guard, int last)
{
    if (bos_child_wait_begin (guard) < 0) {
        builtin_error ("SIGCHLD setup: %s", strerror (errno));
        return -1;
    }
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid_t pid = last && (bos_shim_standalone () || bos_owns_process ()) ? 0 : fork ();
    if (pid < 0) {
        int error = errno;
        bos_child_wait_end (guard);
        builtin_error ("fork: %s", strerror (error));
    } else if (pid == 0) {
        bos_prepare_child ();
        bos_child_wait_child (guard);
    }
    return pid;
}

BOS_SHARED void
bos_program_missed (const char *before, const char *name, int fail)
{
    int error = errno;
    if (fprintf (stderr, "%s%s: %s\n", before, name, strerror (error)) < 0 || fflush (stderr) == EOF)
        _exit (fail);
    _exit (error == ENOENT ? 127 : 126);
}

BOS_SHARED int
bos_program_end (const bos_child_wait *guard, pid_t pid, int fail)
{
    int status = 0;
    pid_t got = bos_wait_program (pid, &status);
    int error = errno;
    bos_child_wait_end (guard);
    if (got < 0) {
        builtin_error ("waitpid: %s", strerror (error));
        return fail;
    }
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

/* Only env supplies a replacement environment. A fresh variable context also
   removes inherited readonly/nameref attributes and function-local bindings.
   Keep the inherited allocations alive until _exit: argv/envp can refer to
   them, and this process will never return to the calling shell. */
BOS_SHARED void
bos_builtin_environment (char **envp)
{
    extern HASH_TABLE *invalid_env;
    variable_context = 0;
    temporary_env = invalid_env = NULL;
    shell_variables = global_variables = new_var_context (NULL, 0);
    shell_variables->table = hash_create (0);
    shell_functions = hash_create (0);
    for (char **entry = envp; *entry; entry++) {
        const char *eq = strchr (*entry, '=');
        if (!eq || eq == *entry)
            continue;
        char *name = savestring (*entry);
        name[eq - *entry] = '\0';
        SHELL_VAR *var = bind_variable (name, eq + 1, 0);
        if (var)
            VSETATTR (var, att_exported);
        free (name);
    }
    array_needs_making = 1;
    maybe_make_export_env ();
}

/* Leave allocation errors to the caller, including its choice of status. */
BOS_SHARED char **
bos_program_argv (WORD_LIST *list)
{
    size_t count = 0;
    for (WORD_LIST *w = list; w; w = w->next)
        count++;
    char **argv = calloc (count + 1, sizeof *argv);
    if (argv) {
        size_t i = 0;
        for (; list; list = list->next)
            argv[i++] = list->word->word;
    }
    return argv;
}

/* A command named to a GNU runner (env, nice, nohup, timeout, xargs,
   find -exec, flock) is a program. It runs as a builtin only when the
   builtin stands in for one (config/standalone-commands.list), or for
   printf (as coreutils printf); bash's own shell builtins (cd, type,
   echo, true, ...) are left to the PATH search, where cd is no program at
   all (guest pass 29, G218). */
BOS_SHARED int
bos_program_builtin (const char *program)
{
    extern int bashos_standalone_command (const char *) __attribute__ ((weak));
    if (strchr (program, '/'))
        return 0;
    if (!strcmp (program, "printf"))
        return 1;
    if (!bashos_standalone_command)
        return 1;
    if (bashos_standalone_command (program))
        return 1;
    /* bash's builtins that are also coreutils programs run as the program
       found on PATH, and as the builtin only where there is none (a system
       whose coreutils are all builtins). */
    static const char *const both[] = {
        "echo", "true", "false", "pwd", "test", "[", "kill", NULL
    };
    for (int i = 0; both[i]; i++)
        if (!strcmp (program, both[i])) {
            char *found = find_user_command (program);
            if (found) {
                free (found);
                return 0;
            }
            return 1;
        }
    return 0;
}

BOS_SHARED int
bos_path_builtin (const char *program)
{
    if (!bos_program_builtin (program))
        return 0;
#ifdef BASHOS_UTIL_BUILTIN
    if (&bashos_utility_lookup &&
        bashos_utility_lookup (program, 0, (char **) NULL) != BASHOS_UTIL_BUILTIN)
        return 0;
#endif
    return 1;
}

/* Returns only when PROGRAM is not an enabled builtin (an enabled printf
   runs as `coreutils printf` when that bundle is present). The caller then uses
   its existing exec path, including its own 126/127 error handling. A slash
   always requests an external executable. PROGRAM is separate from argv[0]
   so env --argv0 cannot change which builtin is selected. */
BOS_SHARED void
bos_run_builtin (const char *program, char **argv, char **envp)
{
    struct builtin *entry;
    if (strchr (program, '/') || !(entry = builtin_address_internal (program, 0)))
        return;
    /* The external printf these wrappers stand in for is coreutils printf
       (no -v, %q as 'a b'), not Bash's builtin: while printf is enabled,
       run `coreutils printf`, and so for the others that are both a program
       and a builtin of the shell. A disabled one still reaches PATH. */
    const char *verb = NULL;
    static const char *const both[] = {
        "printf", "pwd", "echo", "true", "false", "test", "[", "kill", NULL
    };
    int as_program = 0;
    while (both[as_program] && strcmp (program, both[as_program]))
        as_program++;
    if (both[as_program]) {
        struct builtin *cu = builtin_address_internal ("coreutils", 0);
        if (!cu)
            cu = builtin_address_internal ("bashcoreutils", 0);
        if (cu) {
            entry = cu;
            verb = both[as_program];
        }
    }

    /* A wrapper may have called chdir without using Bash's cd builtin. */
    free (the_current_working_directory);
    the_current_working_directory = NULL;

    /* exit/eval and fatal builtin errors use Bash's non-local exit path. */
    int jump = setjmp_nosigs (top_level);
    int status;
    if (jump) {
        status = (jump == EXITPROG || jump == EXITBLTIN || jump == ERREXIT)
            ? last_command_exit_value : EXECUTION_FAILURE;
    } else {
        if (envp)
            bos_builtin_environment (envp);
        WORD_LIST *words = strvec_to_word_list (argv + 1, 1, 0);
        if (verb)
            words = make_word_list (make_word (verb), words);
        this_command_name = (char *) program;
        current_builtin = entry;
        this_shell_builtin = entry->function;
        executing_builtin = 1;
        /* It ends with this process, so a wrapper in a wrapper ("env nohup
           CMD &") may become its command as well: $! is CMD then. */
        if (&bashos_sole_builtin && &bashos_sole_depth) {
            bashos_sole_builtin = entry->function;
            bashos_sole_depth = 1;
        }
        if (bashos_signals_at_entry)
            bashos_signals_at_entry ();
        reset_internal_getopt ();
        bos_stdout_block (program);
        status = entry->function (words);
        dispose_words (words);
    }
    errno = 0;
    if ((fflush (stdout) == EOF || ferror (stdout)) && status == EXECUTION_SUCCESS) {
        int why = errno, said = bashos_lost_output ? bashos_lost_output (program, why) : -1;
        if (said < 0) {
            fprintf (stderr, why ? "%s: write error: %s\n" : "%s: write error\n", program, strerror (why));
            said = bashos_write_failure_status ? bashos_write_failure_status (program) : EXECUTION_FAILURE;
        }
        status = said;
    }
    fflush (stderr);
    _exit (status == EX_USAGE ? EX_BADUSAGE : status);
}

/* bos_run_builtin for a runner's command: only a builtin that stands in
   for a program and that PATH leads to (bos_path_builtin); otherwise
   returns, and the caller searches PATH. */
BOS_SHARED void
bos_run_program (const char *program, char **argv, char **envp)
{
    if (bos_path_builtin (program))
        bos_run_builtin (program, argv, envp);
}

/* execvp on musl returns ENOEXEC to its caller. Pass the actual candidate
   path to sh so a PATH lookup, env -C, and env --argv0 all survive. */
BOS_SHARED void
bos_exec_file (const char *file, char **argv, char **envp)
{
    execve (file, argv, envp);
    if (errno != ENOEXEC)
        return;

    size_t argc = 0;
    while (argv[argc])
        argc++;
    char **sh_argv = calloc (argc + 2, sizeof *sh_argv);
    if (!sh_argv)
        return;
    sh_argv[0] = "sh";
    sh_argv[1] = (char *) file;
    memcpy (sh_argv + 2, argv + 1, argc * sizeof *argv);
    execve ("/bin/sh", sh_argv, envp);
    int err = errno;
    free (sh_argv);
    errno = err;
}

/* Search the command child's environment, after any requested chdir.
   A standalone builtin can supply a missing program in a builtin-only
   rootfs. A file selected by PATH always gets the first chance to run. */
BOS_SHARED void
bos_exec_program (const char *program, char **argv, char **envp, int allow_builtin)
{
    extern char **environ;
    char **child_env = envp ? envp : environ;
    if (strchr (program, '/')) {
        bos_exec_file (program, argv, child_env);
        return;
    }
    if (!*program) {
        errno = ENOENT;
        return;
    }
    const char *path = "/bin:/usr/bin";
    for (char **entry = child_env; *entry; entry++)
        if (!strncmp (*entry, "PATH=", 5)) {
            path = *entry + 5;
            break;
        }
    int denied = 0;
    for (;;) {
        const char *end = strchr (path, ':');
        size_t n = end ? (size_t) (end - path) : strlen (path);
        char *file = xmalloc (n + strlen (program) + 2);
        memcpy (file, path, n);
        if (n)
            file[n++] = '/';
        strcpy (file + n, program);
        bos_exec_file (file, argv, child_env);
        int err = errno;
        /* An executable with a missing interpreter is still a real file. */
        if (err == ENOENT && allow_builtin && access (file, F_OK) == 0)
            allow_builtin = 0;
        free (file);
        if (err == EACCES)
            denied = 1;
        else if (err != ENOENT && err != ENOTDIR) {
            errno = err;
            return;
        }
        if (!end)
            break;
        path = end + 1;
    }
    /* PATH has no PROGRAM: a standalone builtin supplies it. */
    if (allow_builtin && !denied && bos_program_builtin (program))
        bos_run_builtin (program, argv, envp);
    errno = denied ? EACCES : ENOENT;
}

BOS_SHARED void
bos_exec_utility (char **argv, const char *before)
{
    bos_exec_program (argv[0], argv, NULL, 1);
    bos_program_missed (before, argv[0], EXECUTION_FAILURE);
}
#endif
#endif
