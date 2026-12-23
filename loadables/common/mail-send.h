/* SPDX-License-Identifier: MIT */
/* mail-send.h — Debian's mail command (bsd-mailx) for mail.c. Here is the
   sending side, mail-read.h has the other one: options, addresses, settings files, aliases, tilde escapes and the
   dialogue on a terminal. The message goes to the sendmail program. Written
   from the manual page and from what the program does.

   Everything here runs in a process of its own (run-apart.h), so memory is
   left to the end of that process.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_MAIL_SEND_H
#define BASHOS_MAIL_SEND_H

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <langinfo.h>
#include <locale.h>
#include <poll.h>
#include <pwd.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include "run-apart.h"

#define MS_VERSION "8.1.2 01/15/2001"

typedef struct { char **v; size_t n; } ms_names;
typedef struct { char *name, *value; } ms_var;
typedef struct { char *name; ms_names to; int busy, done; } ms_alias;

static struct {
    ms_var *vars; size_t nvars;
    ms_alias *aliases; size_t naliases;
    ms_names ignore, retain, saveignore, saveretain;
    const char *user, *home;
    int reading;                /* 1 while a settings file is read */
    int depth;                  /* files that read each other */
    int cond;                   /* 0 no if, 1 taken, 2 skipped */
    int tty, interactive, debug;
    /* the letter */
    ms_names to, cc, bcc, extra;
    ms_names foreign;           /* addresses that come from a letter */
    char *subject, *from, *replyto, *answers;
    FILE *body;
    /* reading a mailbox */
    int reader;                 /* 1 while the settings are read, 2 after */
    int sending;                /* a letter is written there */
    int other;                  /* the mailbox of somebody else, from -u */
    ms_names alternates;
    jmp_buf back;               /* where a letter that was given up ends */
} ms;

static volatile sig_atomic_t ms_intr, ms_hup;
static const char *ms_name = "mail";     /* or "mailx" */

/* mail-read.h */
static const char *mr_file_sign (const char *);
static int mr_command (int, char *);
static void mr_insert (const char *, int);
static const char mr_help[];

static void
ms_on_signal (int sig)
{
    if (sig == SIGINT)
        ms_intr = 1;
    else
        ms_hup = 1;
}

static void
ms_warn (const char *what)
{
    int e = errno;
    fflush (stdout);
    fprintf (stderr, "%s: %s: %s\n", ms_name, what, strerror (e));
}

static void
ms_add (ms_names *l, const char *s)
{
    l->v = xrealloc (l->v, (l->n + 1) * sizeof *l->v);
    l->v[l->n++] = savestring (s);
}

static char *
ms_join (const char *a, const char *b, const char *c)
{
    size_t x = strlen (a), y = strlen (b), z = strlen (c);
    char *s = xmalloc (x + y + z + 1);
    memcpy (s, a, x);
    memcpy (s + x, b, y);
    memcpy (s + x + y, c, z + 1);
    return s;
}

/* ---- settings ---- */

static ms_var *
ms_find_var (const char *name)
{
    for (size_t i = 0; i < ms.nvars; i++)
        if (!strcmp (ms.vars[i].name, name))
            return &ms.vars[i];
    return NULL;
}

static const char *
ms_value (const char *name)
{
    ms_var *v = ms_find_var (name);
    return v ? v->value : NULL;
}

/* Some settings may come from the environment too. */
static const char *
ms_value_env (const char *name)
{
    const char *v = ms_value (name);
    return v ? v : bos_exported (name);
}

static void
ms_set (const char *name, const char *value)
{
    ms_var *v = ms_find_var (name);
    if (!v) {
        ms.vars = xrealloc (ms.vars, (ms.nvars + 1) * sizeof *ms.vars);
        v = &ms.vars[ms.nvars++];
        v->name = savestring (name);
    }
    v->value = savestring (value);
}

static int
ms_by_name (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static ms_alias *
ms_find_alias (const char *name)
{
    for (size_t i = 0; i < ms.naliases; i++)
        if (!strcmp (ms.aliases[i].name, name))
            return &ms.aliases[i];
    return NULL;
}

static void
ms_show_alias (const ms_alias *a)
{
    printf ("%s\t", a->name);
    for (size_t i = a->to.n; i-- > 0;)
        printf (" %s", a->to.v[i]);
    putchar ('\n');
}

/* A file name as the commands take it: ~, $NAME, +FOLDER, & and patterns. */
static char *
ms_file_name (const char *in)
{
    if (!strcmp (in, "&")) {
        const char *m = ms_value_env ("MBOX");
        if (m && strcmp (m, "&"))
            return ms_file_name (m);
        return ms_join (ms.home, "/", "mbox");
    }
    if (*in == '%' || !strcmp (in, "#")) {
        const char *file = mr_file_sign (in);
        return savestring (file);
    }
    const char *folder = ms_value ("folder");
    if (*in == '+' && in[1] && folder && *folder)
        in = *folder == '/' ? ms_join (folder, "/", in + 1)
                            : ms_join (ms.home, "/", ms_join (folder, "/", in + 1));
    char *out = savestring ("");
    if (*in == '~') {
        size_t n = strcspn (in + 1, "/");
        char *who = savestring (in + 1);
        who[n] = '\0';
        struct passwd *pw = n ? getpwnam (who) : NULL;
        if (!n || pw) {
            out = savestring (n ? pw->pw_dir : ms.home);
            in += n + 1;
        }
    }
    while (*in) {
        size_t n = strcspn (in, "$");
        char *part = savestring (in);
        part[n] = '\0';
        in += n;
        if (*in == '$') {
            int brace = in[1] == '{';
            const char *s = in + 1 + brace;
            size_t k = strspn (s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
            if (!k || (brace && s[k] != '}')) {
                part = ms_join (part, "$", "");
                in++;
            } else {
                char *name = savestring (s);
                name[k] = '\0';
                const char *val = bos_exported (name);
                part = ms_join (part, val ? val : "", "");
                in = s + k + brace;
            }
        }
        out = ms_join (out, part, "");
    }
    glob_t g;
    if (strpbrk (out, "*?[") && !glob (out, 0, NULL, &g)) {
        if (g.gl_pathc == 1)
            out = savestring (g.gl_pathv[0]);
        globfree (&g);
    }
    return out;
}

/* The words of a settings line. Quotes may open anywhere in a word; inside
   them a backslash starts an escape and ^X is a control character. */
static ms_names
ms_words (const char *p)
{
    ms_names l = { NULL, 0 };
    char *w = xmalloc (strlen (p) + 1);
    for (;;) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        char *o = w, quote = 0;
        for (; *p; p++) {
            if (!quote) {
                if (*p == ' ' || *p == '\t')
                    break;
                if (*p == '"' || *p == '\'')
                    quote = *p;
                else
                    *o++ = *p;
            } else if (*p == quote)
                quote = 0;
            else if (*p == '\\' && p[1]) {
                static const char from[] = "bfnrtv", to[] = "\b\f\n\r\t\v";
                const char *k = strchr (from, *++p);
                if (*p >= '0' && *p <= '7') {
                    int c = 0, d = 0;
                    for (; d < 3 && *p >= '0' && *p <= '7'; d++)
                        c = c * 8 + (*p++ - '0');
                    p--;
                    if (c & 255)
                        *o++ = c;
                } else
                    *o++ = k ? to[k - from] : *p;
            } else if (*p == '^' && p[1] && p[1] != quote) {
                char c = *++p == '?' ? 127 : *p & 31;
                if (c)
                    *o++ = c;
            } else
                *o++ = *p;
        }
        *o = '\0';
        ms_add (&l, w);
    }
    free (w);
    return l;
}

/* ---- the text of the letter ---- */

static FILE *
ms_temp (void)
{
    FILE *f = tmpfile ();
    if (!f) {
        int fd = memfd_create ("mail", MFD_CLOEXEC);
        f = fd < 0 ? NULL : fdopen (fd, "w+");
    } else
        fcntl (fileno (f), F_SETFD, FD_CLOEXEC);
    if (!f) {
        ms_warn ("temporary file");
        _exit (1);
    }
    return f;
}

static int
ms_copy (FILE *from, FILE *to)
{
    char buf[65536];
    size_t n;
    rewind (from);
    while ((n = fread (buf, 1, sizeof buf, from)) > 0)
        if (fwrite (buf, 1, n, to) != n)
            return -1;
    int bad = ferror (from);
    fseek (from, 0, SEEK_END);
    return bad ? -1 : 0;
}

static int
ms_body_empty (void)
{
    struct stat st;
    if (fflush (ms.body) == EOF || fstat (fileno (ms.body), &st) < 0) {
        ms_warn ("temporary file");
        _exit (1);
    }
    return st.st_size == 0;
}

/* Add TEXT to dead.letter, which only its owner may read. */
static void
ms_dead_letter (FILE *text)
{
    const char *dead = ms_value_env ("DEAD");
    char *name = dead ? ms_file_name (dead) : ms_join (ms.home, "/", "dead.letter");
    if (ms_value ("nosave"))
        return;
    int fd = open (name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK, 0600);
    FILE *f = fd < 0 ? NULL : fdopen (fd, "a");
    if (!f) {
        ms_warn (name);
        return;
    }
    int bad = ms_copy (text, f) < 0;
    if (fclose (f) == EOF || bad)
        ms_warn (name);
}

static void
ms_give_up (int keep)
{
    if (keep && !ms_body_empty ())
        ms_dead_letter (ms.body);
    fflush (stdout);
    if (ms.sending)
        longjmp (ms.back, 1);
    _exit (0);
}

/* ---- programs ---- */

static int
ms_wait (pid_t pid)
{
    int st = 0;
    if (pid < 0)
        return -1;
    while (waitpid (pid, &st, 0) < 0)
        if (errno != EINTR)
            return -1;
    return st;
}

static pid_t
ms_fork (int in, int out)
{
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0)
        ms_warn ("fork");
    if (pid)
        return pid;
    signal (SIGPIPE, SIG_DFL);
    if (ms.tty)
        signal (SIGINT, SIG_DFL);
    signal (SIGHUP, SIG_DFL);
    if (in >= 0)
        dup2 (in, 0);
    if (out >= 0)
        dup2 (out, 1);
    return 0;
}

static int
ms_shell (const char *command, int in, int out)
{
    const char *sh = ms_value_env ("SHELL");
    pid_t pid = ms_fork (in, out);
    if (!pid) {
        if (sh && *sh)
            execl (sh, sh, "-c", command, (char *) NULL);
        execl ("/bin/sh", "sh", "-c", command, (char *) NULL);
        ms_warn (sh && *sh ? sh : "/bin/sh");
        _exit (127);
    }
    return ms_wait (pid);
}

static void
ms_edit (const char *variable, const char *program)
{
    extern char **environ;
    const char *set = ms_value_env (variable);
    const char *dir = bos_exported ("TMPDIR");
    char *name = ms_join (dir && *dir ? dir : "/tmp", "/mail.", "XXXXXX");
    int fd = mkostemp (name, O_CLOEXEC);
    FILE *f = fd < 0 ? NULL : fdopen (fd, "w+");
    if (!f || ms_copy (ms.body, f) < 0 || fflush (f) == EOF) {
        ms_warn (name);
        if (fd >= 0)
            unlink (name);
        return;
    }
    int st;
    if (set && strpbrk (set, " \t"))
        st = ms_shell (ms_join (set, " ", name), -1, -1);
    else {
        pid_t pid = ms_fork (-1, -1);
        if (!pid) {
            char *argv[] = { (char *) (set && *set ? set : program), name, NULL };
            bos_exec_program (argv[0], argv, environ, 1);
            ms_warn (argv[0]);
            _exit (127);
        }
        st = ms_wait (pid);
    }
    /* An editor may have put a new file in the place of the old one. */
    FILE *new = st ? NULL : fopen (name, "re");
    if (st)
        printf ("Fatal error, process exited with code %d.\n",
                WIFEXITED (st) ? WEXITSTATUS (st) : 128 + WTERMSIG (st));
    else if (!new)
        ms_warn (name);
    else {
        FILE *text = ms_temp ();
        if (ms_copy (new, text) < 0)
            ms_warn (name);
        else {
            fclose (ms.body);
            ms.body = text;
        }
        fclose (new);
    }
    fclose (f);
    unlink (name);
}

static void
ms_edit_with (int visual)
{
    if (visual)
        ms_edit ("VISUAL", access ("/usr/bin/vi", X_OK) ? "vi" : "/usr/bin/vi");
    else
        ms_edit ("EDITOR", access ("/usr/bin/ex", X_OK) ? "ex" : "/usr/bin/ex");
}

static void
ms_filter (const char *command)
{
    FILE *out = ms_temp ();
    struct stat s;
    ms_body_empty ();
    lseek (fileno (ms.body), 0, SEEK_SET);
    int st = ms_shell (command, fileno (ms.body), fileno (out));
    fseek (ms.body, 0, SEEK_END);
    if (st)
        printf ("Fatal error, process exited with code %d.\n",
                WIFEXITED (st) ? WEXITSTATUS (st) : 128 + WTERMSIG (st));
    else if (fstat (fileno (out), &s) < 0 || !s.st_size)
        printf ("No bytes from \"%s\" !?\n", command);
    else {
        fclose (ms.body);
        ms.body = out;
        fseek (out, 0, SEEK_END);
        return;
    }
    fclose (out);
}

/* ---- commands of settings files and ~: ---- */

enum { C_ALIAS, C_CD, C_ECHO, C_ELSE, C_ENDIF, C_EXIT, C_HELP, C_IF,
       C_IGNORE, C_LIST, C_NOTE, C_RETAIN, C_SAVEIGNORE, C_SAVERETAIN, C_SET,
       C_SHELL, C_SOURCE, C_UNSET, C_VERSION, C_MAIL,
       /* only at the prompt of a mailbox: */
       R_FIRST, R_ALTERNATES = R_FIRST, R_BACK, R_DOT, R_FOLDER, R_FOLDERS, R_INC,
       R_NEXT, R_QUIT, R_REPLY, R_SENDER, R_SHELL, R_WINDOW, R_WRITE_LETTER,
       /* and these take messages: */
       R_LIST, R_COPY = R_LIST, R_DELETE, R_DELETE_SHOW, R_EDIT, R_FROM, R_HEADERS,
       R_HOLD, R_MBOX, R_MORE, R_MORE_ALL, R_PIPE, R_PRINT, R_PRINT_ALL, R_SAVE,
       R_SIZE, R_TOP, R_TOUCH, R_UNDELETE, R_UNREAD, R_VISUAL, R_WRITE };

/* In the order in which a shortened name finds its command. */
static const struct { const char *name; int id, min, max; } ms_commands[] = {
    { "next", R_NEXT, 0, -1 }, { "alias", C_ALIAS, 0, -1 },
    { "print", R_PRINT, 0, -1 }, { "type", R_PRINT, 0, -1 },
    { "Type", R_PRINT_ALL, 0, -1 }, { "Print", R_PRINT_ALL, 0, -1 },
    { "visual", R_VISUAL, 0, -1 }, { "top", R_TOP, 0, -1 },
    { "touch", R_TOUCH, 0, -1 }, { "preserve", R_HOLD, 0, -1 },
    { "delete", R_DELETE, 0, -1 }, { "dp", R_DELETE_SHOW, 0, -1 },
    { "dt", R_DELETE_SHOW, 0, -1 }, { "undelete", R_UNDELETE, 0, -1 },
    { "unset", C_UNSET, 1, -1 }, { "mail", C_MAIL, 0, -1 },
    { "mbox", R_MBOX, 0, -1 }, { "pipe", R_PIPE, 0, -1 },
    { "|", R_PIPE, 0, -1 }, { "more", R_MORE, 0, -1 },
    { "page", R_MORE, 0, -1 }, { "More", R_MORE_ALL, 0, -1 },
    { "Page", R_MORE_ALL, 0, -1 }, { "unread", R_UNREAD, 0, -1 },
    { "Unread", R_UNREAD, 0, -1 }, { "!", C_SHELL, 0, -1 },
    { "copy", R_COPY, 0, -1 }, { "chdir", C_CD, 0, 1 },
    { "cd", C_CD, 0, 1 }, { "save", R_SAVE, 0, -1 },
    { "source", C_SOURCE, 1, 1 }, { "set", C_SET, 0, -1 },
    { "shell", R_SHELL, 0, -1 }, { "version", C_VERSION, 0, -1 },
    { "group", C_ALIAS, 0, -1 }, { "write", R_WRITE, 0, -1 },
    { "from", R_FROM, 0, -1 }, { "file", R_FOLDER, 0, -1 },
    { "folder", R_FOLDER, 0, -1 }, { "folders", R_FOLDERS, 0, -1 },
    { "?", C_HELP, 0, -1 }, { "z", R_WINDOW, 0, -1 },
    { "headers", R_HEADERS, 0, -1 }, { "help", C_HELP, 0, -1 },
    { "=", R_DOT, 0, -1 }, { "Reply", R_SENDER, 0, -1 },
    { "Respond", R_SENDER, 0, -1 }, { "reply", R_REPLY, 0, -1 },
    { "respond", R_REPLY, 0, -1 }, { "edit", R_EDIT, 0, -1 },
    { "echo", C_ECHO, 0, -1 }, { "quit", R_QUIT, 0, -1 },
    { "list", C_LIST, 0, -1 }, { "xit", C_EXIT, 0, -1 },
    { "exit", C_EXIT, 0, -1 }, { "size", R_SIZE, 0, -1 },
    { "hold", R_HOLD, 0, -1 }, { "if", C_IF, 1, 1 },
    { "else", C_ELSE, 0, 0 }, { "endif", C_ENDIF, 0, 0 },
    { "alternates", R_ALTERNATES, 0, -1 }, { "ignore", C_IGNORE, 0, -1 },
    { "discard", C_IGNORE, 0, -1 }, { "retain", C_RETAIN, 0, -1 },
    { "saveignore", C_SAVEIGNORE, 0, -1 }, { "savediscard", C_SAVEIGNORE, 0, -1 },
    { "saveretain", C_SAVERETAIN, 0, -1 }, { "#", C_NOTE, 0, -1 },
    { "inc", R_INC, 0, -1 }, { "new", R_INC, 0, -1 },
};
#define MS_NCOMMANDS (sizeof ms_commands / sizeof *ms_commands)

static void
ms_fields (ms_names *l, const ms_names *args, const char *none)
{
    if (args->n) {
        for (size_t i = 0; i < args->n; i++) {
            char *s = savestring (args->v[i]);
            for (char *p = s; *p; p++)
                *p = tolower ((unsigned char) *p);
            size_t k = 0;
            while (k < l->n && strcmp (l->v[k], s))
                k++;
            if (k == l->n)
                ms_add (l, s);
        }
        return;
    }
    if (!l->n) {
        puts (none);
        return;
    }
    qsort (l->v, l->n, sizeof *l->v, ms_by_name);
    for (size_t i = 0; i < l->n; i++)
        puts (l->v[i]);
}

static int ms_source (const char *name, int must);

/* Run one line. Returns 0, 1 after an error (the file is left then), or 2
   after exit. */
static int
ms_command (char *line)
{
    while (*line == ' ' || *line == '\t')
        line++;
    if (!*line && ms.reading)
        return 0;
    int prompt = ms.reader == 2 && !ms.sending;
    if (prompt && ms.cond != 2) {
        /* A message, or nothing at all, stands for "next". */
        if (!*line || strchr ("0123456789.$^:/*+\"'(", *line))
            return mr_command (R_NEXT, line);
        if (*line == '-')
            return mr_command (R_BACK, line + 1);
    }
    size_t n = 1;
    if (!strchr ("!|#=?", *line))
        n = strcspn (line, " \t0123456789$^.:/-+*'\"");
    n += !n;
    char *word = savestring (line);
    if (n < strlen (word))
        word[n] = '\0';
    size_t c = 0;
    while (c < MS_NCOMMANDS && strncmp (ms_commands[c].name, word, strlen (word)))
        c++;
    int id = c < MS_NCOMMANDS ? ms_commands[c].id : -1;
    if (ms.cond == 2 && id != C_IF && id != C_ELSE && id != C_ENDIF)
        return 0;
    if (id < 0) {
        printf ("Unknown command: \"%s\"\n", word);
        return 1;
    }
    const char *name = ms_commands[c].name;
    if (id == C_SHELL) {
        if (ms.reading) {
            printf ("Can't \"!\" while sourcing\n");
            return 1;
        }
        int st = ms_shell (line + 1, -1, -1);
        if (prompt && st)
            printf ("Fatal error, process exited with code %d.\n",
                    WIFEXITED (st) ? WEXITSTATUS (st) : 128 + WTERMSIG (st));
        puts ("!");
        return 0;
    }
    if (prompt && id >= R_FIRST)
        return mr_command (id, line + n);
    if (prompt && id == C_MAIL && !ms.reading) {
        mr_command (R_WRITE_LETTER, line + n);
        return 0;
    }
    if (ms.reader && !ms.sending && id >= R_LIST) {
        puts ("Illegal use of \"message list\"");
        return 1;
    }
    if (id >= R_FIRST || id == C_MAIL) {
        printf ("May not execute \"%s\" while %s\n", name,
                id == C_MAIL && ms.reading ? "sourcing" : "sending");
        return 1;
    }
    if (id == C_NOTE)
        return 0;
    if (id == C_EXIT)
        return 2;
    ms_names a = ms_words (line + n);
    if ((int) a.n < ms_commands[c].min) {
        printf ("%s requires at least %d arg(s)\n", name, ms_commands[c].min);
        return 1;
    }
    if (ms_commands[c].max >= 0 && (int) a.n > ms_commands[c].max) {
        printf ("%s takes no more than %d arg(s)\n", name, ms_commands[c].max);
        return 1;
    }
    switch (id) {
    case C_ALIAS:
        if (!a.n) {
            char **s = xmalloc ((ms.naliases + 1) * sizeof *s);
            for (size_t i = 0; i < ms.naliases; i++)
                s[i] = ms.aliases[i].name;
            qsort (s, ms.naliases, sizeof *s, ms_by_name);
            for (size_t i = 0; i < ms.naliases; i++)
                ms_show_alias (ms_find_alias (s[i]));
            free (s);
            break;
        }
        ms_alias *al = ms_find_alias (a.v[0]);
        if (a.n == 1) {
            if (!al) {
                printf ("\"%s\": not a group\n", a.v[0]);
                break;
            }
            ms_show_alias (al);
            break;
        }
        if (!al) {
            ms.aliases = xrealloc (ms.aliases, (ms.naliases + 1) * sizeof *ms.aliases);
            al = &ms.aliases[ms.naliases++];
            memset (al, 0, sizeof *al);
            al->name = a.v[0];
        }
        for (size_t i = 1; i < a.n; i++)
            ms_add (&al->to, a.v[i]);
        break;
    case C_CD: {
        char *dir = a.n ? ms_file_name (a.v[0]) : savestring (ms.home);
        if (chdir (dir) < 0) {
            ms_warn (dir);
            return 1;
        }
        break;
    }
    case C_ECHO:
        for (size_t i = 0; prompt && i < a.n; i++) {
            glob_t g;
            a.v[i] = ms_file_name (a.v[i]);
            if (strpbrk (a.v[i], "*?[") && !glob (a.v[i], 0, NULL, &g)) {
                globfree (&g);
                printf ("\"%s\": Ambiguous.\n", a.v[i]);
                return 1;
            }
        }
        for (size_t i = 0; i < a.n; i++) {
            glob_t g;
            char *s = prompt ? a.v[i] : ms_file_name (a.v[i]);
            if (i)
                putchar (' ');
            if (strpbrk (s, "*?[") && !glob (s, 0, NULL, &g)) {
                for (size_t k = 0; k < g.gl_pathc; k++)
                    printf ("%s%s", k ? " " : "", g.gl_pathv[k]);
                globfree (&g);
            } else
                fputs (s, stdout);
        }
        putchar ('\n');
        break;
    case C_IF:
        if (ms.cond) {
            puts ("Illegal nested \"if\"");
            return 1;
        }
        if (strchr ("rR", *a.v[0]) && *a.v[0])
            ms.cond = ms.reader ? 1 : 2;
        else if (strchr ("sS", *a.v[0]) && *a.v[0])
            ms.cond = ms.reader ? 2 : 1;
        else {
            printf ("Unrecognized if-keyword: \"%s\"\n", a.v[0]);
            return 1;
        }
        break;
    case C_ELSE:
        if (!ms.cond) {
            puts ("\"Else\" without matching \"if\"");
            return 1;
        }
        ms.cond = 3 - ms.cond;
        break;
    case C_ENDIF:
        if (!ms.cond) {
            puts ("\"Endif\" without matching \"if\"");
            return 1;
        }
        ms.cond = 0;
        break;
    case C_HELP:
        if (prompt) {
            fputs (mr_help, stdout);
            break;
        }
        puts ("Commands that may be used here:\n"
              "alias [NAME [ADDRESS...]]   show or define a group of addresses\n"
              "cd [DIRECTORY]              change the working directory\n"
              "echo [WORD...]              print the words\n"
              "if s|r, else, endif         lines for sending or for reading only\n"
              "ignore, retain [HEADER...]  header fields to hide or to show\n"
              "set [NAME[=VALUE]...]       show or change settings\n"
              "source FILE                 run the commands of a file\n"
              "unset NAME...               remove settings");
        break;
    case C_IGNORE:
        ms_fields (&ms.ignore, &a, "No fields currently being ignored.");
        break;
    case C_RETAIN:
        ms_fields (&ms.retain, &a, "No fields currently being retained.");
        break;
    case C_SAVEIGNORE:
        ms_fields (&ms.saveignore, &a, "No fields currently being ignored.");
        break;
    case C_SAVERETAIN:
        ms_fields (&ms.saveretain, &a, "No fields currently being retained.");
        break;
    case C_LIST: {
        int col = 0;
        puts ("Commands are:");
        for (size_t i = 0; i < MS_NCOMMANDS; i++) {
            int last = i + 1 == MS_NCOMMANDS, w = strlen (ms_commands[i].name) + 2 * !last;
            if (col + w > 72) {
                putchar ('\n');
                col = 0;
            }
            col += w;
            printf ("%s%s", ms_commands[i].name, last ? "\n" : ", ");
        }
        break;
    }
    case C_SET: {
        int bad = 0;
        if (!a.n) {
            char **s = xmalloc ((ms.nvars + 1) * sizeof *s);
            for (size_t i = 0; i < ms.nvars; i++)
                s[i] = ms.vars[i].name;
            qsort (s, ms.nvars, sizeof *s, ms_by_name);
            for (size_t i = 0; i < ms.nvars; i++)
                printf ("%s\t%s\n", s[i], ms_value (s[i]));
            free (s);
        }
        for (size_t i = 0; i < a.n; i++) {
            char *eq = strchr (a.v[i], '=');
            if (eq)
                *eq = '\0';
            if (!*a.v[i]) {
                puts ("Non-null variable name required");
                bad = 1;
            } else
                ms_set (a.v[i], eq ? eq + 1 : "");
        }
        return bad;
    }
    case C_SOURCE:
        return ms_source (ms_file_name (a.v[0]), 1);
    case C_UNSET:
        for (size_t i = 0; i < a.n; i++) {
            ms_var *v = ms_find_var (a.v[i]);
            if (v)
                *v = ms.vars[--ms.nvars];
            else if (prompt)
                printf ("\"%s\": undefined variable\n", a.v[i]);
        }
        break;
    case C_VERSION:
        puts ("Version " MS_VERSION);
        break;
    }
    return 0;
}

static int
ms_source (const char *name, int must)
{
    int fd = open (name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    FILE *f = fd < 0 ? NULL : fdopen (fd, "r");
    if (!f) {
        if (must)
            ms_warn (name);
        return must;
    }
    if (ms.depth >= 25) {
        puts ("Too much \"sourcing\" going on.");
        fclose (f);
        return 1;
    }
    int reading = ms.reading, cond = ms.cond, st = 0;
    ms.reading = 1;
    ms.depth++;
    char *line = NULL, *all = savestring ("");
    size_t cap = 0;
    ssize_t n;
    while (!st && (n = getline (&line, &cap, f)) >= 0) {
        if (n && line[n - 1] == '\n')
            line[--n] = '\0';
        /* A backslash at the end joins the next line to this one. */
        int more = n && line[n - 1] == '\\';
        if (more)
            line[n - 1] = ' ';
        all = ms_join (all, line, "");
        if (more)
            continue;
        st = ms_command (all);
        *all = '\0';
    }
    if (!st && *all)
        st = ms_command (all);
    fclose (f);
    ms.depth--;
    ms.reading = reading;
    ms.cond = cond;
    /* An error ends this file only. */
    return 0;
}

/* ---- names ---- */

/* The names of a typed line: blanks and commas are between them, but a name
   with its address in <> stays together. (Comments) are left out. */
static void
ms_split (ms_names *l, const char *p)
{
    char *w = xmalloc (strlen (p) + 1), *o = w;
    /* the words since the last comma or <address>, which may be the name of
       the address that follows */
    size_t first = l->n;
    int quote = 0, comment = 0;
    for (;; p++) {
        if (comment && *p) {
            comment += *p == '(' ? 1 : *p == ')' ? -1 : 0;
            continue;
        }
        if (quote && *p) {
            if (*p == '\\' && p[1])
                *o++ = *p++;
            else if (*p == '"')
                quote = 0;
            *o++ = *p;
            continue;
        }
        if (*p == '<' && strchr (p, '>')) {
            char *whole;
            if (o > w) {
                *o = '\0';
                ms_add (l, w);
            }
            for (o = w; *p != '>'; p++)
                *o++ = *p;
            *o++ = '>';
            *o = '\0';
            whole = savestring (w);
            while (l->n > first)
                whole = ms_join (l->v[--l->n], " ", whole);
            ms_add (l, whole);
            first = l->n;
            o = w;
            continue;
        }
        if (*p == '(') {
            comment = 1;
            continue;
        }
        if (*p && !strchr (" \t,\n", *p)) {
            quote = *p == '"';
            *o++ = *p;
            continue;
        }
        if (o > w) {
            *o = '\0';
            ms_add (l, w);
            o = w;
        }
        if (*p == ',')
            first = l->n;
        if (!*p)
            break;
    }
    free (w);
}

static void
ms_expand (ms_names *l, const char *name, int depth)
{
    ms_alias *a = *name == '\\' ? NULL : ms_find_alias (name);
    if (!a) {
        ms_add (l, name);
        return;
    }
    if (a->busy || depth > 25) {
        puts ("Expanding alias to depth larger than 25");
        return;
    }
    /* Names that come twice are dropped later, so once is enough. */
    if (a->done)
        return;
    a->busy = 1;
    for (size_t i = 0; i < a->to.n; i++)
        if (!strcmp (a->to.v[i], name))
            ms_add (l, name);
        else
            ms_expand (l, a->to.v[i], depth + 1);
    a->busy = 0;
    a->done = 1;
}

typedef struct { char *name; int rank; size_t order; } ms_rcpt;

static int
ms_by_rcpt (const void *x, const void *y)
{
    const ms_rcpt *a = x, *b = y;
    int c = strcasecmp (a->name, b->name);
    if (!c)
        c = a->rank - b->rank;
    return c ? c : (a->order > b->order) - (a->order < b->order);
}

/* Expand the groups and sort the names. An address that comes more than
   once stays in Bcc first, then in To, then in Cc. */
static size_t
ms_recipients (void)
{
    ms_names *lists[] = { &ms.bcc, &ms.to, &ms.cc };
    ms_rcpt *r = NULL;
    size_t n = 0;
    for (int k = 0; k < 3; k++) {
        ms_names out = { NULL, 0 };
        for (size_t i = 0; i < ms.naliases; i++)
            ms.aliases[i].done = 0;
        for (size_t i = 0; i < lists[k]->n; i++)
            ms_expand (&out, lists[k]->v[i], 0);
        r = xrealloc (r, (n + out.n + 1) * sizeof *r);
        for (size_t i = 0; i < out.n; i++, n++)
            r[n] = (ms_rcpt) { out.v[i], k, n };
        lists[k]->n = 0;
    }
    if (!n)
        return 0;
    qsort (r, n, sizeof *r, ms_by_rcpt);
    for (size_t i = 0; i < n; i++)
        if (!i || strcasecmp (r[i].name, r[i - 1].name))
            ms_add (lists[r[i].rank], r[i].name);
    free (r);
    return n;
}

/* The bare address of a sender: what is in <>, or the text without
   comments, quotes and needless blanks. */
static char *
ms_address (const char *s)
{
    char *out = xmalloc (strlen (s) + 1), *o = out;
    int quote = 0, comment = 0;
    for (; *s; s++) {
        if (*s == '\\' && s[1]) {
            s++;
            if (!comment)
                *o++ = *s;
        } else if (*s == '"' && !comment)
            quote = !quote;
        else if (quote)
            *o++ = *s;
        else if (*s == '(')
            comment++;
        else if (*s == ')' && comment)
            comment--;
        else if (comment)
            ;
        else if (*s == '<') {
            o = out;
            while (*++s && *s != '>')
                *o++ = *s;
            break;
        } else if (*s != ' ' && *s != '\t')
            *o++ = *s;
        else if (o > out && o[-1] != ' ')
            *o++ = ' ';
    }
    while (o > out && o[-1] == ' ')
        o--;
    *o = '\0';
    return out;
}

/* ---- the message ---- */

/* A header is one line: no text may add another. */
static char *
ms_one_line (const char *s)
{
    char *t = savestring (s);
    for (char *p = t; *p; p++)
        if (*p == '\n' || *p == '\r')
            *p = ' ';
    return t;
}

static void
ms_put_names (FILE *f, const char *field, const ms_names *l, const char *between)
{
    if (!l->n)
        return;
    fprintf (f, "%s: ", field);
    for (size_t i = 0; i < l->n; i++)
        fprintf (f, "%s%s", i ? between : "", l->v[i]);
    putc ('\n', f);
}

static void
ms_headers (FILE *f, const char *between, int replyto)
{
    static const char *const mime[] = {
        "MIME-Version", "Content-Type", "Content-Transfer-Encoding"
    };
    int have[3] = { 0, 0, 0 };
    if (ms.from)
        fprintf (f, "From: %s\n", ms.from);
    ms_put_names (f, "To", &ms.to, between);
    if (ms.subject)
        fprintf (f, "Subject: %s\n", ms.subject);
    ms_put_names (f, "Cc", &ms.cc, between);
    ms_put_names (f, "Bcc", &ms.bcc, between);
    for (size_t i = 0; i < ms.extra.n; i++) {
        /* An empty line would end the headers here. */
        if (!*ms.extra.v[i])
            continue;
        fprintf (f, "%s\n", ms.extra.v[i]);
        for (int k = 0; k < 3; k++) {
            size_t n = strlen (mime[k]);
            if (!strncasecmp (ms.extra.v[i], mime[k], n) && ms.extra.v[i][n] == ':')
                have[k] = 1;
        }
    }
    const char *set = nl_langinfo (CODESET);
    if (!set || !*set || !strcasecmp (set, "ASCII") || !strcasecmp (set, "US-ASCII"))
        set = "ANSI_X3.4-1968";
    if (!have[0])
        fputs ("MIME-Version: 1.0\n", f);
    if (!have[1])
        fprintf (f, "Content-Type: text/plain; charset=\"%s\"\n", set);
    if (!have[2])
        fputs ("Content-Transfer-Encoding: 8bit\n", f);
    if (replyto && ms.replyto)
        fprintf (f, "Reply-To: %s\n", ms.replyto);
    if (replyto && ms.answers)
        fprintf (f, "In-Reply-To: %s\n", ms.answers);
    putc ('\n', f);
}

/* Write the message as an entry of a mail folder. */
static int
ms_entry (FILE *message, FILE *to)
{
    time_t now = time (NULL);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int body = 0, end = 1;
    fprintf (to, "From %s %s", ms.user, ctime (&now));
    rewind (message);
    while ((n = getline (&line, &cap, message)) >= 0) {
        if (body && !strncmp (line, "From ", 5))
            putc ('>', to);
        else if (!body && n == 1)
            body = 1;
        fwrite (line, 1, n, to);
        end = n && line[n - 1] == '\n';
    }
    fputs (end ? "\n" : "\n\n", to);
    free (line);
    return fflush (to) == EOF || ferror (message) || ferror (to) ? -1 : 0;
}

static int
ms_append (const char *name, FILE *message)
{
    int fd = open (name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    FILE *f = fd < 0 ? NULL : fdopen (fd, "a");
    if (!f) {
        ms_warn (name);
        return -1;
    }
    int bad = ms_entry (message, f);
    if (fclose (f) == EOF || bad) {
        ms_warn (name);
        return -1;
    }
    return 0;
}

/* With "set expandaddr", names that are files or "|command" get the message
   right here. An address that a reply took from a letter is never one of them:
   sendmail gets it, as without the setting. Returns how many names are left. */
static size_t
ms_local_names (FILE *message, int *bad)
{
    ms_names *lists[] = { &ms.to, &ms.cc, &ms.bcc };
    size_t left = 0;
    for (int k = 0; k < 3; k++)
        for (size_t i = 0; i < lists[k]->n; i++) {
            const char *s = lists[k]->v[i];
            int foreign = 0;
            for (size_t j = 0; j < ms.foreign.n && !foreign; j++)
                foreign = !strcmp (ms.foreign.v[j], s);
            if (foreign)
                left++;
            else if (*s == '|') {
                FILE *entry = ms_temp ();
                if (ms_entry (message, entry) < 0) {
                    ms_warn ("temporary file");
                    *bad = 1;
                } else {
                    lseek (fileno (entry), 0, SEEK_SET);
                    ms_shell (s + 1, fileno (entry), -1);
                }
                fclose (entry);
            } else if (*s == '+' || (strchr (s, '/') && !strpbrk (s, "@%!"))) {
                if (ms_append (ms_file_name (s), message) < 0)
                    *bad = 1;
            } else
                left++;
        }
    return left;
}

/* The program that takes the message: the setting, else Debian's place, else
   where an image without that file has its own. */
static char *
ms_sendmail (void)
{
    static const char std[] = "/usr/sbin/sendmail";
    const char *set = ms_value ("sendmail");
    if (set)
        return ms_file_name (set);
    if (!access (std, X_OK))
        return savestring (std);
    if (!access ("/usr/lib/sendmail", X_OK))
        return savestring ("/usr/lib/sendmail");
    char *found = find_user_command ("sendmail");
    return found && *found == '/' ? found : savestring (std);
}

static int
ms_deliver (void)
{
    if (!ms_recipients ()) {
        puts ("No recipients specified");
        ms_dead_letter (ms.body);
        return 1;
    }
    char *argv[8], *program = ms_sendmail ();
    int n = 0, bad = 0;
    argv[n++] = "sendmail";
    argv[n++] = "-i";
    argv[n++] = "-t";
    if (ms.from) {
        argv[n++] = "-f";
        argv[n++] = ms_address (ms.from);
    }
    if (ms_value ("metoo"))
        argv[n++] = "-m";
    if (ms_value ("verbose"))
        argv[n++] = "-v";
    argv[n] = NULL;
    if (ms.debug) {
        printf ("Sendmail arguments:");
        for (int i = 0; i < n; i++)
            printf (" \"%s\"", argv[i]);
        putchar ('\n');
        return 0;
    }
    FILE *message = ms_temp ();
    ms_headers (message, ", ", 1);
    if (ms_copy (ms.body, message) < 0 || fflush (message) == EOF || ferror (message)) {
        ms_warn ("temporary file");
        ms_dead_letter (ms.body);
        return 1;
    }
    if (ms_value ("expandaddr")) {
        size_t left = ms_local_names (message, &bad);
        if (bad)
            ms_dead_letter (message);
        if (!left)
            return bad;
    }
    const char *record = ms_value ("record");
    if (record)
        ms_append (ms_file_name (record), message);
    fflush (message);
    lseek (fileno (message), 0, SEEK_SET);
    pid_t pid = ms_fork (fileno (message), -1);
    if (!pid) {
        extern char **environ;
        bos_exec_file (program, argv, environ);
        ms_warn (program);
        _exit (1);
    }
    int st = ms_wait (pid);
    if (!st)
        return bad;
    fflush (stdout);
    if (st > 0 && WIFEXITED (st))
        fprintf (stderr, "Can't send mail: sendmail process failed with error code %d\n",
                 WEXITSTATUS (st));
    else
        fputs ("Can't send mail: sendmail process failed\n", stderr);
    ms_dead_letter (message);
    return 1;
}

/* ---- input ---- */

static struct { char buf[65536]; size_t at, n; int eof; } ms_in;

/* Read from the input. An interrupt just before that is not missed: it comes
   through only while this waits. */
static ssize_t
ms_read (char *buf, size_t n)
{
    struct pollfd in = { .fd = 0, .events = POLLIN };
    sigset_t hold, was;
    sigemptyset (&hold);
    sigaddset (&hold, SIGINT);
    sigaddset (&hold, SIGHUP);
    sigprocmask (SIG_BLOCK, &hold, &was);
    int ready = ms_intr || ms_hup ? -1 : ppoll (&in, 1, NULL, &was);
    sigprocmask (SIG_SETMASK, &was, NULL);
    if (ready < 0) {
        errno = EINTR;
        return -1;
    }
    return read (0, buf, n);
}

/* One line without its end. 1 a line, 0 the end, -1 an interrupt. LINE stays
   valid until the next call. */
static int
ms_line (char **line)
{
    static char *text;
    static size_t cap;
    size_t len = 0;
    for (;;) {
        if (ms_in.at == ms_in.n) {
            ssize_t r;
            if (ms_intr || ms_hup)
                return -1;
            fflush (stdout);
            r = ms_read (ms_in.buf, sizeof ms_in.buf);
            if (r < 0 && errno == EINTR) {
                if (ms_intr || ms_hup)
                    return -1;
                continue;
            }
            if (r <= 0) {
                if (!len)
                    return 0;
                break;
            }
            ms_in.at = 0;
            ms_in.n = r;
        }
        char *start = ms_in.buf + ms_in.at;
        size_t have = ms_in.n - ms_in.at;
        char *nl = memchr (start, '\n', have);
        size_t take = nl ? (size_t) (nl - start) : have;
        if (len + take + 1 > cap)
            text = xrealloc (text, cap = 2 * (len + take + 1));
        memcpy (text + len, start, take);
        len += take;
        ms_in.at += take + (nl != NULL);
        if (nl)
            break;
    }
    if (!text)
        text = xmalloc (cap = 1);
    text[len] = '\0';
    /* What follows a NUL is lost, and so is the CR of a CRLF line. */
    len = strlen (text);
    while (len && text[len - 1] == '\r')
        text[--len] = '\0';
    *line = text;
    return 1;
}

/* Ask on the terminal for the rest of a line that starts with OLD, which can
   be erased too. NULL after an interrupt. */
static char *
ms_ask (const char *prompt, const char *old)
{
    struct termios was, raw;
    size_t n = strlen (old), cap = n + 256;
    char *s = memcpy (xmalloc (cap), old, n + 1);
    if (tcgetattr (0, &was) < 0) {
        printf ("%s%s", prompt, s);
        fflush (stdout);
        return s;
    }
    raw = was;
    raw.c_lflag &= ~(ICANON | ECHO);
    raw.c_iflag |= ICRNL;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr (0, TCSADRAIN, &raw);
    printf ("%s%s", prompt, s);
    fflush (stdout);
    for (;;) {
        unsigned char c;
        if (ms_in.at < ms_in.n)
            c = ms_in.buf[ms_in.at++];
        else {
            ssize_t r = ms_read (&c, 1);
            if (r < 0 && (ms_intr || ms_hup)) {
                fputs ("^C", stdout);
                free (s);
                s = NULL;
                break;
            }
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
        }
        int word = c == was.c_cc[VWERASE], all = c == was.c_cc[VKILL];
        if (c == '\n' || c == was.c_cc[VEOF])
            break;
        if (c == was.c_cc[VERASE] || c == 127 || word || all) {
            int seen = 0;
            while (n) {
                int blank = s[n - 1] == ' ' || s[n - 1] == '\t';
                if (word && seen && blank)
                    break;
                seen |= !blank;
                /* one character, which may have several bytes */
                while (n > 1 && (s[n - 1] & 0xC0) == 0x80)
                    n--;
                n--;
                fputs ("\b \b", stdout);
                if (!word && !all)
                    break;
            }
        } else if (c >= ' ' || c == '\t') {
            if (n + 2 > cap)
                s = xrealloc (s, cap *= 2);
            s[n++] = c;
            putchar (c);
        }
        fflush (stdout);
    }
    tcsetattr (0, TCSADRAIN, &was);
    if (s) {
        s[n] = '\0';
        putchar ('\n');
    }
    return s;
}

/* An interrupt came: the first only warns, the second ends the letter. */
static void
ms_interrupted (int *count)
{
    if (ms_hup) {
        ms_dead_letter (ms.body);
        _exit (1);
    }
    ms_intr = 0;
    if ((*count)++)
        ms_give_up (1);
    puts ("\n(Interrupt -- one more to kill letter)");
}

static char *
ms_names_text (const ms_names *l)
{
    char *s = savestring ("");
    for (size_t i = 0; i < l->n; i++)
        s = ms_join (s, i ? " " : "", l->v[i]);
    return s;
}

static void
ms_ask_names (const char *prompt, ms_names *l, int *count)
{
    char *old = ms_names_text (l), *new;
    while (!(new = ms_ask (prompt, old)))
        ms_interrupted (count);
    if (!strcmp (old, new))
        return;
    l->n = 0;
    ms_split (l, new);
}

static void
ms_ask_subject (int *count)
{
    char *new;
    while (!(new = ms_ask ("Subject: ", ms.subject ? ms.subject : "")))
        ms_interrupted (count);
    ms.subject = new;
}

/* ---- tilde escapes ---- */

static void
ms_insert (const char *name)
{
    struct stat st;
    int fd = open (name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        ms_warn (name);
        return;
    }
    if (!fstat (fd, &st) && S_ISDIR (st.st_mode)) {
        printf ("%s: Directory\n", name);
        close (fd);
        return;
    }
    fcntl (fd, F_SETFL, fcntl (fd, F_GETFL) & ~O_NONBLOCK);
    FILE *f = fdopen (fd, "r");
    char *line = NULL;
    size_t cap = 0, lines = 0, bytes = 0;
    ssize_t n;
    printf ("\"%s\" ", name);
    fflush (stdout);
    while ((n = getline (&line, &cap, f)) >= 0) {
        lines++;
        bytes += n;
        if (fwrite (line, 1, n, ms.body) != (size_t) n)
            break;
    }
    if (ferror (f) || ferror (ms.body))
        ms_warn (name);
    fclose (f);
    free (line);
    printf ("%zu/%zu\n", lines, bytes);
}

static void
ms_write_out (const char *name)
{
    int fd = open (name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
    if (fd < 0) {
        if (errno == EEXIST)
            printf ("\"%s\" File exists\n", name);
        else
            ms_warn (name);
        return;
    }
    printf ("\"%s\" ", name);
    FILE *f = fdopen (fd, "w");
    size_t lines = 0, bytes = 0;
    int c;
    ms_body_empty ();
    rewind (ms.body);
    while ((c = getc (ms.body)) != EOF) {
        putc (c, f);
        bytes++;
        lines += c == '\n';
    }
    fseek (ms.body, 0, SEEK_END);
    if (fclose (f) == EOF) {
        ms_warn (name);
        return;
    }
    printf ("%zu/%zu\n", lines, bytes);
}

static const char *const ms_escapes[] = {
    "The following ~ escapes are defined:",
    "~b NAME...       more blind copies (Bcc)",
    "~c NAME...       more copies (Cc)",
    "~d               insert the file dead.letter",
    "~e               edit the text with EDITOR",
    "~h               ask for the header fields again",
    "~p               show the letter as it is now",
    "~q               give up; the text goes to dead.letter",
    "~r FILE, ~< FILE insert a file",
    "~R ADDRESS       set the Reply-To field",
    "~s TEXT          set the subject",
    "~t NAME...       more recipients (To)",
    "~v               edit the text with VISUAL",
    "~w FILE          write the text to a new file",
    "~x               give up and keep nothing",
    "~!COMMAND        run a shell command",
    "~|COMMAND        pass the text through a shell command",
    "~:COMMAND, ~_COMMAND  run a mail command",
    "~~TEXT           a line that starts with ~",
    "~.               end of the letter",
    "~?               this list",
    NULL
};

/* Run the escape in LINE. Returns 1 when it ends the letter, which it does
   without further questions. */
static int
ms_tilde (char *line, int *count)
{
    int c = line[1];
    char *arg = line + 1 + (c != '\0');
    while (*arg == ' ' || *arg == '\t')
        arg++;
    switch (c) {
    case '.':
        return 1;
    case 'b':
        ms_split (&ms.bcc, arg);
        return 0;
    case 'c':
        ms_split (&ms.cc, arg);
        return 0;
    case 't':
        ms_split (&ms.to, arg);
        return 0;
    case 's':
        ms.subject = ms_one_line (arg);
        return 0;
    case 'R':
        ms.replyto = ms_one_line (arg);
        return 0;
    case 'q':
        puts ("Interrupt");
        ms_give_up (1);
        break;
    case 'x':
        ms_give_up (0);
        break;
    case 'd': {
        const char *dead = ms_value_env ("DEAD");
        ms_insert (dead ? ms_file_name (dead) : ms_join (ms.home, "/", "dead.letter"));
        return 0;
    }
    case 'r':
    case '<':
        if (!*arg)
            puts ("Interpolate what file?");
        else
            ms_insert (ms_file_name (arg));
        return 0;
    case 'w':
        if (!*arg)
            puts ("Write what file!?");
        else
            ms_write_out (ms_file_name (arg));
        return 0;
    case 'p':
        puts ("-------\nMessage contains:");
        ms_headers (stdout, " ", 0);
        if (!ms_body_empty ())
            ms_copy (ms.body, stdout);
        break;
    case 'h':
        if (!ms.tty)
            break;
        ms_ask_names ("To: ", &ms.to, count);
        ms_ask_subject (count);
        ms_ask_names ("Cc: ", &ms.cc, count);
        ms_ask_names ("Bcc: ", &ms.bcc, count);
        break;
    case '?':
        for (int i = 0; ms_escapes[i]; i++)
            puts (ms_escapes[i]);
        return 0;
    case 'e':
        ms_edit_with (0);
        break;
    case 'v':
        ms_edit_with (1);
        break;
    case '!':
        ms_shell (line + 2, -1, -1);
        puts ("!");
        return 0;
    case '|':
        ms_filter (line + 2);
        break;
    case ':':
    case '_':
        /* "exit" there leaves the program at once. */
        if (ms_command (savestring (line + 2)) == 2)
            ms_give_up (0);
        break;
    case 'f':
    case 'F':
    case 'm':
    case 'M':
        if (ms.sending)
            mr_insert (arg, c);
        else
            puts ("No appropriate messages");
        break;
    default:
        puts ("Unknown tilde escape.");
        return 0;
    }
    if (ms.tty)
        puts ("(continue)");
    return 0;
}

/* Read the letter from standard input into ms.body. */
static void
ms_collect (void)
{
    const char *set = ms_value ("escape");
    int esc = ms.interactive ? (set ? (unsigned char) *set : '~') : 0;
    int eofs = 0, count = 0;
    char *line;
    if (ms.tty && !ms.subject && (ms_value ("ask") || ms_value ("asksub")))
        ms_ask_subject (&count);
    for (;;) {
        int r = ms_line (&line);
        if (r < 0) {
            if (!ms_hup && ms_value ("ignore")) {
                ms_intr = 0;
                puts ("@");
            } else
                ms_interrupted (&count);
            continue;
        }
        if (!r) {
            if (ms.interactive && ms.tty && ms_value ("ignoreeof") && ++eofs < 35) {
                puts ("Use \".\" to terminate letter");
                continue;
            }
            break;
        }
        eofs = count = 0;
        if (ms.interactive && !strcmp (line, ".")
            && (ms_value ("dot") || ms_value ("ignoreeof")))
            break;
        if (esc && (unsigned char) *line == esc) {
            if ((unsigned char) line[1] != esc) {
                /* LINE is used again while an escape reads more. */
                if (ms_tilde (savestring (line), &count))
                    return;
                continue;
            }
            line++;
        }
        if (fputs (line, ms.body) == EOF || putc ('\n', ms.body) == EOF) {
            ms_warn ("temporary file");
            _exit (1);
        }
    }
    if (ms.interactive) {
        if (!ms_value ("askcc") && !ms_value ("askbcc"))
            puts ("EOT");
        if (ms.tty && ms_value ("askcc"))
            ms_ask_names ("Cc: ", &ms.cc, &count);
        if (ms.tty && ms_value ("askbcc"))
            ms_ask_names ("Bcc: ", &ms.bcc, &count);
    }
}

/* ---- the command ---- */

static void
ms_usage (void)
{
    fprintf (stderr,
             "usage: %s [-dEIinv] [-a header] [-b bcc-addr] [-c cc-addr] [-r from-addr] [-s subject] [--] to-addr ...\n"
             "       %s [-dEIiNnv] -f [name]\n"
             "       %s [-dEIiNnv] [-u user]\n", ms_name, ms_name, ms_name);
    _exit (1);
}

/* Read a letter and send it. The status is that of the command. */
static int
ms_letter (void)
{
    ms.sending = ms.reader == 2;
    int st = 0;
    if (!ms.sending || !setjmp (ms.back)) {
        ms_collect ();
        int empty = ms_body_empty ();
        if (!empty || !ms_value ("skipempty")) {
            if (empty)
                printf ("%s; hope that's ok\n",
                        ms.subject ? "Null message body" : "No message, no subject");
            st = ms_deliver ();
        }
    }
    ms.sending = 0;
    return st;
}

/* Begin a letter: nothing of the one before may stay. */
static void
ms_new_letter (void)
{
    const char *sender = ms_value ("from"), *reply = bos_exported ("REPLYTO");
    ms.to.n = ms.cc.n = ms.bcc.n = ms.foreign.n = 0;
    ms.subject = ms.answers = NULL;
    ms.from = sender ? ms_one_line (sender) : NULL;
    ms.replyto = reply ? ms_one_line (reply) : NULL;
    if (ms.body)
        fclose (ms.body);
    ms.body = ms_temp ();
}

#include "mail-read.h"

static void
ms_main (int argc, char **argv)
{
    static const char takes[] = "abcrsu", flags[] = "dEefIiNnv";
    char *subject = NULL, *from = NULL, *user = NULL;
    int file = 0, no_rc = 0, ask = 0, only = 0, end = 0;
    int skip = 0, quiet = 0, verbose = 0, ignore = 0;

    memset (&ms, 0, sizeof ms);
    memset (&ms_in, 0, sizeof ms_in);
    ms_intr = ms_hup = 0;
    setlocale (LC_ALL, "");
    for (int i = 1; i < argc; i++) {
        char *a = argv[i];
        if (end || a[0] != '-' || !a[1]) {
            ms_add (&ms.to, a);
            end |= bos_exported ("POSIXLY_CORRECT") != NULL;
            continue;
        }
        if (!strcmp (a, "--")) {
            end = 1;
            continue;
        }
        while (*++a) {
            if (strchr (flags, *a)) {
                switch (*a) {
                case 'd': ms.debug = 1; break;
                case 'E': skip = 1; break;
                case 'e': break;
                case 'f': file = 1; break;
                case 'I': ask = 1; break;
                case 'i': ignore = 1; break;
                case 'N': quiet = 1; break;
                case 'n': no_rc = 1; break;
                case 'v': verbose = 1; break;
                }
                continue;
            }
            if (!strchr (takes, *a)) {
                fprintf (stderr, "%s: invalid option -- '%c'\n", ms_name, *a);
                ms_usage ();
            }
            char *v = a[1] ? a + 1 : ++i < argc ? argv[i] : NULL;
            if (!v) {
                fprintf (stderr, "%s: option requires an argument -- '%c'\n", ms_name, *a);
                ms_usage ();
            }
            switch (*a) {
            case 'a': ms_add (&ms.extra, ms_one_line (v)); break;
            case 'b': ms_add (&ms.bcc, v); only = 1; break;
            case 'c': ms_add (&ms.cc, v); only = 1; break;
            case 'r': from = v; only = 1; break;
            case 's': subject = v; only = 1; break;
            case 'u': user = v; break;
            }
            break;
        }
    }
    char *folder = NULL;
    if (file && ms.to.n) {
        folder = ms.to.v[0];
        memmove (ms.to.v, ms.to.v + 1, --ms.to.n * sizeof *ms.to.v);
    }
    if (only && !ms.to.n) {
        fprintf (stderr, "%s: You must specify to-addr recipients when using -s, -c, -b, or -r\n", ms_name);
        _exit (1);
    }
    if (file && ms.to.n) {
        fprintf (stderr, "%s: Cannot give -f and people to send to\n", ms_name);
        _exit (1);
    }

    struct passwd *pw = getpwuid (getuid ());
    if (user) {
        if (!getpwnam (user)) {
            fprintf (stderr, "%s: \"%s\" is not a user of this system\n", ms_name, user);
            _exit (1);
        }
        ms.user = user;
    } else {
        ms.user = bos_exported ("USER");
        if (!ms.user || !*ms.user)
            ms.user = bos_exported ("LOGNAME");
        if (!ms.user || !*ms.user)
            ms.user = pw ? savestring (pw->pw_name) : "nobody";
    }
    ms.home = bos_exported ("HOME");
    if (!ms.home || !*ms.home)
        ms.home = pw ? savestring (pw->pw_dir) : "/";
    if (ms.debug)
        printf ("user = %s, homedir = %s\n", ms.user, ms.home);
    ms.reader = file || !ms.to.n;
    ms.other = user != NULL;
    ms.tty = isatty (0);
    ms.interactive = ms.tty || ask;
    if (ms.interactive)
        ms_set ("interactive", "");
    if (skip)
        ms_set ("skipempty", "");
    if (quiet)
        ms_set ("noheader", "");
    if (verbose)
        ms_set ("verbose", "");
    if (ignore)
        ms_set ("ignore", "");
    if (!no_rc) {
        /* What Debian's package puts into that file, where there is none. */
        static const char *const usual[] = { "ask", "askcc", "append", "dot", "save", "crt" };
        static const char *const hidden[] = {
            "received", "message-id", "resent-message-id", "status", "mail-from",
            "return-path", "via", "delivered-to" };
        if (access ("/etc/mail.rc", F_OK) < 0 && errno == ENOENT) {
            for (size_t i = 0; i < sizeof usual / sizeof *usual; i++)
                ms_set (usual[i], "");
            for (size_t i = 0; i < sizeof hidden / sizeof *hidden; i++)
                ms_add (&ms.ignore, hidden[i]);
        } else
            ms_source ("/etc/mail.rc", 0);
    }
    const char *rc = bos_exported ("MAILRC");
    ms_source (rc ? ms_file_name (rc) : ms_join (ms.home, "/", ".mailrc"), 0);

    if (ms.tty) {
        struct sigaction sa = { .sa_handler = ms_on_signal }, was;
        sigaction (SIGINT, NULL, &was);
        if (was.sa_handler != SIG_IGN)
            sigaction (SIGINT, &sa, NULL);
        sigaction (SIGHUP, NULL, &was);
        if (was.sa_handler != SIG_IGN)
            sigaction (SIGHUP, &sa, NULL);
    }
    if (ms.reader) {
        ms.reader = 2;
        mr_main (!file ? NULL : folder ? folder : "&", user);
    }
    const char *sender = from ? from : ms_value ("from");
    const char *reply = bos_exported ("REPLYTO");
    ms_names *lists[] = { &ms.to, &ms.cc, &ms.bcc };
    for (int k = 0; k < 3; k++)
        for (size_t i = 0; i < lists[k]->n; i++)
            lists[k]->v[i] = ms_one_line (lists[k]->v[i]);
    ms.from = sender ? ms_one_line (sender) : NULL;
    ms.subject = subject ? ms_one_line (subject) : NULL;
    ms.replyto = reply ? ms_one_line (reply) : NULL;
    ms.body = ms_temp ();
    int st = ms_letter ();
    fflush (stdout);
    _exit (st);
}

#endif
