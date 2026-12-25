/* SPDX-License-Identifier: MIT */
/* errno: look up the names, numbers and texts of errors. Written for bash-os
   from errno(1) and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include <ctype.h>
#include <locale.h>

#define EN(name) { #name, name }
static const struct { const char *name; int number; } en_table[] = {
    EN (EPERM), EN (ENOENT), EN (ESRCH), EN (EINTR), EN (EIO), EN (ENXIO), EN (E2BIG), EN (ENOEXEC), EN (EBADF), EN (ECHILD),
    EN (EAGAIN), EN (ENOMEM), EN (EACCES), EN (EFAULT), EN (ENOTBLK), EN (EBUSY), EN (EEXIST), EN (EXDEV), EN (ENODEV),
    EN (ENOTDIR), EN (EISDIR), EN (EINVAL), EN (ENFILE), EN (EMFILE), EN (ENOTTY), EN (ETXTBSY), EN (EFBIG), EN (ENOSPC),
    EN (ESPIPE), EN (EROFS), EN (EMLINK), EN (EPIPE), EN (EDOM), EN (ERANGE), EN (EDEADLK), EN (ENAMETOOLONG), EN (ENOLCK),
    EN (ENOSYS), EN (ENOTEMPTY), EN (ELOOP), EN (EWOULDBLOCK), EN (ENOMSG), EN (EIDRM), EN (ECHRNG), EN (EL2NSYNC),
    EN (EL3HLT), EN (EL3RST), EN (ELNRNG), EN (EUNATCH), EN (ENOCSI), EN (EL2HLT), EN (EBADE), EN (EBADR), EN (EXFULL),
    EN (ENOANO), EN (EBADRQC), EN (EBADSLT), EN (EDEADLOCK), EN (EBFONT), EN (ENOSTR), EN (ENODATA), EN (ETIME), EN (ENOSR),
    EN (ENONET), EN (ENOPKG), EN (EREMOTE), EN (ENOLINK), EN (EADV), EN (ESRMNT), EN (ECOMM), EN (EPROTO), EN (EMULTIHOP),
    EN (EDOTDOT), EN (EBADMSG), EN (EOVERFLOW), EN (ENOTUNIQ), EN (EBADFD), EN (EREMCHG), EN (ELIBACC), EN (ELIBBAD),
    EN (ELIBSCN), EN (ELIBMAX), EN (ELIBEXEC), EN (EILSEQ), EN (ERESTART), EN (ESTRPIPE), EN (EUSERS), EN (ENOTSOCK),
    EN (EDESTADDRREQ), EN (EMSGSIZE), EN (EPROTOTYPE), EN (ENOPROTOOPT), EN (EPROTONOSUPPORT), EN (ESOCKTNOSUPPORT),
    EN (EOPNOTSUPP), EN (EPFNOSUPPORT), EN (EAFNOSUPPORT), EN (EADDRINUSE), EN (EADDRNOTAVAIL), EN (ENETDOWN), EN (ENETUNREACH),
    EN (ENETRESET), EN (ECONNABORTED), EN (ECONNRESET), EN (ENOBUFS), EN (EISCONN), EN (ENOTCONN), EN (ESHUTDOWN),
    EN (ETOOMANYREFS), EN (ETIMEDOUT), EN (ECONNREFUSED), EN (EHOSTDOWN), EN (EHOSTUNREACH), EN (EALREADY), EN (EINPROGRESS),
    EN (ESTALE), EN (EUCLEAN), EN (ENOTNAM), EN (ENAVAIL), EN (EISNAM), EN (EREMOTEIO), EN (EDQUOT), EN (ENOMEDIUM),
    EN (EMEDIUMTYPE), EN (ECANCELED), EN (ENOKEY), EN (EKEYEXPIRED), EN (EKEYREVOKED), EN (EKEYREJECTED), EN (EOWNERDEAD),
    EN (ENOTRECOVERABLE), EN (ERFKILL), EN (EHWPOISON), EN (ENOTSUP)
};
enum { EN_COUNT = sizeof en_table / sizeof *en_table };

static void
en_show (int i)
{
    printf ("%s %d %s\n", en_table[i].name, en_table[i].number, strerror (en_table[i].number));
}

/* Those with every one of WORDS in the text. */
static void
en_search (char **words)
{
    for (int i = 0; i < EN_COUNT; i++) {
        const char *text = strerror (en_table[i].number);
        char **w = words;
        while (w && *w && strcasestr (text, *w)) w++;
        if (!w || !*w) en_show (i);
    }
}

/* The same in every language that is installed. */
static void
en_search_all (char **words)
{
    int ends[2];
    mu_pipe (ends);
    pid_t pid = mu_fork ();
    if (!pid) {
        char *argv[] = { "locale", "-a", NULL };
        mu_move (ends[1], STDOUT_FILENO);
        mu_exec (argv);
        _exit (127);
    }
    close (ends[1]);
    FILE *names = fdopen (ends[0], "r");
    char *line = NULL;
    size_t room = 0, found = 0;
    for (ssize_t n; names && (n = getline (&line, &room, names)) > 0; found++) {
        if (line[n - 1] == '\n') line[n - 1] = 0;
        setlocale (LC_ALL, line);
        en_search (words);
    }
    mu_wait (pid);
    if (!found) en_search (words);
}

static int
en_find (const char *word)
{
    int number = isdigit ((unsigned char) *word) ? atoi (word) : 0, i;
    if (!number && toupper ((unsigned char) *word) != 'E' && !isdigit ((unsigned char) *word)) {
        fflush (stdout);
        fprintf (stderr, "ERROR: Not understood: %s\n", word);
        return EXECUTION_FAILURE;
    }
    for (i = 0; i < EN_COUNT; i++)
        if (number ? en_table[i].number == number : !strcasecmp (en_table[i].name, word)) break;
    if (i == EN_COUNT) return EXECUTION_FAILURE;
    en_show (i);
    return 0;
}

static void
en_main (int argc __attribute__ ((unused)), char **argv __attribute__ ((unused)))
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "list", BOS_NO_ARG, 'l' }, { "search", BOS_NO_ARG, 's' },
        { "search-all-locales", BOS_NO_ARG, 'S' }, { NULL, 0, 0 }
    };
    int what = 0, status = 0;
    bos_getopt g;
    bos_getopt_init (&g, "errno", "hlsS", longs, mu_list);
    g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;) {
        if (c == 'h') {
            puts ("Usage: errno [-lsS] [--list] [--search] [--search-all-locales] [keyword]");
            return;
        }
        if (c != BOS_OPT_ERROR) what = c;
    }
    if (what == 'l') en_search (NULL);
    else if (what == 's') en_search (g.operands);
    else if (what == 'S') en_search_all (g.operands);
    else for (int i = 0; i < g.noperands; i++) status |= en_find (g.operands[i]);
    exit (bos_finish_output (status));
}

int
errno_builtin (WORD_LIST *list)
{
    return mu_start (list, en_main);
}

char *errno_doc[] = {
    "Look up the names, numbers and texts of system errors.",
    "",
    "Shows the name, the number and the text for each NAME or NUMBER, such as",
    "ENOENT or 2.",
    "",
    "  -l, --list                 show all of them",
    "  -s, --search               show those with all of the WORDs in the text",
    "  -S, --search-all-locales   search the texts of every installed language",
    "",
    "Exit status: 0, or 1 when a name or a number is not known.",
    (char *) NULL
};

struct builtin errno_struct = {
    "errno", errno_builtin, BUILTIN_ENABLED, errno_doc, "errno [-lsS] [NAME|NUMBER|WORD]...", 0
};
