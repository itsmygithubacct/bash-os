/* SPDX-License-Identifier: MIT */
/* mkpasswd: the hash of a password, as crypt(3) makes it. Written for bash-os
   from mkpasswd(1), crypt(5) and the observed behaviour of the mkpasswd that
   comes with whois 5.6.3. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include <crypt.h>
#include <ctype.h>
#include <limits.h>
#include <termios.h>
#include <sys/random.h>

enum { MP_WRONG = 1, MP_FAILED = 2 };

static const struct mp_method {
    const char *name, *also, *prefix;
    int least, most;                    /* letters in the salt */
    int rounds;                         /* "rounds=N$" may precede it */
    const char *about;
} mp_methods[] = {
    { "yescrypt", NULL, "$y$", 0, 0, 0, "Yescrypt" },
    { "gost-yescrypt", NULL, "$gy$", 0, 0, 0, "GOST Yescrypt" },
    { "scrypt", NULL, "$7$", 0, 0, 0, "scrypt" },
    { "bcrypt", NULL, "$2b$", 22, 22, 0, "bcrypt" },
    { "bcrypt-a", NULL, "$2a$", 22, 22, 0, "bcrypt (the older kind, $2a$)" },
    { "sha512crypt", "sha-512", "$6$", 8, 16, 1, "SHA-512" },
    { "sha256crypt", "sha-256", "$5$", 8, 16, 1, "SHA-256" },
    { "sunmd5", NULL, "$md5$", 8, 8, 1, "SunMD5" },
    { "md5crypt", "md5", "$1$", 8, 8, 0, "MD5" },
    { "bsdicrypt", NULL, "_", 0, 0, 0, "DES with rounds, from BSDI" },
    { "descrypt", "des", "", 2, 2, 0, "DES with 56 bits, for 8 letters" },
    { "nt", NULL, "$3$", 0, 0, 0, "NT-Hash" },
};
enum { MP_METHODS = sizeof mp_methods / sizeof *mp_methods };

static const char mp_digits[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

static const struct mp_method *
mp_find (const char *name)
{
    if (!strcasecmp (name, "help")) {
        puts ("Available methods:");
        for (int i = 0; i < MP_METHODS; i++)
            printf ("%-15s %s\n", mp_methods[i].name, mp_methods[i].about);
        exit (EXECUTION_SUCCESS);
    }
    for (int i = 0; i < MP_METHODS; i++)
        if (!strcasecmp (name, mp_methods[i].name) || (mp_methods[i].also && !strcasecmp (name, mp_methods[i].also)))
            return &mp_methods[i];
    mu_die (MP_WRONG, "Invalid method '%s'.", name);
}

static long
mp_number (const char *text)
{
    char *end;
    long n = strtol (text, &end, 10);
    if (end == text || *end || n < 0)
        mu_die (MP_WRONG, "Invalid number '%s'.", text);
    return n;
}

/* What crypt(3) gets for a new salt. */
static char *
mp_new_setting (const struct mp_method *m, unsigned long rounds)
{
    char *setting = xmalloc (512);
    errno = EINVAL;
#ifdef CRYPT_GENSALT_OUTPUT_SIZE
    if (crypt_gensalt_rn (m->prefix, rounds, NULL, 0, setting, 512))
        return setting;
#else
    /* This C library makes no salts, and knows fewer methods. */
    if (m->most && (!rounds || m->rounds || *m->prefix == '$')) {
        unsigned char raw[22];
        char *at = setting + sprintf (setting, "%s", m->prefix);
        if (m->most == 22)
            at += sprintf (at, "%02lu$", rounds ? rounds : 5);
        else if (rounds && m->rounds)
            at += sprintf (at, "rounds=%lu$", rounds < 1000 ? 1000 : rounds);
        if (getrandom (raw, sizeof raw, 0) == sizeof raw) {
            for (int i = 0; i < m->most; i++)
                *at++ = mp_digits[raw[i] & (i == 21 ? 48 : 63)];
            *at = 0;
            return setting;
        }
    }
#endif
    mu_die (MP_FAILED, "crypt_gensalt: %s", strerror (errno));
}

/* The same for SALT, which may be a whole setting. */
static char *
mp_setting (const struct mp_method *m, const char *salt, unsigned long rounds)
{
    int n = strlen (salt);
    int plain = !strchr (salt, '$');
    if (plain && (n < m->least || n > m->most)) {
        if (m->least == m->most)
            mu_die (MP_WRONG, "Wrong salt length: %d byte%s when %d expected.", n, n == 1 ? "" : "s", m->most);
        mu_die (MP_WRONG, "Wrong salt length: %d byte%s when %d <= n <= %d expected.", n, n == 1 ? "" : "s",
                m->least, m->most);
    }
    for (const char *p = salt; plain && *p; p++)
        if (!strchr (mp_digits, *p))
            mu_die (MP_WRONG, "Illegal salt character '%c'.", *p);
    char *setting = xmalloc (n + 64);
    if (*salt == '$')
        strcpy (setting, salt);
    else if (m->most == 22)
        sprintf (setting, "%s%02lu$%s", m->prefix, rounds ? rounds : 5, salt);
    else if (rounds && m->rounds)
        sprintf (setting, "%srounds=%lu$%s", m->prefix, rounds, salt);
    else
        sprintf (setting, "%s%s", m->prefix, salt);
    return setting;
}

/* A line from IN without its end. */
static char *
mp_line (FILE *in, int *ended)
{
    size_t n = 0, size = 0;
    char *line = NULL;
    int c;
    while ((c = getc (in)) != EOF && c != '\n' && c != '\r') {
        if (n + 1 >= size)
            line = xrealloc (line, size = size ? size * 2 : 256);
        line[n++] = c;
    }
    if (c == EOF && ferror (in))
        mu_die (MP_FAILED, "fgetc: %s", strerror (errno));
    *ended = c != EOF;
    line = xrealloc (line, n + 1);
    line[n] = 0;
    return line;
}

static char *
mp_ask (void)
{
    static const char prompt[] = "Password: ";
    struct termios before, quiet;
    FILE *tty = fopen ("/dev/tty", "r+e"), *in = tty ? tty : stdin, *out = tty ? tty : stderr;
    int ended, terminal = !tcgetattr (fileno (in), &before);
    if (terminal) {
        /* Nothing typed is shown, and ^C is a letter like the others. */
        quiet = before;
        quiet.c_lflag &= ~(tcflag_t) (ECHO | ISIG);
        terminal = !tcsetattr (fileno (in), TCSAFLUSH, &quiet);
    }
    fputs (prompt, out);
    fflush (out);
    char *line = mp_line (in, &ended);
    if (terminal) {
        if (ended && write (fileno (out), "\n", 1) < 0)
            errno = 0;
        tcsetattr (fileno (in), TCSAFLUSH, &before);
    }
    if (tty)
        fclose (tty);
    return line;
}

static void
mp_main (int argc, char **argv)
{
    static const struct bos_longopt names[] = {
        { "help", BOS_NO_ARG, 'h' },
        { "hash", BOS_OPT_ARG, 'H' },
        { "method", BOS_OPT_ARG, 'm' },
        { "password-fd", BOS_REQ_ARG, 'P' },
        { "rounds", BOS_REQ_ARG, 'R' },
        { "salt", BOS_REQ_ARG, 'S' },
        { "stdin", BOS_NO_ARG, 's' },
        { "version", BOS_NO_ARG, 'V' },
        { NULL, 0, 0 }
    };
    const struct mp_method *method = &mp_methods[0];
    const char *salt = NULL, *password = NULL;
    long rounds = 0, from = -1;
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);

    bos_getopt g;
    bos_getopt_init (&g, this_command_name, "hH:m:5P:R:sS:V", names, words);
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'H': case 'm': method = mp_find (g.optarg ? g.optarg : "help"); break;
        case '5': method = mp_find ("md5"); break;
        case 'P':
            from = mp_number (g.optarg);
            break;
        case 'R': rounds = mp_number (g.optarg); break;
        case 's': from = 0; break;
        case 'S': salt = g.optarg; break;
        case 'V':
            puts ("mkpasswd (bash-os)");
            exit (EXECUTION_SUCCESS);
        case 'h':
            if (!bos_gnu_help ("mkpasswd"))
                builtin_help ();
            exit (EXECUTION_SUCCESS);
        default:
            exit (MP_WRONG);
        }
    if (g.noperands > (salt ? 1 : 2)) {
        fflush (stdout);
        dup2 (2, 1);
        if (!bos_gnu_help ("mkpasswd"))
            builtin_help ();
        exit (MP_WRONG);
    }
    if (g.noperands)
        password = g.operands[0];
    if (g.noperands > 1)
        salt = g.operands[1];

    if (method->most == 22 && rounds && rounds < 5)
        rounds = 5;
    char *setting = salt && *salt ? mp_setting (method, salt, rounds) : mp_new_setting (method, rounds);
    if (!password && from < 0)
        password = mp_ask ();
    else if (!password) {
        FILE *in = from ? fdopen (from, "r") : stdin;
        int ended;
        if (!in)
            mu_die (MP_FAILED, "fdopen: %s", strerror (errno));
        if (isatty (from))
            fputs ("Password: ", stderr), fflush (stderr);
        password = mp_line (in, &ended);
    }

    struct crypt_data *data = xmalloc (sizeof *data);
    memset (data, 0, sizeof *data);
    errno = EINVAL;
    const char *hash = crypt_r (password, setting, data);
    if (!hash || *hash == '*')
        mu_die (MP_FAILED, "crypt: %s", strerror (errno));
    if (strncmp (hash, setting, strlen (setting)))
        mu_die (MP_FAILED, "Method not supported by crypt(3).");
    puts (hash);
    exit (EXECUTION_SUCCESS);
}

int
mkpasswd_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, mp_main);
}

char *mkpasswd_doc[] = {
    "Write the hash of PASSWORD for crypt(3), as in /etc/shadow. Without PASSWORD",
    "it is asked for on the terminal, without SALT a new one is made.",
    "",
    "Options:",
    "  -m, --method=METHOD    the kind of hash; `-m help' lists them",
    "  -5                     the same as -m md5",
    "  -S, --salt=SALT        use this salt, or this whole setting: $6$SALT",
    "  -R, --rounds=N         how much work it is, for the methods that vary",
    "  -s, --stdin            read the password from stdin",
    "  -P, --password-fd=FD   read it from this file descriptor",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong arguments, or 2 when no hash can be made.",
    (char *) NULL
};

struct builtin mkpasswd_struct = {
    "mkpasswd", mkpasswd_builtin, BUILTIN_ENABLED, mkpasswd_doc,
    "mkpasswd [-m METHOD] [-R ROUNDS] [-S SALT] [-P FD | -s] [PASSWORD [SALT]]", 0
};
