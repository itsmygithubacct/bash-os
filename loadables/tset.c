/* SPDX-License-Identifier: MIT */
/* tset and reset: set up a terminal, or make it usable again. Written for
   bash-os from the manual page and the observed behaviour of the programs of
   ncurses 6.5. The strings come from the code of tput (tput.c). */
#include <config.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "utility-signal.h"

extern int bt_compiled_lookup (const char *term, const char *cap, int *flag, int32_t *num,
                               char **str, int *npc);
extern int bashos_term_tty (int *owned);
extern void bashos_term_modes (struct termios *mode, const char *term, int reset);
extern int bashos_term_init (const char *term, int reset, int columns, int *sent);

struct ts_map { const char *port, *type; };

struct ts_options {
    int control, window, ask_default, no_init, quiet, name_only, show, shell, termcap;
    int erase, kill, interrupt;         /* -1: as it is */
    struct ts_map *maps;
    size_t nmaps;
};

static int
ts_usage (const char *name)
{
    fflush (stdout);
    fprintf (stderr, "Usage: %s [options] [terminal]\n\nOptions:\n"
             "  -c          set the control characters\n"
             "  -e ch       the character that erases\n"
             "  -I          send no strings to the terminal\n"
             "  -i ch       the character that interrupts\n"
             "  -k ch       the character that kills the line\n"
             "  -m mapping  use another type for a type or port\n"
             "  -Q          say nothing about the control characters\n"
             "  -q          print the type of the terminal, change nothing\n"
             "  -r          show the type of the terminal\n"
             "  -s          print the shell command that sets TERM\n"
             "  -V          print the version\n"
             "  -w          set the size of the window\n\n"
             "Without -c and -w both are done.\n", name);
    return EXECUTION_FAILURE;
}

/* ^X is a control character, ^? is delete. */
static int
ts_character (const char *text)
{
    if (*text == '^' && text[1])
        return text[1] == '?' ? 0177 : text[1] & 037;
    return (unsigned char) *text;
}

/* -m [port][><=@!speed]:type. Returns -1 after a message. */
static int
ts_mapping (const char *name, struct ts_options *o, const char *text)
{
    char *copy = savestring (text), *p = copy + strcspn (copy, "><=@!:");
    const char *port = copy, *type = copy;

    if (!*p)
        port = "";
    else if (*p == ':') {
        *p = '\0';
        type = p + 1;
    } else {
        char *at = p, *colon;
        p += strspn (p, "><=@!");
        *at = '\0';
        colon = strchr (p, ':');
        if (!colon || colon == p) {
            fprintf (stderr, "%s: illegal -m option format: %s\n", name, text);
            free (copy);
            return -1;
        }
        /* The program of Debian knows no speed at all. */
        *colon = '\0';
        fprintf (stderr, "%s: unknown baud rate %s\n", name, *p == 'B' ? p + 1 : p);
        free (copy);
        return -1;
    }
    o->maps = xrealloc (o->maps, (o->nmaps + 1) * sizeof *o->maps);
    o->maps[o->nmaps].port = savestring (port);
    o->maps[o->nmaps++].type = savestring (type);
    free (copy);
    return 0;
}

/* Ask for a type. NULL at the end of the input, or after an interrupt, which
   the caller handles when everything is put back. */
static char *
ts_ask (const char *preset)
{
    for (;;) {
        char line[256], c;
        size_t n = 0;
        ssize_t got;
        fflush (stdout);
        if (preset)
            fprintf (stderr, "Terminal type? [%s] ", preset);
        else
            fputs ("Terminal type? ", stderr);
        fflush (stderr);
        while ((got = read (0, &c, 1)) > 0 || (got < 0 && errno == EINTR)) {
            if (interrupt_state || bos_program_is_dead ())
                return NULL;
            if (got < 0)
                continue;
            if (c == '\n')
                break;
            if (n < sizeof line - 1)
                line[n++] = c;
        }
        if (interrupt_state || bos_program_is_dead ())
            return NULL;
        line[n] = '\0';
        if (got <= 0 && !n)
            return preset ? savestring (preset) : NULL;
        if (n)
            return savestring (line);
        if (preset)
            return savestring (preset);
    }
}

static int
ts_known (const char *term)
{
    int generic = 0;
    return bt_compiled_lookup (term, "gn", &generic, NULL, NULL, NULL) >= 0 && !generic;
}

/* The type of the terminal, or NULL when nobody names one. */
static char *
ts_type (const char *name, const struct ts_options *o, const char *operand)
{
    const char *term = operand;
    char *type;

    if (!term) {
        SHELL_VAR *v = find_variable ("TERM");
        term = v && exported_p (v) ? value_cell (v) : NULL;
        if (!term)
            term = "unknown";
        for (size_t i = 0; i < o->nmaps; i++)
            if (!*o->maps[i].port || !strcmp (o->maps[i].port, term)) {
                term = o->maps[i].type;
                break;
            }
    }
    type = *term == '?' ? ts_ask (term[1] ? term + 1 : NULL) : savestring (term);
    while (type) {
        int hardcopy = 0;
        int known = ts_known (type);
        if (known) {
            bt_compiled_lookup (type, "hc", &hardcopy, NULL, NULL, NULL);
            if (!hardcopy)
                break;
        }
        fflush (stdout);
        fprintf (stderr, known ? "%s: can't initialize terminal type %s (error 1)\n"
                 : "%s: unknown terminal type %s\n", name, type);
        free (type);
        type = ts_ask (NULL);
    }
    return type;
}

static void
ts_report (const char *what, int before, int now, int usual, const char *term)
{
    char *key = NULL;

    if (before == now && now == usual)
        return;
    fprintf (stderr, "%s %s ", what, before == now ? "is" : "set to");
    if (now == _POSIX_VDISABLE)
        fputs ("undef.\n", stderr);
    else if (now == 0177)
        fputs ("delete.\n", stderr);
    else if (bt_compiled_lookup (term, "kbs", NULL, NULL, &key, NULL) == 2 && key
             && key[0] == now && !key[1])
        fputs ("backspace.\n", stderr);
    else if (now < 040)
        fprintf (stderr, "control-%c (^%c).\n", now ^ 0100, now ^ 0100);
    else
        fprintf (stderr, "%c.\n", now);
    free (key);
}

static int
ts_run (const char *name, int reset, struct ts_options *o, const char *operand)
{
    struct termios before, mode;
    struct winsize w;
    int owned = 0, status = 0, columns = 80, sent = 0;
    int fd = bashos_term_tty (&owned);
    int32_t number = 0;
    char *term = NULL;

    if (fd < 0 || tcgetattr (fd, &before) < 0) {
        int problem = errno;
        fprintf (stderr, "%s: terminal attributes: %s\n\n", name, strerror (problem));
        if (owned)
            close (fd);
        return 4 + problem;
    }
    mode = before;
    if (reset && !o->name_only) {
        bashos_term_modes (&mode, NULL, 1);
        tcsetattr (fd, TCSADRAIN, &mode);
    }
    term = ts_type (name, o, operand);
    if (!term) {
        if (!interrupt_state && !bos_program_is_dead ())
            fputc ('\n', stderr);
        status = 1;
        goto done;
    }
    if (o->name_only) {
        puts (term);
        goto told;
    }
    if (bt_compiled_lookup (term, "cols", NULL, &number, NULL, NULL) == 1 && number > 0 && number < 4096)
        columns = number;
    if (ioctl (fd, TIOCGWINSZ, &w) == 0) {
        if (o->window && !w.ws_row && !w.ws_col) {
            number = 0;
            bt_compiled_lookup (term, "lines", NULL, &number, NULL, NULL);
            if (number > 0 && number < 65536) {
                w.ws_row = (unsigned short) number;
                w.ws_col = (unsigned short) columns;
                ioctl (fd, TIOCSWINSZ, &w);
            }
        } else if (w.ws_col)
            columns = w.ws_col;
    }
    if (o->control) {
        bashos_term_modes (&mode, term, 0);
        if (o->erase >= 0)
            mode.c_cc[VERASE] = (cc_t) o->erase;
        if (o->interrupt >= 0)
            mode.c_cc[VINTR] = (cc_t) o->interrupt;
        if (o->kill >= 0)
            mode.c_cc[VKILL] = (cc_t) o->kill;
        if (!o->no_init) {
            /* The strings are for the terminal, not for its driver. */
            struct termios plain = mode;
            plain.c_oflag = before.c_oflag & (TAB3 | ONLCR | OCRNL | ONLRET);
            if (before.c_oflag & (TAB3 | ONLCR | OCRNL | ONLRET))
                tcsetattr (fd, TCSADRAIN, &plain);
            bashos_term_init (term, reset, columns, &sent);
            if (sent) {
                struct timespec settle = { 1, 0 };
                fputc ('\r', stderr);
                fflush (stderr);
                while (nanosleep (&settle, &settle) < 0 && errno == EINTR)
                    ;
            }
        }
        tcsetattr (fd, TCSADRAIN, &mode);
    }
    if (o->show)
        fprintf (stderr, "Terminal type is %s.\n", term);
    if (!o->quiet) {
        ts_report ("Erase", before.c_cc[VERASE], mode.c_cc[VERASE], 0177, term);
        ts_report ("Kill", before.c_cc[VKILL], mode.c_cc[VKILL], 025, term);
        ts_report ("Interrupt", before.c_cc[VINTR], mode.c_cc[VINTR], 03, term);
    }
told:
    if (o->termcap) {
        fflush (stdout);
        fprintf (stderr, "%s: The -S option is not supported under terminfo.\n", name);
        status = 1;
        goto done;
    }
    if (o->shell) {
        const char *shell = get_string_value ("SHELL");
        size_t n = shell ? strlen (shell) : 0;
        if (n >= 3 && !strcmp (shell + n - 3, "csh"))
            printf ("set noglob;\nsetenv TERM %s;\nunset noglob;\n", term);
        else
            printf ("TERM=%s;\n", term);
    }
done:
    if (status)                         /* the terminal is as it was */
        tcsetattr (fd, TCSADRAIN, &before);
    free (term);
    if (owned)
        close (fd);
    fflush (stderr);
    return status ? status : sh_chkwrite (EXECUTION_SUCCESS);
}

int
bashos_tset (WORD_LIST *list, int reset)
{
    const char *name = reset ? "reset" : "tset", *operand = NULL;
    struct ts_options o;
    int status = -1, operands = 0, ended = 0;

    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help (name))
        return EXECUTION_SUCCESS;
    clearerr (stdout);
    memset (&o, 0, sizeof o);
    o.erase = o.kill = o.interrupt = -1;
    for (; list && status < 0; list = list->next) {
        const char *word = list->word->word;
        if (ended || *word != '-') {
            operand = word;
            operands++;
            continue;
        }
        if (!word[1]) {
            o.name_only = 1;
            continue;
        }
        if (!strcmp (word, "--")) {
            ended = 1;
            continue;
        }
        for (word++; *word && status < 0; word++) {
            const char *value = NULL;
            if (strchr ("eik", *word)) {
                /* Their arguments may be left out. */
                if (word[1])
                    value = word + 1;
                else if (list->next && list->next->word->word[0] != '-') {
                    list = list->next;
                    value = list->word->word;
                }
                *(*word == 'e' ? &o.erase : *word == 'i' ? &o.interrupt : &o.kill)
                    = value ? ts_character (value) : *word == 'e' ? 010 : *word == 'i' ? 03 : 025;
                break;
            }
            if (strchr ("adpm", *word)) {
                if (word[1])
                    value = word + 1;
                else if (list->next) {
                    list = list->next;
                    value = list->word->word;
                } else {
                    fprintf (stderr, "%s: option requires an argument -- '%c'\n", name, *word);
                    status = ts_usage (name);
                    break;
                }
                if (*word == 'm') {
                    if (ts_mapping (name, &o, value) < 0)
                        status = EXECUTION_FAILURE;
                } else {
                    static const char *const ports[] = { "arpanet", "dialup", "plugboard" };
                    char *map = xmalloc (strlen (value) + 16);
                    sprintf (map, "%s:%s", ports[*word == 'a' ? 0 : *word == 'd' ? 1 : 2], value);
                    if (ts_mapping (name, &o, map) < 0)
                        status = EXECUTION_FAILURE;
                    free (map);
                }
                break;
            }
            switch (*word) {
            case 'c': o.control = 1; break;
            case 'w': o.window = 1; break;
            case 'I': o.no_init = 1; break;
            case 'Q': o.quiet = 1; break;
            case 'q': o.name_only = 1; break;
            case 'r': o.show = 1; break;
            case 's': o.shell = 1; break;
            case 'S': o.termcap = 1; break;
            case 'V':
                puts ("ncurses 6.5.20250216");
                status = sh_chkwrite (EXECUTION_SUCCESS);
                break;
            default:
                fprintf (stderr, "%s: invalid option -- '%c'\n", name, *word);
                status = ts_usage (name);
            }
        }
        if (!list)
            break;
    }
    if (status < 0 && operands > 1)
        status = ts_usage (name);
    if (status < 0) {
        if (!o.control && !o.window)
            o.control = o.window = 1;
        status = ts_run (name, reset, &o, operand);
    }
    for (size_t i = 0; i < o.nmaps; i++) {
        free ((char *) o.maps[i].port);
        free ((char *) o.maps[i].type);
    }
    free (o.maps);
    fflush (stderr);
    QUIT;
    return status;
}

int
tset_builtin (WORD_LIST *list)
{
    return bashos_tset (list, 0);
}

char *tset_doc[] = {
    "Set up the terminal.",
    "",
    "Send the strings that prepare the terminal, set its control characters and",
    "its size. TERMINAL is its type, or else TERM.",
    "",
    "  -c, -w   only the control characters, or only the size",
    "  -e CH, -k CH, -i CH  the characters to erase, kill and interrupt; ^H is",
    "           a control character",
    "  -I       send no strings to the terminal",
    "  -m [PORT][TEST SPEED]:TYPE  use TYPE for the type PORT, ?TYPE to ask",
    "  -Q       say nothing about the control characters",
    "  -q       print the type of the terminal, change nothing",
    "  -r       show the type of the terminal",
    "  -s       print the shell command that sets TERM",
    (char *) NULL
};

struct builtin tset_struct = {
    "tset", tset_builtin, BUILTIN_ENABLED, tset_doc,
    "tset [OPTION]... [TERMINAL]", 0
};
