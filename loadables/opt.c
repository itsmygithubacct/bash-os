/* SPDX-License-Identifier: MIT */
/* opt and getopt share this entry point. Keep both scans local to the
   invocation, including the cursor within a short option bundle. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"

char *opt_doc[] = {
    "Parse command options and write the options, -- and remaining operands.",
    "With OPTSTRING first, output is unquoted. Otherwise use these controls:",
    "  -o, --options OPTSTRING   short letters with : required or :: optional",
    "  -l, --longoptions LONGS   add long names (repeatable)",
    "      LONGS format is a comma or space separated list with the same suffixes.",
    "  -a, --alternative         also recognize -name for a long option",
    "  -n, --name NAME           identify the caller in parse errors",
    "  -q, --quiet               suppress parse diagnostics",
    "  -Q, --quiet-output        suppress the normalized line",
    "  -s, --shell SHELL         quote for sh, bash, csh or tcsh",
    "  -u, --unquoted            print values literally",
    "  -U, --unknown             keep unknown options and suppress diagnostics",
    "  -T, --test                check for enhanced syntax",
    "  -h, --help                show usage",
    "  -V, --version             show version",
    "A leading + or POSIXLY_CORRECT stops the scan at the first operand.",
    "Otherwise a leading - keeps operands in their original positions.",
    "GETOPT_COMPATIBLE forces the unquoted OPTSTRING form.",
    "Status: 0 success, 1 parse error, 2 usage error, 3 allocation error, 4 -T sentinel.",
    NULL
};

enum arity { FLAG, REQUIRED, OPTIONAL };
struct option_name {
    const char *name;
    enum arity arity;
    int key;
};

static const struct option_name controls[] = {
    { "alternative", FLAG, 'a' }, { "options", REQUIRED, 'o' },
    { "longoptions", REQUIRED, 'l' }, { "name", REQUIRED, 'n' },
    { "quiet", FLAG, 'q' }, { "quiet-output", FLAG, 'Q' },
    { "shell", REQUIRED, 's' }, { "test", FLAG, 'T' },
    { "unquoted", FLAG, 'u' }, { "unknown", FLAG, 'U' }, { "help", FLAG, 'h' },
    { "version", FLAG, 'V' }
};

struct parser {
    const char *prog, *letters;
    const struct option_name *names;
    size_t count;
    int alternative, quiet, keep;
};

struct cursor {
    WORD_LIST *rest;
    const char *word, *bundle, *previous;
    const char *value, *longname;
};

enum { END = -1, AMBIGUOUS = -2, INVALID = -3, MISSING = -4, LONG = 256 };

static const char *
take_word (struct cursor *c)
{
    c->previous = c->word;
    c->word = c->rest->word->word;
    c->rest = c->rest->next;
    return c->word;
}

/* Prefer any exact match, even when earlier names share its prefix. */
static int
read_long (const struct parser *p, struct cursor *c, const char *dash, const char *name)
{
    size_t len = strcspn (name, "=");
    const struct option_name *match = NULL;
    int ambiguous = 0;
    int can_bundle = !dash[1] && strchr (p->letters, *name);
    int single = can_bundle && !name[1];

    /* A short letter wins in alternative mode. With -U the collision
       check comes first, since ambiguous names cannot be passed through. */
    if (single && !p->keep)
        return 0;

    for (size_t i = 0; i < p->count; i++) {
        const struct option_name *entry = p->names + i;
        if (strncmp (name, entry->name, len))
            continue;
        if (!entry->name[len]) {
            match = entry;
            ambiguous = 0;
            break;
        }
        if (match)
            ambiguous = 1;
        else
            match = entry;
    }
    if (ambiguous) {
        if (!p->quiet) {
            fprintf (stderr, "%s: option '%s%s' is ambiguous; possibilities:", p->prog, dash, name);
            for (size_t i = 0; i < p->count; i++)
                if (!strncmp (name, p->names[i].name, len))
                    fprintf (stderr, " '%s%s'", dash, p->names[i].name);
            fputc ('\n', stderr);
        }
        return AMBIGUOUS;
    }
    if (single || (!match && can_bundle))
        return 0;
    if (!match) {
        if (!p->quiet)
            fprintf (stderr, "%s: unrecognized option '%s%s'\n", p->prog, dash, name);
        return INVALID;
    }
    c->longname = match->name;
    if (name[len]) {
        if (match->arity == FLAG) {
            if (!p->quiet)
                fprintf (stderr, "%s: option '%s%s' doesn't allow an argument\n",
                         p->prog, dash, match->name);
            return INVALID;
        }
        c->value = name + len + 1;
    } else if (match->arity == REQUIRED) {
        if (!c->rest) {
            if (!p->quiet)
                fprintf (stderr, "%s: option '%s%s' requires an argument\n",
                         p->prog, dash, match->name);
            return MISSING;
        }
        c->value = take_word (c);
    } else if (match->arity == OPTIONAL)
        c->value = "";
    return match->key;
}

/* Leave a non-option or the separator for the caller. The two grammars
   differ in how they handle that boundary. */
static int
read_option (const struct parser *p, struct cursor *c)
{
    c->value = c->longname = NULL;
    if (!c->bundle || !*c->bundle) {
        if (!c->rest)
            return END;
        const char *w = c->rest->word->word;
        if (*w != '-' || !w[1] || !strcmp (w, "--"))
            return END;
        take_word (c);
        if (w[1] == '-')
            return read_long (p, c, "--", w + 2);
        if (p->alternative) {
            int key = read_long (p, c, "-", w + 1);
            if (key)
                return key;
        }
        c->bundle = w + 1;
    }

    int key = (unsigned char) *c->bundle++;
    const char *spec = strchr (p->letters, key);
    if (!spec || key == ':' || key == ';') {
        if (!p->quiet)
            fprintf (stderr, "%s: invalid option -- '%c'\n", p->prog, key);
        return INVALID;
    }
    int dispatch = key == 'W' && spec[1] == ';';
    if (spec[1] == ':' || dispatch) {
        if (*c->bundle || (!dispatch && spec[2] == ':')) {
            c->value = c->bundle;
            c->bundle = NULL;
        } else if (c->rest)
            c->value = take_word (c);
        else {
            if (!p->quiet)
                fprintf (stderr, "%s: option requires an argument -- '%c'\n", p->prog, key);
            return MISSING;
        }
        if (dispatch) {
            const char *name = c->value;
            c->value = NULL;
            return read_long (p, c, "-W ", name);
        }
    }
    return key == '?' ? INVALID : key;
}

struct settings {
    struct option_name *names;
    size_t count, capacity;
    const char *letters, *prog;
    int alternative, quiet, no_output, keep, unquoted, csh;
};

static int
add_names (struct settings *s, const char *list)
{
    const char *separators = ", \t\n";
    for (;;) {
        list += strspn (list, separators);
        if (!*list)
            return 0;
        size_t len = strcspn (list, separators);
        const char *name = list;
        list += len;
        enum arity arity = FLAG;
        if (name[len - 1] == ':') {
            len--;
            arity = REQUIRED;
            if (len && name[len - 1] == ':') {
                len--;
                arity = OPTIONAL;
            }
        }
        if (!len) {
            fputs ("getopt: empty long option after -l or --long argument\n", stderr);
            return 2;
        }
        if (s->count == s->capacity) {
            size_t cap = s->capacity ? 2 * s->capacity : 8;
            struct option_name *v = realloc (s->names, cap * sizeof *v);
            if (!v)
                return 3;
            s->names = v;
            s->capacity = cap;
        }
        char *copy = strndup (name, len);
        if (!copy)
            return 3;
        s->names[s->count++] = (struct option_name) { copy, arity, LONG };
    }
}

static void
print_value (const struct settings *s, const char *word)
{
    putchar (' ');
    if (s->unquoted) {
        fputs (word, stdout);
        return;
    }
    putchar ('\'');
    for (; *word; word++) {
        if (*word == '\'')
            fputs ("'\\''", stdout);
        else if (s->csh && *word == '\\')
            fputs ("\\\\", stdout);
        else if (s->csh && *word == '\n')
            fputs ("\\n", stdout);
        else if (s->csh && strchr ("! \t\r\f\v", *word))
            printf ("'\\%c'", *word);
        else
            putchar ((unsigned char) *word);
    }
    putchar ('\'');
}

static int
normalize (struct settings *s, struct cursor *c)
{
    const char *letters = s->letters;
    int stop = *letters == '+' || getenv ("POSIXLY_CORRECT") != NULL;
    int ordered = !stop && *letters == '-';
    if (*letters == '-' || *letters == '+')
        letters++;
    const struct parser p = { s->prog, letters, s->names, s->count,
                              s->alternative, s->quiet || *letters == ':', s->keep };
    int status = 0;
    const char **held = NULL;
    size_t count = 0, capacity = 0;

    c->word = s->prog;
    for (;;) {
        int key = read_option (&p, c);
        if (key == END) {
            if (!c->rest)
                break;
            if (!strcmp (c->rest->word->word, "--")) {
                take_word (c);
                break;
            }
            if (ordered) {
                const char *w = take_word (c);
                if (!s->no_output)
                    print_value (s, w);
            } else if (stop)
                break;
            else {
                if (count == capacity) {
                    capacity = capacity ? 2 * capacity : 8;
                    const char **v = realloc (held, capacity * sizeof *v);
                    if (!v) {
                        free (held);
                        return 3;
                    }
                    held = v;
                }
                held[count++] = take_word (c);
            }
        } else if (s->keep && (key == INVALID || (key == MISSING && *letters != ':'))) {
            /* -U reports the last complete word, even with -Q. A bundle
               can still have letters to scan after the offending one. */
            print_value (s, c->bundle && *c->bundle ? c->previous : c->word);
        } else if (key < 0)
            status = 1;
        else if (!s->no_output) {
            if (key == LONG)
                printf (" --%s", c->longname);
            else
                printf (" -%c", key);
            if (c->value)
                print_value (s, c->value);
        }
    }
    if (!s->no_output) {
        fputs (" --", stdout);
        for (size_t i = 0; i < count; i++)
            print_value (s, held[i]);
        while (c->rest)
            print_value (s, take_word (c));
        putchar ('\n');
    }
    free (held);
    return status;
}

static int
opt_parse_controls (struct settings *s, struct cursor *c)
{
    const struct parser p = { "getopt", "ahl:n:o:qQs:TuUV", controls,
                              sizeof controls / sizeof *controls, 0, 0, 0 };
    int key, rc;
    s->prog = "getopt";
    if (getenv ("GETOPT_COMPATIBLE") || (c->rest && c->rest->word->word[0] != '-')) {
        s->unquoted = 1;
        s->letters = c->rest ? take_word (c) : "";
        s->letters += strspn (s->letters, "+-");
        return normalize (s, c);
    }
    while ((key = read_option (&p, c)) != END) {
        switch (key) {
        case 'a': s->alternative = 1; break;
        case 'l':
            rc = add_names (s, c->value);
            if (rc)
                return rc;
            break;
        case 'n': s->prog = c->value; break;
        case 'o': s->letters = c->value; break;
        case 'U': s->keep = 1; /* fall through */
        case 'q': s->quiet = 1; break;
        case 'Q': s->no_output = 1; break;
        case 'u': s->unquoted = 1; break;
        case 's':
            s->csh = !strcmp (c->value, "tcsh") || !strcmp (c->value, "csh");
            if (!s->csh && strcmp (c->value, "sh") && strcmp (c->value, "bash")) {
                fputs ("getopt: unknown shell after -s or --shell argument\n", stderr);
                return 2;
            }
            break;
        case 'T': return 4;
        case 'V': puts ("getopt from bash-os 1.0"); return 0;
        case 'h':
            puts ("Usage: getopt [OPTIONS] [--] [OPTSTRING] [ARG ...]");
            for (int i = 0; opt_doc[i]; i++)
                puts (opt_doc[i]);
            return 0;
        default: return 2;
        }
    }
    if (c->rest && !strcmp (c->rest->word->word, "--"))
        take_word (c);
    if (!s->letters) {
        if (!c->rest) {
            fputs ("getopt: missing optstring argument\n", stderr);
            return 2;
        }
        s->letters = take_word (c);
    }
    return normalize (s, c);
}

/* For opt, and for getopt. */
int
bashos_opt_run (WORD_LIST *list)
{
    struct settings s = { 0 };
    struct cursor c = { .rest = list };
    int rc = opt_parse_controls (&s, &c);
    if (rc == 2)
        fputs ("Try 'getopt --help' for more information.\n", stderr);
    if (rc == 3)
        fputs ("getopt: memory exhausted\n", stderr);
    for (size_t i = 0; i < s.count; i++)
        free ((char *) s.names[i].name);
    free (s.names);
    return rc;
}

/* For getopt the shell looks whether its output was written. */
int
opt_builtin (WORD_LIST *list)
{
    int rc = bashos_opt_run (list);
    return rc ? rc : sh_chkwrite (EXECUTION_SUCCESS);
}

struct builtin opt_struct = {
    "opt", opt_builtin, BUILTIN_ENABLED, opt_doc,
    "opt [OPTIONS] [--] [OPTSTRING] [ARG ...]", 0
};
