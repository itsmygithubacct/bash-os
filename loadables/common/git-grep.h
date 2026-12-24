/* SPDX-License-Identifier: MIT */
/* common/git-grep.h — the search of git grep: which lines of a file answer to
 * the patterns, and what is written about them. Included by git.c.
 *
 * Most lines of most files hold nothing of what is looked for, and running the
 * patterns over each of them is where the time went. So a text is taken out of
 * each pattern that every answering line has to hold, the file is searched for
 * that as a whole, and only the lines it stands in are looked at.
 *
 * The patterns may be joined by --and, --or, --not and brackets; then each line
 * is held against the whole of it.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_GREP_H
#define BASH_OS_GIT_GREP_H

enum git_grep_kind { GREP_UNSAID, GREP_BASIC, GREP_EXTENDED, GREP_FIXED, GREP_PERL };

struct git_grep_pattern {
    regex_t compiled;
    int is_compiled;
    pcre2_code *perl;
    const char *fixed;           /* or the text itself */
    size_t fixed_len;
    /* What a line cannot do without, or nothing known; in small letters when
       the case is not to matter. */
    char *needle;
    size_t needle_len;
};

/* A word of the search as it was given. */
struct git_grep_token {
    enum { GREP_TEXT, GREP_AND, GREP_OR, GREP_NOT, GREP_OPEN, GREP_CLOSE } what;
    char *text;
    size_t len;
    const char *from;            /* the file it is from, or NULL */
    long line;                   /* its line there, 0 for -e, or -1 for the bare word */
};

struct git_grep_node {
    enum { NODE_TEXT, NODE_AND, NODE_OR, NODE_NOT, NODE_GROUP } what;
    int pattern;
    struct git_grep_node *left, *right;
    int seen;                    /* for --all-match */
};

struct git_grep {
    struct git_grep_token *tokens;
    int n_tokens, cap_tokens;
    struct git_grep_pattern *patterns;
    int n_patterns;
    struct git_grep_node *nodes, *top;
    int n_nodes;
    int joined;                 /* there is an --and, --not or a group */
    int ignore_case, line_numbers, names_only, count_only, no_name;
    int word, invert, columns, only, all_match, quiet;
    int text, no_binary;        /* -a: nothing is binary; -I: and is not looked at */
    int textconv;               /* look at what a driver makes of a file */
    int without;                /* -L: name the files that have no such line */
    int before, after, function, whole; /* -B, -A, -p, -W */
    int blank, heading, zero;
    long most;                  /* -m, or -1 */
    pcre2_match_data *perl_data;
    struct git_grep_names { char **words; size_t n, cap; } *collect;     /* -O */
    /* The number of the line that begins COUNTED bytes into the file. */
    size_t line_no, counted;
    size_t shown;               /* the last line written, or 0 */
    int said;                   /* what went wrong has been said */
    int any_shown;              /* has another file been written about? */
    /* The line the patterns are held against, with a NUL behind it. */
    char *held;
    size_t held_cap;
    const char *held_for;
};

/* Does this character stand for itself wherever it is in a pattern? Without
   regard to case, those are left out that some other character answers to. */
static int
git_grep_plain (unsigned char c, int ignore_case)
{
    if (c >= 0x80) return !ignore_case;
    if (isalpha (c)) return !ignore_case || !strchr ("iIkKsS", c);
    return c && (isdigit (c) || strchr (" \t_-/:;,=<>@%&~#!'`\"", c));
}

/* The end of the bracket that begins at C, or NULL. */
static const char *
git_grep_bracket (const char *c)
{
    c++;
    if (*c == '^') c++;
    if (*c == ']') c++;
    for (; *c && *c != ']'; c++)
        if (*c == '[' && c[1] && strchr (".:=", c[1])) {
            char kind = c[1];
            for (c += 2; *c && !(*c == kind && c[1] == ']'); c++) ;
            if (!*c) return NULL;
            c++;
        }
    return *c ? c : NULL;
}

/* The longest run of plain characters that every match of the expression
   holds. Where this is not sure, it takes less. Returns 0, or -1. */
static int
git_grep_find_needle (struct git_grep_pattern *pattern, const char *text, int extended,
                      int ignore_case)
{
    size_t size = strlen (text), run = 0, best = 0;
    char *held = malloc (size + 1), *longest = calloc (1, size + 1);
    int depth = 0, sure = held && longest;
    if (!held || !longest) { free (held); free (longest); return -1; }
#define END_OF_RUN() do { \
        if (!depth && run > best) { memcpy (longest, held, run); best = run; } \
        run = 0; \
    } while (0)
    for (const char *c = text; sure && *c; c++) {
        /* What the character is to the expression: escaped in a basic one is
           what it is bare in an extended one. */
        char kind = *c;
        int escaped = 0;
        if (kind == '\\') {
            if (!*++c) break;
            kind = *c;
            escaped = 1;
        }
        int special = strchr ("(){}|+?", kind) && (extended ? !escaped : escaped);
        if (escaped && !special) { END_OF_RUN (); continue; }
        if (special && kind == '|') sure = 0;
        else if (special && kind == '(') { END_OF_RUN (); depth++; }
        else if (special && kind == ')') { run = 0; if (depth) depth--; else sure = 0; }
        else if (special || kind == '*') {
            /* The character before may be missing, all but for a plus. */
            /* More of them may follow it, as in a+? or a+*. */
            const char *then = c + 1;
            if (kind == '+') {
                if (*then == '\\' && !extended) then++;
                else if (extended ? 0 : *then != '*') then = "";
            }
            if (run && (kind != '+' || (*then && strchr ("*+?{", *then)))) {
                do run--; while (run && ((unsigned char) held[run] & 0xc0) == 0x80);
            }
            END_OF_RUN ();
            if (special && kind == '{') {
                while (*c && *c != '}') c++;
                if (!*c) break;
            }
        }
        else if (kind == '[') {
            END_OF_RUN ();
            c = git_grep_bracket (c);
            if (!c) break;
        }
        else if (git_grep_plain ((unsigned char) kind, ignore_case))
            held[run++] = ignore_case ? (char) tolower ((unsigned char) kind) : kind;
        else END_OF_RUN ();
    }
    /* A group that was never closed is not one. */
    if (sure && !depth) END_OF_RUN ();
#undef END_OF_RUN
    free (held);
    if (!sure || depth || !best) { free (longest); return 0; }
    pattern->needle = longest;
    pattern->needle_len = best;
    return 0;
}

/* What regcomp has against an expression, in the words of the C library that
   Debian's git is built with, whichever one this shell has. */
static const char *
git_grep_wrong (int code)
{
    switch (code) {
    case REG_ECOLLATE: return "Invalid collation character";
    case REG_ECTYPE: return "Invalid character class name";
    case REG_EESCAPE: return "Trailing backslash";
    case REG_ESUBREG: return "Invalid back reference";
    case REG_EBRACK: return "Unmatched [, [^, [:, [., or [=";
    case REG_EPAREN: return "Unmatched ( or \\(";
    case REG_EBRACE: return "Unmatched \\{";
    case REG_BADBR: return "Invalid content of \\{\\}";
    case REG_ERANGE: return "Invalid range end";
    case REG_ESPACE: return "Memory exhausted";
#ifdef REG_ESIZE
    case REG_ESIZE: return "Regular expression too big";
#endif
    case REG_BADRPT: return "Invalid preceding regular expression";
    default: return "Invalid regular expression";
    }
}

/* Can the run of plain characters of a Perl expression be told the way it is
   told of an extended one? */
static int
git_grep_perl_plain (const char *text, size_t len)
{
    if (strlen (text) != len || strstr (text, "(?") || strstr (text, "(*")) return 0;
    for (const char *c = text; *c; c++)
        if (*c == '\\' && (!*++c || (isalnum ((unsigned char) *c) && !strchr ("dDwWsSbB", *c))))
            return 0;
    return 1;
}

/* Take the text of TOKEN for a pattern. Returns 0, or the command's status. */
static int
git_grep_compile (struct git_grep *grep, struct git_grep_pattern *pattern,
                  const struct git_grep_token *token, enum git_grep_kind kind)
{
    const char *text = token->text, *wrong = NULL;
    size_t len = token->len;
    char *quoted = NULL, held[256];
    int beyond = 0, special = 0;
    for (size_t i = 0; i < len; i++) {
        if ((unsigned char) text[i] >= 0x80) beyond = 1;
        else if (strchr ("\\.[]*^$(){}|+?", text[i])) special = 1;
    }
    if (kind != GREP_PERL && memchr (text, '\0', len))
        return git_fatal ("given pattern contains NULL byte (via -f <file>). This is only "
                          "supported with -P under PCRE v2");
    if (kind == GREP_PERL && !special) kind = GREP_FIXED;
    if (kind == GREP_FIXED && !(beyond && grep->ignore_case)) {
        pattern->fixed = text;
        pattern->fixed_len = pattern->needle_len = len;
        if (!(pattern->needle = malloc (len + 1))) return git_fatal ("out of memory");
        memcpy (pattern->needle, text, len + 1);
        if (grep->ignore_case)
            for (size_t i = 0; i < len; i++)
                pattern->needle[i] = (char) tolower ((unsigned char) pattern->needle[i]);
        return 0;
    }
    if (kind == GREP_FIXED) {
        /* The other case of a letter beyond ASCII is the library's business. */
        char *to = quoted = malloc (2 * len + 1);
        if (!quoted) return git_fatal ("out of memory");
        for (const char *c = text; *c; c++) {
            if (strchr ("\\.[]*^$", *c)) *to++ = '\\';
            *to++ = *c;
        }
        *to = '\0';
        text = quoted;
        kind = GREP_BASIC;
    }
    if (kind == GREP_PERL) {
        int code;
        PCRE2_SIZE at;
        uint32_t flags = grep->ignore_case ? PCRE2_CASELESS : 0;
        if (MB_CUR_MAX > 1) flags |= PCRE2_UTF | PCRE2_UCP | PCRE2_MATCH_INVALID_UTF;
        pattern->perl = pcre2_compile ((PCRE2_SPTR) text, len, flags, &code, &at, NULL);
        if (!pattern->perl) {
            if (pcre2_get_error_message (code, (PCRE2_UCHAR *) held, sizeof held) < 0)
                snprintf (held, sizeof held, "error %d", code);
            wrong = held;
        } else {
            if (!grep->perl_data && !(grep->perl_data = pcre2_match_data_create (1, NULL)))
                return git_fatal ("out of memory");
            /* Without one a pattern is only slower. */
            (void) pcre2_jit_compile (pattern->perl, PCRE2_JIT_COMPLETE);
            if (git_grep_perl_plain (text, len) &&
                git_grep_find_needle (pattern, text, 1, grep->ignore_case) < 0)
                return git_fatal ("out of memory");
        }
    } else {
        int code = regcomp (&pattern->compiled, text,
                            (kind == GREP_EXTENDED ? REG_EXTENDED : 0) |
                            (grep->ignore_case ? REG_ICASE : 0));
        if (code) wrong = git_grep_wrong (code);
        else {
            pattern->is_compiled = 1;
            if (git_grep_find_needle (pattern, text, kind == GREP_EXTENDED, grep->ignore_case) < 0) {
                free (quoted);
                return git_fatal ("out of memory");
            }
        }
    }
    free (quoted);
    if (!wrong) return 0;
    if (token->from)
        return git_fatal ("In '%s' at %ld, '%s': %s", token->from, token->line, token->text, wrong);
    return git_fatal ("%s, '%s': %s", token->line < 0 ? "command line" : "-e option",
                      token->text, wrong);
}

/* ---- the words of the search ---- */

/* One more word. A text of several lines is as many patterns. Returns 0, or -1
   without memory. */
static int
git_grep_add (struct git_grep *grep, int what, const char *text, size_t len,
              const char *from, long line)
{
    for (;;) {
        const char *nl = text ? memchr (text, '\n', len) : NULL;
        size_t size = nl ? (size_t) (nl - text) : len;
        if (grep->n_tokens == grep->cap_tokens) {
            int cap = grep->cap_tokens * 2 + 16;
            void *more = realloc (grep->tokens, (size_t) cap * sizeof *grep->tokens);
            if (!more) return -1;
            grep->tokens = more;
            grep->cap_tokens = cap;
        }
        struct git_grep_token *token = &grep->tokens[grep->n_tokens];
        memset (token, 0, sizeof *token);
        token->what = what;
        token->from = from;
        token->line = line;
        token->len = size;
        if (!(token->text = malloc (size + 1))) return -1;
        if (size) memcpy (token->text, text, size);
        token->text[size] = '\0';
        grep->n_tokens++;
        if (!nl) return 0;
        text = nl + 1;
        len -= size + 1;
    }
}

/* The patterns of a file, one to a line; an empty line is none. */
static int
git_grep_add_file (struct git_grep *grep, const char *name)
{
    int input = !strcmp (name, "-");
    FILE *file = input ? stdin : fopen (name, "r");
    if (!file) return git_fatal ("cannot open '%s': %s", name, strerror (errno));
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    long at = 0;
    int bad = 0;
    while (!bad && (got = getline (&line, &cap, file)) >= 0) {
        at++;
        if (got && line[got - 1] == '\n') got--;
        if (got && line[got - 1] == '\r') got--;
        if (got) bad = git_grep_add (grep, GREP_TEXT, line, (size_t) got, name, at);
    }
    free (line);
    if (input) clearerr (stdin); else fclose (file);
    return bad ? git_fatal ("out of memory") : 0;
}

static struct git_grep_node *
git_grep_node (struct git_grep *grep, int what, struct git_grep_node *left,
               struct git_grep_node *right)
{
    struct git_grep_node *node = &grep->nodes[grep->n_nodes++];
    node->what = what;
    node->left = left;
    node->right = right;
    return node;
}

static int git_grep_either (struct git_grep *, int *, struct git_grep_node **);

/* A pattern, a group, or one of them with --not. NODE stays NULL when there is
   none here. */
static int
git_grep_one (struct git_grep *grep, int *at, struct git_grep_node **node)
{
    *node = NULL;
    if (*at == grep->n_tokens) return 0;
    const struct git_grep_token *token = &grep->tokens[*at];
    if (token->what == GREP_TEXT) {
        *node = git_grep_node (grep, NODE_TEXT, NULL, NULL);
        (*node)->pattern = grep->n_patterns++;
        ++*at;
    } else if (token->what == GREP_OPEN) {
        struct git_grep_node *inner;
        ++*at;
        int rc = git_grep_either (grep, at, &inner);
        if (rc) return rc;
        if (*at == grep->n_tokens) return git_fatal ("unmatched ( for expression group");
        token = &grep->tokens[(*at)++];
        if (token->what != GREP_CLOSE || !inner)
            return git_fatal ("incomplete pattern expression group: %s",
                              *at < grep->n_tokens && !inner ? grep->tokens[*at].text : token->text);
        *node = git_grep_node (grep, NODE_GROUP, inner, NULL);
        grep->joined = 1;
    } else if (token->what == GREP_NOT) {
        struct git_grep_node *inner;
        if (++*at == grep->n_tokens)
            return git_fatal ("--not not followed by pattern expression");
        int rc = git_grep_one (grep, at, &inner);
        if (rc) return rc;
        if (!inner) return git_fatal ("--not followed by non pattern expression");
        *node = git_grep_node (grep, NODE_NOT, inner, NULL);
        grep->joined = 1;
    }
    return 0;
}

static int
git_grep_both (struct git_grep *grep, int *at, struct git_grep_node **node)
{
    int rc = git_grep_one (grep, at, node);
    if (rc || *at == grep->n_tokens || grep->tokens[*at].what != GREP_AND) return rc;
    if (!*node) return git_fatal ("--and not preceded by pattern expression");
    struct git_grep_node *right;
    if (++*at == grep->n_tokens) return git_fatal ("--and not followed by pattern expression");
    if ((rc = git_grep_both (grep, at, &right))) return rc;
    if (!right) return git_fatal ("--and not followed by pattern expression");
    *node = git_grep_node (grep, NODE_AND, *node, right);
    grep->joined = 1;
    return 0;
}

static int
git_grep_either (struct git_grep *grep, int *at, struct git_grep_node **node)
{
    int rc = git_grep_both (grep, at, node);
    if (rc || !*node || *at == grep->n_tokens || grep->tokens[*at].what == GREP_CLOSE) return rc;
    struct git_grep_node *right;
    if ((rc = git_grep_either (grep, at, &right))) return rc;
    if (!right) return git_fatal ("not a pattern expression %s", grep->tokens[*at].text);
    *node = git_grep_node (grep, NODE_OR, *node, right);
    return 0;
}

/* Make of the words what is asked of a line. Returns 0, or a status. */
static int
git_grep_prepare (struct git_grep *grep, enum git_grep_kind kind)
{
    /* Two patterns side by side are one --or the other already. */
    int n = 0;
    for (int i = 0; i < grep->n_tokens; i++)
        if (grep->tokens[i].what == GREP_OR) free (grep->tokens[i].text);
        else grep->tokens[n++] = grep->tokens[i];
    grep->n_tokens = n;
    if (!n) return git_fatal ("no pattern given");
    grep->patterns = calloc ((size_t) n, sizeof *grep->patterns);
    grep->nodes = calloc ((size_t) n * 2 + 1, sizeof *grep->nodes);
    if (!grep->patterns || !grep->nodes) return git_fatal ("out of memory");
    int at = 0, rc = git_grep_either (grep, &at, &grep->top);
    if (rc) return rc;
    if (at < n)
        return git_fatal ("incomplete pattern expression group: %s", grep->tokens[at].text);
    n = grep->n_patterns;
    grep->n_patterns = 0;
    for (int i = 0; i < grep->n_tokens; i++) {
        if (grep->tokens[i].what != GREP_TEXT) continue;
        rc = git_grep_compile (grep, &grep->patterns[grep->n_patterns++], &grep->tokens[i], kind);
        if (rc) return rc;
    }
    return 0;
}

static void
git_grep_release (struct git_grep *grep)
{
    for (int i = 0; grep->patterns && i < grep->n_patterns; i++) {
        if (grep->patterns[i].is_compiled) regfree (&grep->patterns[i].compiled);
        pcre2_code_free (grep->patterns[i].perl);
        free (grep->patterns[i].needle);
    }
    for (int i = 0; i < grep->n_tokens; i++) free (grep->tokens[i].text);
    free (grep->tokens);
    free (grep->patterns);
    free (grep->nodes);
    free (grep->held);
    pcre2_match_data_free (grep->perl_data);
}

/* ---- one line ---- */

static int
git_grep_in_word (char c)
{
    return isalnum ((unsigned char) c) || c == '_';
}

/* Is the match at [start, end) a whole word? An empty one is none. LINE begins
   behind the match before this one, as if nothing stood there. */
static int
git_grep_word (const char *line, size_t len, size_t start, size_t end)
{
    return start < end && !(start && git_grep_in_word (line[start - 1])) &&
           !(end < len && git_grep_in_word (line[end]));
}

/* LINE with a NUL behind it, or NULL without memory. */
static const char *
git_grep_hold (struct git_grep *grep, const char *line, size_t len)
{
    if (grep->held_for == line && grep->held) return grep->held;
    if (len >= grep->held_cap) {
        char *more = realloc (grep->held, len + 256);
        if (!more) return NULL;
        grep->held = more;
        grep->held_cap = len + 256;
    }
    memcpy (grep->held, line, len);
    grep->held[len] = '\0';
    grep->held_for = line;
    return grep->held;
}

/* Where PATTERN first fits the line from FROM on: 1 with START and END, 0, or
   -1 without memory. What stands before FROM is not looked at. */
static int
git_grep_find (struct git_grep *grep, const struct git_grep_pattern *pattern,
               const char *line, size_t len, size_t from, size_t *start, size_t *end)
{
    if (pattern->fixed) {
        size_t size = pattern->fixed_len;
        for (size_t at = from; at + size <= len; at++) {
            if (grep->ignore_case) {
                size_t j = 0;
                while (j < size && tolower ((unsigned char) line[at + j]) ==
                                   (unsigned char) pattern->needle[j])
                    j++;
                if (j < size) continue;
            } else {
                const char *found = memmem (line + at, len - at, pattern->fixed, size);
                if (!found) return 0;
                at = (size_t) (found - line);
            }
            if (grep->word && !git_grep_word (line + from, len - from, at - from, at + size - from)) continue;
            *start = at;
            *end = at + size;
            return 1;
        }
        return 0;
    }
    const char *held = git_grep_hold (grep, line, len);
    if (!held) return -1;
    for (size_t at = from, piece = from; ; ) {
        if (pattern->perl) {
            int rc = pcre2_match (pattern->perl, (PCRE2_SPTR) held + at, len - at, 0,
                                  at ? PCRE2_NOTBOL : 0, grep->perl_data, NULL);
            /* The compiled form has less room than the other. */
            if (rc == PCRE2_ERROR_JIT_STACKLIMIT)
                rc = pcre2_match (pattern->perl, (PCRE2_SPTR) held + at, len - at, 0,
                                  (at ? PCRE2_NOTBOL : 0) | PCRE2_NO_JIT, grep->perl_data, NULL);
            if (rc == PCRE2_ERROR_NOMATCH) return 0;
            if (rc < 0) {
                PCRE2_UCHAR why[160];
                if (pcre2_get_error_message (rc, why, sizeof why) < 0) *why = '\0';
                grep->said = 1;
                git_fatal ("pcre2_match failed with error code %d: %s", rc, (char *) why);
                return -1;
            }
            const PCRE2_SIZE *found = pcre2_get_ovector_pointer (grep->perl_data);
            /* \K can put the start behind the end. */
            if (found[0] > found[1]) return 0;
            *start = at + found[0];
            *end = at + found[1];
        } else {
            /* A line of a binary file has NUL bytes in it, and the library
               matches text, so each run between them is searched on its own.
               One that does not start the line cannot answer to ^, and one
               that does not end it cannot answer to $. */
            size_t stop = piece + strlen (held + piece);
            regmatch_t found;
            if (regexec (&pattern->compiled, held + at, 1, &found,
                         (stop < len ? REG_NOTEOL : 0) | (at ? REG_NOTBOL : 0))) {
                if (stop >= len) return 0;
                at = piece = stop + 1;
                continue;
            }
            *start = at + (size_t) found.rm_so;
            *end = at + (size_t) found.rm_eo;
        }
        if (!grep->word || git_grep_word (held + from, len - from, *start - from, *end - from)) return 1;
        /* On from where the next word may begin. */
        for (at = *start + 1; at < len && git_grep_in_word (held[at - 1]); at++) ;
        if (at >= len) return 0;
        while (!pattern->perl && piece + strlen (held + piece) < at)
            piece += strlen (held + piece) + 1;
    }
}

/* Does the line answer to NODE? COLUMN is told the first byte that did, and
   MISSED the same of what is not to be there. */
static int
git_grep_node_fits (struct git_grep *grep, struct git_grep_node *node, const char *line,
                    size_t len, long *column, long *missed)
{
    int hit = 0, all = grep->all_match || grep->columns;
    size_t start, end;
    switch (node->what) {
    case NODE_TEXT:
        hit = git_grep_find (grep, &grep->patterns[node->pattern], line, len, 0, &start, &end);
        if (hit > 0 && (*column < 0 || (long) start < *column)) *column = (long) start;
        break;
    case NODE_GROUP:
        hit = git_grep_node_fits (grep, node->left, line, len, column, missed);
        break;
    case NODE_NOT:
        hit = git_grep_node_fits (grep, node->left, line, len, missed, column);
        if (hit >= 0) hit = !hit;
        break;
    case NODE_AND:
        hit = git_grep_node_fits (grep, node->left, line, len, column, missed);
        if (hit > 0) hit = git_grep_node_fits (grep, node->right, line, len, column, missed);
        /* One that is there all the same counts for --column. */
        else if (!hit && grep->columns &&
                 git_grep_node_fits (grep, node->right, line, len, column, missed) < 0)
            return -1;
        break;
    case NODE_OR:
        /* As many of them as there are patterns: no call for each. */
        for (; node->what == NODE_OR; node = node->right) {
            int one = git_grep_node_fits (grep, node->left, line, len, column, missed);
            if (one < 0) return one;
            if (one) node->left->seen = hit = 1;
            if (hit && !all) return hit;
        }
        {
            int one = git_grep_node_fits (grep, node, line, len, column, missed);
            if (one < 0) return one;
            return one ? 1 : hit;
        }
    }
    if (hit > 0) node->seen = 1;
    return hit;
}

/* Does the line answer, -v taken into account? It does not when OVER. */
static int
git_grep_line (struct git_grep *grep, const char *line, size_t len, int over, long *column)
{
    long missed = -1;
    *column = -1;
    int hit = git_grep_node_fits (grep, grep->top, line, len, column, &missed);
    if (hit < 0) return hit;
    if (grep->invert) hit = !hit;
    if (over) return 0;
    if (hit && grep->invert) *column = missed;
    return hit;
}

/* The first piece of the line that any of the patterns fits, the longest of
   those that begin there. */
static int
git_grep_match (struct git_grep *grep, const char *line, size_t len, size_t from,
                size_t *start, size_t *end)
{
    int hit = 0;
    if (from > len) return 0;
    for (int i = 0; i < grep->n_patterns; i++) {
        size_t s, e;
        int one = git_grep_find (grep, &grep->patterns[i], line, len, from, &s, &e);
        if (one < 0) return one;
        if (!one || (hit && (s > *start || (s == *start && e <= *end)))) continue;
        hit = 1;
        *start = s;
        *end = e;
    }
    return hit && *start < *end;
}

/* Where the next line begins, from AT on, that may answer at all; LEN when
   there is none. NEXT remembers for each pattern where its needle was seen. */
static size_t
git_grep_next (const struct git_grep *grep, const char *look, size_t len, size_t at,
               size_t *next)
{
    size_t first = len;
    for (int i = 0; i < grep->n_patterns; i++) {
        const struct git_grep_pattern *pattern = &grep->patterns[i];
        if (next[i] < at || !at) {
            const char *found = memmem (look + at, len - at, pattern->needle, pattern->needle_len);
            next[i] = found ? (size_t) (found - look) : len;
        }
        if (next[i] < first) first = next[i];
    }
    if (first == len) return len;
    const char *before = first > at ? memrchr (look + at, '\n', first - at) : NULL;
    return before ? (size_t) (before - look) + 1 : at;
}

/* ---- what is written ---- */

static void
git_grep_put (enum git_paint paint, const char *text, size_t len)
{
    const char *color = git_paint (paint);
    if (*color) fputs (color, stdout);
    if (len) fwrite (text, 1, len, stdout);
    if (*color) fputs ("\033[m", stdout);
}

static void
git_grep_put_name (const struct git_grep *grep, const char *name, char behind)
{
    git_grep_put (PAINT_GREP_NAME, name, strlen (name));
    if (grep->zero) putchar ('\0');
    else if (behind == '\n') putchar ('\n');
    else if (behind) git_grep_put (PAINT_GREP_SIGN, &behind, 1);
}

static void
git_grep_put_number (const struct git_grep *grep, enum git_paint paint, size_t number, char sign)
{
    char text[32];
    git_grep_put (paint, text, (size_t) snprintf (text, sizeof text, "%zu", number));
    if (grep->zero) putchar ('\0'); else git_grep_put (PAINT_GREP_SIGN, &sign, 1);
}

/* What stands in front of a line. */
static void
git_grep_head (const struct git_grep *grep, const char *shown, size_t no, long column, char sign)
{
    if (!grep->no_name && !grep->heading) git_grep_put_name (grep, shown, sign);
    if (grep->line_numbers) git_grep_put_number (grep, PAINT_GREP_LINE, no, sign);
    if (grep->columns && (sign == ':' || column >= 0))
        git_grep_put_number (grep, PAINT_GREP_COLUMN, (size_t) (column < 0 ? 0 : column) + 1, sign);
}

/* Something of line NO is written now: with --heading the first of a file has its
   name above it. */
static void
git_grep_top (struct git_grep *grep, const char *shown, size_t no)
{
    if (!grep->shown && grep->heading) {
        git_grep_put (PAINT_GREP_NAME, shown, strlen (shown));
        putchar ('\n');
    }
    grep->shown = no;
}

/* Write line NO, which holds LINE. SIGN is ':' for one that was looked for,
   '-' for one near it and '=' for the heading above. Returns 0, or -1. */
static int
git_grep_say (struct git_grep *grep, const char *shown, const char *line, size_t len,
              size_t no, long column, char sign)
{
    int around = grep->before || grep->after || grep->whole;
    if (!grep->shown) {
        if (grep->any_shown && grep->blank) putchar ('\n');
        else if (grep->any_shown && around) { git_grep_put (PAINT_GREP_SIGN, "--", 2); putchar ('\n'); }
        grep->any_shown = 1;
    } else if (around && no > grep->shown + 1) {
        git_grep_put (PAINT_GREP_SIGN, "--", 2);
        putchar ('\n');
    }
    int only = grep->only && !grep->invert;
    if (!only) git_grep_top (grep, shown, no);
    size_t from = 0, start, end;
    int more = 0;
    enum git_paint rest = sign == ':' ? PAINT_GREP_SELECTED : sign == '=' ? PAINT_GREP_FUNCTION
                                                                            : PAINT_GREP_CONTEXT;
    if (!only) git_grep_head (grep, shown, no, column, sign);
    while ((only || git_painting) &&
           (more = git_grep_match (grep, line, len, from, &start, &end)) > 0) {
        if (only) {
            git_grep_top (grep, shown, no);
            git_grep_head (grep, shown, no, (long) start, sign);
        }
        else git_grep_put (rest, line + from, start - from);
        git_grep_put (sign == ':' ? PAINT_GREP_MATCH : PAINT_GREP_NEAR, line + start, end - start);
        if (only) putchar ('\n');
        from = end;
    }
    if (more < 0) return -1;
    if (!only) {
        git_grep_put (rest, line + from, len - from);
        putchar ('\n');
    }
    return 0;
}

static size_t
git_grep_line_len (const char *text, size_t len, size_t at)
{
    const char *nl = memchr (text + at, '\n', len - at);
    return nl ? (size_t) (nl - (text + at)) : len - at;
}

static int
git_grep_blank (const char *line, size_t len)
{
    size_t i = 0;
    while (i < len && isspace ((unsigned char) line[i])) i++;
    return i == len;
}

/* The lines before line NO, which begins AT, and the heading they are under:
   line HEAD, 0 when there is none, beginning at HEAD_AT. */
static int
git_grep_before (struct git_grep *grep, const char *shown, const char *text, size_t len,
                 size_t at, size_t no, size_t head, size_t head_at, int opens)
{
    size_t from = grep->before > 0 && (size_t) grep->before < no ? no - (size_t) grep->before
                  : grep->before > 0 ? 1 : no;
    if (grep->whole) {
        size_t begin = opens ? no : head ? head : 1;
        /* What stands right above it, a comment for one, is a part of it. */
        for (size_t to = opens ? at : head_at; begin > 1 && begin > grep->shown + 1; begin--) {
            const char *nl = to > 1 ? memrchr (text, '\n', to - 1) : NULL;
            size_t above = nl ? (size_t) (nl - text) + 1 : 0, size = to - 1 - above;
            if (git_grep_blank (text + above, size) || bgit_xdiff_opens (text + above, size)) break;
            to = above;
        }
        if (begin < from) from = begin;
        if (opens && !grep->function) head = 0;
    } else if (!grep->function) head = 0;
    if (from <= grep->shown) from = grep->shown + 1;
    if (head && head > grep->shown && head < from &&
        git_grep_say (grep, shown, text + head_at, git_grep_line_len (text, len, head_at),
                      head, -1, '=') < 0)
        return -1;
    size_t back = at, line = no;
    for (; line > from; line--) {
        const char *nl = back > 1 ? memrchr (text, '\n', back - 1) : NULL;
        back = nl ? (size_t) (nl - text) + 1 : 0;
    }
    for (; line < no; line++) {
        size_t size = git_grep_line_len (text, len, back);
        if (git_grep_say (grep, shown, text + back, size, line, -1, line == head ? '=' : '-') < 0)
            return -1;
        back += size + 1;
    }
    return 0;
}

/* The last line of what line NO, which begins AT, is a part of. The blank ones
   at its end are not. */
static size_t
git_grep_until (const char *text, size_t len, size_t at, size_t no)
{
    size_t last = no;
    for (;;) {
        at += git_grep_line_len (text, len, at) + 1;
        if (at >= len) return last;
        no++;
        size_t size = git_grep_line_len (text, len, at);
        if (bgit_xdiff_opens (text + at, size)) return last;
        if (!git_grep_blank (text + at, size)) last = no;
    }
}

/* Is every one of the alternatives somewhere in the text? */
static int
git_grep_has_all (struct git_grep *grep, const char *text, size_t len)
{
    long column;
    for (int i = 0; i < grep->n_nodes; i++) grep->nodes[i].seen = 0;
    for (size_t at = 0; at < len; ) {
        size_t size = git_grep_line_len (text, len, at);
        if (git_grep_line (grep, text + at, size, 0, &column) < 0) return -1;
        at += size + 1;
    }
    for (struct git_grep_node *node = grep->top; ; node = node->right) {
        while (node->what == NODE_GROUP) node = node->left;
        if (node->what != NODE_OR) return node->seen;
        if (!node->left->seen) return 0;
    }
}

/* One file's content, however it was reached. Returns 0, or -1. */
static int
git_grep_file (struct git_grep *grep, const char *shown, int is_binary,
               const char *text, size_t len, int *matched_any)
{
    /* git calls a file binary when a NUL turns up near the start of it,
       and then says so instead of writing its lines out. */
    int binary = grep->text ? 0 : is_binary >= 0 ? is_binary
                 : len && memchr (text, '\0', len < 8000 ? len : 8000) != NULL;
    if (binary && grep->no_binary) return 0;
    int first = grep->names_only || grep->without || grep->quiet || grep->collect ||
                (binary && !grep->count_only);
    int quiet = first || grep->count_only, rc = 0, done = 0;
    int near = !quiet && (grep->before || grep->after || grep->function || grep->whole);
    int headings = near && (grep->function || grep->whole);
    size_t hits = 0, last_hit = 0, hit_no = 0, until = 0, no = 1, head = 0, head_at = 0;
    long column = -1;
    grep->line_no = 1;
    grep->counted = 0;
    grep->shown = 0;
    grep->held_for = NULL;

    if (grep->all_match) {
        rc = git_grep_has_all (grep, text, len);
        if (rc <= 0) return rc;
        rc = 0;
    }
    int plain = !grep->invert && !grep->joined, by_needle = plain && len;
    for (int i = 0; i < grep->n_patterns; i++)
        if (!grep->patterns[i].needle_len) by_needle = 0;
    size_t *next = NULL;
    char *lowered = NULL;
    if (by_needle && !(next = malloc ((size_t) grep->n_patterns * sizeof *next))) return -1;
    if (by_needle && grep->ignore_case) {
        lowered = malloc (len);
        if (!lowered) { free (next); return -1; }
        for (size_t i = 0; i < len; i++)
            lowered[i] = (char) (text[i] >= 'A' && text[i] <= 'Z' ? text[i] + ('a' - 'A') : text[i]);
    }

    for (size_t at = 0, sure = 0; at < len && !done; no++) {
        int may = 1;
        if (by_needle && at >= sure) {
            sure = git_grep_next (grep, lowered ? lowered : text, len, at, next);
            if (sure == len && !(near && hits)) break;
            if (!near) at = sure;
        }
        if (by_needle && at < sure) may = 0;
        size_t size = git_grep_line_len (text, len, at);
        int over = grep->most >= 0 && hits >= (size_t) grep->most;
        if (over && !(near && (no <= hit_no + (size_t) (grep->after > 0 ? grep->after : 0) ||
                               no <= until)))
            break;
        int hit = may && (!over || grep->columns) ? git_grep_line (grep, text + at, size, over, &column) : 0;
        if (hit < 0) { rc = -1; break; }
        int opens = headings && bgit_xdiff_opens (text + at, size);
        if (hit) {
            hits++;
            last_hit = at + size + 1;
            hit_no = no;
            if (!grep->without) *matched_any = 1;
            if (first) { done = 1; break; }
            if (near) {
                rc = git_grep_before (grep, shown, text, len, at, no, head, head_at, opens);
                if (grep->whole && no > until) until = git_grep_until (text, len, at, no);
            } else if (!quiet && grep->line_numbers) {
                for (const char *c = text + grep->counted, *to = text + at;
                     c < to && (c = memchr (c, '\n', (size_t) (to - c))); c++)
                    grep->line_no++;
                grep->counted = at;
            }
            if (!rc && !quiet)
                rc = git_grep_say (grep, shown, text + at, size, near ? no : grep->line_no,
                                   column, ':');
        } else if (near && hits && (no <= hit_no + (size_t) (grep->after > 0 ? grep->after : 0) ||
                                    no <= until))
            rc = git_grep_say (grep, shown, text + at, size, no, may ? column : -1, '-');
        if (rc) break;
        if (opens) { head = no; head_at = at; }
        at += size + 1;
    }
    free (lowered);
    free (next);
    /* The nothing after the last newline is found as an empty line too, if the
       line before it was not and is not shown for being near one. */
    if (!rc && !done && plain && no - 1 >= until + (until > 0) && !by_needle && len && text[len - 1] == '\n' &&
        last_hit != len && !(near && hits && grep->after > 0 && no - 1 <= hit_no + (size_t) grep->after) && !(grep->most >= 0 && hits >= (size_t) grep->most)) {
        int hit = git_grep_line (grep, "", 0, 0, &column);
        if (hit < 0) return -1;
        if (hit) {
            hits++;
            if (!grep->without) *matched_any = 1;
            if (!quiet) {
                for (size_t i = grep->counted; i < len; i++) if (text[i] == '\n') grep->line_no++;
                if (near && git_grep_before (grep, shown, text, len, len, no, head, head_at, 0) < 0)
                    return -1;
                if (git_grep_say (grep, shown, "", 0, grep->line_no, column, ':') < 0) return -1;
            }
        }
    }
    if (rc) return rc;
    if (grep->without) {
        if (hits) return 0;
        *matched_any = 1;
        if (!grep->quiet) git_grep_put_name (grep, shown, '\n');
        return 0;
    }
    if (!hits || grep->quiet) return 0;
    if (grep->collect) {
        struct git_grep_names *list = grep->collect;
        if (list->n + 1 >= list->cap) {
            size_t cap = list->cap * 2 + 64;
            char **more = realloc (list->words, cap * sizeof *more);
            if (!more) return -1;
            list->words = more;
            list->cap = cap;
        }
        if (!(list->words[list->n] = strdup (shown))) return -1;
        list->words[++list->n] = NULL;
    }
    else if (grep->names_only) git_grep_put_name (grep, shown, '\n');
    else if (grep->count_only) {
        if (!grep->no_name) git_grep_put_name (grep, shown, ':');
        printf ("%zu\n", hits);
    }
    else if (binary) {
        fputs ("Binary file ", stdout);
        git_grep_put (PAINT_GREP_NAME, shown, strlen (shown));
        fputs (" matches\n", stdout);
        grep->any_shown = 1;
    }
    else grep->any_shown = 1;
    return 0;
}

#endif /* BASH_OS_GIT_GREP_H */
