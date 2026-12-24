/* SPDX-License-Identifier: MIT */
/* common/git-grep.h — the search of git grep: which lines of a file answer to
 * the patterns, and what is written about them. Included by git.c.
 *
 * Most lines of most files hold nothing of what is looked for, and running the
 * patterns over each of them is where the time went. So a text is taken out of
 * each pattern that every answering line has to hold, the file is searched for
 * that as a whole, and only the lines it stands in are looked at.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_GREP_H
#define BASH_OS_GIT_GREP_H

struct git_grep_pattern {
    regex_t compiled;
    int is_compiled;
    const char *fixed;           /* or the text itself */
    /* What a line cannot do without, or nothing known; in small letters when
       the case is not to matter. */
    char *needle;
    size_t needle_len;
};

struct git_grep {
    struct git_grep_pattern *patterns;
    int n_patterns;
    int ignore_case, line_numbers, names_only, count_only, no_name;
    int word, invert;
    int text, no_binary;        /* -a: nothing is binary; -I: and is not looked at */
    int textconv;               /* look at what a driver makes of a file */
    int without;                /* -L: name the files that have no such line */
    /* The number of the line that begins COUNTED bytes into the file. */
    size_t line_no, counted;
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

/* Take TEXT for a pattern. Returns 0, 1 when it is none, or -1. */
static int
git_grep_compile (struct git_grep *grep, struct git_grep_pattern *pattern, const char *text,
                  int fixed, int extended)
{
    char *quoted = NULL;
    int beyond = 0, rc = 0;
    for (const char *c = text; *c; c++) if ((unsigned char) *c >= 0x80) beyond = 1;
    if (fixed && !(beyond && grep->ignore_case)) {
        pattern->fixed = text;
        pattern->needle_len = strlen (text);
        if (!(pattern->needle = strdup (text))) return -1;
        if (grep->ignore_case)
            for (char *c = pattern->needle; *c; c++) *c = (char) tolower ((unsigned char) *c);
        return 0;
    }
    if (fixed) {
        /* The other case of a letter beyond ASCII is the library's business. */
        char *to = quoted = malloc (2 * strlen (text) + 1);
        if (!quoted) return -1;
        for (const char *c = text; *c; c++) {
            if (strchr ("\\.[]*^$", *c)) *to++ = '\\';
            *to++ = *c;
        }
        *to = '\0';
        text = quoted;
        extended = 0;
    }
    if (regcomp (&pattern->compiled, text, (extended ? REG_EXTENDED : 0) |
                                           (grep->ignore_case ? REG_ICASE : 0)) != 0)
        rc = 1;
    else {
        pattern->is_compiled = 1;
        rc = git_grep_find_needle (pattern, text, extended, grep->ignore_case);
    }
    free (quoted);
    return rc;
}

static void
git_grep_release (struct git_grep *grep)
{
    for (int i = 0; grep->patterns && i < grep->n_patterns; i++) {
        if (grep->patterns[i].is_compiled) regfree (&grep->patterns[i].compiled);
        free (grep->patterns[i].needle);
    }
    free (grep->patterns);
}

static int
git_grep_in_word (char c)
{
    return isalnum ((unsigned char) c) || c == '_';
}

/* Is the match at [start, end) a whole word? An empty one is none. */
static int
git_grep_word (const char *line, size_t len, size_t start, size_t end)
{
    return start < end && !(start && git_grep_in_word (line[start - 1])) &&
           !(end < len && git_grep_in_word (line[end]));
}

static int
git_grep_fixed (const struct git_grep *grep, const char *text, const char *line, size_t len)
{
    size_t needle = strlen (text);
    if (!needle) return !grep->word;
    for (size_t at = 0; at + needle <= len; at++) {
        if (grep->ignore_case) {
            size_t j = 0;
            while (j < needle && tolower ((unsigned char) line[at + j]) ==
                                 tolower ((unsigned char) text[j]))
                j++;
            if (j < needle) continue;
        } else {
            const char *found = memmem (line + at, len - at, text, needle);
            if (!found) return 0;
            at = (size_t) (found - line);
        }
        if (!grep->word || git_grep_word (line, len, at, at + needle)) return 1;
    }
    return 0;
}

/* Does one run of text — a line, or a piece of one between NUL bytes —
   answer to any of the patterns? -1 without memory. */
static int
git_grep_piece (const struct git_grep *grep, const char *line, size_t len,
                int at_start, int at_end)
{
    char small[4096], *held = NULL;
    int hit = 0;
    for (int i = 0; i < grep->n_patterns && !hit; i++) {
        const struct git_grep_pattern *pattern = &grep->patterns[i];
        if (pattern->fixed) {
            hit = git_grep_fixed (grep, pattern->fixed, line, len);
            continue;
        }
        if (!held) {
            held = len < sizeof small ? small : malloc (len + 1);
            if (!held) return -1;
            memcpy (held, line, len);
            held[len] = '\0';
        }
        regmatch_t where;
        size_t from = 0;
        /* A piece that does not start the line cannot answer to ^, and
           one that does not end it cannot answer to $. */
        int edges = (at_end ? 0 : REG_NOTEOL);
        while (!hit && (from < len || !from) &&
               regexec (&pattern->compiled, held + from, 1, &where,
                        edges | (from || !at_start ? REG_NOTBOL : 0)) == 0) {
            size_t start = from + (size_t) where.rm_so;
            size_t end = from + (size_t) where.rm_eo;
            if (!grep->word || git_grep_word (held, len, start, end)) hit = 1;
            /* On from where the next word may begin. */
            for (from = start + 1; from < len && git_grep_in_word (held[from - 1]); from++) ;
        }
    }
    if (held != small) free (held);
    return hit;
}

/* A line of a binary file has NUL bytes in it, and a pattern is matched
   against text, so each run between them is searched on its own. */
static int
git_grep_line (const struct git_grep *grep, const char *line, size_t len)
{
    size_t at = 0;
    while (at <= len) {
        const char *nul = len > at ? memchr (line + at, '\0', len - at) : NULL;
        size_t piece = nul ? (size_t) (nul - (line + at)) : len - at;
        if (piece || !len) {
            int hit = git_grep_piece (grep, line + at, piece, at == 0, at + piece >= len);
            if (hit) return hit;
        }
        if (at + piece >= len) break;
        at += piece + 1;
    }
    return 0;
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

/* Write the line that begins AT bytes into the text. */
static void
git_grep_say (struct git_grep *grep, const char *shown, const char *text, size_t len,
              size_t at, size_t line_len)
{
    if (!grep->no_name) printf ("%s:", shown);
    if (grep->line_numbers) {
        for (const char *c = text + grep->counted, *to = text + at;
             c < to && (c = memchr (c, '\n', (size_t) (to - c))); c++)
            grep->line_no++;
        grep->counted = at;
        printf ("%zu:", grep->line_no);
    }
    if (at < len) fwrite (text + at, 1, line_len, stdout);
    putchar ('\n');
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
    int quiet = grep->names_only || grep->without || grep->count_only || binary, rc = 0;
    int done = 0;
    size_t hits = 0, last_hit = 0;
    grep->line_no = 1;
    grep->counted = 0;

    int by_needle = !grep->invert && len;
    for (int i = 0; i < grep->n_patterns; i++)
        if (!grep->patterns[i].needle_len) by_needle = 0;
    size_t next[grep->n_patterns];
    char *lowered = NULL;
    if (by_needle && grep->ignore_case) {
        lowered = malloc (len);
        if (!lowered) return -1;
        for (size_t i = 0; i < len; i++)
            lowered[i] = (char) (text[i] >= 'A' && text[i] <= 'Z' ? text[i] + ('a' - 'A') : text[i]);
    }

    for (size_t at = 0; at < len; ) {
        if (by_needle) {
            size_t to = git_grep_next (grep, lowered ? lowered : text, len, at, next);
            if (to == len) break;
            at = to;
        }
        const char *nl = memchr (text + at, '\n', len - at);
        size_t line_len = nl ? (size_t) (nl - (text + at)) : len - at;
        int hit = git_grep_line (grep, text + at, line_len);
        if (hit < 0) { rc = -1; break; }
        if (grep->invert) hit = !hit;
        if (hit) {
            hits++;
            last_hit = at + line_len + 1;
            if (!grep->without) *matched_any = 1;
            if (grep->names_only || grep->without || (binary && !grep->count_only)) { done = 1; break; }
            if (!quiet) git_grep_say (grep, shown, text, len, at, line_len);
        }
        if (!nl) break;
        at += line_len + 1;
    }
    free (lowered);
    /* The nothing after the last newline is found as an empty line too, if the
       line before it was not. */
    if (!rc && !done && !grep->invert && len && text[len - 1] == '\n' && last_hit != len) {
        int hit = git_grep_line (grep, "", 0);
        if (hit < 0) return -1;
        if (hit) {
            hits++;
            *matched_any = 1;
            if (!quiet) git_grep_say (grep, shown, text, len, len, 0);
        }
    }
    if (!rc && grep->without) {
        if (hits) return 0;
        *matched_any = 1;
        printf ("%s\n", shown);
        return 0;
    }
    if (!hits || rc) return rc;
    if (grep->names_only) printf ("%s\n", shown);
    else if (grep->count_only) {
        if (grep->no_name) printf ("%zu\n", hits);
        else printf ("%s:%zu\n", shown, hits);
    }
    else if (binary) printf ("Binary file %s matches\n", shown);
    return 0;
}

#endif /* BASH_OS_GIT_GREP_H */
