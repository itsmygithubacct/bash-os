/* SPDX-License-Identifier: MIT */
/* git-pretty.h - how `git log` and `git show` write a commit out: the named
   formats, the user's own placeholders, and mail headers.

   Included by git.c after its commit, date, note and decoration helpers,
   which this code builds on. */

#ifndef BASH_OS_GIT_PRETTY_H
#define BASH_OS_GIT_PRETTY_H

#include <wchar.h>
#include "ucs-width.h"

enum git_pretty_kind {
    GIT_PRETTY_MEDIUM, GIT_PRETTY_SHORT, GIT_PRETTY_FULL, GIT_PRETTY_FULLER,
    GIT_PRETTY_RAW, GIT_PRETTY_ONELINE, GIT_PRETTY_EMAIL, GIT_PRETTY_MBOXRD,
    GIT_PRETTY_USER
};

struct git_pretty {
    enum git_pretty_kind kind;
    const char *format;                 /* the placeholders of a user format */
    int ends;                           /* a newline ends each entry, rather
                                           than standing between two */
    int short_date;                     /* dates are short unless told */
    int abbrev_commit;                  /* the commit line is shortened */
    int abbrev;                         /* to this many digits */
    int notes;                          /* write the notes out as well */
};

static void
git_pretty_init (struct git_pretty *pretty)
{
    memset (pretty, 0, sizeof *pretty);
    pretty->abbrev = GIT_ABBREV;
    pretty->notes = 1;
}

static int
git_pretty_is_mail (const struct git_pretty *pretty)
{
    return pretty->kind == GIT_PRETTY_EMAIL || pretty->kind == GIT_PRETTY_MBOXRD;
}

/* A user format of no text at all writes nothing, not even a line end. */
static int
git_pretty_is_silent (const struct git_pretty *pretty)
{
    return pretty->kind == GIT_PRETTY_USER && !*pretty->format;
}

static const struct {
    const char *name;
    enum git_pretty_kind kind;
    const char *format;
} git_pretty_names[] = {
    { "raw", GIT_PRETTY_RAW, NULL },
    { "medium", GIT_PRETTY_MEDIUM, NULL },
    { "short", GIT_PRETTY_SHORT, NULL },
    { "email", GIT_PRETTY_EMAIL, NULL },
    { "mboxrd", GIT_PRETTY_MBOXRD, NULL },
    { "fuller", GIT_PRETTY_FULLER, NULL },
    { "full", GIT_PRETTY_FULL, NULL },
    { "oneline", GIT_PRETTY_ONELINE, NULL },
    { "reference", GIT_PRETTY_USER, "%C(auto)%h (%s, %ad)" },
};

/* Read NAME, the value of --pretty= or --format=, into PRETTY: 0, or the
   status of the complaint. A pretty.<name> setting may stand for another. */
static int
git_pretty_read (git_context *ctx, const char *name, struct git_pretty *pretty)
{
    const char *asked = name;
    for (int depth = 0; ; depth++) {
        if (depth == 32)
            return git_fatal ("invalid --pretty format: '%s' references an "
                              "alias which points to itself", asked);
        int separates = !strncmp (name, "format:", 7);
        int ends = !strncmp (name, "tformat:", 8);
        if (separates || ends || !*name || strchr (name, '%')) {
            pretty->kind = GIT_PRETTY_USER;
            pretty->format = name + (separates ? 7 : ends ? 8 : 0);
            pretty->ends = !separates;
            return 0;
        }
        /* The shortest name that begins this way is the one meant. */
        int best = -1;
        size_t len = strlen (name);
        for (int i = 0; i < (int) (sizeof git_pretty_names /
                                   sizeof *git_pretty_names); i++)
            if (!strncasecmp (git_pretty_names[i].name, name, len) &&
                (best < 0 || strlen (git_pretty_names[i].name) <
                             strlen (git_pretty_names[best].name)))
                best = i;
        int whole = best >= 0 && strlen (git_pretty_names[best].name) == len;
        if (!whole) {
            char key[512];
            snprintf (key, sizeof key, "pretty.%s", name);
            const char *value = bgit_config_get (&ctx->cfg, key);
            if (value) { name = value; continue; }
        }
        if (best < 0) break;
        pretty->kind = git_pretty_names[best].kind;
        pretty->format = git_pretty_names[best].format;
        pretty->ends = pretty->kind == GIT_PRETTY_ONELINE || pretty->format;
        pretty->short_date = pretty->format != NULL;
        return 0;
    }
    return git_fatal ("invalid --pretty format: %s", asked);
}

/* ---- text that grows ---------------------------------------------------- */

struct git_text {
    char *s;
    size_t n, cap;
};

static void
git_text_add (struct git_text *text, const char *add, size_t len)
{
    if (text->n + len + 1 > text->cap) {
        size_t cap = (text->n + len + 1) * 2;
        text->s = xrealloc (text->s, cap);
        text->cap = cap;
    }
    if (len) memcpy (text->s + text->n, add, len);
    text->n += len;
    text->s[text->n] = '\0';
}

static void
git_text_put (struct git_text *text, const char *add)
{
    git_text_add (text, add, strlen (add));
}

static void
git_text_fill (struct git_text *text, char c, size_t count)
{
    while (count--) git_text_add (text, &c, 1);
}

static void
git_text_insert (struct git_text *text, size_t at, const char *add, size_t len)
{
    git_text_add (text, add, len);
    memmove (text->s + at + len, text->s + at, text->n - len - at);
    memcpy (text->s + at, add, len);
}

static void
git_text_printf (struct git_text *text, const char *format, ...)
{
    char *held = NULL;
    va_list args;
    va_start (args, format);
    int n = vasprintf (&held, format, args);
    va_end (args);
    if (n < 0) return;
    git_text_add (text, held, (size_t) n);
    free (held);
}

/* The size of the UTF-8 character at S, and its width in columns. A byte
   that starts none stands for itself. */
static size_t
git_char_size (const char *s, size_t left, int *width)
{
    const unsigned char *u = (const unsigned char *) s;
    size_t size = *u < 0xc2 ? 1 : *u < 0xe0 ? 2 : *u < 0xf0 ? 3 : *u < 0xf5 ? 4 : 1;
    if (size > left) size = 1;
    unsigned long c = size == 1 ? *u : *u & (0x7fu >> size);
    for (size_t i = 1; i < size; i++) {
        if ((u[i] & 0xc0) != 0x80) { size = 1; c = *u; break; }
        c = c << 6 | (u[i] & 0x3f);
    }
    if (size == 1) *width = *u >= 32 && *u != 127;
    else {
        int w = bos_wcwidth ((wchar_t) c);
        *width = w < 0 ? 1 : w;
    }
    return size;
}

/* How wide a stretch of text is, an escape sequence for colour being
   nothing. */
static int
git_text_width (const char *s, size_t len)
{
    int total = 0;
    for (size_t at = 0; at < len;) {
        if (s[at] == '\033' && at + 1 < len && s[at + 1] == '[') {
            at += 2;
            while (at < len && (isdigit ((unsigned char) s[at]) || s[at] == ';')) at++;
            if (at < len) at++;
            continue;
        }
        int width;
        at += git_char_size (s + at, len - at, &width);
        total += width;
    }
    return total;
}

/* ---- colour ------------------------------------------------------------- */

/* One colour or attribute word as the numbers that select it, or -1. */
static int
git_color_word (const char *w, size_t len, int background, char *out, size_t outsz)
{
    static const char *const colors[] = { "black", "red", "green", "yellow",
        "blue", "magenta", "cyan", "white", NULL };
    char word[32];
    if (len >= sizeof word) return -1;
    memcpy (word, w, len);
    word[len] = '\0';
    int base = background ? 40 : 30;
    if (!strcasecmp (word, "normal")) { *out = '\0'; return 0; }
    if (!strcasecmp (word, "default")) { snprintf (out, outsz, "%d", base + 9); return 0; }
    const char *plain = word;
    if (!strncasecmp (word, "bright", 6)) { base += 60; plain += 6; }
    for (int i = 0; colors[i]; i++)
        if (!strcasecmp (plain, colors[i])) {
            snprintf (out, outsz, "%d", base + i);
            return 0;
        }
    base = background ? 48 : 38;
    unsigned r, g, b;
    if (len == 7 && word[0] == '#' && strspn (word + 1, "0123456789abcdefABCDEF") == 6 &&
        sscanf (word + 1, "%2x%2x%2x", &r, &g, &b) == 3) {
        snprintf (out, outsz, "%d;2;%u;%u;%u", base, r, g, b);
        return 0;
    }
    if (len == 4 && word[0] == '#' && sscanf (word + 1, "%1x%1x%1x", &r, &g, &b) == 3 &&
        strspn (word + 1, "0123456789abcdefABCDEF") == 3) {
        snprintf (out, outsz, "%d;2;%u;%u;%u", base, r * 17, g * 17, b * 17);
        return 0;
    }
    char *end;
    long n = strtol (word, &end, 10);
    if (!len || *end || n < -1 || n > 255) return -1;
    if (n < 0) *out = '\0';
    else if (n < 8) snprintf (out, outsz, "%ld", n + (background ? 40 : 30));
    else if (n < 16) snprintf (out, outsz, "%ld", n - 8 + (background ? 100 : 90));
    else snprintf (out, outsz, "%d;5;%ld", base, n);
    return 0;
}

/* "bold red blue" and the like as the escape that sets it: 0, or -1. */
static int
git_color_read (const char *s, size_t len, struct git_text *out)
{
    static const struct { const char *name; int on, off; } attributes[] = {
        { "bold", 1, 22 }, { "dim", 2, 22 }, { "italic", 3, 23 },
        { "ul", 4, 24 }, { "blink", 5, 25 }, { "reverse", 7, 27 },
        { "strike", 9, 29 } };
    char color[2][24] = { "", "" };
    int n_colors = 0, reset = 0;
    unsigned set = 0;
    for (size_t at = 0; at < len;) {
        while (at < len && isspace ((unsigned char) s[at])) at++;
        size_t stop = at;
        while (stop < len && !isspace ((unsigned char) s[stop])) stop++;
        if (stop == at) break;
        const char *w = s + at;
        size_t n = stop - at;
        at = stop;
        if (n == 5 && !strncasecmp (w, "reset", 5)) { reset = 1; continue; }
        if (n_colors < 2 &&
            git_color_word (w, n, n_colors, color[n_colors], sizeof color[0]) == 0) {
            n_colors++;
            continue;
        }
        int no = n > 2 && !strncasecmp (w, "no", 2);
        if (no) { w += 2; n -= 2; if (*w == '-') { w++; n--; } }
        int found = 0;
        for (size_t i = 0; i < sizeof attributes / sizeof *attributes; i++)
            if (strlen (attributes[i].name) == n &&
                !strncasecmp (attributes[i].name, w, n)) {
                set |= 1u << (no ? attributes[i].off : attributes[i].on);
                found = 1;
            }
        if (!found) return -1;
    }
    if (!reset && !set && !*color[0] && !*color[1]) return 0;
    git_text_put (out, "\033[");
    int any = reset;
    for (int i = 0; i < 32; i++)
        if (set & 1u << i) git_text_printf (out, "%s%d", any++ ? ";" : "", i);
    for (int i = 0; i < 2; i++)
        if (*color[i]) git_text_printf (out, "%s%s", any++ ? ";" : "", color[i]);
    git_text_put (out, "m");
    return 0;
}

/* Colour is for a terminal, unless the settings say otherwise. */
static int
git_color_wanted (git_context *ctx)
{
    if (git_paint_decided) return git_painting;
    const char *value = bgit_config_get (&ctx->cfg, "color.diff");
    if (!value) value = bgit_config_get (&ctx->cfg, "color.ui");
    if (value && !strcasecmp (value, "always")) return 1;
    if (value && (!strcasecmp (value, "never") || !strcasecmp (value, "false") ||
                  !strcasecmp (value, "no") || !strcasecmp (value, "off") ||
                  !strcmp (value, "0")))
        return 0;
    const char *term = getenv ("TERM");
    return isatty (STDOUT_FILENO) && term && strcmp (term, "dumb");
}

/* ---- trailers ----------------------------------------------------------- */

/* The "Name:" a trailer line begins with: its length, or 0. */
static size_t
git_trailer_name (const char *line, size_t len)
{
    size_t n = 0;
    while (n < len && (isalnum ((unsigned char) line[n]) || line[n] == '-')) n++;
    size_t colon = n;
    while (colon < len && (line[colon] == ' ' || line[colon] == '\t')) colon++;
    return n && colon < len && line[colon] == ':' ? n : 0;
}

/* Where the trailers of MESSAGE stand: its last paragraph, if that is not
   the subject and holds nothing else — or, with a line git itself writes
   among them, if at least a quarter of it is trailers. */
static int
git_trailer_block (const char *message, const char **from, const char **to)
{
    const char *start = git_message_start (message);
    const char *end = start + strlen (start);
    while (end > start && isspace ((unsigned char) end[-1])) end--;
    const char *block = end;
    while (block > start && !(block[-1] == '\n' && block - 1 > start &&
                              block[-2] == '\n'))
        block--;
    if (block == start || block == end) return 0;
    int trailers = 0, others = 0, known = 0, last = 0;
    for (const char *line = block; line < end;) {
        const char *nl = memchr (line, '\n', (size_t) (end - line));
        size_t len = (size_t) ((nl ? nl : end) - line);
        if (len && isspace ((unsigned char) *line)) {
            if (!last) others++;
        } else if (!strncmp (line, "Signed-off-by: ", 15) ||
                   !strncmp (line, "(cherry picked from commit ", 27)) {
            known = last = 1;
            trailers++;
        } else if (git_trailer_name (line, len)) {
            trailers++;
            last = 1;
        } else {
            others++;
            last = 0;
        }
        line = nl ? nl + 1 : end;
    }
    if (!trailers || (others && !(known && trailers * 3 >= others))) return 0;
    *from = block;
    *to = end;
    return 1;
}

struct git_trailer_format {
    const char *keys[16];
    size_t key_len[16];
    int n_keys, only, unfold, key_only, value_only;
    char separator[128], between[128];
    int have_separator, have_between;
};

/* The %n and %xNN a trailer option's value may hold. */
static void
git_trailer_text (const char *s, size_t len, char *out, size_t outsz)
{
    size_t at = 0;
    for (size_t i = 0; i < len && at + 1 < outsz; i++) {
        if (s[i] == '%' && i + 1 < len) {
            if (s[i + 1] == 'n') { out[at++] = '\n'; i++; continue; }
            if (s[i + 1] == '%') { out[at++] = '%'; i++; continue; }
            if (s[i + 1] == 'x' && i + 3 < len &&
                isxdigit ((unsigned char) s[i + 2]) &&
                isxdigit ((unsigned char) s[i + 3])) {
                char pair[3] = { s[i + 2], s[i + 3], 0 };
                out[at++] = (char) strtol (pair, NULL, 16);
                i += 3;
                continue;
            }
        }
        out[at++] = s[i];
    }
    out[at] = '\0';
}

/* One option's value as a yes or no: 1, 0, or -1 for neither. */
static int
git_option_bool (const char *value, size_t len)
{
    static const char *const words[] = { "no", "yes", "false", "true", "off",
                                         "on", "0", "1" };
    if (!value) return 1;
    for (int i = 0; i < 8; i++)
        if (strlen (words[i]) == len && !strncasecmp (words[i], value, len))
            return i & 1;
    return -1;
}

/* The options between ':' and ')'; 0 when they cannot be read. */
static int
git_trailer_options (const char *s, const char *end, struct git_trailer_format *how)
{
    memset (how, 0, sizeof *how);
    while (s < end) {
        const char *comma = memchr (s, ',', (size_t) (end - s));
        const char *stop = comma ? comma : end;
        const char *equals = memchr (s, '=', (size_t) (stop - s));
        size_t name = (size_t) ((equals ? equals : stop) - s);
        const char *value = equals ? equals + 1 : NULL;
        size_t len = equals ? (size_t) (stop - value) : 0;
#define IS(word) (name == strlen (word) && !strncmp (s, word, name))
        if (IS ("key") && value) {
            if (len && value[len - 1] == ':') len--;
            if (how->n_keys == 16) return 0;
            how->keys[how->n_keys] = value;
            how->key_len[how->n_keys++] = len;
            how->only = 1;
        } else if (IS ("separator") && value) {
            git_trailer_text (value, len, how->separator, sizeof how->separator);
            how->have_separator = 1;
        } else if (IS ("key_value_separator") && value) {
            git_trailer_text (value, len, how->between, sizeof how->between);
            how->have_between = 1;
        } else {
            int yes = git_option_bool (value, len);
            if (yes < 0) return 0;
            if (IS ("only")) how->only = yes;
            else if (IS ("unfold")) how->unfold = yes;
            else if (IS ("keyonly")) how->key_only = yes;
            else if (IS ("valueonly")) how->value_only = yes;
            else return 0;
        }
#undef IS
        s = stop + (comma != NULL);
    }
    return 1;
}

static void
git_trailers (const char *message, const struct git_trailer_format *how,
              struct git_text *out)
{
    const char *line, *end;
    if (!git_trailer_block (message, &line, &end)) return;
    int raw = !how->n_keys && !how->only && !how->unfold && !how->key_only &&
              !how->value_only && !how->have_separator && !how->have_between;
    if (raw) {
        git_text_add (out, line, (size_t) (end - line));
        git_text_put (out, "\n");
        return;
    }
    size_t began = out->n;
    while (line < end) {
        /* A line and those that carry it on, which begin with a space. */
        const char *stop = line;
        do {
            const char *nl = memchr (stop, '\n', (size_t) (end - stop));
            stop = nl ? nl + 1 : end;
        } while (stop < end && (*stop == ' ' || *stop == '\t'));
        const char *last = stop;
        while (last > line && isspace ((unsigned char) last[-1])) last--;
        size_t name = git_trailer_name (line, (size_t) (last - line));
        const char *here = line;
        line = stop;
        if (!name && how->only) continue;
        int kept = !how->n_keys;
        for (int i = 0; i < how->n_keys && !kept; i++)
            kept = how->key_len[i] == name &&
                   !strncasecmp (how->keys[i], here, name);
        if (!kept) continue;
        if (how->have_separator && out->n > began)
            git_text_put (out, how->separator);
        const char *value = here;
        if (name) {
            value = memchr (here, ':', (size_t) (last - here)) + 1;
            while (value < last && isspace ((unsigned char) *value)) value++;
            if (!how->value_only) git_text_add (out, here, name);
            if (!how->value_only && !how->key_only)
                git_text_put (out, how->have_between ? how->between : ": ");
        }
        if (!name || !how->key_only)
            for (const char *p = value; p < last; p++) {
                if (how->unfold && isspace ((unsigned char) *p)) {
                    while (p + 1 < last && isspace ((unsigned char) p[1])) p++;
                    git_text_put (out, " ");
                } else git_text_add (out, p, 1);
            }
        if (!how->have_separator) git_text_put (out, "\n");
    }
}

/* ---- placeholders ------------------------------------------------------- */

enum { GIT_PAD_NONE, GIT_PAD_RIGHT, GIT_PAD_LEFT, GIT_PAD_STEAL, GIT_PAD_BOTH };
enum { GIT_CUT_NONE, GIT_CUT_RIGHT, GIT_CUT_LEFT, GIT_CUT_MIDDLE };

struct git_expand {
    git_context *ctx;
    const struct git_commit *commit;
    const struct git_date_format *date;
    int full, abbrev, color;
    int automatic;                      /* %C(auto): names and ids in their colours */
    int pad, pad_to, pad_width, cut;    /* waiting for the next placeholder */
    size_t wrap_from;                   /* what %w() applies to, and how */
    int wrap_width, wrap_first, wrap_rest;
    char signature;                     /* %G?, once it has been asked for */
    char *signed_by, *said;
};

/* The reflog entry being written, for %gd and %gs. */
static const char *git_expand_selector, *git_expand_message;
/* The same entry with the ref as it was named, and whose it is: "Name
   <mail>", with more behind it. */
static const char *git_expand_selector_full, *git_expand_who;
/* The word the walk began at, for %S. */
static const char *git_expand_source;

/* What the walk that came upon a commit has to say of it. */
static struct {
    const char *mark;                   /* the sign before its id, or NULL */
    const char *sign;                   /* and %m */
    char (*parents)[41];                /* in place of its own, when not NULL */
    int n_parents;
    int with_parents;                   /* named behind its id */
    char (*children)[41];               /* named there instead */
    int n_children;
    const char *source;                 /* where it was reached from, to be shown */
} git_walked;

/* The parents a commit is shown to have. */
static int
git_shown_parents (const struct git_commit *commit, const char (**parents)[41])
{
    *parents = (const char (*)[41]) (git_walked.parents ? git_walked.parents
                                     : (char (*)[41]) commit->parents);
    return git_walked.parents ? git_walked.n_parents : commit->n_parents;
}

static void
git_expand_signature (struct git_expand *x)
{
    if (x->signature) return;
    x->signature = 'N';
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    if (bgit_odb_read (&x->ctx->odb, x->commit->id, &type, &data, &len) < 0) return;
    char *payload = NULL, *armour = NULL;
    size_t size = 0;
    int have = git_signature_take (type, data, len, &payload, &size, &armour);
    free (payload);
    free (armour);
    if (have < 0) x->signature = 'E';
    if (have > 0) {
        size_t said_len = 0;
        FILE *out = open_memstream (&x->said, &said_len);
        if (out) {
            int bad = git_verify_signature (x->ctx, out, data, len, type, NULL, NULL);
            fclose (out);
            x->signature = !bad ? 'G' : strstr (x->said, "Good \"") ? 'U' : 'B';
            const char *who = strstr (x->said, " signature for ");
            const char *with = who ? strstr (who, " with ") : NULL;
            if (with) x->signed_by = strndup (who + 15, (size_t) (with - who - 15));
        }
    }
    free (data);
}

/* The colour named after %C; how much of the format that took, or 0. */
static size_t
git_expand_color (struct git_expand *x, struct git_text *out, const char *p)
{
    static const char *const names[] = { "red", "green", "blue", "reset", NULL };
    if (p[1] != '(') {
        for (int i = 0; names[i]; i++)
            if (!strncmp (p + 1, names[i], strlen (names[i]))) {
                x->automatic = 0;
                if (x->color) git_color_read (names[i], strlen (names[i]), out);
                return 1 + strlen (names[i]);
            }
        return 0;
    }
    const char *start = p + 2, *end = strchr (start, ')');
    if (!end) return 0;
    size_t whole = (size_t) (end - p) + 1;
    int color = x->color;
    x->automatic = !strncmp (start, "auto)", 5) && color && git_painting;
    if (!strncmp (start, "auto)", 5)) {
        if (color && out->n) git_text_put (out, "\033[m");
        return whole;
    }
    if (!strncmp (start, "auto,", 5)) start += 5;
    else if (!strncmp (start, "always,", 7)) { start += 7; color = 1; }
    if (!color) return whole;
    struct git_text escape = { NULL, 0, 0 };
    if (git_color_read (start, (size_t) (end - start), &escape) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: invalid color value: %.*s\n",
                 (int) (end - start), start);
        exit (git_fatal ("unable to parse --pretty format"));
    }
    if (escape.n) git_text_add (out, escape.s, escape.n);
    free (escape.s);
    return whole;
}

/* The decoration options of %(decorate:...), any of which may be left out. */
static size_t
git_expand_decorate (struct git_expand *x, struct git_text *out, const char *p)
{
    char part[5][64] = { " (", ")", ", ", " -> ", "tag: " };
    static const char *const names[] = { "prefix", "suffix", "separator",
                                         "pointer", "tag" };
    const char *end = strchr (p, ')');
    if (!end) return 0;
    const char *s = p + strlen ("(decorate");
    if (*s == ':') s++;
    else if (*s != ')') return 0;
    while (s < end) {
        const char *stop = memchr (s, ',', (size_t) (end - s));
        if (!stop) stop = end;
        int which = -1;
        for (int i = 0; i < 5; i++) {
            size_t len = strlen (names[i]);
            if (!strncmp (s, names[i], len) && s[len] == '=') {
                which = i;
                s += len + 1;
            }
        }
        if (which < 0) return 0;
        git_trailer_text (s, (size_t) (stop - s), part[which], sizeof part[0]);
        s = stop < end ? stop + 1 : end;
    }
    const struct git_decoration_words words = { part[0], part[1], part[2], part[3],
                                                part[4], !x->automatic };
    char *names_here = git_decorations (x->ctx, x->commit->id, x->full, &words);
    git_text_put (out, names_here);
    free (names_here);
    return (size_t) (end - p) + 1;
}

/* %<(N), %>(N), %>>(N) and %><(N) say how the next placeholder is laid
   out; `|` before the bracket counts from the start of the line. */
static size_t
git_expand_layout (struct git_expand *x, const char *p)
{
    const char *at = p;
    int pad = GIT_PAD_RIGHT;
    if (*at++ == '>') {
        pad = GIT_PAD_LEFT;
        if (*at == '<') { pad = GIT_PAD_BOTH; at++; }
        else if (*at == '>') { pad = GIT_PAD_STEAL; at++; }
    }
    int column = *at == '|';
    if (column) at++;
    if (*at != '(') return 0;
    const char *end = strchr (at, ')');
    if (!end) return 0;
    at++;
    char *after;
    long width = strtol (at, &after, 10);
    if (after == at || !width) return 0;
    if (width < 0) {
        const char *columns = getenv ("COLUMNS");
        if (!column) return 0;
        width += columns && atoi (columns) > 0 ? atoi (columns) : 80;
        if (width <= 0) return 0;
    }
    after += strspn (after, " ");
    int cut = GIT_CUT_NONE;
    if (*after == ',') {
        after += 1 + strspn (after + 1, " ");
        size_t len = strcspn (after, " )");
        if (len == 5 && !strncmp (after, "trunc", 5)) cut = GIT_CUT_RIGHT;
        else if (len == 6 && !strncmp (after, "ltrunc", 6)) cut = GIT_CUT_LEFT;
        else if (len == 6 && !strncmp (after, "mtrunc", 6)) cut = GIT_CUT_MIDDLE;
        else return 0;
    } else if (*after != ')') return 0;
    x->pad = pad;
    x->pad_to = column;
    x->pad_width = (int) width;
    x->cut = cut;
    return (size_t) (end - p) + 1;
}

/* Lay the text since the last %w() out in the width it asked for: words are
   moved to a new line where one would pass it, paragraphs stay apart, and
   the first line and the others have an indent of their own. */
static void
git_expand_wrap (struct git_expand *x, struct git_text *out)
{
    size_t from = x->wrap_from;
    int width = x->wrap_width, first = x->wrap_first, rest = x->wrap_rest;
    if ((!width && !first && !rest) || out->n <= from) return;
    char *text = strdup (out->s + from);
    if (!text) return;
    out->n = from;
    int indent = first < 0 ? 0 : first;
    if (!width) {
        for (const char *line = text; *line;) {
            size_t len = strcspn (line, "\n");
            len += line[len] == '\n';
            git_text_fill (out, ' ', (size_t) indent);
            git_text_add (out, line, len);
            line += len;
            indent = rest < 0 ? 0 : rest;
        }
        free (text);
        return;
    }
    /* A negative indent is how much of the line is taken already. */
    if (rest < 0) rest = 0;
    int column = first < 0 ? -first : first, soft = 0, fresh = 1;
    const char *p = text;
    while (*p) {
        /* A word, and the white space that stands before it. */
        size_t gap = strspn (p, " \t"), len = strcspn (p + gap, " \t\n");
        int wide = git_text_width (p + gap, len);
        int reach = column;
        for (size_t i = 0; i < gap; i++) reach = p[i] == '\t' ? (reach | 7) + 1 : reach + 1;
        if (fresh) git_text_fill (out, ' ', (size_t) indent);
        fresh = 0;
        if (len && reach + wide > width && (gap || soft)) {
            /* The break takes the place of one space. */
            if (gap) git_text_add (out, p, gap - 1);
            git_text_put (out, "\n");
            git_text_fill (out, ' ', (size_t) rest);
            git_text_add (out, p + gap, len);
            column = rest + wide;
        } else {
            git_text_add (out, p, gap + len);
            column = reach + wide;
        }
        soft = 0;
        p += gap + len;
        if (*p != '\n') continue;
        /* The end of a line is a space like any other when a word follows.
           Anything else begins a line of its own, one white space short. */
        p++;
        if (isalnum ((unsigned char) *p)) {
            git_text_put (out, " ");
            column++;
            soft = 1;
            continue;
        }
        git_text_put (out, *p == '\n' ? "\n\n" : "\n");
        if (isspace ((unsigned char) *p)) p++;
        fresh = 1;
        indent = column = rest;
    }
    free (text);
}

/* One placeholder, P being past its '%'. How much of the format it took,
   or 0 for one that is none and stands as it was written. */
static size_t
git_expand_one (struct git_expand *x, struct git_text *out, const char *p)
{
    git_context *ctx = x->ctx;
    const struct git_commit *commit = x->commit;
    char buffer[4096];
    switch (*p) {
    case 'C': return git_expand_color (x, out, p);
    case 'n': git_text_put (out, "\n"); return 1;
    case 'x': {
        /* %xNN is the byte those two hex digits stand for. */
        if (!isxdigit ((unsigned char) p[1]) || !isxdigit ((unsigned char) p[2]))
            return 0;
        char pair[3] = { p[1], p[2], '\0' };
        char byte = (char) strtol (pair, NULL, 16);
        git_text_add (out, &byte, 1);
        return 3;
    }
    case 'w': {
        if (p[1] != '(') return 0;
        const char *end = strchr (p, ')');
        int n[3] = { 0, 0, 0 };
        if (!end) return 0;
        const char *at = p + 2;
        for (int i = 0; i < 3 && at < end; i++) {
            char *after;
            n[i] = (int) strtol (at, &after, 10);
            if (after == at || (*after != ',' && *after != ')')) return 0;
            at = after + 1;
        }
        if (at < end) return 0;
        git_expand_wrap (x, out);
        x->wrap_from = out->n;
        x->wrap_width = n[0];
        x->wrap_first = n[1];
        x->wrap_rest = n[2];
        return (size_t) (end - p) + 1;
    }
    case '<':
    case '>': return git_expand_layout (x, p);
    case '(':
        if (!strncmp (p, "(decorate", 9)) return git_expand_decorate (x, out, p);
        if (!strncmp (p, "(trailers", 9) && (p[9] == ':' || p[9] == ')')) {
            const char *end = strchr (p, ')');
            struct git_trailer_format how;
            if (!end || !git_trailer_options (p + 9 + (p[9] == ':'), end, &how))
                return 0;
            git_trailers (commit->message, &how, out);
            return (size_t) (end - p) + 1;
        }
        return 0;
    case 'H':
    case 'h':
        if (*p == 'H') snprintf (buffer, sizeof buffer, "%s", commit->id);
        else git_abbrev (ctx, commit->id, x->abbrev, buffer, 41);
        git_text_put (out, x->automatic ? git_painted (PAINT_COMMIT, buffer) : buffer);
        return 1;
    case 'T': git_text_put (out, commit->tree); return 1;
    case 't':
        git_abbrev (ctx, commit->tree, x->abbrev, buffer, 41);
        git_text_put (out, buffer);
        return 1;
    case 'P':
    case 'p': {
        const char (*parents)[41];
        int n_parents = git_shown_parents (commit, &parents);
        for (int i = 0; i < n_parents; i++) {
            if (*p == 'P') memcpy (buffer, parents[i], 41);
            else git_abbrev (ctx, parents[i], x->abbrev, buffer, 41);
            git_text_printf (out, "%s%s", i ? " " : "", buffer);
        }
        return 1;
    }
    case 'a':
    case 'c': {
        int author = *p == 'a';
        const char *when = author ? commit->author_date : commit->committer_date;
        const char *name = author ? commit->author_name : commit->committer_name;
        const char *mail = author ? commit->author_email : commit->committer_email;
        int mode;
        switch (p[1]) {
        case 'n': case 'N': git_text_put (out, name); return 2;
        case 'e': case 'E': git_text_put (out, mail); return 2;
        case 'l': case 'L':
            git_text_add (out, mail, strcspn (mail, "@"));
            return 2;
        case 'd':
            git_format_date_as (when, x->date, buffer, sizeof buffer);
            git_text_put (out, buffer);
            return 2;
        case 'D': mode = GIT_DATE_RFC2822; break;
        case 'h': mode = GIT_DATE_HUMAN; break;
        case 't': mode = GIT_DATE_UNIX; break;
        case 'i': mode = GIT_DATE_ISO; break;
        case 'I': mode = GIT_DATE_ISO_STRICT; break;
        case 's': mode = GIT_DATE_SHORT; break;
        case 'r': mode = GIT_DATE_RELATIVE; break;
        default: return 0;
        }
        git_format_date_mode (when, mode, buffer, sizeof buffer);
        git_text_put (out, buffer);
        return 2;
    }
    case 's':
    case 'f': {
        size_t room = strlen (commit->message) + 1;
        char *subject = xmalloc (room), *name = xmalloc (room);
        git_subject (commit, subject, room);
        if (*p == 'f') {
            /* A name comes from the first line alone. */
            const char *line = git_message_start (commit->message);
            snprintf (subject, room, "%.*s", (int) strcspn (line, "\n"), line);
            git_patch_name (subject, name, room);
        }
        git_text_put (out, *p == 's' ? subject : name);
        free (subject);
        free (name);
        return 1;
    }
    case 'b': git_text_put (out, git_body (commit)); return 1;
    /* The whole message, subject and body alike, as it was written. */
    case 'B': git_text_put (out, git_message_start (commit->message)); return 1;
    case 'e': git_text_put (out, commit->encoding); return 1;
    case 'm': git_text_put (out, git_walked.sign ? git_walked.sign : ">"); return 1;
    case 'S':
        if (git_expand_source) git_text_put (out, git_expand_source);
        return 1;
    case 'd':
    case 'D':
    {   /* What names point here, the way git decorates a log line. */
        const struct git_decoration_words words = { *p == 'd' ? " (" : "",
                                                    *p == 'd' ? ")" : "", ", ", " -> ",
                                                    "tag: ", !x->automatic };
        char *names_here = git_decorations (ctx, commit->id, x->full, &words);
        git_text_put (out, names_here);
        free (names_here);
    }
        return 1;
    case 'N': {
        char *text = NULL;
        size_t len = 0;
        if (*git_notes_showing &&
            git_note_text (ctx, git_notes_showing, commit->id, &text, &len) == 0) {
            git_text_add (out, text, len);
            free (text);
        }
        return 1;
    }
    case 'g': {
        const char *said = NULL;
        switch (p[1]) {
        case 'd': said = git_expand_selector; break;
        case 'D':
            said = git_expand_selector_full ? git_expand_selector_full : git_expand_selector;
            break;
        case 's': said = git_expand_message; break;
        case 'n': case 'N': case 'e': case 'E': {
            const char *open = git_expand_who ? strstr (git_expand_who, " <") : NULL;
            const char *close = open ? strchr (open, '>') : NULL;
            if (!close) break;
            if (tolower ((unsigned char) p[1]) == 'n')
                git_text_add (out, git_expand_who, (size_t) (open - git_expand_who));
            else git_text_add (out, open + 2, (size_t) (close - open - 2));
            break;
        }
        default: return 0;
        }
        if (said) git_text_put (out, said);
        return 2;
    }
    case 'G': {
        if (!p[1] || !strchr ("?GSKFPT", p[1])) return 0;
        git_expand_signature (x);
        const char *key = x->said ? strstr (x->said, " key ") : NULL;
        if (p[1] == '?') git_text_add (out, &x->signature, 1);
        else if (p[1] == 'G' && x->said) git_text_put (out, x->said);
        else if (p[1] == 'S' && x->signed_by) git_text_put (out, x->signed_by);
        else if ((p[1] == 'K' || p[1] == 'F') && key)
            git_text_add (out, key + 5, strcspn (key + 5, "\n"));
        else if (p[1] == 'T')
            git_text_put (out, x->signature == 'G' ? "fully" : "undefined");
        return 2;
    }
    default: return 0;
    }
}

/* Take columns [FROM, UPTO) out of TEXT and leave two dots there. */
static void
git_text_cut (struct git_text *text, int from, int upto)
{
    struct git_text kept = { NULL, 0, 0 };
    int column = 0, marked = 0;
    git_text_add (&kept, "", 0);
    for (size_t at = 0; at < text->n;) {
        int width;
        size_t size = git_char_size (text->s + at, text->n - at, &width);
        if (column >= from && column < upto) {
            if (!marked) git_text_put (&kept, "..");
            marked = 1;
        } else git_text_add (&kept, text->s + at, size);
        column += width;
        at += size;
    }
    free (text->s);
    *text = kept;
}

/* The next placeholder, laid out as the %<() or its like before it said. */
static size_t
git_expand_padded (struct git_expand *x, struct git_text *out, const char *p)
{
    struct git_text here = { NULL, 0, 0 };
    int pad = x->pad, width = x->pad_width;
    git_text_add (&here, "", 0);
    if (x->pad_to) {
        const char *line = out->n ? strrchr (out->s, '\n') : NULL;
        size_t from = line ? (size_t) (line - out->s) : 0;
        width -= out->n ? git_text_width (out->s + from, out->n - from) : 0;
    }
    size_t taken = 0;
    for (;;) {
        /* A colour stands with the placeholder it is there for. */
        int color = p[taken] == 'C';
        size_t one = git_expand_one (x, &here, p + taken);
        taken += one;
        if (!one || !color || p[taken] != '%') break;
        taken++;
    }
    int len = git_text_width (here.s, here.n);
    if (pad == GIT_PAD_STEAL) {
        /* Spaces already written to the left may be used up. */
        while (len > width && out->n && out->s[out->n - 1] == ' ') {
            out->s[--out->n] = '\0';
            width++;
        }
        pad = GIT_PAD_LEFT;
    }
    if (len > width) {
        if (x->cut == GIT_CUT_LEFT) git_text_cut (&here, 0, len - (width - 2));
        else if (x->cut == GIT_CUT_MIDDLE)
            git_text_cut (&here, width / 2 - 1, width / 2 - 1 + len - (width - 2));
        else if (x->cut == GIT_CUT_RIGHT)
            git_text_cut (&here, width - 2, len);
        git_text_add (out, here.s, here.n);
    } else {
        int before = pad == GIT_PAD_LEFT ? width - len
                   : pad == GIT_PAD_BOTH ? (width - len) / 2 : 0;
        git_text_fill (out, ' ', (size_t) before);
        git_text_add (out, here.s, here.n);
        git_text_fill (out, ' ', (size_t) (width - len - before));
    }
    free (here.s);
    x->pad = GIT_PAD_NONE;
    return taken;
}

/* FORMAT with every placeholder in it written out, for the caller to free. */
static char *
git_format_commit (git_context *ctx, const struct git_commit *commit,
                   const char *format, const struct git_date_format *date,
                   int full, int abbrev, size_t *len)
{
    struct git_text out = { NULL, 0, 0 };
    struct git_expand x;
    memset (&x, 0, sizeof x);
    x.ctx = ctx;
    x.commit = commit;
    x.date = date;
    x.full = full;
    x.abbrev = abbrev;
    x.color = git_color_wanted (ctx);
    git_text_add (&out, "", 0);
    for (const char *p = format; *p;) {
        size_t plain = strcspn (p, "%");
        git_text_add (&out, p, plain);
        p += plain;
        if (!*p) break;
        p++;
        if (*p == '%') { git_text_put (&out, "%"); p++; continue; }
        char joint = *p == '+' || *p == '-' || *p == ' ' ? *p : '\0';
        const char *at = p + (joint != '\0');
        size_t from = out.n;
        size_t taken = x.pad ? git_expand_padded (&x, &out, at)
                             : git_expand_one (&x, &out, at);
        if (!taken) { git_text_put (&out, "%"); continue; }
        p = at + taken;
        if (joint == '-' && out.n == from)
            while (out.n && out.s[out.n - 1] == '\n') out.s[--out.n] = '\0';
        else if (joint == '+' && out.n > from) git_text_insert (&out, from, "\n", 1);
        else if (joint == ' ' && out.n > from) git_text_insert (&out, from, " ", 1);
    }
    git_expand_wrap (&x, &out);
    free (x.signed_by);
    free (x.said);
    *len = out.n;
    return out.s;
}

/* ---- mail headers ------------------------------------------------------- */

static int
git_mail_plain (const char *s)
{
    for (const char *p = s; *p; p++)
        if ((unsigned char) *p >= 128 || *p == '\n' || (*p == '=' && p[1] == '?'))
            return 0;
    return 1;
}

/* The name of the encoding that messages are shown in. */
static const char *
git_mail_charset (git_context *ctx)
{
    const char *named = git_encoding_wanted;
    if (!named) named = bgit_config_get (&ctx->cfg, "i18n.logoutputencoding");
    if (!named) named = bgit_config_get (&ctx->cfg, "i18n.commitencoding");
    return named && *named && strcmp (named, "none") ? named : "UTF-8";
}

/* TEXT as encoded words, broken before a line gets too long. A name has
   fewer characters that may stand for themselves than a subject. */
static void
git_mail_encode (git_context *ctx, struct git_text *out, const char *s, int name)
{
    char open_word[80];
    int opened = snprintf (open_word, sizeof open_word, "=?%.60s?q?", git_mail_charset (ctx));
    const char *line = out->n ? strrchr (out->s, '\n') : NULL;
    size_t column = out->n - (line ? (size_t) (line + 1 - out->s) : 0);
    git_text_put (out, open_word);
    column += (size_t) opened;
    for (size_t left = strlen (s); left;) {
        int width;
        size_t size = git_char_size (s, left, &width);
        unsigned char c = (unsigned char) *s;
        int plain = size == 1 && c > 32 && c < 127 && !strchr ("=?_", c) &&
                    (!name || isalnum (c) || strchr ("!*+-/", c));
        size_t takes = plain ? 1 : 3 * size;
        if (column + takes + 2 > 76) {
            git_text_printf (out, "?=\n %s", open_word);
            column = (size_t) opened + 1;
        }
        for (size_t i = 0; i < size; i++)
            git_text_printf (out, plain ? "%c" : "=%02X", (unsigned char) s[i]);
        column += takes;
        s += size;
        left -= size;
    }
    git_text_put (out, "?=");
}

/* What format-patch adds to the headers of a letter. */
struct git_mail_more {
    const char *thread;         /* whole lines before From: */
    const char *headers;        /* and behind all others */
    const char *boundary;       /* the patch is a part of its own behind this */
    const char *sender;         /* "Name <mail>" who sends it, if not the author */
    int force_from;             /* name the author in the text in any case */
    int plain;                  /* no encoded words */
    int zero;                   /* the id of the commit is not said */
    int whole_subject;          /* the subject keeps its lines */
    int eight_bit;              /* the text is, whatever the message */
};

/* NAME <MAIL> as a header or the first line of the text has it. */
static void
git_mail_person (git_context *ctx, struct git_text *out, const char *name, const char *mail,
                 int plain)
{
    if (!plain && !git_mail_plain (name)) git_mail_encode (ctx, out, name, 1);
    else if (strpbrk (name, "()<>[]:;@\\,.\"")) {
        git_text_put (out, "\"");
        for (const char *p = name; *p; p++) {
            if (*p == '"' || *p == '\\') git_text_put (out, "\\");
            git_text_add (out, p, 1);
        }
        git_text_put (out, "\"");
    } else git_text_put (out, name);
    const char *line = strrchr (out->s, '\n');
    line = line ? line + 1 : out->s;
    if (strlen (line) + strlen (mail) + 3 > 78) git_text_put (out, "\n");
    git_text_printf (out, " <%s>\n", mail);
}

/* The headers of a commit sent as mail. MARK is what stands in brackets
   before the subject, and MORE may be NULL. Returns whether the text begins with
   the author, who is not the sender. */
static int
git_mail_headers (git_context *ctx, const struct git_commit *commit, const char *mark,
                  const struct git_mail_more *more, struct git_text *out)
{
    static const struct git_mail_more none;
    char date[128], sender[4096], sender_mail[4096], ignored[64];
    if (!more) more = &none;
    size_t room = strlen (commit->message) + 1;
    char *subject = xmalloc (room);
    if (more->whole_subject) {
        const char *from = commit->message + strspn (commit->message, "\n");
        const char *end = strstr (from, "\n\n");
        size_t len = end ? (size_t) (end - from) : strlen (from);
        while (len && from[len - 1] == '\n') len--;
        memcpy (subject, from, len);
        subject[len] = '\0';
    } else git_subject (commit, subject, room);
    git_format_date_mode (commit->author_date, GIT_DATE_RFC2822, date, sizeof date);
    git_text_printf (out, "From %s Mon Sep 17 00:00:00 2001\n%sFrom: ",
                     more->zero ? "0000000000000000000000000000000000000000" : commit->id,
                     more->thread ? more->thread : "");
    int other = 0;
    if (more->sender) {
        git_split_ident (more->sender, strlen (more->sender), sender, sizeof sender, sender_mail,
                         sizeof sender_mail, ignored, sizeof ignored);
        other = more->force_from || strcmp (sender, commit->author_name) ||
                strcmp (sender_mail, commit->author_email);
        git_mail_person (ctx, out, sender, sender_mail, more->plain);
    } else git_mail_person (ctx, out, commit->author_name, commit->author_email, more->plain);
    git_text_printf (out, "Date: %s\nSubject: %s", date, mark);
    if (!*subject && out->s[out->n - 1] == ' ') out->s[--out->n] = '\0';
    if (!more->plain && !git_mail_plain (subject)) git_mail_encode (ctx, out, subject, 0);
    else {
        /* A long subject goes on in lines that begin with a space. */
        size_t column = strlen ("Subject: ") + strlen (mark);
        for (const char *p = subject; *p;) {
            size_t gap = strspn (p, " "), len = strcspn (p + gap, " ");
            size_t wide = (size_t) git_text_width (p + gap, len);
            if (column + gap + wide > 78) {
                git_text_put (out, "\n ");
                column = 1;
            } else {
                git_text_add (out, p, gap);
                column += gap;
            }
            git_text_add (out, p + gap, len);
            column += wide;
            p += gap + len;
        }
    }
    git_text_put (out, "\n");
    int eight_bit = more->eight_bit;
    for (const char *p = commit->message; *p; p++)
        if ((unsigned char) *p >= 128) eight_bit = 1;
    for (const char *p = other ? commit->author_name : ""; *p; p++)
        if ((unsigned char) *p >= 128) eight_bit = 1;
    if (eight_bit && !more->boundary)
        git_text_printf (out, "MIME-Version: 1.0\n"
                              "Content-Type: text/plain; charset=%s\n"
                              "Content-Transfer-Encoding: 8bit\n", git_mail_charset (ctx));
    if (more->headers) git_text_put (out, more->headers);
    if (more->boundary)
        git_text_printf (out, "MIME-Version: 1.0\n"
                              "Content-Type: multipart/mixed; boundary=\"%s\"\n\n"
                              "This is a multi-part message in MIME format.\n--%s\n"
                              "Content-Type: text/plain; charset=UTF-8; format=fixed\n"
                              "Content-Transfer-Encoding: 8bit\n", more->boundary, more->boundary);
    git_text_put (out, "\n");
    if (other) {
        git_text_printf (out, "%sFrom: %s <%s>\n\n", more->boundary ? "\n" : "", commit->author_name, commit->author_email);
    }
    free (subject);
    return other;
}

/* ---- the named formats -------------------------------------------------- */

/* The headers a commit object holds, as it holds them. */
static void
git_pretty_raw_headers (git_context *ctx, const char *id, struct git_text *out)
{
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    if (bgit_odb_read (&ctx->odb, id, &type, &data, &len) < 0) return;
    size_t at = 0;
    while (at < len && data[at] != '\n') {
        const unsigned char *nl = memchr (data + at, '\n', len - at);
        size_t next = nl ? (size_t) (nl - data) + 1 : len;
        git_text_add (out, (const char *) data + at, next - at);
        at = next;
    }
    free (data);
}

/* The message under its headers. Every line is indented by four spaces, a
   blank one between two others included, and tabs become the spaces they
   stand for where the format says so. */
static void
git_pretty_message (const struct git_pretty *pretty, const char *message,
                    struct git_text *out)
{
    int mail = git_pretty_is_mail (pretty);
    int tabs = pretty->kind == GIT_PRETTY_MEDIUM || pretty->kind == GIT_PRETTY_FULL ||
               pretty->kind == GIT_PRETTY_FULLER;
    for (const char *line = message; *line;) {
        size_t whole = strcspn (line, "\n");
        size_t len = whole;
        while (len && isspace ((unsigned char) line[len - 1])) len--;
        if (!len && pretty->kind == GIT_PRETTY_SHORT) break;
        if (!mail) git_text_put (out, "    ");
        if (pretty->kind == GIT_PRETTY_MBOXRD) {
            size_t quotes = strspn (line, ">");
            if (!strncmp (line + quotes, "From ", 5)) git_text_put (out, ">");
        }
        int column = 0;
        for (size_t at = 0; at < len;) {
            int width;
            size_t size = git_char_size (line + at, len - at, &width);
            if (tabs && line[at] == '\t') {
                git_text_fill (out, ' ', (size_t) (8 - column % 8));
                column += 8 - column % 8;
            } else {
                git_text_add (out, line + at, size);
                column += width;
            }
            at += size;
        }
        git_text_put (out, "\n");
        line += whole + (line[whole] == '\n');
    }
}

/* A note about this commit goes under its message, set off by a blank line
   and indented the same way. Notes from anywhere but the usual place say
   where they are from. */
static void
git_pretty_notes (git_context *ctx, const char *id, struct git_text *out)
{
    char *note = NULL;
    size_t len = 0;
    if (!*git_notes_showing ||
        git_note_text (ctx, git_notes_showing, id, &note, &len) != 0)
        return;
    if (!strcmp (git_notes_showing, GIT_NOTES_REF)) git_text_put (out, "\nNotes:\n");
    else git_text_printf (out, "\nNotes (%s):\n",
                          git_notes_showing +
                          (strncmp (git_notes_showing, "refs/notes/", 11) ? 0 : 11));
    for (const char *at = note, *stop = note + len; at < stop;) {
        const char *nl = memchr (at, '\n', (size_t) (stop - at));
        size_t line = nl ? (size_t) (nl - at) : (size_t) (stop - at);
        git_text_put (out, "    ");
        git_text_add (out, at, line);
        git_text_put (out, "\n");
        at += line + (nl != NULL);
    }
    free (note);
}

static void
git_pretty_person (struct git_text *out, const char *label, const char *name,
                   const char *mail)
{
    git_text_put (out, label);
    git_text_put (out, name);
    git_text_printf (out, " <%s>\n", mail);
}

/* Told, where a graph is drawn beside it, that a part of the output is
   complete. */
enum git_part { GIT_PART_MESSAGE, GIT_PART_END, GIT_PART_DIFF };
static void (*git_part_done) (enum git_part part);
/* The parent a merge is being shown against, where that has to be said. */
static const char *git_from_parent;
/* Whether the message last written stopped short of a line end. */
static int git_message_unended;

/* One commit as `git log` and `git show` print it: the header, the message,
   then whatever diff was asked for. */
static void
git_print_commit (git_context *ctx, FILE *out, const struct git_commit *commit,
                  const struct git_pretty *pretty,
                  const struct git_date_format *date, int decorate,
                  int show_signature, const struct git_diff_format *diff,
                  const char *const *paths, int n_paths)
{
    int end = diff && diff->zero ? '\0' : '\n';
    git_message_unended = 0;
    struct git_text text = { NULL, 0, 0 };
    git_text_add (&text, "", 0);

    if (pretty->kind == GIT_PRETTY_USER) {
        if (show_signature) git_show_commit_signature (ctx, out, commit->id);
        size_t len;
        char *shown = git_format_commit (ctx, commit, pretty->format, date,
                                         decorate == GIT_DECORATE_FULL,
                                         pretty->abbrev, &len);
        fwrite (shown, 1, len, out);
        git_message_unended = !len || shown[len - 1] != '\n';
        free (shown);
    } else if (git_pretty_is_mail (pretty)) {
        git_mail_headers (ctx, commit, "[PATCH] ", NULL, &text);
        size_t head = text.n;
        git_pretty_message (pretty, git_body (commit), &text);
        while (text.n > head && isspace ((unsigned char) text.s[text.n - 1]))
            text.n--;
        git_text_put (&text, text.n > head ? "\n" : "");
        fwrite (text.s, 1, text.n, out);
    } else {
        /* What the commit is decorated with: the one-line summary and the
           header line both carry it. */
        static const struct git_decoration_words words = { " (", ")", ", ", " -> ",
                                                           "tag: ", 0 };
        char id[41];
        if (pretty->abbrev_commit)
            git_abbrev (ctx, commit->id, pretty->abbrev, id, sizeof id);
        else memcpy (id, commit->id, sizeof id);
        int oneline = pretty->kind == GIT_PRETTY_ONELINE;
        fprintf (out, "%s%s%s%s%s", git_paint (PAINT_COMMIT), oneline ? "" : "commit ",
                 git_walked.mark ? git_walked.mark : "", git_walked.mark ? " " : "", id);
        if (git_walked.with_parents) {
            const char (*parents)[41];
            int n_parents = git_shown_parents (commit, &parents);
            if (git_walked.children) {
                parents = (const char (*)[41]) git_walked.children;
                n_parents = git_walked.n_children;
            }
            for (int i = 0; i < n_parents; i++) {
                if (pretty->abbrev_commit)
                    git_abbrev (ctx, parents[i], pretty->abbrev, id, sizeof id);
                else memcpy (id, parents[i], sizeof id);
                fprintf (out, " %s", id);
            }
        }
        if (git_from_parent) {
            if (pretty->abbrev_commit)
                git_abbrev (ctx, git_from_parent, pretty->abbrev, id, sizeof id);
            else memcpy (id, git_from_parent, sizeof id);
            fprintf (out, " (from %s)", id);
        }
        fputs (git_unpaint (PAINT_COMMIT), out);
        if (git_walked.source) fprintf (out, "\t%s", git_walked.source);
        if (decorate != GIT_DECORATE_NO) {
            char *names = git_decorations (ctx, commit->id,
                                           decorate == GIT_DECORATE_FULL, &words);
            fputs (names, out);
            free (names);
        }
        fputc (oneline ? ' ' : '\n', out);
        if (show_signature) git_show_commit_signature (ctx, out, commit->id);
        const char *entry = git_expand_selector_full;
        if (entry && oneline) git_text_printf (&text, "%s: %s", entry, git_expand_message);
        else if (entry)
            fprintf (out, "Reflog: %s (%.*s)\nReflog message: %s\n", entry,
                     (int) (strcspn (git_expand_who, ">") + 1), git_expand_who,
                     git_expand_message);
        if (oneline && !entry) {
            size_t room = strlen (commit->message) + 1;
            char *subject = xmalloc (room);
            git_subject (commit, subject, room);
            git_text_put (&text, subject);
            free (subject);
        } else if (!oneline) {
            if (pretty->kind == GIT_PRETTY_RAW)
                git_pretty_raw_headers (ctx, commit->id, &text);
            else {
                char shown[128];
                int fuller = pretty->kind == GIT_PRETTY_FULLER;
                const char (*parents)[41];
                int n_parents = git_shown_parents (commit, &parents);
                if (n_parents > 1) {
                    git_text_put (&text, "Merge:");
                    for (int j = 0; j < n_parents; j++) {
                        char parent[41];
                        git_abbrev (ctx, parents[j], pretty->abbrev,
                                    parent, sizeof parent);
                        git_text_printf (&text, " %s", parent);
                    }
                    git_text_put (&text, "\n");
                }
                git_pretty_person (&text, fuller ? "Author:     " : "Author: ",
                                   commit->author_name, commit->author_email);
                if (fuller || pretty->kind == GIT_PRETTY_MEDIUM) {
                    git_format_date_as (commit->author_date, date, shown,
                                        sizeof shown);
                    git_text_printf (&text, "%s%s\n", fuller ? "AuthorDate: "
                                                             : "Date:   ", shown);
                }
                if (fuller || pretty->kind == GIT_PRETTY_FULL)
                    git_pretty_person (&text, fuller ? "Commit:     " : "Commit: ",
                                       commit->committer_name,
                                       commit->committer_email);
                if (fuller) {
                    git_format_date_as (commit->committer_date, date, shown,
                                        sizeof shown);
                    git_text_printf (&text, "CommitDate: %s\n", shown);
                }
            }
            git_text_put (&text, "\n");
            git_pretty_message (pretty, git_message_start (commit->message), &text);
            while (text.n && isspace ((unsigned char) text.s[text.n - 1])) text.n--;
            text.s[text.n] = '\0';
            git_text_put (&text, "\n");
        }
        if (pretty->notes) git_pretty_notes (ctx, commit->id, &text);
        fwrite (text.s, 1, text.n, out);
    }
    free (text.s);
    if (git_part_done) git_part_done (GIT_PART_MESSAGE);
    if (pretty->ends && !git_pretty_is_silent (pretty)) {
        fputc (end, out);
        if (git_part_done) git_part_done (GIT_PART_END);
    }
    if (diff && git_diff_wanted (diff)) {
        /* The long formats keep a blank line between message and diff; the
           one-line format runs straight into it. With a count and a patch
           both asked for, git puts a line of dashes there instead. Either
           way the line belongs to the diff, and a commit that changed
           nothing has neither. */
        const char *separator = pretty->kind == GIT_PRETTY_ONELINE ||
                                git_pretty_is_silent (pretty) ? NULL
                              : diff->patch && diff->stat ? "---\n" : "\n";
        git_commit_diff (ctx, out, commit, diff, paths, n_paths, separator,
                         git_pretty_is_silent (pretty));
        if (git_part_done) git_part_done (GIT_PART_DIFF);
    }
}

#endif
