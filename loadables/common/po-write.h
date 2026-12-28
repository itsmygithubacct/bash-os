/* SPDX-License-Identifier: MIT */
#include "ucs-width.h"
#include <wctype.h>

static int
ref_compare (const void *a, const void *b)
{
    const Ref *x = a, *y = b;
    int r = strcmp (x->name, y->name);
    return r ? r : (x->line > y->line) - (x->line < y->line);
}

static int
message_compare (const void *a, const void *b)
{
    Message *x = *(Message *const *)a, *y = *(Message *const *)b;
    if (opt.byfile) {
        if (!x->refs.n != !y->refs.n) return x->refs.n ? 1 : -1;
        if (x->refs.n) {
            int r = ref_compare (x->refs.v, y->refs.v);
            if (r) return r;
        }
    }
    int r = strcmp (x->id, y->id);
    return r ? r : strcmp (x->ctx ? x->ctx : "", y->ctx ? y->ctx : "");
}

static int
has_flag (Message *m, const char *s)
{
    for (int i = 0; i < m->flags.n; i++) if (EQ (m->flags.v[i], s)) return 1;
    return 0;
}

static const char *
translation (Message *m, int i)
{
    if (i < m->translations.n) return m->translations.v[i];
    if (m->po_input || (!opt.prefix && !opt.suffix)) return "";
    return fmt ("%s%s%s", opt.prefix ? opt.prefix : "", i ? m->plural : m->id, opt.suffix ? opt.suffix : "");
}

static void
print_comments (Strings a, const char *mark)
{
    for (int i = 0; i < a.n; i++)
        fprintf (out, "%s%s%s\n", mark, *a.v[i] ? " " : "", a.v[i]);
}

/* Retain input spelling for lookup and diagnostics. Strip leading ./
   only when serializing a location, after duplicate removal. */
static const char *
display_name (const char *name)
{
    while (!strncmp (name, "./", 2)) name += 2;
    return name;
}

static void
metadata (Message *m)
{
    print_comments (m->notes, "#");
    print_comments (m->comments, "#.");
    int col = 0;
    for (int i = 0; opt.location && i < m->refs.n; i++) {
        Ref r = m->refs.v[i];
        r.name = display_name (r.name);
        if (opt.strict && opt.layout == CATALOG) {
            fprintf (out, "# File: %s, line: %d\n", r.name, r.line);
            continue;
        }
        const char *s = r.name;
        if (strpbrk (s, " \t")) s = fmt ("\342\201\250%s\342\201\251", s);
        if (r.line >= 0) s = fmt ("%s:%d", s, r.line);
        int len = strlen (s);
        if (col && !opt.nowrap && col + 1 + len > opt.width) { fputc ('\n', out); col = 0; }
        if (!col) { fputs ("#:", out); col = 2; }
        fprintf (out, " %s", s);
        col += len+1;
    }
    if (col) fputc ('\n', out);
    for (int i = 0; i < m->flags.n; i++) fprintf (out, "%s, %s", i ? "" : "#", m->flags.v[i]);
    if (m->flags.n) fputc ('\n', out);
    if (opt.layout == PROP) return;
    if (!opt.indent) print_comments (m->previous, m->obsolete ? "#~|" : "#|");
    else for (int i = 0; i < m->previous.n; i++) {
        const char *s = m->previous.v[i], *p = strchr (s, '"');
        if (p && p > s) fprintf (out, "%s %-*.*s%s\n", m->obsolete ? "#~|" : "#|", m->obsolete ? 12 : 13, (int)(p-s), s, p);
        else fprintf (out, "%s %s\n", m->obsolete ? "#~|" : "#|", s);
    }
}

static void
escaped (Buf *b, unsigned char c)
{
    const char *p = "\a\b\f\n\r\t\v\\\"", *k = strchr (p, c);
    if (k && !(opt.layout == TABLE && IN (c, "\a\b\v"))) {
        byte (b, '\\');
        byte (b, "abfnrtv\\\""[k-p]);
    } else if (opt.layout == CATALOG && opt.escape && (c < 32 || c >= 127)) {
        byte (b, '\\');
        byte (b, '0' + (c >> 6));
        byte (b, '0' + ((c >> 3) & 7));
        byte (b, '0' + (c & 7));
    } else byte (b, c);
}

/* The most frequent Unicode line-break classes in catalogs. A break
   belongs before the next character, after any intervening spaces. */
static int
po_ideograph (wchar_t c)
{
    return (c >= 0x2e80 && c <= 0x9fff) || (c >= 0xac00 && c <= 0xd7a3)
        || (c >= 0xf900 && c <= 0xfaff) || (c >= 0xff01 && c <= 0xff60)
        || (c >= 0x20000 && c <= 0x3ffff);
}

static int
po_boundary (wchar_t prev, wchar_t left, wchar_t right, int space)
{
    if (!left || (!space && right == '\'') || right == ' ' || wcschr (L"!?,.:;/)]}、。，：；？！）］｝」』】》〉»”’…", right))
        return 0;
    if (wcschr (L"([{（［｛「『【《〈«", left)) return 0;
    if (space) return 1;
    if (wcschr (L"“‘", left) || wcschr (L"ぁぃぅぇぉっゃゅょゎァィゥェォッャュョヮヵヶー々", right)) return 0;
    if (left == '%' && right == '%') return 1;
    if (right == '\\' && (wcschr (L".,:;\\", left)
        || (wcschr (L")]", left) && !iswdigit (prev)))) return 1;
    if (right == '-' || right == 0xa0 || left == 0xa0) return 0;
    if (left == '-' && (!prev || prev == ' ') && iswalpha (right)) return 0;
    if (left == '}' || (wcschr (L"$+\\", left) && wcschr (L"([{", right))) return 1;
    if (left == '-' || left == '/') return right < '0' || right > '9';
    if (left == '!' || left == '?' || left == 0x2014 || right == 0x2014) return 1;
    if (wcschr (L",.:;", left) && right >= '0' && right <= '9')
        return 0;
    return po_ideograph (left) || po_ideograph (right);
}

/* Count display cells independently of byte offsets. A single word
   with no legal split point can exceed the requested line width. */
static int
po_cut (const char *p, int bytes, int room)
{
    if (bytes <= room / 2) return bytes;
    int cells = 0, cut = 0, space = 0;
    wchar_t prev = 0, left = 0;
    mbstate_t state = {0};
    for (int i = 0; i < bytes;) {
        wchar_t wc = (unsigned char)p[i];
        int width = wc == 27 ? 0 : 1, n = 1;
        /* An escaped backslash occupies two cells but cannot be split. */
        if (wc == '\\' && i+1 < bytes && p[i+1] == '\\') n = width = 2;
        else if (wc >= 128) {
            size_t used = mbrtowc (&wc, p + i, bytes - i, &state);
            if (used && used <= (size_t)(bytes - i)) {
                n = used;
                width = bos_wcwidth (wc);
                if (width < 0) width = 1;
            } else {
                memset (&state, 0, sizeof state);
                wc = (unsigned char)p[i];
            }
        }
        if (i && width && !(wc == '\\' && i == bytes-2 && p[i+1] == 'n')
            && po_boundary (prev, left, wc, space)) {
            if (cells > room) return cut ? cut : i;
            cut = i;
        }
        if (cells + width > room && cut) return cut;
        cells += width;
        if (wc == ' ') space = 1;
        else if (width) { prev = space ? ' ' : left; left = wc; space = 0; }
        i += n;
    }
    return bytes;
}

static void
po_field (Message *m, const char *key, const char *value)
{
    int prefix = strlen (key) + 1;
    if (opt.indent) {
        int offset = m->obsolete ? 3 : 0;
        prefix = (m->previous.n ? 16 : (prefix + offset + 7) & ~7) - offset;
    }
    int indent = opt.indent ? prefix : 0;
    int width = opt.nowrap || has_flag (m, "no-wrap") ? INT_MAX : opt.width - (m->obsolete ? 3 : 0);
    int first = 1;
    const char *s = value;
    do {
        Buf line = {0};
        int invalid = !opt.escape && ((opt.omit && !m->po_charset) || m->po_charset < 0);
        if (invalid) {
            /* Debian reports unrepresentable bytes in both the width
               calculation and the subsequent escaping pass. */
            for (const unsigned char *p = (const unsigned char *)s; *p && *p != '\n'; p++)
                if (*p >= 128) {
                    fflush (out);
                    fprintf (stderr, "%s:%d: invalid multibyte sequence\n", m->origin, m->po_charset < 0 ? m->po_line : m->line);
                }
        }
        while (*s) {
            unsigned char c = *s++;
            const char *control = "\a\b\f\r\v";
            if (IN (c, control)) {
                fflush (out);
                fprintf (stderr, "%s:%d: warning: internationalized messages should not contain the '\\%c' escape sequence\n",
                         m->origin, m->line, "abfrv"[strchr (control, c) - control]);
            }
            if (c >= 128 && invalid) {
                fprintf (stderr, "%s:%d: invalid multibyte sequence\n", m->origin, m->po_charset < 0 ? m->po_line : m->line);
                continue;
            }
            escaped (&line, c);
            if (c == '\n') break;
        }
        char *p = STR (line);
        if (first) {
            if (m->obsolete) fputs ("#~ ", out);
            fprintf (out, "%-*s", prefix, key);
            if (!indent && (*s || (po_cut (p, line.n, width-prefix-2) < line.n))) {
                fputs ("\"\"\n", out);
                first = 0;
            }
        }
        int remaining = line.n;
        do {
            int room = width - 2 - (first ? prefix : indent);
            int len = po_cut (p, remaining, room);
            if (!first && m->obsolete) fputs ("#~ ", out);
            if (!first && indent) fprintf (out, "%*s", indent, "");
            fprintf (out, "\"%.*s\"\n", len, p);
            first = 0;
            p += len;
            remaining -= len;
        } while (remaining);
    } while (*s);
}

static void
property (const char *s, int key)
{
    const unsigned char *p = (const unsigned char *)s;
    int leading = 1;
    while (*p) {
        unsigned c = *p++;
        if (c >= 128) {
            int n = c < 224 ? 1 : c < 240 ? 2 : 3;
            c &= 127 >> (n+1);
            while (n-- && (*p & 192) == 128) c = (c << 6) + (*p++ & 63);
        }
        if (c == '\n') fputs ("\\n", out);
        else if (c == '\t') fputs ("\\t", out);
        else if (c == '\r') fputs ("\\r", out);
        else if (c == '\f') fputs ("\\f", out);
        else if (c < 32 || c > 126) {
            if (c > 65535) {
                c -= 65536;
                fprintf (out, "\\u%04x", 0xd800 + (c >> 10));
                c = 0xdc00 + (c & 1023);
            }
            fprintf (out, "\\u%04x", c);
        } else {
            if (IN (c, ":=#!\\") || (c == ' ' && (key || leading))) fputc ('\\', out);
            fputc (c, out);
        }
        leading = 0;
    }
}

static void
quoted (const char *s)
{
    Buf b = {0};
    while (*s) escaped (&b, *s++);
    fprintf (out, "\"%s\"", STR (b));
}

static void
table_entry (Message *m, const char *tr, int fuzzy)
{
    if (m->notes.n) {
        fputs ("/* ", out);
        for (int i = 0; i < m->notes.n; i++) {
            if (i) fputc ('\n', out);
            fputs (m->notes.v[i], out);
        }
        fputs (" */\n", out);
    }
    for (int i = 0; i < m->comments.n; i++) fprintf (out, "/* Comment: %s */\n", m->comments.v[i]);
    for (int i = 0; opt.location && i < m->refs.n; i++)
        fprintf (out, "/* File: %s:%d */\n", display_name (m->refs.v[i].name), m->refs.v[i].line);
    if (fuzzy || !*tr) fputs ("/* Flag: untranslated */\n", out);
    for (int i = 0; i < m->flags.n; i++)
        if (!EQ (m->flags.v[i], "fuzzy")) fprintf (out, "/* Flag: %s */\n", m->flags.v[i]);
    if (m->obsolete) fputs ("/* Flag: unmatched */\n", out);
    quoted (m->id);
    fputs (" = ", out);
    quoted (*tr && !fuzzy ? tr : m->id);
    if (*tr && fuzzy) { fputs (" /* = ", out); quoted (tr); fputs (" */", out); }
    fputs (";\n", out);
}

static void
plain_entry (Message *m)
{
    const char *tr = translation (m, 0);
    int fuzzy = has_flag (m, "fuzzy");
    if (opt.layout == TABLE) { table_entry (m, tr, fuzzy); return; }
    metadata (m);
    if (opt.layout == PROP) {
        if (fuzzy || !*tr || (!m->ctx && !*m->id)) fputc ('!', out);
        property (m->id, 1);
        fputc ('=', out);
        property (tr, 0);
        fputc ('\n', out);
        return;
    }
    if (opt.omit && extended (m->id) && !m->po_charset) {
        fflush (out);
        int n = fprintf (stderr, "%s:%d: warning: ", m->origin, m->po_charset < 0 ? m->po_line : m->line);
        fprintf (stderr, "The following msgid contains non-ASCII characters.\n"
                 "%*sThis will cause problems to translators who use a character encoding\n"
                 "%*sdifferent from yours. Consider using a pure ASCII msgid instead.\n%*s",
                 n, "", n, "", n, "");
        for (const char *p = m->id; *p; p++) {
            fputc (*p, stderr);
            if (*p == '\n') fprintf (stderr, "%*s", n, "");
        }
        fputc ('\n', stderr);
    }
    if (m->ctx) po_field (m, "msgctxt", m->ctx);
    po_field (m, "msgid", m->id);
    if (!m->plural) po_field (m, "msgstr", tr);
    else {
        po_field (m, "msgid_plural", m->plural);
        int n = m->po_input ? m->translations.n : 2;
        for (int i = 0; i < n; i++)
            po_field (m, fmt ("msgstr[%d]", i), i ? translation (m, i) : tr);
    }
}


/* Style already wrapped lines, so neither HTML markup nor terminal
   attributes take space away from the text. Buffer one entry at a time. */
static int ansi;
static const char *css;

static void
styled_text (const char *s, size_t length)
{
    if (!opt.html) { fwrite (s, 1, length, out); return; }
    while (length--) {
        switch (*s) {
        case '<': fputs ("&lt;", out); break;
        case '>': fputs ("&gt;", out); break;
        case '&': fputs ("&amp;", out); break;
        case '"': fputs ("&quot;", out); break;
        case ' ': fputs ("&nbsp;", out); break;
        default: fputc (*s, out);
        }
        s++;
    }
}

static void
span (const char *name)
{
    if (opt.html) fprintf (out, "<span class=\"%s\">", name);
}

static void
end_span (void)
{
    if (opt.html) fputs ("</span>", out);
}

static void
styled_comment (char *s)
{
    const char *type = s[1] == '.' ? "extracted-comment" : s[1] == ':' ? "reference-comment"
        : s[1] == ',' ? "flag-comment" : "translator-comment";
    span ("comment");
    span (type);
    if ((s[1] == ':' || s[1] == ',') && s[2] == ' ') {
        int flag = s[1] == ',';
        styled_text (s, 3);
        char *p = s+3, *token;
        while ((token = strsep (&p, flag ? "," : " "))) {
            span (flag ? "flag" : "reference");
            int underline = ansi && !css && flag && strstr (token, "format");
            if (underline) fputs ("\033[4m", out);
            styled_text (token, strlen (token));
            if (underline) fputs ("\033[24m", out);
            end_span ();
            if (p) {
                if (flag) { fputc (',', out); if (*p == ' ') p++; }
                styled_text (" ", 1);
            }
        }
    } else {
        if (ansi && !css) fputs (s[1] == '.' ? "\033[32m\033[1m" : "\033[32m", out);
        styled_text (s, strlen (s));
        if (ansi && !css) fputs (s[1] == '.' ? "\033[39;49m\033(B\033[m" : "\033[39;49m", out);
    }
    end_span ();
    end_span ();
}

/* Read simple named foreground colors for terminal keywords. */
static int
keyword_color (void)
{
    static const char *const colors[] = {
        "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"
    };
    const char *rule = css ? strstr (css, ".keyword") : NULL;
    if (!rule) return 0;
    const char *end = strchr (rule, '}'), *p = strstr (rule, "color");
    if (!end || !p || p >= end || !(p = strchr (p, ':')) || p >= end) return 0;
    p += 1 + strspn (p+1, " \t\n");
    for (int i = 0; i < 8; i++)
        if (!strncasecmp (p, colors[i], strlen (colors[i]))) return 30+i;
    return 0;
}

static void
styled_field (char *s, int *translation_line, int format)
{
    char *quote = strchr (s, '"');
    if (!quote || !quote[1]) { styled_text (s, strlen (s)); return; }
    size_t key = strcspn (s, " \"");
    if (key) *translation_line = !strncmp (s, "msgstr", 6);
    span (*translation_line ? "msgstr" : "msgid");
    if (key) {
        span ("keyword");
        int color = ansi ? keyword_color () : 0;
        if (color) fprintf (out, "\033[%dm", color);
        styled_text (s, key);
        if (color) fputs ("\033[39;49m", out);
        end_span ();
    }
    styled_text (s+key, quote-s-key);
    span ("string");
    styled_text ("\"", 1);
    char *p = quote+1;
    p[strlen (p)-1] = 0;
    if (*p) {
        span ("text");
        const char *color = *translation_line ? "\033[34m" : "\033[35m";
        if (ansi && !css) fputs (color, out);
        int bold = 0;
        while (*p) {
            size_t n = 0;
            if (format && *p == '%') {
                n = strspn (p+1, "0123456789$# .+-*lhjzt") + 1;
                if (p[n]) n++;
            }
            if (n || (*p == '\\' && p[1])) {
                span (n ? "format-directive" : "escape-sequence");
                if (n && ansi && !css) { fputs ("\033[1m", out); bold = 1; }
                if (!n) n = 2;
                styled_text (p, n);
                p += n;
                if (bold && *p) { fputs ("\033(B\033[m", out); fputs (color, out); bold = 0; }
                end_span ();
            } else styled_text (p++, 1);
        }
        if (ansi && !css) fputs ("\033[39;49m", out);
        if (bold) fputs ("\033(B\033[m", out);
        end_span ();
    }
    styled_text ("\"", 1);
    end_span ();
    end_span ();
}

static void
write_entry (Message *m)
{
    if ((!opt.html && !ansi) || opt.layout) { plain_entry (m); return; }
    FILE *dest = out;
    char *buffer = NULL;
    size_t size;
    out = open_memstream (&buffer, &size);
    if (!out) fail ("%s: memory exhausted", po_program);
    plain_entry (m);
    if (ferror (out) || fclose (out)) fail ("%s: error writing output", po_program);
    out = dest;
    int translated = m->translations.n ? *m->translations.v[0] != 0 : opt.prefix || opt.suffix;
    const char *state = has_flag (m, "fuzzy") ? "fuzzy" : translated ? "translated" : "untranslated";
    char *p = buffer, *line;
    int tr = 0, format = 0;
    for (int i = 0; i < m->flags.n; i++)
        if (strstr (m->flags.v[i], "-format") && strncmp (m->flags.v[i], "no-", 3)) format = 1;
    while (p && *p && (line = strsep (&p, "\n"))) {
        span (state);
        if (*line == '#') styled_comment (line);
        else styled_field (line, &tr, format);
        end_span ();
        fputs (opt.html ? "<br/>" : "\n", out);
    }
    free (buffer);
}

static void
start_style (void)
{
    const char *term = getenv ("TERM");
    ansi = opt.color && !opt.html && term && *term && !EQ (term, "dumb")
           && (opt.color == 1 || isatty (fileno (out)));
    if (opt.html) {
        fputs ("<?xml version=\"1.0\"?>\n<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\" "
               "\"http://www.w3.org/TR/html4/strict.dtd\">\n<html>\n<head>\n<style type=\"text/css\">\n<!--\n", out);
        css = opt.style ? readfile (opt.style, 0)
            : ".comment { color: green; }\n.msgid .text { color: purple; }\n.msgstr .text { color: blue; }\n"
              ".format-directive, .extracted-comment { font-weight: bold; }\n";
        fputs (css, out);
        fputs ("-->\n</style>\n</head>\n<body>\n", out);
    } else if (opt.style && (ansi || opt.color == 1)) {
        if (access (opt.style, R_OK)) {
            fprintf (stderr, "warning: Could not open file %s\n", opt.style);
            ansi = 0;
        }
        else if (ansi) css = readfile (opt.style, 0);
    }
}
