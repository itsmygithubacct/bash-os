/* SPDX-License-Identifier: MIT */
/* git-am.h - reading mailboxes for `git am`.
 *
 * Included by git.c. A mailbox is taken apart into its letters, and a letter
 * into who wrote it, when, the message of the commit and the patch: folded
 * headers, encoded words, quoted-printable and base64, parts of a letter, and
 * the headers that stand at the top of the text in place of the letter's own.
 */
#ifndef BASH_OS_GIT_AM_H
#define BASH_OS_GIT_AM_H

/* One letter: what it says, and the patch that was in it. */
struct git_am_mail {
    char name[4096], mail[4096], date[1024];
    char author[GIT_WHO_SIZE];   /* made of these three */
    char subject[4096];          /* the first line of the message */
    char *message;
    size_t message_len;          /* there may be a NUL byte in it */
    char *patch;
    size_t patch_len;
    char wrong[1200];            /* why it cannot be committed, once applied */
};

static void git_setting_quoted (struct git_text *text, const char *s, size_t len);

/* What git takes for a blank. */
static int
git_am_blank (int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* How letters are to be read. */
struct git_am_how {
    int keep;                    /* 'k' the whole subject, 'b' all but [PATCH] */
    int keep_cr;
    int scissors;
    int message_id;
    int quoted_cr;               /* lines with CR: 'w' or 0 for a warning, 'n' none, 's' strip */
};

static void
git_am_release (struct git_am_mail *mail)
{
    free (mail->message);
    free (mail->patch);
    memset (mail, 0, sizeof *mail);
}

/* ---- the box ------------------------------------------------------------ */

/* The line a letter begins with in a box: "From", and at the end a time and a
   year. The same word at the beginning of a sentence is text. */
static int
git_am_from_line (const char *line, size_t len)
{
    if (len < 20 || memcmp (line, "From ", 5)) return 0;
    size_t at = len;
    while (at > 5 && line[at - 1] != ':') at--;
    /* "10:20:30 2023", with the seconds. */
    if (at < 10 || at + 2 > len || !isdigit ((unsigned char) line[at - 2]) ||
        !isdigit ((unsigned char) line[at - 3]) || !isdigit ((unsigned char) line[at - 5]) ||
        !isdigit ((unsigned char) line[at]) || !isdigit ((unsigned char) line[at + 1]))
        return 0;
    at += 2;
    while (at < len && (line[at] == ' ' || line[at] == '\t')) at++;
    if (at < len && (line[at] == '+' || line[at] == '-')) {
        if (line[at] == '-') return 0;
        at++;
    }
    int year = 0;
    for (; at < len && isdigit ((unsigned char) line[at]) && year < 100000; at++)
        year = year * 10 + line[at] - '0';
    return year > 90;
}

/* How long the name of a header at the beginning of LINE is, or 0. */
static size_t
git_am_header_name (const char *line, size_t len)
{
    size_t n = 0;
    while (n < len && line[n] > 32 && line[n] < 127 && line[n] != ':') n++;
    return n && n < len && line[n] == ':' ? n : 0;
}

/* Is this text a letter or a box of them? */
static int
git_am_is_box (const char *text, size_t len)
{
    size_t at = 0;
    while (at < len && git_am_blank (text[at])) at++;
    if (at == len) {
        /* Lines with nothing in them say nothing, but one of blanks is a header
           that goes on. */
        while (at && strchr ("\r\n", text[at - 1])) at--;
        return at > 0;
    }
    if (len - at >= 5 && !memcmp (text + at, "From ", 5)) return 1;
    /* From the line on that is not blank, with what stands in front of it. */
    while (at && text[at - 1] != '\n') at--;
    if (at) return 1;
    while (at < len) {
        const char *nl = memchr (text + at, '\n', len - at);
        size_t size = nl ? (size_t) (nl - text) - at : len - at;
        if (size && text[at + size - 1] == '\r') size--;
        if (!size) return at > 0;
        int folded = text[at] == ' ' || text[at] == '\t';
        if (!folded && !git_am_header_name (text + at, size)) return 0;
        if (!nl) break;
        at = (size_t) (nl - text) + 1;
    }
    return len > 0;
}

/* ---- words and lines ---------------------------------------------------- */

static int
git_am_hex (int c)
{
    return isdigit (c) ? c - '0' : isxdigit (c) ? tolower (c) - 'a' + 10 : -1;
}

/* Quoted-printable; in a header an underscore is a blank. */
static void
git_am_quoted (struct git_text *out, const char *s, size_t len, int header)
{
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '=' && i + 1 < len) {
            int high, low;
            if (s[i + 1] == '\n') { i++; continue; }
            if (i + 2 < len && (high = git_am_hex ((unsigned char) s[i + 1])) >= 0 &&
                (low = git_am_hex ((unsigned char) s[i + 2])) >= 0) {
                c = (char) (high << 4 | low);
                i += 2;
            }
        } else if (c == '_' && header) c = ' ';
        git_text_add (out, &c, 1);
    }
}

/* Base64, whose rest is carried from line to line in HELD and BITS. */
static void
git_am_base64 (struct git_text *out, const char *s, size_t len, unsigned *held, int *bits)
{
    static const char digits[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < len; i++) {
        const char *at = s[i] ? strchr (digits, s[i]) : NULL;
        if (s[i] == '=') { *bits = 0; *held = 0; }
        if (!at) continue;
        *held = (*held << 6 | (unsigned) (at - digits)) & 0xfffff;
        *bits += 6;
        if (*bits >= 8) {
            char c = (char) (*held >> (*bits -= 8) & 0xff);
            git_text_add (out, &c, 1);
        }
    }
}

/* Take what is after FROM in TEXT into UTF-8. */
static int
git_am_to_utf8 (struct git_text *text, size_t from, const char *charset)
{
    unsigned char *out = NULL;
    size_t len = 0;
    if (!charset || !*charset || git_is_utf8 (charset) || text->n == from) return 0;
    int ascii = !strcasecmp (charset, "us-ascii"), more = 0;
    for (size_t i = from; ascii && i < text->n; i++) more |= text->s[i] & 0x80;
    if (ascii && !more) return 0;
    if (ascii || git_reencode (charset, 1, (unsigned char *) text->s + from, text->n - from, &out,
                      &len) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: cannot convert from %s to UTF-8\n", charset);
        return -1;
    }
    text->n = from;
    git_text_add (text, (char *) out, len);
    free (out);
    return 0;
}

/* The encoded words of a header. Blanks between two of them do not count. */
static int
git_am_words (const char *s, struct git_text *out)
{
    size_t kept = 0;
    int after = 0;
    const char *at = s;
    git_text_put (out, "");
    while ((at = strstr (at, "=?"))) {
        const char *charset = at + 2, *how = strchr (charset, '?');
        if (!how) return -1;
        const char *data = how[1] && how[2] == '?' ? how + 3 : NULL;
        const char *end = data ? strstr (data, "?=") : NULL;
        /* A word that began has to end. */
        if (!end) return -1;
        size_t gap = (size_t) (at - s) - kept;
        if (!after || strspn (s + kept, " \t\n") < gap) git_text_add (out, s + kept, gap);
        char name[64];
        snprintf (name, sizeof name, "%.*s", (int) (how - charset), charset);
        size_t from = out->n;
        unsigned held = 0;
        int bits = 0;
        if (tolower ((unsigned char) how[1]) == 'q')
            git_am_quoted (out, data, (size_t) (end - data), 1);
        else if (tolower ((unsigned char) how[1]) == 'b')
            git_am_base64 (out, data, (size_t) (end - data), &held, &bits);
        else return -1;
        if (git_am_to_utf8 (out, from, name) < 0) return -1;
        at = end + 2;
        kept = (size_t) (at - s);
        after = 1;
    }
    git_text_put (out, s + kept);
    return 0;
}

/* One blank where there are several, and none at the ends. */
static void
git_am_blanks (char *s)
{
    size_t n = 0;
    for (const char *p = s; *p; p++) {
        if (!git_am_blank (*p)) s[n++] = *p;
        else if (n && s[n - 1] != ' ') s[n++] = ' ';
    }
    if (n && s[n - 1] == ' ') n--;
    s[n] = '\0';
}

/* Without "Re:" and what stands in brackets before it. KEEP is for -k, which
   leaves all of it, and --keep-non-patch, by which only brackets with PATCH go. */
static void
git_am_subject (char *s, int keep)
{
    char *at = s;
    if (keep == 'k') return;
    for (;;) {
        char *end;
        if (*at == ' ' || *at == '\t' || *at == ':') at++;
        else if ((*at == 'r' || *at == 'R') && (at[1] == 'e' || at[1] == 'E') && at[2] == ':')
            at += 3;
        else if (*at == '[' && (end = strchr (at, ']'))) {
            if (keep) {
                char *patch = strstr (at, "PATCH");
                if (!patch || patch > end) break;
            }
            at = end + 1;
        } else break;
    }
    memmove (s, at, strlen (at) + 1);
    git_am_blanks (s);
}

/* Who a letter is from, as a name and an address. */
static void
git_am_sender (const char *from, char *name, size_t name_size, char *mail, size_t mail_size)
{
    char *s = xmalloc (strlen (from) + 1);
    size_t n = 0;
    int quoted = 0, inside = 0;
    /* What is in quotation marks is a name too, without the marks. */
    for (const char *p = from; *p; p++) {
        if (*p == '(' || *p == ')') inside = *p == '(';
        if (*p == '"' && !inside) { quoted = !quoted; continue; }
        if (quoted && *p == '\\' && p[1]) p++;
        s[n++] = *p;
    }
    s[n] = '\0';
    char *at = strchr (s, '@'), *first = at, *last = at;
    if (!at) {
        /* Without an @ it takes the brackets to make an address. */
        first = strchr (s, '<');
        last = first ? strchr (first, '>') : NULL;
        if (!last) { free (s); return; }
        first++;
    }
    while (at && first > s && !git_am_blank (first[-1]) &&
           !strchr ("<>()", first[-1]))
        first--;
    while (at && *last && !git_am_blank (*last) && !strchr ("<>()", *last)) last++;
    snprintf (mail, mail_size, "%.*s", (int) (last - first), first);
    if (first > s && first[-1] == '<') first--;
    if (*last == '>') last++;
    memmove (first, last, strlen (last) + 1);
    git_am_blanks (s);
    n = strlen (s);
    char *shown = s;
    if (n > 1 && *s == '(' && s[n - 1] == ')') { s[n - 1] = '\0'; shown++; }
    if (!*shown || strlen (shown) > 60 || strpbrk (shown, "@<>")) shown = mail;
    /* Such characters are not kept at the ends of a name. */
    static const char ends[] = " ,:;<>\"\\'";
    shown += strspn (shown, ends);
    for (n = strlen (shown); n && strchr (ends, shown[n - 1]); ) n--;
    snprintf (name, name_size, "%.*s", (int) n, shown);
    free (s);
}

/* ---- a letter ----------------------------------------------------------- */

struct git_am_reader {
    const char *at, *end;
    char *from, *subject, *date;            /* as they were written, or NULL */
    char *id;                               /* of the letter, for -m */
    const struct git_am_how *how;
    char charset[64];
    int coding;                             /* 0, 'q' or 'b' */
    char *bounds[8];
    int n_bounds;
    int stage;                              /* 0 before the text, 1 in it, 2 patch */
    int inner;                              /* a header was at the top of the text */
    char *folding;                          /* and may go on in the next line */
    struct git_text text, patch, rest;
    unsigned held;
    int bits, wrong, returns;
    int flowed;                             /* 1 for format=flowed, 2 with delsp=yes */
    struct git_text open;                   /* a flowed line that goes on in the next */
};

static int
git_am_line (struct git_am_reader *in, const char **line, size_t *len)
{
    if (in->at >= in->end) return 0;
    const char *nl = memchr (in->at, '\n', (size_t) (in->end - in->at));
    *line = in->at;
    *len = nl ? (size_t) (nl - in->at) + 1 : (size_t) (in->end - in->at);
    in->at += *len;
    return 1;
}

/* What NAME= says in the value of a header, for the caller to free. */
static char *
git_am_attribute (const char *value, const char *name)
{
    const char *at = strcasestr (value, name);
    if (!at) return NULL;
    at += strlen (name);
    size_t len = *at == '"' ? strcspn (++at, "\"") : strcspn (at, "; \t");
    return strndup (at, len);
}

/* Take header LINE of the letter or of a part of it. */
static void
git_am_header (struct git_am_reader *in, const char *line, int part)
{
    size_t name = git_am_header_name (line, strlen (line));
    const char *value = line + name + 1 + strspn (line + name + 1, " \t");
    char **keep = NULL;
#define IS(word) (name == sizeof word - 1 && !strncasecmp (line, word, name))
    if (!part && IS ("From")) keep = &in->from;
    else if (!part && IS ("Subject")) keep = &in->subject;
    else if (!part && IS ("Date")) keep = &in->date;
    else if (!part && IS ("Message-ID")) keep = &in->id;
    else if (IS ("Content-Transfer-Encoding"))
        in->coding = strcasestr (value, "base64") ? 'b'
                   : strcasestr (value, "quoted-printable") ? 'q' : 0;
    else if (IS ("Content-Type")) {
        char *charset = git_am_attribute (value, "charset=");
        char *bound = git_am_attribute (value, "boundary=");
        char *format = git_am_attribute (value, "format=");
        char *delsp = git_am_attribute (value, "delsp=");
        in->flowed = !format || strcasecmp (format, "flowed") ? 0
                     : delsp && !strcasecmp (delsp, "yes") ? 2 : 1;
        free (format);
        free (delsp);
        if (charset) snprintf (in->charset, sizeof in->charset, "%s", charset);
        free (charset);
        if (bound && *bound &&
            in->n_bounds < (int) (sizeof in->bounds / sizeof *in->bounds))
            in->bounds[in->n_bounds++] = bound;
        else free (bound);
    }
#undef IS
    if (keep) {
        struct git_text whole = { NULL, 0, 0 };
        if (git_am_words (value, &whole) < 0) in->wrong = 1;
        free (*keep);
        *keep = whole.s;
    }
}

/* The headers down to a blank line, or to a line that is none. */
static void
git_am_headers (struct git_am_reader *in, int part)
{
    struct git_text held = { NULL, 0, 0 };
    const char *line;
    size_t len;
    while (git_am_line (in, &line, &len)) {
        size_t size = len;
        while (size && (line[size - 1] == '\n' || line[size - 1] == '\r')) size--;
        if (held.n && size && (*line == ' ' || *line == '\t')) {
            git_text_put (&held, " ");
            size_t skip = 0;
            while (skip < size && git_am_blank (line[skip])) skip++;
            git_text_add (&held, line + skip, size - skip);
            continue;
        }
        if (held.n) git_am_header (in, held.s, part);
        held.n = 0;
        if (!size) break;
        if (!git_am_header_name (line, size)) { in->at = line; break; }
        git_text_add (&held, line, size);
    }
    if (held.n) git_am_header (in, held.s, part);
    free (held.s);
}

/* Does the patch begin with this line? */
static int
git_am_patch_begins (const char *line, size_t len)
{
    if (len > 6 && !memcmp (line, "diff -", 6)) return 1;
    if (len > 7 && !memcmp (line, "Index: ", 7)) return 1;
    if (len < 4 || memcmp (line, "---", 3)) return 0;
    if (line[3] == ' ' && len > 4 && !git_am_blank (line[4])) return 1;
    for (size_t i = 3; i < len; i++)
        if (line[i] == '\n') return 1;
        else if (!git_am_blank (line[i])) return 0;
    return 1;
}

/* A line along which to cut: at least a third of it is dashes, and it has a
   pair of scissors. */
static int
git_am_scissors (const char *line, size_t len)
{
    size_t cut = 0, seen = 0, scissors = 0, first = 0, last = 0;
    int along = 0;
    for (size_t i = 0; i < len; i++) {
        if (git_am_blank (line[i])) { if (along) seen++, cut++; continue; }
        if (!along && !seen) first = i;
        last = i;
        int pair = i + 1 < len && (!memcmp (line + i, ">8", 2) || !memcmp (line + i, "8<", 2) ||
                                   !memcmp (line + i, ">%", 2) || !memcmp (line + i, "%<", 2));
        if (pair) {
            along = 1;
            cut += 2;
            scissors += 2;
            seen += 2;
            last = ++i;
            continue;
        }
        along = line[i] == '-';
        cut += along;
        seen++;
    }
    size_t shown = last - first + 1;
    return scissors && shown >= 8 && shown < cut * 3 && scissors < cut;
}

/* One line of the text as it is after decoding. */
static void
git_am_take (struct git_am_reader *in, const char *line, size_t len)
{
    if (in->wrong) return;
    if (in->stage == 2) { git_text_add (&in->patch, line, len); return; }
    struct git_text now = { NULL, 0, 0 };
    git_text_add (&now, line, len);
    if (in->stage == 1 && git_am_to_utf8 (&now, 0, in->charset) < 0) { in->wrong = 1; free (now.s); return; }
    if (in->stage == 0) {
        size_t size = now.n;
        while (size && git_am_blank (now.s[size - 1])) size--;
        int indented = now.n && (*now.s == ' ' || *now.s == '\t');
        if (!size && !indented) {
            if (in->inner) in->stage = 1;
            in->folding = NULL;
            free (now.s);
            return;
        }
        char **keep = !strncasecmp (now.s, "From:", 5) ? &in->from
                    : !strncasecmp (now.s, "Subject:", 8) ? &in->subject
                    : !strncasecmp (now.s, "Date:", 5) ? &in->date : NULL;
        int patch = !strncmp (now.s, "[PATCH]", 7);
        /* Blanks at the end count when the header goes on. */
        size_t whole_line = now.n;
        while (whole_line && strchr ("\r\n", now.s[whole_line - 1])) whole_line--;
        if (in->folding && indented) {
            struct git_text whole = { NULL, 0, 0 };
            now.s[whole_line] = '\0';
            git_text_printf (&whole, "%s%s", in->folding, now.s);
            free (*(in->folding == in->from ? &in->from : in->folding == in->date
                    ? &in->date : &in->subject));
            if (in->folding == in->from) in->from = whole.s;
            else if (in->folding == in->date) in->date = whole.s;
            else in->subject = whole.s;
            in->folding = whole.s;
            free (now.s);
            return;
        }
        /* Each header counts once, and a second one is text; a line that begins
           with [PATCH] always is the subject. */
        int which = keep == &in->from ? 2 : keep == &in->date ? 4 : 1;
        if (patch || (keep && !(in->inner & which))) {
            const char *value = patch ? now.s : strchr (now.s, ':') + 1;
            if (patch) keep = &in->subject;
            now.s[whole_line] = '\0';
            free (*keep);
            in->folding = *keep = strdup (value + strspn (value, " \t"));
            in->inner |= which;
            free (now.s);
            return;
        }
        in->stage = 1;
        if (git_am_to_utf8 (&now, 0, in->charset) < 0) { in->wrong = 1; free (now.s); return; }
    }
    if (in->how->scissors && git_am_scissors (now.s, now.n)) {
        /* The letter begins anew behind it. */
        in->text.n = 0;
        in->inner = in->stage = 0;
        in->folding = NULL;
        free (now.s);
        return;
    }
    if (git_am_patch_begins (line, len)) {
        in->stage = 2;
        git_text_add (&in->patch, line, len);
    } else git_text_add (&in->text, now.s, now.n);
    free (now.s);
}

/* Undo what format=flowed did: a blank was put before lines that begin with one,
   and a line with a blank at its end goes on in the next. "-- " stands alone. */
static void
git_am_unflow (struct git_am_reader *in, const char *line, size_t len)
{
    size_t size = len;
    if (in->flowed) {
        if (size && line[size - 1] == '\n') size--;
        if (size < len && size && line[size - 1] == '\r') size--;
        int signature = size == 3 && !memcmp (line, "-- ", 3);
        if (size && *line == ' ') line++, size--, len--;
        if (size && line[size - 1] == ' ' && !signature) {
            git_text_add (&in->open, line, size - (in->flowed == 2));
            return;
        }
        if (signature && in->open.n) {
            /* What waited is passed on as it is, and does not take this in. */
            struct git_text before = in->open;
            memset (&in->open, 0, sizeof in->open);
            git_am_take (in, before.s, before.n);
            free (before.s);
        }
    }
    if (!in->open.n) { git_am_take (in, line, len); return; }
    struct git_text whole = in->open;
    memset (&in->open, 0, sizeof in->open);
    git_text_add (&whole, line, len);
    git_am_take (in, whole.s, whole.n);
    free (whole.s);
}

/* Whole lines go on from what a coding made; WHOLE is for the last. */
static void
git_am_flow (struct git_am_reader *in, int whole)
{
    size_t from = 0;
    while (from < in->rest.n) {
        const char *nl = memchr (in->rest.s + from, '\n', in->rest.n - from);
        if (!nl && !whole) break;
        size_t len = nl ? (size_t) (nl - in->rest.s) + 1 - from : in->rest.n - from;
        if (!in->flowed && len > 1 && in->rest.s[from + len - 2] == '\r') {
            in->returns = 1;
            if (in->how->quoted_cr == 's') {
                in->rest.s[from + len - 2] = '\n';
                git_am_unflow (in, in->rest.s + from, len - 1);
                from += len;
                continue;
            }
        }
        git_am_unflow (in, in->rest.s + from, len);
        from += len;
    }
    if (from) memmove (in->rest.s, in->rest.s + from, in->rest.n -= from);
}

/* The bound of a part: 1, or 2 for the last. */
static int
git_am_bound (const struct git_am_reader *in, const char *line, size_t len)
{
    if (!in->n_bounds || len < 3 || memcmp (line, "--", 2)) return 0;
    const char *bound = in->bounds[in->n_bounds - 1];
    size_t size = strlen (bound);
    if (len - 2 < size || memcmp (line + 2, bound, size)) return 0;
    return len - 2 - size >= 2 && !memcmp (line + 2 + size, "--", 2) ? 2 : 1;
}

/* From one part to the next. Returns 0 at the end of the letter. */
static int
git_am_next_part (struct git_am_reader *in, int bound)
{
    /* A flowed line that is not complete goes on in the next part. */
    if (!in->flowed) git_am_flow (in, 1);
    else if (in->rest.n) git_text_add (&in->open, in->rest.s, in->rest.n);
    in->rest.n = 0;
    in->held = 0;
    in->bits = 0;
    const char *line;
    size_t len;
    while (bound != 1) {
        if (bound == 2) {
            free (in->bounds[--in->n_bounds]);
            if (!in->n_bounds) {
                git_am_unflow (in, "\n", 1);
                return 0;
            }
        }
        if (!git_am_line (in, &line, &len)) return 0;
        bound = git_am_bound (in, line, len);
    }
    in->coding = 0;
    *in->charset = '\0';
    git_am_headers (in, 1);
    return 1;
}

static void
git_am_body (struct git_am_reader *in)
{
    const char *line;
    size_t len;
    if (in->n_bounds && !git_am_next_part (in, 0)) return;
    for (int first = 1; git_am_line (in, &line, &len); first = 0) {
        int bound = first ? 0 : git_am_bound (in, line, len);
        if (bound) {
            if (!git_am_next_part (in, bound)) return;
            first = 1;
            if (!git_am_line (in, &line, &len)) return;
        }
        if (in->coding && in->open.n) {
            /* What waits for the next line stands in front of what is decoded. */
            git_text_add (&in->open, in->rest.s, in->rest.n);
            struct git_text held = in->rest;
            in->rest = in->open;
            in->open = held;
            in->open.n = 0;
        }
        if (in->coding == 'q') git_am_quoted (&in->rest, line, len, 0);
        else if (in->coding == 'b')
            git_am_base64 (&in->rest, line, len, &in->held, &in->bits);
        else git_text_add (&in->rest, line, len);
        git_am_flow (in, 0);
    }
    git_am_flow (in, 1);
}

/* Put the author together as a commit has it, or say what is wrong with it. */
static void
git_am_author (struct git_am_mail *mail)
{
    char stamp[128] = "";
    *mail->wrong = '\0';
    if (!*mail->date) {
        time_t now = time (NULL);
        struct tm tm;
        char zone[16];
        strftime (zone, sizeof zone, "%z", localtime_r (&now, &tm));
        snprintf (stamp, sizeof stamp, "%lld %s", (long long) now, zone);
    } else if (bgit_date_raw (mail->date, stamp, sizeof stamp) < 0)
        snprintf (mail->wrong, sizeof mail->wrong, "invalid date format: %s", mail->date);
    if (!*mail->name)
        snprintf (mail->wrong, sizeof mail->wrong, "empty ident name (for <%s>) not allowed",
                  mail->mail);
    snprintf (mail->author, sizeof mail->author, "%s <%s> %s", mail->name, mail->mail, stamp);
}

/* Read a letter. Returns 0, or -1 after saying what is wrong with it. */
static int
git_am_read (const char *text, size_t len, const struct git_am_how *how,
             struct git_am_mail *out)
{
    struct git_am_reader in;
    memset (&in, 0, sizeof in);
    in.how = how;
    memset (out, 0, sizeof *out);
    in.at = text;
    in.end = text + len;
    if (len > 5 && !memcmp (text, "From ", 5)) {
        const char *line;
        size_t size;
        git_am_line (&in, &line, &size);
    }
    while (in.at < in.end && git_am_blank (*in.at)) in.at++;
    git_am_headers (&in, 0);
    git_am_body (&in);
    if (in.open.n) git_am_take (&in, in.open.s, in.open.n);

    struct git_text subject = { NULL, 0, 0 }, from = { NULL, 0, 0 }, said = { NULL, 0, 0 };
    /* Those of the text were put together line by line and are still as written. */
    char *held = NULL, *said_there[] = { in.inner & 1 ? in.subject : NULL,
                                         in.inner & 2 ? in.from : NULL,
                                         in.inner & 4 ? in.date : NULL };
    for (int i = 0; i < 3; i++)
        for (size_t n = said_there[i] ? strlen (said_there[i]) : 0;
             n && git_am_blank (said_there[i][n - 1]); )
            said_there[i][--n] = '\0';
    for (int i = 0; i < 3; i++)
        if (said_there[i]) {
            size_t blank = strspn (said_there[i], " \t");
            memmove (said_there[i], said_there[i] + blank, strlen (said_there[i]) - blank + 1);
        }
    if (!in.wrong) {
        struct git_text date = { NULL, 0, 0 };
        if (in.inner & 4) {
            in.wrong = git_am_words (in.date, &date) < 0;
            held = in.date;
            in.date = date.s;
        }
        if (in.inner & 1) in.wrong |= git_am_words (in.subject, &subject) < 0;
        else git_text_put (&subject, in.subject ? in.subject : "");
        if (in.inner & 2) in.wrong |= git_am_words (in.from, &from) < 0;
        else git_text_put (&from, in.from ? in.from : "");
    }
    free (held);
    int rc = 0;
    if (in.wrong) rc = git_fatal ("could not parse patch");
    else {
        char name[4096] = "", mail[4096] = "";
        git_am_subject (subject.s, how->keep);
        git_text_printf (&said, "%s\n\n", subject.s);
        if (in.text.n) git_text_add (&said, in.text.s, in.text.n);
        git_text_add (&said, "\n", 1);          /* the last line may lack its own */
        size_t clean = git_message_clean (said.s, said.n, 0);
        if (clean == 1 && *said.s == '\n') said.s[clean = 0] = '\0';
        if (how->message_id && in.id) {
            /* The subject is a paragraph by itself, else it is just one line more. */
            size_t worded = in.text.n, lines = 0;
            while (worded && git_am_blank (in.text.s[worded - 1])) lines += in.text.s[--worded] == '\n';
            said.n = clean;
            git_text_printf (&said, "%sMessage-ID: %s\n", (worded && lines < 2) || !clean ? "" : "\n", in.id);
            clean = said.n;
        }
        out->message_len = clean;
        out->message = said.s;
        said.s = NULL;
        snprintf (out->subject, sizeof out->subject, "%.*s",
                  (int) strcspn (out->message, "\n"), out->message);
        git_text_put (&in.patch, "");
        out->patch = in.patch.s;
        out->patch_len = in.patch.n;
        in.patch.s = NULL;
        git_am_sender (from.s, name, sizeof name, mail, sizeof mail);
        if (in.flowed) {
            fflush (stdout);
            fprintf (stderr, "warning: Patch sent with format=flowed; space at the end of "
                             "lines might be lost.\n");
        }
        if (in.returns && how->quoted_cr != 'n' && how->quoted_cr != 's') {
            fflush (stdout);
            fprintf (stderr, "warning: quoted CRLF detected\n");
        }
        if (strlen (name) + 1 >= sizeof name || strlen (mail) + 1 >= sizeof mail)
            rc = git_fatal ("the name of the sender is too long");
        snprintf (out->name, sizeof out->name, "%s", name);
        snprintf (out->mail, sizeof out->mail, "%s", mail);
        snprintf (out->date, sizeof out->date, "%s", in.date ? in.date : "");
        git_am_author (out);
    }
    free (subject.s);
    free (from.s);
    free (in.from);
    free (in.subject);
    free (in.date);
    free (in.id);
    free (in.text.s);
    free (in.patch.s);
    free (in.rest.s);
    free (in.open.s);
    while (in.n_bounds) free (in.bounds[--in.n_bounds]);
    if (rc) git_am_release (out);
    return rc ? -1 : 0;
}

/* Write the letters of TEXT down one by one, from number *LAST + 1 on. A text
   that does not begin with a From line is one letter, whatever is in it. */
static int
git_am_split (git_context *ctx, const char *text, size_t len, int single, int keep_cr,
              long *last)
{
    size_t start = 0;
    while (start < len && git_am_blank (text[start])) start++;
    if (single && start == len) len = start = 0;
    int box = !single && len - start >= 5 && !memcmp (text + start, "From ", 5);
    /* A patch with nothing in it is a letter, too, for git to complain of. */
    while (start < len || (single && !len)) {
        char name[64], path[4096];
        snprintf (name, sizeof name, "%04ld", ++*last);
        git_am_state_path (ctx, name, path, sizeof path);
        FILE *f = fopen (path, "w");
        if (!f) return -1;
        size_t at = start;
        do {
            const char *nl = memchr (text + at, '\n', len - at);
            size_t size = nl ? (size_t) (nl - text) + 1 - at : len - at;
            int returns = !keep_cr && size > 1 && nl && text[at + size - 2] == '\r';
            fwrite (text + at, 1, size - (returns ? 2 : 0), f);
            if (returns) fputc ('\n', f);
            at += size;
        } while (at < len && !(box && git_am_from_line (text + at,
                                                        strcspn (text + at, "\n"))));
        start = at;
        int bad = ferror (f);
        if (fclose (f) || bad) return -1;
        if (!len) break;
    }
    return 0;
}

/* ---- other forms of a letter -------------------------------------------- */

/* A line of TEXT from AT on, for the caller to free; AT goes behind it. */
static char *
git_am_text_line (const char *text, size_t len, size_t *at)
{
    if (*at >= len) return NULL;
    const char *nl = memchr (text + *at, '\n', len - *at);
    size_t size = nl ? (size_t) (nl - text) - *at : len - *at;
    /* The line may have a NUL byte in it, so it is not a matter for strndup. */
    char *line = xmalloc (size + 1);
    memcpy (line, text + *at, size);
    line[size] = '\0';
    *at += size + (nl != NULL);
    return line;
}

/* What the text is: 'm' letters, 'h' an export of Mercurial, 's' a patch of
   StGit, 'q' a list of these, or 0. */
static int
git_am_format (const char *text, size_t len)
{
    size_t at = 0;
    char *line[3] = { NULL, NULL, NULL };
    int what = 0;
    for (int i = 0; i < 3; i++) {
        size_t from = at;
        line[i] = git_am_text_line (text, len, &at);
        size_t size = at - from - (at > from && text[at - 1] == '\n');
        if (line[i] && size && line[i][size - 1] == '\r') line[i][size - 1] = '\0';
    }
    if (!line[0]) ;
    else if (!strncmp (line[0], "From ", 5) || !strncmp (line[0], "From: ", 6)) what = 'm';
    else if (!strncmp (line[0], "# This series applies on GIT commit", 35)) what = 'q';
    else if (!strcmp (line[0], "# HG changeset patch")) what = 'h';
    else if (*line[0] && line[1] && !*line[1] && line[2] &&
             (!strncmp (line[2], "From:", 5) || !strncmp (line[2], "Author:", 7) ||
              !strncmp (line[2], "Date:", 5))) what = 's';
    else if (git_am_is_box (text, len)) what = 'm';
    for (int i = 0; i < 3; i++) free (line[i]);
    return what;
}

/* Put one patch of Mercurial or StGit into the form of a letter. */
static int
git_am_convert (int format, const char *text, size_t len, struct git_text *out)
{
    size_t at = 0, before = 0;
    char *line;
    int titled = 0;
    git_text_put (out, "");
    while ((line = git_am_text_line (text, len, &at))) {
        int more = 1;
        if (format == 'h') {
            if (!strncmp (line, "# User ", 7)) git_text_printf (out, "From: %s\n", line + 7);
            else if (!strncmp (line, "# Date ", 7)) {
                char *end, *zone;
                errno = 0;
                long long when = strtoll (line + 7, &end, 10);
                long west = *end == ' ' ? strtol (end + 1, &zone, 10) : 0;
                if (end == line + 7 || errno || *end != ' ' || zone == end + 1 || *zone) {
                    free (line);
                    fflush (stdout);
                    fprintf (stderr, "error: invalid Date line\n");
                    return -1;
                }
                long away = labs (west);
                git_text_printf (out, "Date: %lld %c%02ld%02ld\n", when, west > 0 ? '-' : '+',
                                 away / 3600, away % 3600 / 60);
            } else if (strncmp (line, "# ", 2)) more = 0;
        } else if (!line[strspn (line, " \t\r")]) ;
        else if (!strncmp (line, "Author:", 7)) git_text_printf (out, "From:%s\n", line + 7);
        else if (!strncmp (line, "From", 4) || !strncmp (line, "Date", 4))
            git_text_printf (out, "%s\n", line);
        else if (!titled) {
            git_text_printf (out, "Subject: %s\n", line);
            titled = 1;
        } else more = 0;
        free (line);
        if (!more) break;
        before = at;
    }
    git_text_put (out, "\n");
    if (before < len) git_text_add (out, text + before, len - before);
    return 0;
}

/* Undo the quoting of lines that begin with "From " in a box of the form
   mboxrd, where each has one more ">". */
static size_t
git_am_unquote (char *text, size_t len)
{
    size_t to = 0;
    for (size_t at = 0; at < len; ) {
        const char *nl = memchr (text + at, '\n', len - at);
        size_t size = nl ? (size_t) (nl - text) + 1 - at : len - at, marks = 0;
        while (marks < size && text[at + marks] == '>') marks++;
        int quoted = marks && size - marks >= 5 && !memcmp (text + at + marks, "From ", 5);
        memmove (text + to, text + at + quoted, size - (size_t) quoted);
        to += size - (size_t) quoted;
        at += size;
    }
    return to;
}

/* ---- the command -------------------------------------------------------- */

struct git_am {
    git_context *ctx;
    long next, last;
    int quiet, signoff, threeway;
    int empty;                   /* what to do without a patch: 0, 'd' or 'k' */
    struct git_am_how how;
    WORD_LIST *options;          /* those that are for git apply */
    const char *advice;          /* what to say when it stops, or NULL */
    int committer_date;          /* the author's is the committer's too */
    int unverified;              /* run no hook that may refuse */
    int again;                   /* the next letter was read before */
    int ignore_date;             /* the author's date is the time of the commit */
    int rebasing;                /* for git rebase: a letter names a commit */
    int fresh;                   /* it has only begun: there is nothing to go back to */
};

/* What becomes of a letter is kept in the files git has for it, so that either
   can go on where the other has stopped: lines NAME='VALUE' for the author, and
   the message by itself. */
static int
git_am_keep (git_context *ctx, const struct git_am_mail *mail)
{
    static const char *const names[] = { "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
                                         "GIT_AUTHOR_DATE" };
    const char *const values[] = { mail->name, mail->mail, mail->date };
    struct git_text text = { NULL, 0, 0 };
    for (int i = 0; i < 3; i++) {
        git_text_printf (&text, "%s=", names[i]);
        git_setting_quoted (&text, values[i], strlen (values[i]));
        git_text_put (&text, "\n");
    }
    int rc = git_am_state_write (ctx, "author-script", text.s) < 0 ||
             git_am_state_put (ctx, "final-commit", mail->message, mail->message_len) < 0;
    free (text.s);
    return rc ? -1 : 0;
}

static int
git_am_kept (git_context *ctx, struct git_am_mail *mail)
{
    static const char *const names[] = { "GIT_AUTHOR_NAME=", "GIT_AUTHOR_EMAIL=",
                                         "GIT_AUTHOR_DATE=" };
    char *const values[] = { mail->name, mail->mail, mail->date };
    const size_t sizes[] = { sizeof mail->name, sizeof mail->mail, sizeof mail->date };
    char path[4096];
    unsigned char *text = NULL;
    size_t len = 0;
    int found = 0;
    memset (mail, 0, sizeof *mail);
    git_am_state_path (ctx, "author-script", path, sizeof path);
    if (bgit_state_slurp (path, &text, &len) < 0) return -1;
    char *script = git_message_room ((char *) text, len);
    for (const char *at = script; at && *at; ) {
        int which = 0;
        while (which < 3 && strncmp (at, names[which], strlen (names[which]))) which++;
        if (which == 3) break;
        at += strlen (names[which]);
        size_t n = 0;
        for (int quoted = 0; *at && (quoted || *at != '\n'); at++) {
            if (*at == '\'') { quoted = !quoted; continue; }
            if (*at == '\\' && !quoted && at[1]) at++;
            if (n + 1 < sizes[which]) values[which][n++] = *at;
        }
        values[which][n] = '\0';
        found |= 1 << which;
        if (*at) at++;
    }
    free (script);
    git_am_state_path (ctx, "final-commit", path, sizeof path);
    if (found != 7 || bgit_state_slurp (path, &text, &mail->message_len) < 0) return -1;
    if (!(mail->message = git_message_room ((char *) text, mail->message_len))) return -1;
    snprintf (mail->subject, sizeof mail->subject, "%.*s",
              (int) strcspn (mail->message, "\n"), mail->message);
    git_am_author (mail);
    return 0;
}

/* Run a hook before the commit of a letter. What it changes in the index is
   not taken: am goes on from what it had, as Git's does. BETWEEN is a hook that
   runs when there is another letter, and has no say. */
static int
git_am_hook (git_context *ctx, const char *name, const char *const *args, int between)
{
    if (!git_hook_there (ctx, name)) return git_run_hook (ctx, name, args, NULL, 0, NULL);
    bgit_index_entry *had = NULL;
    size_t n = 0;
    char path[4096];
    struct stat now;
    if (git_index_load (ctx, &had, &n) < 0) return 1;
    struct stat before = git_index_seen;
    int rc = git_run_hook (ctx, name, args, NULL, 0, NULL);
    memset (&now, 0, sizeof now);
    if ((!rc || between) && git_index_path (ctx, path, sizeof path) == 0) {
        git_index_take (ctx);
        if (stat (path, &now) < 0) memset (&now, 0, sizeof now);
        if (!git_index_same (&now, &before) && git_index_store (ctx, had, n) < 0) rc = 1;
    }
    bgit_index_free_entries (had, n);
    return rc;
}

/* What a commit was replaced with, for the hook at the end of a rebase. */
static int
git_am_replaced (struct git_am *am)
{
    char was[64], now[41], path[4096], line[96];
    if (git_am_state_read (am->ctx, "original-commit", was, sizeof was) < 0 ||
        bgit_ref_resolve (&am->ctx->repo, "HEAD", now, NULL) < 0) return 0;
    git_am_state_path (am->ctx, "rewritten", path, sizeof path);
    int fd = open (path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    int len = snprintf (line, sizeof line, "%.40s %s\n", was, now);
    int bad = fd < 0 || write (fd, line, (size_t) len) != len;
    if (fd >= 0 && close (fd) < 0) bad = 1;
    return bad ? git_fatal ("could not write the state of am"), -1 : 0;
}

/* Write the commit of a letter with the dates that were asked for. */
static int
git_am_record (struct git_am *am, const char *author, const char *message, size_t len,
               const char *subject)
{
    char now[1200], when[1024];
    const char *stamp;
    if (memchr (message, '\0', len)) {
        fflush (stdout);
        fprintf (stderr, "error: a NUL byte in commit log message not allowed.\n");
        git_fatal ("failed to write commit object");
        return -1;
    }
    if (am->ignore_date) {
        time_t at = time (NULL);
        struct tm tm;
        char zone[16];
        const char *end = strrchr (author, '>');
        strftime (zone, sizeof zone, "%z", localtime_r (&at, &tm));
        snprintf (now, sizeof now, "%.*s %lld %s", (int) (end ? end - author + 1 : 0), author,
                  (long long) at, zone);
        author = now;
    }
    if (!am->unverified && git_am_hook (am->ctx, "pre-applypatch", NULL, 0)) return 1;
    git_am_committed = NULL;
    if (am->committer_date && (stamp = strrchr (author, '>')) && stamp[1]) {
        snprintf (when, sizeof when, "%s", stamp + 2);
        git_am_committed = when;
    }
    char action[1100];
    snprintf (action, sizeof action, "%s (pick)", git_action ("rebase"));
    int rc = git_am_commit (am->ctx, author, message, subject, am->rebasing ? action : git_action ("am"));
    git_am_committed = NULL;
    if (!rc && am->rebasing) rc = git_am_replaced (am);
    if (!rc && am->next < am->last) git_am_hook (am->ctx, "post-applypatch", NULL, 1);
    else if (!rc) git_run_hook (am->ctx, "post-applypatch", NULL, NULL, 0, NULL);
    return rc;
}

/* What to do about a letter that could not be applied, on stderr. */
static int
git_am_stopped (struct git_am *am, int shown, int empty)
{
    fflush (stdout);
    int said = bgit_config_get (&am->ctx->cfg, "advice.mergeconflict") != NULL;
    if (shown && git_advice_wanted (am->ctx, "amWorkDir"))
        fprintf (stderr, "%s\n", "hint: Use 'git am --show-current-patch=diff' to see the failed patch");
    if (!git_advice_wanted (am->ctx, "mergeConflict")) ;
    else if (am->advice) {
        const char *at = am->advice;
        do {
            size_t size = strcspn (at, "\n");
            fprintf (stderr, "hint:%s%.*s\n", size ? " " : "", (int) size, at);
            at += size + (at[size] != '\0');
        } while (*at);
        if (!said)
            fprintf (stderr, "%s\n", "hint: Disable this message with \"git config "
                     "advice.mergeConflict false\"");
    } else {
        fprintf (stderr, "%s\n", "hint: When you have resolved this problem, run \"git am --continue\".");
        fprintf (stderr, "%s\n", "hint: If you prefer to skip this patch, run \"git am --skip\" instead.");
        if (empty)
            fprintf (stderr, "%s\n", "hint: To record the empty patch as an empty commit, run "
                          "\"git am --allow-empty\".");
        fprintf (stderr, "%s\n", "hint: To restore the original branch and stop patching, run "
                      "\"git am --abort\".");
        if (!said)
            fprintf (stderr, "%s\n", "hint: Disable this message with \"git config "
                     "advice.mergeConflict false\"");
    }
    return GIT_EXIT_FATAL;
}

/* Note which letter is at hand. */
static int
git_am_mark (struct git_am *am)
{
    char held[64];
    snprintf (held, sizeof held, "%ld\n", am->next);
    return git_am_state_write (am->ctx, "next", held);
}

/* Note where the branch stands before a letter, by which --abort knows whether
   anything else has moved the branch. */
static int
git_am_stand (struct git_am *am)
{
    char held[64], id[41] = "";
    if (bgit_ref_resolve (&am->ctx->repo, "HEAD", id, NULL) < 0) *id = '\0';
    snprintf (held, sizeof held, "%s\n", id);
    return git_am_state_write (am->ctx, "abort-safety", held);
}

/* The state could not be written: the letter at hand has not been seen, and
   "next" still has the one before it, so that --skip comes to it. With the first
   one nothing has begun yet. */
static int
git_am_unwritten (struct git_am *am)
{
    int why = errno;
    if (am->fresh && am->next == 1) git_am_state_clear (am->ctx);
    errno = why;
    return git_fatal ("could not write the state of am");
}

/* What is staged, compared with HEAD: 1 for a change, 2 for a conflict. */
static int
git_am_staged (git_context *ctx, char **names)
{
    struct git_state state;
    int staged = 0;
    if (git_state_load (ctx, &state) < 0) return -1;
    char *found = git_staged_names (ctx, &state, &staged);
    for (size_t i = 0; i < state.n_index; i++)
        if ((state.index[i].flags >> 12) & 3) staged = 2;
    git_state_release (&state);
    if (names) *names = found;
    else free (found);
    return staged;
}

/* Is there a file added with -N, whose name alone is staged? Its path goes to NAME.
   A commit would leave it out, but the user has changes that none has yet. */
static int
git_am_announced (git_context *ctx, char **name)
{
    struct git_state state;
    if (git_state_load (ctx, &state) < 0) return -1;
    const char *path = git_index_marked (&state);
    if (path) *name = savestring (path);
    git_state_release (&state);
    return path != NULL;
}

/* The files as the patch in TEXT found them, by the ids it names. Returns -1
   having said what is missing. */
static int
git_am_ancestor (git_context *ctx, WORD_LIST *options, const char *text, size_t len,
                 const char *head_tree, int am_quiet, struct git_state *base)
{
    struct git_apply_file *files = NULL;
    size_t n = 0, left_out = 0, n_head = 0;
    bgit_index_entry *head = NULL;
    memset (base, 0, sizeof *base);
    /* The names are those that the options make of them. */
    struct git_apply_want want;
    const char *none[git_words (options) + 1];
    int n_none = 0;
    git_apply_want_start (&want);
    int parsed = git_apply_options (options, &want, none, &n_none);
    /* Mistakes of whitespace are told here only where someone asked for it. */
    const char *set = bgit_config_get (&ctx->cfg, "apply.whitespace");
    if (!parsed && !want.spaces && set) parsed = git_apply_spaces (&want, set);
    if (!want.spaces) want.spaces = 'n';
    want.rule_for = bgit_space_rule_for;
    want.rule = BGIT_SPACE_USUAL;
    if (!parsed) parsed = git_apply_parse (text, len, want.strip, 0, 0, "", &want,
                                           ".git/rebase-apply/patch", &files, &n, &left_out);
    if (!parsed) parsed = git_apply_spaces_told (&want);
    git_apply_want_release (&want);
    if (parsed) return -1;
    int rc = head_tree ? bgit_read_tree (&ctx->odb, head_tree, &head, &n_head) : 0;
    int quiet = ctx->odb.quiet;
    ctx->odb.quiet = 1;
    if (!rc && n_head > 1) qsort (head, n_head, sizeof *head, bgit_index_path_cmp);
    for (size_t i = 0; i < n && !rc; i++) {
        const struct git_apply_file *file = &files[i];
        const char *name = file->old_path ? file->old_path : file->new_path;
        bgit_index_entry entry;
        char id[41];
        if (file->is_new || !name) continue;
        memset (&entry, 0, sizeof entry);
        const bgit_index_entry *here = git_index_lookup (head, n_head, name);
        entry.mode = file->old_mode ? file->old_mode : here ? here->mode : 0100644;
        if (*file->base_id && entry.mode != 0160000 &&
            bgit_odb_resolve (&ctx->odb, file->base_id, id) == 0 &&
            bgit_hex_to_sha (id, entry.sha) == 0 &&
            bgit_odb_type (&ctx->odb, entry.sha) == BGIT_BLOB) ;
        else if (strlen (file->old_id) == 40 && entry.mode == 0160000)
            bgit_hex_to_sha (file->old_id, entry.sha);
        else if (!file->n_hunks && !file->is_binary && !*file->base_id) {
            /* Renamed, or another mode: the file is the one that is here. */
            if (!here) rc = git_apply_wrong ("mode change for %s, which is not in current HEAD",
                                             name);
            else memcpy (entry.sha, here->sha, 20);
        } else rc = git_apply_wrong ("sha1 information is lacking or useless (%s).", name);
        if (rc) break;
        size_t length = strlen (name);
        entry.flags = (uint16_t) (length > 0xFFF ? 0xFFF : length);
        entry.path = strdup (name);
        if (!entry.path || git_index_put (&base->index, &base->n_index, &base->cap_index,
                                          &entry) < 0) rc = -1;
    }
    ctx->odb.quiet = quiet;
    if (rc) git_state_release (base);
    /* Which of them are others here, or not here at all. */
    for (size_t i = 0; !rc && i < base->n_index; i++) {
        const bgit_index_entry *was = &base->index[i],
                               *here = git_index_lookup (head, n_head, was->path);
        char quoted[BGIT_QUOTED_PATH];
        if (!i && !am_quiet) printf ("Using index info to reconstruct a base tree...\n");
        if (!am_quiet && (!here || here->mode != was->mode ||
                          memcmp (here->sha, was->sha, 20)))
            printf ("%c\t%s\n", here ? 'M' : 'A',
                    bgit_quote_path (was->path, quoted, sizeof quoted));
    }
    if (!rc && !am_quiet && !base->n_index)
        printf ("Using index info to reconstruct a base tree...\n");
    bgit_index_free_entries (head, n_head);
    git_apply_release (files, n);
    return rc;
}

/* Whether GONE stands under another name now. */
static int
git_am_moved (const bgit_merge_path *paths, size_t n, const bgit_merge_path *gone)
{
    for (size_t i = 0; i < n; i++)
        if (paths[i].mode && paths[i].absent && !strcmp (paths[i].our_sha, gone->our_sha))
            return 1;
    return 0;
}

/* Files the merge would write that somebody has taken away: that is a change too,
   which nobody has noted. Says which, and returns whether there are any. */
static int
git_am_gone (git_context *ctx, const struct git_state *state, const bgit_merge_path *paths,
             size_t n)
{
    struct bgit_lost lost;
    int found = 0;
    memset (&lost, 0, sizeof lost);
    for (size_t i = 0; i < n; i++) {
        char full[4096];
        struct stat st;
        if ((!paths[i].stale && !paths[i].text && paths[i].mode == paths[i].our_mode &&
             !strcmp (paths[i].sha, paths[i].our_sha)) || !git_merge_stands (&paths[i]) ||
            !git_index_lookup (state->index, state->n_index, paths[i].path) ||
            snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, paths[i].path) >=
                (int) sizeof full ||
            lstat (full, &st) == 0 || errno != ENOENT)
            continue;
        bgit_lost_add (&lost.changed, paths[i].path);
        found = 1;
    }
    if (found) git_lost_say (&lost, "merge");
    return found;
}

/* Have git apply do the patch in the file PATCH, with the options that am was
   given and FIRST, if there is one, before them. */
static int
git_am_apply (struct git_am *am, const char *first, const char *patch)
{
    WORD_LIST *words = make_word_list (make_word (patch), NULL), **end;
    if (am->options) {
        WORD_LIST *given = copy_word_list (am->options);
        for (end = &given; *end; end = &(*end)->next) ;
        *end = words;
        words = given;
    }
    if (first) words = make_word_list (make_word (first), words);
    git_apply_top = 1;
    git_apply_input = ".git/rebase-apply/patch";
    fflush (stdout);
    int rc = git_cmd_apply (am->ctx, words);
    git_apply_input = NULL;
    git_apply_top = 0;
    dispose_words (words);
    return rc;
}

/* The patch did not fit: work out what it made of the files it was made for,
   and merge that. Returns 0, 1 when it stays with the user, or 2 when all of it
   is here already. */
static int
git_am_merge (struct git_am *am, const char *text, size_t len, const char *patch,
              const char *subject)
{
    git_context *ctx = am->ctx;
    struct git_state base, state;
    char before[41], after[41], tree[41];
    git_index_locks = 1;
    if (git_state_load (ctx, &state) < 0) return 1;
    if (git_am_ancestor (ctx, am->options, text, len, state.have_head ? state.head_tree : NULL, am->quiet,
                         &base) < 0) {
        git_state_release (&state);
        fflush (stdout);
        fprintf (stderr, "error: could not build fake ancestor\n");
        return 1;
    }
    const char *store = ctx->odb.object_dirs[0];
    int rc = bgit_write_tree (&ctx->odb, store, base.index, base.n_index, before);
    if (!rc) {
        git_apply_onto = &base;
        rc = git_am_apply (am, NULL, patch);
        git_apply_onto = NULL;
        if (rc) {
            fflush (stdout);
            fprintf (stderr, "error: Did you hand edit your patch?\nIt does not apply to "
                             "blobs recorded in its index.\n");
            git_state_release (&base);
            git_state_release (&state);
            return 1;
        }
        rc = bgit_write_tree (&ctx->odb, store, base.index, base.n_index, after);
    }
    git_state_release (&base);
    if (!rc && !state.have_head) rc = git_empty_tree (ctx, state.head_tree);
    if (rc < 0) { git_state_release (&state); return 1; }
    if (!am->quiet) printf ("Falling back to patching base and 3-way merge...\n");
    bgit_merge_path *paths = NULL;
    size_t n = 0;
    int left = -1;
    bgit_merge_plain = 1;
    bgit_merge_way.base_label = "constructed merge base";
    if (git_conflict_style (ctx) == 0 &&
        !bgit_merge_trees (&ctx->odb, store, before, state.head_tree, after, "HEAD", subject,
                           &paths, &n) &&
        !git_am_gone (ctx, &state, paths, n) && git_merge_safe (ctx, &state, paths, n) == 0) {
        char *said = NULL;
        size_t size = 0;
        FILE *saying = open_memstream (&said, &size);
        left = saying ? git_merge_report (ctx, saying, paths, n) : -1;
        if (saying) fclose (saying);
        for (size_t i = n; !am->quiet && i-- > 0; )
            if (paths[i].kind == BGIT_MERGE_CLEAN && !paths[i].mode && paths[i].our_mode &&
                !paths[i].note && !git_am_moved (paths, n, &paths[i]))
                printf ("Removing %s\n", paths[i].path);
        if (said && !am->quiet) fputs (said, stdout);
        free (said);
        if (left >= 0 && git_merge_apply (ctx, &state, paths, n) < 0) left = -1;
    }
    bgit_merge_paths_free (paths, n);
    if (left) {
        git_state_release (&state);
        fflush (stdout);
        fprintf (stderr, "error: Failed to merge in the changes.\n");
        return 1;
    }
    rc = bgit_write_tree (&ctx->odb, store, state.index, state.n_index, tree);
    int same = !rc && !strcmp (tree, state.head_tree);
    git_state_release (&state);
    if (rc < 0) return 1;
    if (same && !am->quiet) printf ("No changes -- Patch already applied.\n");
    return same ? 2 : 0;
}

/* What to do with lines that end in CR: 'w' warn, 'n' nothing, 's' strip, or 0. */
static int
git_am_quoted_cr (const char *word)
{
    return !strcmp (word, "warn") ? 'w' : !strcmp (word, "nowarn") ? 'n'
           : !strcmp (word, "strip") ? 's' : 0;
}

/* What the settings say of CR, which git only looks at when it reads a letter. */
static int
git_am_quoted_cr_set (struct git_am *am)
{
    const char *set = bgit_config_get (&am->ctx->cfg, "mailinfo.quotedcr");
    int standing = set ? git_am_quoted_cr (set) : 0;
    if (set && !standing) {
        fflush (stdout);
        fprintf (stderr, "error: bad action '%s' for 'mailinfo.quotedcr'\n", set);
        git_fatal ("bad config variable 'mailinfo.quotedcr'");
        return -1;
    }
    if (!am->how.quoted_cr) am->how.quoted_cr = standing;
    return 0;
}

/* The commit that a letter of a rebase names: its message, its author, and what
   it changed, as the patch. */
static int
git_am_replayed (struct git_am *am, const char *text, size_t len, struct git_am_mail *mail)
{
    git_context *ctx = am->ctx;
    struct git_commit commit;
    char id[41] = "", line[64];
    memset (mail, 0, sizeof *mail);
    if (len > 45 && !strncmp (text, "From ", 5)) memcpy (id, text + 5, 40);
    if (strspn (id, "0123456789abcdef") != 40 || git_commit_read (ctx, id, &commit) < 0) {
        git_fatal ("could not parse patch");
        return -1;
    }
    bgit_diff_entry *entries = NULL;
    size_t n = 0;
    snprintf (mail->name, sizeof mail->name, "%s", commit.author_name);
    snprintf (mail->mail, sizeof mail->mail, "%s", commit.author_email);
    snprintf (mail->date, sizeof mail->date, "@%.1000s", commit.author_date);
    mail->message = savestring (commit.message ? commit.message : "");
    mail->message_len = strlen (mail->message);
    snprintf (mail->subject, sizeof mail->subject, "%.*s", (int) strcspn (mail->message, "\n"),
              mail->message);
    git_am_author (mail);
    int rc = git_commit_author (&commit, mail->author, sizeof mail->author);
    if (!rc) rc = git_commit_changes (ctx, &commit, NULL, 0, &entries, &n);
    git_commit_release (&commit);
    FILE *out = rc ? NULL : open_memstream (&mail->patch, &mail->patch_len);
    if (out) {
        bgit_patch_options options;
        bgit_patch_options_init (&options);
        options.binary = 1;
        options.abbrev = 40;
        rc = bgit_patch_write (out, &ctx->odb, &ctx->repo, entries, n, &options);
        if (fclose (out)) rc = -1;
    }
    bgit_diff_free (entries, n);
    if (rc || !out) { git_am_release (mail); return -1; }
    snprintf (line, sizeof line, "%s\n", id);
    if (git_am_state_write (ctx, "original-commit", line) < 0 ||
        git_write_state_file (ctx, "REBASE_HEAD", line) < 0) {
        git_am_release (mail);
        git_fatal ("could not write the state of am");
        return -1;
    }
    return 0;
}

/* Take the letters from the next one on. */
static int
git_am_run (struct git_am *am)
{
    git_context *ctx = am->ctx;
    for (; am->next <= am->last; am->next++) {
        char name[64], path[4096], patch[4096];
        if (git_am_stand (am) < 0) return git_am_unwritten (am);
        snprintf (name, sizeof name, "%04ld", am->next);
        git_am_state_path (ctx, name, path, sizeof path);
        unsigned char *raw = NULL;
        size_t len = 0;
        if (bgit_state_slurp (path, &raw, &len) < 0) continue;
        size_t blank = 0;
        while (blank < len && git_am_blank (raw[blank])) blank++;
        if (blank == len) {
            free (raw);
            if (git_am_mark (am) < 0) return git_am_unwritten (am);
            git_am_state_shown (ctx, path, sizeof path);
            fflush (stdout);
            fprintf (stderr, "error: empty patch: '%s/patch'\n", path);
            return git_fatal ("could not parse patch");
        }
        struct git_am_mail mail;
        git_am_state_path (ctx, "patch", patch, sizeof patch);
        struct stat had;
        if (am->again && stat (patch, &had) == 0 && git_am_kept (ctx, &mail) == 0) {
            free (raw);
            am->again = 0;
            mail.patch_len = (size_t) had.st_size;
            goto known;
        }
        am->again = 0;
        int rc = git_am_quoted_cr_set (am);
        if (!rc) rc = am->rebasing ? git_am_replayed (am, (const char *) raw, len, &mail)
                                   : git_am_read ((const char *) raw, len, &am->how, &mail);
        free (raw);
        if (rc < 0) return git_am_mark (am) < 0 ? git_am_unwritten (am) : GIT_EXIT_FATAL;
        if (am->signoff) {
            char committer[GIT_WHO_SIZE];
            size_t size = strlen (mail.message);
            if (git_identity (ctx, 1, committer, sizeof committer)) return GIT_EXIT_FATAL;
            /* What a NUL byte would cut off is not signed either. */
            if (size == mail.message_len) {
                mail.message = git_message_signoff (mail.message, &size, committer);
                mail.message_len = strlen (mail.message);
            }
        }
        /* The message goes first and comes last: without it nothing is taken for
           a letter that is known. */
        git_am_state_path (ctx, "final-commit", path, sizeof path);
        if ((unlink (path) < 0 && errno != ENOENT) ||
            git_am_state_put (ctx, "patch", mail.patch, mail.patch_len) < 0 ||
            git_am_keep (ctx, &mail) < 0) {
            git_am_release (&mail);
            return git_am_unwritten (am);
        }
known:
        if (git_am_mark (am) < 0) {
            git_am_release (&mail);
            return git_am_unwritten (am);
        }
        if (!mail.patch_len && am->empty != 'k') {
            int drop = am->empty == 'd';
            if (drop) {
                if (!am->quiet) printf ("Skipping: %s\n", mail.subject);
            } else printf ("Patch is empty.\n");
            git_am_release (&mail);
            if (drop) continue;
            return git_am_stopped (am, 0, 1);
        }
        if (!am->unverified && git_hook_there (ctx, "applypatch-msg")) {
            /* The hook may change the message, or say no to it. */
            static const char file[] = "rebase-apply/final-commit";
            char shown[4200], *text = NULL;
            const char *args[2] = { shown, NULL };
            size_t size = 0;
            git_hook_shown (ctx, file, shown, sizeof shown);
            rc = git_am_hook (ctx, "applypatch-msg", args, 0);
            if (!rc && !(text = git_message_get (ctx, file, &size)))
                rc = git_fatal ("'%s' was deleted by the applypatch-msg hook", shown);
            if (rc) {
                free (text);
                git_am_release (&mail);
                return rc;
            }
            free (mail.message);
            mail.message = text;
            mail.message_len = size;
        }
        if (!mail.patch_len) {
            if (!am->quiet) printf ("Creating an empty commit: %s\n", mail.subject);
        } else {
            if (!am->quiet) printf ("Applying: %s\n", mail.subject);
            fflush (stdout);
            /* With another way left nobody has to hear why this one failed. */
            int errors = am->threeway ? dup (STDERR_FILENO) : -1, nowhere;
            if (errors >= 0 && (nowhere = open ("/dev/null", O_WRONLY | O_CLOEXEC)) >= 0) {
                fflush (stderr);
                dup2 (nowhere, STDERR_FILENO);
                close (nowhere);
            }
            rc = git_am_apply (am, "--index", patch);
            if (errors >= 0) {
                fflush (stderr);
                dup2 (errors, STDERR_FILENO);
                close (errors);
            }
            if (rc == GIT_EXIT_USAGE) {     /* the options are wrong, not the patch */
                git_am_release (&mail);
                return rc;
            }
            if (rc && (git_apply_blocked == ENOSPC || git_apply_blocked == EDQUOT ||
                       git_apply_blocked == EIO || git_apply_blocked == EFBIG)) {
                /* It fits: a merge would only come to the same end later. */
                if (am->threeway) {
                    fflush (stdout);
                    fprintf (stderr, "error: could not write what the patch makes: %s\n",
                             strerror (git_apply_blocked));
                }
            } else if (rc && am->threeway)
                rc = git_am_merge (am, mail.patch, mail.patch_len, patch, mail.subject);
            if (rc == 2) {
                git_am_release (&mail);
                continue;
            }
            if (rc) {
                printf ("Patch failed at %04ld %s\n", am->next, mail.subject);
                git_am_release (&mail);
                return git_am_stopped (am, 1, 0);
            }
        }
        rc = *mail.wrong ? (git_fatal ("%s", mail.wrong), -1)
             : git_am_record (am, mail.author, mail.message, mail.message_len, mail.subject);
        git_am_release (&mail);
        if (rc) return rc < 0 ? GIT_EXIT_FATAL : rc;
    }
    /* The rebase still needs what is there. */
    if (!am->rebasing) git_am_state_clear (ctx);
    else if (git_am_mark (am) < 0) return git_am_unwritten (am);
    return 0;
}

/* Commit what was settled by hand as the letter says, and go on. */
static int
git_am_continue (struct git_am *am, int allow_empty)
{
    git_context *ctx = am->ctx;
    char path[4096];
    struct stat st;
    struct git_am_mail mail;
    if (am->rebasing && am->next > am->last) return 0;
    if (git_am_kept (ctx, &mail) < 0) {
        git_fatal ("cannot resume: %s does not exist.", ".git/rebase-apply/final-commit");
        fprintf (stderr, "hint: Go on with the next patch by \"git am --skip\".\n");
        return GIT_EXIT_FATAL;
    }
    if (!am->quiet) printf ("Applying: %s\n", mail.subject);
    git_am_state_path (ctx, "patch", path, sizeof path);
    int patch = stat (path, &st) == 0 && st.st_size > 0, staged = git_am_staged (ctx, NULL);
    if (staged == 0 && allow_empty && !patch)
        printf ("No changes - recorded it as an empty commit.\n");
    else if (staged != 1) {
        if (staged == 0)
            printf ("No changes - did you forget to use 'git add'?\n"
                    "If there is nothing left to stage, chances are that something else\n"
                    "already introduced the same changes; you might want to skip this "
                    "patch.\n");
        else if (staged == 2)
            printf ("You still have unmerged paths in your index.\n"
                    "You should 'git add' each file with resolved conflicts to mark them "
                    "as such.\n"
                    "You might run `git rm` on a file to accept \"deleted by them\" for "
                    "it.\n");
        git_am_release (&mail);
        return staged < 0 ? GIT_EXIT_FATAL : git_am_stopped (am, 0, !patch);
    }
    int rc = *mail.wrong ? (git_fatal ("%s", mail.wrong), -1)
             : git_am_record (am, mail.author, mail.message, mail.message_len, mail.subject);
    git_am_release (&mail);
    if (rc) return rc < 0 ? GIT_EXIT_FATAL : rc;
    am->next++;
    return git_am_run (am);
}

/* Give up. The branch goes back to where it was before the first letter, unless
   something else has moved it since the last one. */
static int
git_am_abort (git_context *ctx)
{
    char safety[64] = "", before[41] = "", now[41] = "";
    int marked = git_am_state_read (ctx, "abort-safety", safety, sizeof safety) == 0;
    if (bgit_ref_resolve (&ctx->repo, "HEAD", now, NULL) < 0) *now = '\0';
    if (bgit_ref_read (&ctx->repo, "ORIG_HEAD", before) < 0) *before = '\0';
    if (!marked && *now) ;
    else if (strcmp (safety, now)) {
        fflush (stdout);
        fprintf (stderr, "warning: You seem to have moved HEAD since the last 'am' "
                         "failure.\nNot rewinding to ORIG_HEAD\n");
    } else if (*before) {
        WORD_LIST *reset = make_word_list (make_word (before), NULL);
        reset = make_word_list (make_word ("--merge"), reset);
        reset = make_word_list (make_word ("-q"), reset);
        git_reset_for = "am --abort";
        int status = git_cmd_reset (ctx, reset);
        git_reset_for = NULL;
        dispose_words (reset);
        if (status) return status;
    }
    git_am_state_clear (ctx);
    return 0;
}

/* Read the whole of the file NAME, or of standard input for "-". */
static char *
git_am_slurp (const char *name, size_t *len)
{
    unsigned char *data = NULL;
    int fd = strcmp (name, "-") ? open (name, O_RDONLY | O_CLOEXEC) : STDIN_FILENO;
    int rc = fd < 0 ? -1 : bgit_slurp_fd (fd, &data, len);
    int why = errno;
    if (fd > STDIN_FILENO) close (fd);
    if (rc < 0) {
        git_fatal ("could not open '%s' for reading: %s", name, strerror (why));
        return NULL;
    }
    return (char *) data;
}

/* Say why NAME cannot be read as letters. */
static int
git_am_unsplit (const char *name)
{
    fprintf (stderr, "error: cannot split patches from %s\n", name);
    return -1;
}

/* The names of the letters in a mail folder, those of cur and new, in order. */
static int
git_am_folder_order (const void *a, const void *b)
{
    return strverscmp (*(char *const *) a, *(char *const *) b);
}

static int
git_am_folder (struct git_am *am, const char *name)
{
    static const char *const below[] = { "cur", "new" };
    char path[4096], **names = NULL;
    size_t n = 0;
    int rc = 0;
    for (int i = 0; i < 2; i++) {
        snprintf (path, sizeof path, "%s/%s", name, below[i]);
        DIR *dir = opendir (path);
        struct dirent *entry;
        if (!dir) continue;
        while ((entry = bgit_readdir (dir))) {
            if (*entry->d_name == '.') continue;
            snprintf (path, sizeof path, "%s/%s", below[i], entry->d_name);
            names = xrealloc (names, (n + 1) * sizeof *names);
            names[n++] = savestring (path);
        }
        closedir (dir);
    }
    if (n) qsort (names, n, sizeof *names, git_am_folder_order);
    for (size_t i = 0; i < n; i++) {
        size_t len = 0;
        char *text = NULL;
        snprintf (path, sizeof path, "%s/%s", name, names[i]);
        struct stat st;
        int bad = !rc && stat (path, &st) == 0 && S_ISDIR (st.st_mode) ? EISDIR : 0;
        if (bad) {
            fflush (stdout);
            fprintf (stderr, "error: cannot open mail %s: %s\n", path, strerror (bad));
            rc = git_am_unsplit (name);
        }
        if (!rc && !(text = git_am_slurp (path, &len))) rc = -1;
        if (!rc && !len) {
            fflush (stdout);
            fprintf (stderr, "error: cannot read mail %s: %s\n", path, strerror (0));
            rc = git_am_unsplit (name);
        }
        if (!rc) rc = git_am_split (am->ctx, text, len, 1, am->how.keep_cr, &am->last);
        free (text);
        free (names[i]);
    }
    free (names);
    return rc;
}

/* Write down the letters in the file NAME, which is of the kind FORMAT. */
static int
git_am_file (struct git_am *am, int format, const char *name)
{
    size_t len = 0;
    int rc = 0;
    struct stat st;
    int letters = format == 'm' || format == 'r';
    int why = !strcmp (name, "-") ? 0 : stat (name, &st) < 0 ? errno
              : S_ISDIR (st.st_mode) ? EISDIR : 0;
    if (why && letters && why == EISDIR) return git_am_folder (am, name);
    if (why) {
        fflush (stdout);
        if (letters) {
            fprintf (stderr, "error: cannot stat %s: %s\n", name, strerror (why));
            return -1;
        }
        fprintf (stderr, "error: could not open '%s' for reading: %s\n", name, strerror (why));
        return -1;
    }
    char *text = git_am_slurp (name, &len);
    if (!text) return -1;
    if (format == 'h' || format == 's') {
        struct git_text letter = { NULL, 0, 0 };
        rc = git_am_convert (format, text, len, &letter);
        if (rc < 0) fprintf (stderr, "error: could not parse patch '%s'\n", name);
        else rc = git_am_split (am->ctx, letter.s, letter.n, 1, 1, &am->last);
        free (letter.s);
    } else if (format == 'q') {
        /* The names in the list are of files beside it. */
        const char *slash = strrchr (name, '/');
        size_t at = 0;
        char *line;
        int none = 1;
        while (!rc && (line = git_am_text_line (text, len, &at))) {
            if (*line != '#') {
                char path[4096];
                snprintf (path, sizeof path, "%.*s%s", slash ? (int) (slash - name) + 1 : 0,
                          name, slash ? line : line + strspn (line, "/"));
                rc = git_am_file (am, 's', path);
                none = 0;
            }
            free (line);
        }
        /* As git, which without a name reads what comes on standard input. */
        if (none) rc = git_am_file (am, 's', "-");
    } else {
        size_t blank = 0;
        while (blank < len && git_am_blank (text[blank])) blank++;
        if (blank == len && strcmp (name, "-")) {
            fflush (stdout);
            fprintf (stderr, "error: empty mbox: '%s'\n", name);
            free (text);
            return git_am_unsplit (name);
        }
        if (format == 'r') len = git_am_unquote (text, len);
        rc = git_am_split (am->ctx, text, len, 0, am->how.keep_cr, &am->last);
    }
    free (text);
    return rc;
}

/* Write down all that a later --continue goes by. */
static int
git_am_note (struct git_am *am)
{
    git_context *ctx = am->ctx;
    char last[64], mode[2] = { am->empty ? (char) am->empty : 's', '\0' };
    struct git_text option = { NULL, 0, 0 };
    for (WORD_LIST *p = am->options; p; p = p->next) {
        size_t size = strlen (p->word->word) * 4 + 3;
        char *quoted = xmalloc (size);
        git_sq_quote (p->word->word, quoted, size);
        git_text_printf (&option, " %s", quoted);
        free (quoted);
    }
    git_text_put (&option, "\n");
    snprintf (last, sizeof last, "%ld\n", am->last);
    const char *cr = am->how.quoted_cr == 's' ? "strip\n" : am->how.quoted_cr == 'n' ? "nowarn\n"
                     : am->how.quoted_cr ? "warn\n" : "\n";
    int rc = git_am_state_write (ctx, "quoted-cr", cr) < 0 ||
        git_am_state_write (ctx, "last", last) < 0 ||
        git_am_state_write (ctx, am->rebasing ? "rebasing" : "applying", "") < 0 ||
        git_am_state_write (ctx, "quiet", am->quiet ? "t\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "sign", am->signoff ? "t\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "empty", mode) < 0 ||
        git_am_state_write (ctx, "keep", am->how.keep == 'k' ? "t\n" : am->how.keep ? "b\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "scissors", am->how.scissors ? "t\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "messageid", am->how.message_id ? "t\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "apply-opt", option.s) < 0 ||
        git_am_state_write (ctx, "threeway", am->threeway ? "t\n" : "f\n") < 0 ||
        /* Git forgets these two at a stop; a rebase goes on as it began. */
        (am->rebasing && am->committer_date &&
         git_am_state_write (ctx, "cdate_is_adate", "") < 0) ||
        (am->rebasing && am->ignore_date && git_am_state_write (ctx, "ignore_date", "") < 0) ||
        git_am_state_write (ctx, "utf8", "t\n") < 0 || git_am_mark (am) < 0 || git_am_stand (am) < 0;
    free (option.s);
    return rc ? -1 : 0;
}

static int
git_cmd_am (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git am [-q] [-3 | --3way] [-s | --signoff] [--empty=(stop|drop|keep)] "
                        "[-k | --keep-non-patch] [-c] [-m] [--keep-cr] [-p<n>] [-C<n>] "
                        "[--whitespace=<action>] [--ignore-whitespace] [--directory=<folder>] "
                        "[--include=<pattern>] [--exclude=<pattern>] [--reject] "
                        "[--committer-date-is-author-date] [--ignore-date] "
                        "[--patch-format=(mbox|mboxrd|stgit|stgit-series|hg)] "
                        "[<mbox>...] | [--continue | --allow-empty | --skip | --abort | "
                        "--quit | --show-current-patch[=(diff|raw)]]";
    struct git_am am = { .ctx = ctx, .how = { .scissors = -1, .keep_cr = -1,
                                                         .message_id = -1 } };
    int format = 0;
    const char *action = NULL, *value, *longer;
    const char *names[git_words (args) + 1];
    int n_names = 0, dashes = 0, threeway = -1;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (dashes || w[0] != '-' || !w[1]) names[n_names++] = w;
        else if (!strcmp (w, "--")) dashes = 1;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) am.quiet = 1;
        else if (!strcmp (w, "-s") || !strcmp (w, "--signoff")) am.signoff = 1;
        else if (!strcmp (w, "--no-signoff")) am.signoff = 0;
        else if (!strcmp (w, "-k") || !strcmp (w, "--keep")) am.how.keep = 'k';
        else if (!strcmp (w, "-b") || !strcmp (w, "--binary") ||
                 !strcmp (w, "--no-binary")) {
            fflush (stdout);
            fprintf (stderr, "The -b/--binary option has been a no-op for long time, and\n"
                             "it will be removed. Please do not use it anymore.\n");
        } else if (!strcmp (w, "--keep-non-patch")) am.how.keep = 'b';
        else if (!strcmp (w, "-m") || !strcmp (w, "--message-id")) am.how.message_id = 1;
        else if (!strcmp (w, "--no-message-id")) am.how.message_id = 0;
        else if (!strcmp (w, "-c") || !strcmp (w, "--scissors")) am.how.scissors = 1;
        else if (!strcmp (w, "--no-scissors")) am.how.scissors = 0;
        else if (!strcmp (w, "--keep-cr")) am.how.keep_cr = 1;
        else if (!strcmp (w, "--no-keep-cr")) am.how.keep_cr = 0;
        else if (!strcmp (w, "--committer-date-is-author-date")) am.committer_date = 1;
        else if (!strcmp (w, "--ignore-date")) am.ignore_date = 1;
        else if (!strcmp (w, "--no-quiet")) am.quiet = 0;
        else if (!strcmp (w, "-n") || !strcmp (w, "--no-verify")) am.unverified = 1;
        else if (!strcmp (w, "--verify")) am.unverified = 0;
        else if (!strcmp (w, "--no-keep") || !strcmp (w, "--no-keep-non-patch")) am.how.keep = 0;
        else if (!strcmp (w, "--no-committer-date-is-author-date")) am.committer_date = 0;
        else if (!strcmp (w, "--no-ignore-date")) am.ignore_date = 0;
        else if (!strcmp (w, "--no-resolvemsg")) am.advice = NULL;
        else if (!strcmp (w, "--no-patch-format")) format = 0;
        else if (!strncmp (w, "-p", 2) || !strncmp (w, "-C", 2) || !strcmp (w, "--reject") ||
                 !strcmp (w, "--ignore-whitespace") || !strcmp (w, "--ignore-space-change"))
            am.options = make_word_list (make_word (w), am.options);
        else if (((value = git_option_value (&p, NULL, longer = "--whitespace"))) ||
                 ((value = git_option_value (&p, NULL, longer = "--directory"))) ||
                 ((value = git_option_value (&p, NULL, longer = "--exclude"))) ||
                 ((value = git_option_value (&p, NULL, longer = "--include")))) {
            char *word = xmalloc (strlen (longer) + strlen (value) + 2);
            sprintf (word, "%s=%s", longer, value);
            am.options = make_word_list (make_word (word), am.options);
            free (word);
        }
        else if (!strcmp (w, "-u") || !strcmp (w, "--utf8") ||
                 !strcmp (w, "--no-gpg-sign") || !strcmp (w, "--no-reject") ||
                 !strcmp (w, "--no-interactive") ||
                 !strcmp (w, "--rerere-autoupdate") ||
                 !strcmp (w, "--no-rerere-autoupdate")) ;
        else if ((value = git_option_value (&p, NULL, "--resolvemsg"))) am.advice = value;
        else if ((value = git_option_value (&p, NULL, "--quoted-cr"))) {
            if (!(am.how.quoted_cr = git_am_quoted_cr (value))) {
                fflush (stdout);
                fprintf (stderr, "error: bad action '%s' for '--quoted-cr'\n", value);
                return 129;
            }
        }
        else if ((value = git_option_value (&p, NULL, "--patch-format"))) {
            format = !strcmp (value, "mbox") ? 'm' : !strcmp (value, "mboxrd") ? 'r'
                     : !strcmp (value, "stgit") ? 's' : !strcmp (value, "stgit-series") ? 'q'
                     : !strcmp (value, "hg") ? 'h' : 0;
            if (!format) {
                fflush (stdout);
                fprintf (stderr, "error: invalid value for '--patch-format': '%s'\n", value);
                return 129;
            }
        }
        else if (!strcmp (w, "-3") || !strcmp (w, "--3way")) threeway = 1;
        else if (!strcmp (w, "--no-3way")) threeway = 0;
        else if ((value = git_option_value (&p, NULL, "--empty"))) {
            if (strcmp (value, "stop") && strcmp (value, "drop") && strcmp (value, "keep"))
                return git_fatal ("invalid value for '--empty': '%s'", value);
            am.empty = *value == 's' ? 0 : *value;
        }
        else if (!strcmp (w, "--continue") || !strcmp (w, "-r") ||
                 !strcmp (w, "--resolved")) action = "continue";
        else if (!strncmp (w, "--show-current-patch=", 21) && strcmp (w + 21, "raw") &&
                 strcmp (w + 21, "diff")) {
            fflush (stdout);
            fprintf (stderr, "error: invalid value for '--show-current-patch': '%s'\n", w + 21);
            return 129;
        }
        else if (!strcmp (w, "--allow-empty") || !strcmp (w, "--skip") ||
                 !strcmp (w, "--retry") ||
                 !strcmp (w, "--abort") || !strcmp (w, "--quit") ||
                 !strcmp (w, "--show-current-patch") ||
                 !strcmp (w, "--show-current-patch=raw") ||
                 !strcmp (w, "--show-current-patch=diff")) action = w + 2;
        else {
            static const char *const others[] = {
                "-i", "--interactive", "--no-utf8", "-S", "--gpg-sign", NULL };
            for (int i = 0; others[i]; i++) {
                size_t size = strlen (others[i]);
                if (!strncmp (w, others[i], size) &&
                    (others[i][1] != '-' || !w[size] || w[size] == '='))
                    return git_fatal ("git am %s is not supported here", others[i]);
            }
            return git_usage (usage);
        }
    }
    am.options = REVERSE_LIST (am.options, WORD_LIST *);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    char dir[4096], path[4096], held[64], shown[4096];
    struct stat st;
    git_am_state_path (ctx, "", dir, sizeof dir);
    int busy = stat (dir, &st) == 0;

    if (action) {
        if (!busy)
            return git_fatal ("Resolve operation not in progress, we are not resuming.");
        if (!strcmp (action, "quit")) { git_am_state_clear (ctx); return 0; }
        /* Without these two it is no state of am, or half of one, and which letters are
           left is not known. */
        static const char *const both[] = { "next", "last" };
        for (int i = 0; i < 2; i++) {
            git_am_state_path (ctx, both[i], path, sizeof path);
            if (lstat (path, &st) == 0) continue;
            bgit_told (path, errno);
            if (!strcmp (action, "abort")) { git_am_state_clear (ctx); return 0; }
            fflush (stdout);
            fputs ("fatal: Stray .git/rebase-apply directory found.\n"
                   "Use \"git am --abort\" to remove it.\n", stderr);
            return GIT_EXIT_FATAL;
        }
        if (!strcmp (action, "abort")) return git_am_abort (ctx);
        if (git_am_state_read (ctx, "next", held, sizeof held) == 0) am.next = atol (held);
        if (git_am_state_read (ctx, "last", held, sizeof held) == 0) am.last = atol (held);
        if (am.next < 1 || am.last < 1)
            return git_fatal ("'.git/rebase-apply/%s' does not say which letters are left",
                              am.next < 1 ? "next" : "last");
        if (!am.quiet) am.quiet = git_am_state_read (ctx, "quiet", held, sizeof held) == 0 &&
                                  *held == 't';
        /* How the letters are to be read was said when it began. */
        am.how.keep_cr = 1;
        am.options = NULL;
        am.how.keep = git_am_state_read (ctx, "keep", held, sizeof held) < 0 ? 0
                      : *held == 't' ? 'k' : *held == 'b' ? 'b' : 0;
        am.how.scissors = git_am_state_read (ctx, "scissors", held, sizeof held) == 0
                          ? *held == 't' : bgit_config_bool (&ctx->cfg, "mailinfo.scissors", 0);
        am.how.message_id = git_am_state_read (ctx, "messageid", held, sizeof held) == 0 &&
                            *held == 't';
        am.how.quoted_cr = git_am_state_read (ctx, "quoted-cr", held, sizeof held) == 0
                           ? git_am_quoted_cr (held) : 0;
        if (!am.signoff) am.signoff = git_am_state_read (ctx, "sign", held, sizeof held) == 0 &&
                                      *held == 't';
        git_am_state_path (ctx, "rebasing", path, sizeof path);
        am.rebasing = lstat (path, &st) == 0;
        git_am_state_path (ctx, "cdate_is_adate", path, sizeof path);
        if (lstat (path, &st) == 0) am.committer_date = 1;
        git_am_state_path (ctx, "ignore_date", path, sizeof path);
        if (lstat (path, &st) == 0) am.ignore_date = 1;
        am.threeway = threeway >= 0 ? threeway
            : git_am_state_read (ctx, "threeway", held, sizeof held) == 0 && *held == 't';
        if (git_am_state_read (ctx, "empty", held, sizeof held) == 0) am.empty = *held == 's' ? 0 : *held;
        if (!strncmp (action, "show", 4)) {
            snprintf (held, sizeof held, "%04ld", am.next);
            git_am_state_path (ctx, strstr (action, "=diff") ? "patch" : held, path,
                               sizeof path);
            unsigned char *data = NULL;
            size_t len = 0;
            if (bgit_slurp_file (path, &data, &len) < 0) return GIT_EXIT_FATAL;
            fwrite (data, 1, len, stdout);
            free (data);
            return 0;
        }
        if (git_am_state_read (ctx, "utf8", held, sizeof held) == 0 && *held == 'f')
            return git_fatal ("git am --no-utf8 is not supported here");
        /* The options for git apply go on as they were given. */
        git_am_state_path (ctx, "apply-opt", path, sizeof path);
        unsigned char *kept = NULL;
        size_t n_kept = 0;
        int wrong = 0;
        if (lstat (path, &st) == 0 && bgit_slurp_file (path, &kept, &n_kept) == 0) {
            while (n_kept && kept[n_kept - 1] == '\n') n_kept--;
            char *line = xmalloc (n_kept + 1);
            memcpy (line, kept, n_kept);
            line[n_kept] = '\0';
            am.options = git_sq_words (line, &wrong);
            free (line);
        }
        free (kept);
        if (wrong) return git_fatal ("'.git/rebase-apply/apply-opt' does not say with which options");
        if (!strcmp (action, "retry")) {
            am.again = 1;
            return git_am_run (&am);
        }
        if (strcmp (action, "skip")) return git_am_continue (&am, *action == 'a');
        struct git_state state;
        if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
        int rc = git_reset_merge (ctx, &state, state.have_head ? state.head_tree : NULL);
        git_state_release (&state);
        if (rc) return git_fatal ("failed to clean index");
        am.next++;
        return git_am_run (&am);
    }
    if (busy) {
        git_am_state_shown (ctx, shown, sizeof shown);
        return git_fatal ("previous rebase directory %s still exists but mbox given.",
                          shown);
    }

    am.threeway = threeway >= 0 ? threeway : bgit_config_bool (&ctx->cfg, "am.threeWay", 0);

    /* Every letter is written down first, so that what is left can be gone on
       with. */
    if (!format) {
        /* The first file says what all of them are; what comes on standard
           input is letters. */
        size_t len = 0;
        int read = n_names && strcmp (names[0], "-") &&
                   (stat (names[0], &st) < 0 || !S_ISDIR (st.st_mode));
        char *text = read ? git_am_slurp (names[0], &len) : NULL;
        if (read && !text) return GIT_EXIT_FATAL;
        format = text ? git_am_format (text, len) : 'm';
        free (text);
        if (!format) {
            fflush (stdout);
            fprintf (stderr, "Patch format detection failed.\n");
            return GIT_EXIT_FATAL;
        }
    }
    if (am.how.keep_cr < 0) am.how.keep_cr = bgit_config_bool (&ctx->cfg, "am.keepcr", 0);
    if (am.how.scissors < 0)
        am.how.scissors = bgit_config_bool (&ctx->cfg, "mailinfo.scissors", 0);
    if (am.how.message_id < 0)
        am.how.message_id = bgit_config_bool (&ctx->cfg, "am.messageid", 0);
    if (bgit_mkdir (dir) < 0) return git_fatal ("failed to create directory '%s'", dir);
    int rc = 0;
    for (int i = 0; !rc && (i < n_names || !i); i++)
        rc = git_am_file (&am, format, n_names ? names[i] : "-");
    if (rc < 0) {
        git_am_state_clear (ctx);
        return git_fatal ("Failed to split patches.");
    }
    char id[41] = "";
    if (bgit_ref_resolve (&ctx->repo, "HEAD", id, NULL) < 0) *id = '\0';
    am.next = 1;
    if (git_am_note (&am) < 0) {
        git_am_state_clear (ctx);
        return git_fatal ("failed to split patches.");
    }
    if (*id) {
        /* --abort goes by it: an older one would lead somewhere else. */
        if (git_orig_head (ctx, id) < 0) {
            git_am_state_clear (ctx);
            return GIT_EXIT_FATAL;
        }
    }
    else {
        git_am_state_path (ctx, "../ORIG_HEAD", path, sizeof path);
        unlink (path);
    }

    /* What is staged already would go into the first commit made here. */
    char *staged = NULL;
    if (git_am_staged (ctx, &staged) || git_am_announced (ctx, &staged)) {
        /* Giving up is to leave all of it as it is. */
        git_am_state_path (ctx, "abort-safety", path, sizeof path);
        unlink (path);
        rc = git_fatal ("Dirty index: cannot apply patches (dirty: %s)",
                        staged ? staged : "unreadable");
        free (staged);
        return rc;
    }
    free (staged);
    am.fresh = 1;
    return git_am_run (&am);
}

#endif /* BASH_OS_GIT_AM_H */
