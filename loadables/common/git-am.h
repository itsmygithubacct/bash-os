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
    char author[GIT_WHO_SIZE];
    char subject[4096];          /* the first line of the message */
    char *message;
    char *patch;
    size_t patch_len;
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
    size_t at = 0, headers = 0;
    while (at < len && isspace ((unsigned char) text[at])) at++;
    if (len - at >= 5 && !memcmp (text + at, "From ", 5)) return 1;
    while (at < len) {
        const char *nl = memchr (text + at, '\n', len - at);
        size_t size = nl ? (size_t) (nl - text) - at : len - at;
        if (size && text[at + size - 1] == '\r') size--;
        if (!size) break;
        int folded = headers && (text[at] == ' ' || text[at] == '\t');
        if (!folded && !git_am_header_name (text + at, size)) return 0;
        headers++;
        if (!nl) break;
        at = (size_t) (nl - text) + 1;
    }
    return headers > 0;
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
    if (!charset || !*charset || git_is_utf8 (charset) || !strcasecmp (charset, "us-ascii") ||
        text->n == from)
        return 0;
    if (git_reencode (charset, 1, (unsigned char *) text->s + from, text->n - from, &out,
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
        const char *data = how && how[1] && how[2] == '?' ? how + 3 : NULL;
        const char *end = data ? strstr (data, "?=") : NULL;
        if (!end) break;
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
        if (!isspace ((unsigned char) *p)) s[n++] = *p;
        else if (n && s[n - 1] != ' ') s[n++] = ' ';
    }
    if (n && s[n - 1] == ' ') n--;
    s[n] = '\0';
}

/* Without "Re:" and what stands in brackets before it. */
static void
git_am_subject (char *s)
{
    char *at = s;
    for (;;) {
        char *end;
        if (*at == ' ' || *at == '\t' || *at == ':') at++;
        else if ((*at == 'r' || *at == 'R') && (at[1] == 'e' || at[1] == 'E') && at[2] == ':')
            at += 3;
        else if (*at == '[' && (end = strchr (at, ']'))) at = end + 1;
        else break;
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
    char *at = strchr (s, '@');
    if (!at) { free (s); return; }
    char *first = at, *last = at;
    while (first > s && !isspace ((unsigned char) first[-1]) && !strchr ("<>()", first[-1]))
        first--;
    while (*last && !isspace ((unsigned char) *last) && !strchr ("<>()", *last)) last++;
    snprintf (mail, mail_size, "%.*s", (int) (last - first), first);
    if (first > s && first[-1] == '<' && *last == '>') { first--; last++; }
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
    else if (IS ("Content-Transfer-Encoding"))
        in->coding = strcasestr (value, "base64") ? 'b'
                   : strcasestr (value, "quoted-printable") ? 'q' : 0;
    else if (IS ("Content-Type")) {
        char *charset = git_am_attribute (value, "charset=");
        char *bound = git_am_attribute (value, "boundary=");
        if (charset) snprintf (in->charset, sizeof in->charset, "%s", charset);
        free (charset);
        if (bound && *bound &&
            in->n_bounds < (int) (sizeof in->bounds / sizeof *in->bounds))
            in->bounds[in->n_bounds++] = bound;
        else free (bound);
    }
#undef IS
    if (keep) { free (*keep); *keep = strdup (value); }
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
            while (skip < size && isspace ((unsigned char) line[skip])) skip++;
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
    if (line[3] == ' ' && len > 4 && !isspace ((unsigned char) line[4])) return 1;
    for (size_t i = 3; i < len; i++)
        if (line[i] == '\n') return 1;
        else if (!isspace ((unsigned char) line[i])) return 0;
    return 1;
}

/* One line of the text as it is after decoding. */
static void
git_am_take (struct git_am_reader *in, const char *line, size_t len)
{
    if (in->wrong) return;
    if (in->stage == 2) { git_text_add (&in->patch, line, len); return; }
    struct git_text now = { NULL, 0, 0 };
    git_text_add (&now, line, len);
    if (git_am_to_utf8 (&now, 0, in->charset) < 0) { in->wrong = 1; free (now.s); return; }
    if (in->stage == 0) {
        size_t size = now.n;
        while (size && isspace ((unsigned char) now.s[size - 1])) size--;
        if (!size) {
            if (in->inner) in->stage = 1;
            in->folding = NULL;
            free (now.s);
            return;
        }
        char **keep = !strncasecmp (now.s, "From:", 5) ? &in->from
                    : !strncasecmp (now.s, "Subject:", 8) ? &in->subject
                    : !strncasecmp (now.s, "Date:", 5) ? &in->date : NULL;
        int patch = !strncmp (now.s, "[PATCH]", 7);
        if (in->folding && (*now.s == ' ' || *now.s == '\t')) {
            struct git_text whole = { NULL, 0, 0 };
            now.s[size] = '\0';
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
            now.s[size] = '\0';
            free (*keep);
            in->folding = *keep = strdup (value + strspn (value, " \t"));
            in->inner |= which;
            free (now.s);
            return;
        }
        in->stage = 1;
    }
    if (git_am_patch_begins (line, len)) {
        in->stage = 2;
        git_text_add (&in->patch, line, len);
    } else git_text_add (&in->text, now.s, now.n);
    free (now.s);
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
        if (in->coding == 'b' && len > 1 && in->rest.s[from + len - 2] == '\r') in->returns = 1;
        git_am_take (in, in->rest.s + from, len);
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
    git_am_flow (in, 1);
    in->rest.n = 0;
    in->held = 0;
    in->bits = 0;
    const char *line;
    size_t len;
    while (bound != 1) {
        if (bound == 2) {
            free (in->bounds[--in->n_bounds]);
            if (!in->n_bounds) return 0;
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
        if (in->coding == 'q') git_am_quoted (&in->rest, line, len, 0);
        else if (in->coding == 'b')
            git_am_base64 (&in->rest, line, len, &in->held, &in->bits);
        else git_text_add (&in->rest, line, len);
        git_am_flow (in, 0);
    }
    git_am_flow (in, 1);
}

/* Read a letter. Returns 0, or -1 after saying what is wrong with it. */
static int
git_am_read (const char *text, size_t len, struct git_am_mail *out)
{
    struct git_am_reader in;
    memset (&in, 0, sizeof in);
    memset (out, 0, sizeof *out);
    in.at = text;
    in.end = text + len;
    if (len > 5 && !memcmp (text, "From ", 5)) {
        const char *line;
        size_t size;
        git_am_line (&in, &line, &size);
    }
    while (in.at < in.end && isspace ((unsigned char) *in.at)) in.at++;
    git_am_headers (&in, 0);
    git_am_body (&in);

    struct git_text subject = { NULL, 0, 0 }, from = { NULL, 0, 0 }, said = { NULL, 0, 0 };
    if (!in.wrong)
        in.wrong = git_am_words (in.subject ? in.subject : "", &subject) < 0 ||
                   git_am_words (in.from ? in.from : "", &from) < 0;
    int rc = 0;
    if (in.wrong) rc = git_fatal ("could not parse patch");
    else {
        char name[4096] = "", mail[4096] = "", stamp[128] = "";
        git_am_subject (subject.s);
        git_text_printf (&said, "%s\n\n", subject.s);
        if (in.text.n) git_text_add (&said, in.text.s, in.text.n);
        git_text_add (&said, "\n", 1);          /* the last line may lack its own */
        git_message_clean (said.s, said.n, 0);
        out->message = said.s;
        said.s = NULL;
        snprintf (out->subject, sizeof out->subject, "%.*s",
                  (int) strcspn (out->message, "\n"), out->message);
        git_text_put (&in.patch, "");
        out->patch = in.patch.s;
        out->patch_len = in.patch.n;
        in.patch.s = NULL;
        git_am_sender (from.s, name, sizeof name, mail, sizeof mail);
        if (in.returns) {
            fflush (stdout);
            fprintf (stderr, "warning: quoted CRLF detected\n");
        }
        if (!in.date) {
            time_t now = time (NULL);
            struct tm tm;
            char zone[16];
            strftime (zone, sizeof zone, "%z", localtime_r (&now, &tm));
            snprintf (stamp, sizeof stamp, "%lld %s", (long long) now, zone);
        } else if (bgit_date_raw (in.date, stamp, sizeof stamp) < 0)
            rc = git_fatal ("invalid date format: %s", in.date);
        if (!rc && (strlen (name) + 1 >= sizeof name || strlen (mail) + 1 >= sizeof mail))
            rc = git_fatal ("the name of the sender is too long");
        if (!rc && !*name) rc = git_fatal ("empty ident name (for <%s>) not allowed", mail);
        snprintf (out->author, sizeof out->author, "%s <%s> %s", name, mail, stamp);
    }
    free (subject.s);
    free (from.s);
    free (in.from);
    free (in.subject);
    free (in.date);
    free (in.text.s);
    free (in.patch.s);
    free (in.rest.s);
    while (in.n_bounds) free (in.bounds[--in.n_bounds]);
    if (rc) git_am_release (out);
    return rc ? -1 : 0;
}

/* Write the letters of TEXT down one by one, from number *LAST + 1 on. */
static int
git_am_split (git_context *ctx, const char *text, size_t len, long *last)
{
    size_t start = 0;
    while (start < len && isspace ((unsigned char) text[start])) start++;
    while (start < len) {
        char name[64], path[4096];
        snprintf (name, sizeof name, "%04ld", ++*last);
        git_am_state_path (ctx, name, path, sizeof path);
        FILE *f = fopen (path, "w");
        if (!f) return -1;
        size_t at = start;
        do {
            const char *nl = memchr (text + at, '\n', len - at);
            size_t size = nl ? (size_t) (nl - text) + 1 - at : len - at;
            int returns = size > 1 && nl && text[at + size - 2] == '\r';
            fwrite (text + at, 1, size - (returns ? 2 : 0), f);
            if (returns) fputc ('\n', f);
            at += size;
        } while (at < len && !git_am_from_line (text + at, strcspn (text + at, "\n")));
        start = at;
        int bad = ferror (f);
        if (fclose (f) || bad) return -1;
    }
    return 0;
}

/* ---- the command -------------------------------------------------------- */

struct git_am {
    git_context *ctx;
    long next, last;
    int quiet, signoff, threeway;
    int empty;                   /* what to do without a patch: 0, 'd' or 'k' */
};

/* What to do about a letter that could not be applied, on stderr. */
static int
git_am_stopped (struct git_am *am, int shown, int empty)
{
    fflush (stdout);
    if (shown && git_advice_wanted (am->ctx, "amWorkDir"))
        fprintf (stderr, "%s\n", "hint: Use 'git am --show-current-patch=diff' to see the failed patch");
    if (git_advice_wanted (am->ctx, "mergeConflict")) {
        fprintf (stderr, "%s\n", "hint: When you have resolved this problem, run \"git am --continue\".");
        fprintf (stderr, "%s\n", "hint: If you prefer to skip this patch, run \"git am --skip\" instead.");
        if (empty)
            fprintf (stderr, "%s\n", "hint: To record the empty patch as an empty commit, run "
                          "\"git am --allow-empty\".");
        fprintf (stderr, "%s\n", "hint: To restore the original branch and stop patching, run "
                      "\"git am --abort\".");
        fprintf (stderr, "%s\n", "hint: Disable this message with \"git config advice.mergeConflict "
                      "false\"");
    }
    return GIT_EXIT_FATAL;
}

/* Note which letter is next and where the branch stands before it, by which
   --abort knows whether anything else has moved the branch. */
static int
git_am_mark (struct git_am *am)
{
    char held[64], id[41] = "";
    snprintf (held, sizeof held, "%ld\n", am->next);
    if (git_am_state_write (am->ctx, "next", held) < 0) return -1;
    if (bgit_ref_resolve (&am->ctx->repo, "HEAD", id, NULL) < 0) *id = '\0';
    snprintf (held, sizeof held, "%s\n", id);
    return git_am_state_write (am->ctx, "abort-safety", held);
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

/* The files as the patch in TEXT found them, by the ids it names. Returns -1
   having said what is missing. */
static int
git_am_ancestor (git_context *ctx, const char *text, size_t len, const char *head_tree,
                 int am_quiet, struct git_state *base)
{
    struct git_apply_file *files = NULL;
    size_t n = 0, left_out = 0, n_head = 0;
    bgit_index_entry *head = NULL;
    memset (base, 0, sizeof *base);
    if (git_apply_parse (text, len, -1, 0, 0, "", &files, &n, &left_out) < 0) return -1;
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
    if (git_am_ancestor (ctx, text, len, state.have_head ? state.head_tree : NULL, am->quiet,
                         &base) < 0) {
        git_state_release (&state);
        fflush (stdout);
        fprintf (stderr, "error: could not build fake ancestor\n");
        return 1;
    }
    const char *store = ctx->odb.object_dirs[0];
    int rc = bgit_write_tree (&ctx->odb, store, base.index, base.n_index, before);
    if (!rc) {
        WORD_LIST *apply = make_word_list (make_word (patch), NULL);
        git_apply_top = 1;
        git_apply_onto = &base;
        fflush (stdout);
        rc = git_cmd_apply (ctx, apply);
        git_apply_onto = NULL;
        git_apply_top = 0;
        dispose_words (apply);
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

/* Take the letters from the next one on. */
static int
git_am_run (struct git_am *am)
{
    git_context *ctx = am->ctx;
    for (; am->next <= am->last; am->next++) {
        char name[64], path[4096], patch[4096];
        if (git_am_mark (am) < 0) return git_fatal ("could not write the state of am");
        snprintf (name, sizeof name, "%04ld", am->next);
        git_am_state_path (ctx, name, path, sizeof path);
        unsigned char *raw = NULL;
        size_t len = 0;
        if (bgit_slurp_file (path, &raw, &len) < 0) continue;
        struct git_am_mail mail;
        int rc = git_am_read ((const char *) raw, len, &mail);
        free (raw);
        if (rc < 0) return GIT_EXIT_FATAL;
        if (am->signoff) {
            char committer[GIT_WHO_SIZE];
            size_t size = strlen (mail.message);
            if (git_identity (ctx, 1, committer, sizeof committer)) return GIT_EXIT_FATAL;
            mail.message = git_message_signoff (mail.message, &size, committer);
        }
        git_am_state_path (ctx, "patch", patch, sizeof patch);
        FILE *f = fopen (patch, "w");
        int bad = !f || fwrite (mail.patch, 1, mail.patch_len, f) != mail.patch_len;
        if (f && fclose (f)) bad = 1;
        if (bad || git_am_state_write (ctx, "author", mail.author) < 0 ||
            git_am_state_write (ctx, "subject", mail.subject) < 0 ||
            git_am_state_write (ctx, "message", mail.message) < 0) {
            git_am_release (&mail);
            return git_fatal ("could not write the state of am");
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
        if (!mail.patch_len) {
            if (!am->quiet) printf ("Creating an empty commit: %s\n", mail.subject);
        } else {
            if (!am->quiet) printf ("Applying: %s\n", mail.subject);
            fflush (stdout);
            WORD_LIST *apply = make_word_list (make_word (patch), NULL);
            apply = make_word_list (make_word ("--index"), apply);
            git_apply_top = 1;
            /* With another way left nobody has to hear why this one failed. */
            int errors = am->threeway ? dup (STDERR_FILENO) : -1, nowhere;
            if (errors >= 0 && (nowhere = open ("/dev/null", O_WRONLY | O_CLOEXEC)) >= 0) {
                fflush (stderr);
                dup2 (nowhere, STDERR_FILENO);
                close (nowhere);
            }
            rc = git_cmd_apply (ctx, apply);
            if (errors >= 0) {
                fflush (stderr);
                dup2 (errors, STDERR_FILENO);
                close (errors);
            }
            git_apply_top = 0;
            dispose_words (apply);
            if (rc && am->threeway)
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
        rc = git_am_commit (ctx, mail.author, mail.message, mail.subject);
        git_am_release (&mail);
        if (rc < 0) return GIT_EXIT_FATAL;
    }
    git_am_state_clear (ctx);
    return 0;
}

/* Commit what was settled by hand as the letter says, and go on. */
static int
git_am_continue (struct git_am *am, int allow_empty)
{
    git_context *ctx = am->ctx;
    char author[GIT_WHO_SIZE] = "", subject[4096] = "", path[4096];
    unsigned char *message = NULL;
    size_t len = 0;
    struct stat st;
    git_am_state_path (ctx, "message", path, sizeof path);
    git_am_state_read (ctx, "author", author, sizeof author);
    git_am_state_read (ctx, "subject", subject, sizeof subject);
    if (!*author || bgit_slurp_file (path, &message, &len) < 0)
        return git_fatal ("cannot resume: %s does not exist.", ".git/rebase-apply/final-commit");
    char *text = git_message_room ((char *) message, len);
    if (!text) return GIT_EXIT_FATAL;
    if (!am->quiet) printf ("Applying: %s\n", subject);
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
        free (text);
        return staged < 0 ? GIT_EXIT_FATAL : git_am_stopped (am, 0, !patch);
    }
    int rc = git_am_commit (ctx, author, text, subject);
    free (text);
    if (rc < 0) return GIT_EXIT_FATAL;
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
        int status = git_cmd_reset (ctx, reset);
        dispose_words (reset);
        if (status) return status;
    }
    git_am_state_clear (ctx);
    return 0;
}

/* The box in the files NAMES, or on standard input without any. */
static char *
git_am_box (const char **names, int n_names, size_t *len)
{
    struct git_text box = { NULL, 0, 0 };
    git_text_put (&box, "");
    for (int i = 0; i < n_names || (!n_names && !i); i++) {
        unsigned char *data = NULL;
        size_t size = 0;
        int fd = n_names && strcmp (names[i], "-") ? open (names[i], O_RDONLY | O_CLOEXEC)
                                                   : STDIN_FILENO;
        int rc = fd < 0 ? -1 : bgit_slurp_fd (fd, &data, &size);
        int why = errno;
        if (fd > STDIN_FILENO) close (fd);
        if (rc < 0) {
            free (box.s);
            git_fatal ("could not open '%s' for reading: %s", n_names ? names[i] : "-",
                       strerror (why));
            return NULL;
        }
        if ((size || n_names) && !git_am_is_box ((char *) data, size)) {
            free (data);
            free (box.s);
            fflush (stdout);
            fprintf (stderr, "Patch format detection failed.\n");
            return NULL;
        }
        /* A file that is a letter by itself begins a new one. */
        if (box.n && size && memcmp (data, "From ", size < 5 ? size : 5)) {
            if (box.s[box.n - 1] != '\n') git_text_put (&box, "\n");
            git_text_put (&box, "From git-am Mon Sep 17 00:00:00 2001\n");
        }
        git_text_add (&box, (char *) data, size);
        free (data);
    }
    *len = box.n;
    return box.s;
}

static int
git_cmd_am (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git am [-q] [-3 | --3way] [-s | --signoff] [--empty=(stop|drop|keep)] "
                        "[<mbox>...] | [--continue | --allow-empty | --skip | --abort | "
                        "--quit | --show-current-patch[=(diff|raw)]]";
    struct git_am am = { .ctx = ctx };
    const char *action = NULL, *value;
    const char *names[git_words (args) + 1];
    int n_names = 0, dashes = 0, threeway = -1;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (dashes || w[0] != '-' || !w[1]) names[n_names++] = w;
        else if (!strcmp (w, "--")) dashes = 1;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) am.quiet = 1;
        else if (!strcmp (w, "-s") || !strcmp (w, "--signoff")) am.signoff = 1;
        else if (!strcmp (w, "-3") || !strcmp (w, "--3way")) threeway = 1;
        else if (!strcmp (w, "--no-3way")) threeway = 0;
        else if ((value = git_option_value (&p, NULL, "--empty"))) {
            if (strcmp (value, "stop") && strcmp (value, "drop") && strcmp (value, "keep"))
                return git_fatal ("invalid value for '--empty': '%s'", value);
            am.empty = *value == 's' ? 0 : *value;
        }
        else if (!strcmp (w, "--continue") || !strcmp (w, "-r") ||
                 !strcmp (w, "--resolved")) action = "continue";
        else if (!strcmp (w, "--allow-empty") || !strcmp (w, "--skip") ||
                 !strcmp (w, "--abort") || !strcmp (w, "--quit") ||
                 !strcmp (w, "--show-current-patch") ||
                 !strcmp (w, "--show-current-patch=raw") ||
                 !strcmp (w, "--show-current-patch=diff")) action = w + 2;
        else return git_usage (usage);
    }
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    char dir[4096], path[4096], held[64], shown[4096];
    struct stat st;
    git_am_state_path (ctx, "", dir, sizeof dir);
    int busy = stat (dir, &st) == 0;

    if (action) {
        if (!busy)
            return git_fatal ("Resolve operation not in progress, we are not resuming.");
        if (!strcmp (action, "quit")) { git_am_state_clear (ctx); return 0; }
        if (!strcmp (action, "abort")) return git_am_abort (ctx);
        if (git_am_state_read (ctx, "next", held, sizeof held) == 0) am.next = atol (held);
        if (git_am_state_read (ctx, "last", held, sizeof held) == 0) am.last = atol (held);
        if (am.next < 1) return git_fatal ("could not read what was being applied");
        if (!am.quiet) am.quiet = git_am_state_read (ctx, "quiet", held, sizeof held) == 0 &&
                                  *held == 't';
        if (!am.signoff) am.signoff = git_am_state_read (ctx, "sign", held, sizeof held) == 0 &&
                                      *held == 't';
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
    size_t len = 0;
    char *text = git_am_box (names, n_names, &len);
    if (!text) return GIT_EXIT_FATAL;
    if (bgit_mkdir (dir) < 0) {
        free (text);
        return git_fatal ("failed to create directory '%s'", dir);
    }
    int rc = git_am_split (ctx, text, len, &am.last);
    free (text);
    snprintf (held, sizeof held, "%ld\n", am.last);
    char id[41] = "", line[64], mode[2] = { am.empty ? (char) am.empty : 's', '\0' };
    if (bgit_ref_resolve (&ctx->repo, "HEAD", id, NULL) < 0) *id = '\0';
    snprintf (line, sizeof line, "%s\n", id);
    am.next = 1;
    if (rc < 0 || git_am_state_write (ctx, "last", held) < 0 ||
        git_am_state_write (ctx, "applying", "") < 0 ||
        git_am_state_write (ctx, "quiet", am.quiet ? "t\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "sign", am.signoff ? "t\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "threeway", am.threeway ? "t\n" : "f\n") < 0 ||
        git_am_state_write (ctx, "empty", mode) < 0 || git_am_mark (&am) < 0) {
        git_am_state_clear (ctx);
        return git_fatal ("failed to split patches.");
    }
    if (*id) git_orig_head (ctx, id);
    else {
        git_am_state_path (ctx, "../ORIG_HEAD", path, sizeof path);
        unlink (path);
    }

    /* What is staged already would go into the first commit made here. */
    char *staged = NULL;
    if (git_am_staged (ctx, &staged)) {
        /* Giving up is to leave all of it as it is. */
        git_am_state_path (ctx, "abort-safety", path, sizeof path);
        unlink (path);
        rc = git_fatal ("Dirty index: cannot apply patches (dirty: %s)",
                        staged ? staged : "unreadable");
        free (staged);
        return rc;
    }
    free (staged);
    return git_am_run (&am);
}

#endif /* BASH_OS_GIT_AM_H */
