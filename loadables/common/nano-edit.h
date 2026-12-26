/* SPDX-License-Identifier: MIT */
/* What the keys of nano do to the text and to the cursor. */
#ifndef BASHOS_NANO_EDIT_H
#define BASHOS_NANO_EDIT_H

static int ne_cycling;                  /* ^L has been pressed just before */
static char *ne_pattern;                /* what was searched last */
static int ne_done;                     /* the last text has been closed */

static size_t
ne_here (void)
{
    return bn_abs_from_lc (bn_cy, bn_cx);
}

/* Bring the line of the cursor to the middle, even when it is in sight. */
static void
ne_center (void)
{
    nv_layout ();
    nv_show_cursor_at (nv.rows / 2);
}

/* ---- searching ---- */

static regex_t ne_regex;
static int ne_regex_ready;
static regmatch_t ne_parts[10];

/* Whether PATTERN can be searched. */
static int
ne_prepare (const char *pattern)
{
    if (ne_regex_ready) regfree (&ne_regex);
    ne_regex_ready = 0;
    if (!nc_on[NF_REGEXP]) return 1;
    if (regcomp (&ne_regex, pattern, REG_EXTENDED | (nc_on[NF_CASE] ? 0 : REG_ICASE))) {
        nq_alert ("Bad regex \"%s\": Invalid regular expression", pattern);
        return 0;
    }
    return ne_regex_ready = 1;
}

static uint_least32_t
ne_fold (const char *s, size_t n, size_t *step)
{
    uint_least32_t c;
    if ((unsigned char) *s < 0x80) { *step = 1; return (uint_least32_t) tolower ((unsigned char) *s); }
    *step = grapheme_decode_utf8 (s, n, &c);
    if (!*step) *step = 1;
    if (*step > n) *step = n;
    return c == GRAPHEME_INVALID_CODEPOINT ? 0x110000u + (unsigned char) *s : (uint_least32_t) towlower ((wint_t) c);
}

/* Whether PATTERN stands at S; the length of it there, or 0. */
static size_t
ne_plain_at (const char *s, size_t n, const char *pattern)
{
    size_t at = 0, len = strlen (pattern);
    if (nc_on[NF_CASE]) return len <= n && !memcmp (s, pattern, len) ? len : 0;
    while (len) {
        size_t a, b;
        if (at >= n || ne_fold (s + at, n - at, &a) != ne_fold (pattern, len, &b)) return 0;
        at += a;
        pattern += b;
        len -= b;
    }
    return at;
}

/* The first match on line LINE that starts at FROM or after it, or with BACK
   the last one that starts at FROM or before it. */
static int
ne_match_line (long line, size_t from, int back, const char *pattern, size_t *at, size_t *len)
{
    const bn_line *L = &bn_b.lines[line];
    int found = 0;
    if (from > L->len) { if (!back) return 0; from = L->len; }
    if (!nc_on[NF_REGEXP]) {
        for (size_t i = from; ; i += back ? (size_t) -1 : 1) {
            size_t n = i < L->len && ((unsigned char) L->data[i] & 0xc0) != 0x80 ? ne_plain_at (L->data + i, L->len - i, pattern) : 0;
            if (n) { *at = i; *len = n; return 1; }
            if (back ? !i : i >= L->len) return 0;
        }
    }
    char *text = malloc (L->len + 1);
    if (!text) return 0;
    if (L->len) memcpy (text, L->data, L->len);
    text[L->len] = 0;
    for (size_t i = back ? 0 : from; i <= L->len; ) {
        regmatch_t m[10];
        if (regexec (&ne_regex, text + i, 10, m, i ? REG_NOTBOL : 0)) break;
        size_t s = i + (size_t) m[0].rm_so;
        if (back && s > from) break;
        found = 1;
        *at = s;
        *len = (size_t) (m[0].rm_eo - m[0].rm_so);
        for (int k = 0; k < 10; k++) { ne_parts[k] = m[k]; if (m[k].rm_so >= 0) { ne_parts[k].rm_so += (regoff_t) i; ne_parts[k].rm_eo += (regoff_t) i; } }
        if (!back) break;
        i = s + 1;
        while (i < L->len && ((unsigned char) text[i] & 0xc0) == 0x80) i++;
    }
    free (text);
    return found;
}

static void
ne_not_found (const char *pattern)
{
    long max = bn_cols / 2 + 1, w = nv_text_width (pattern);
    if (w <= max) nq_alert ("\"%s\" not found", pattern);
    else nq_alert ("\"%.*s...\" not found", (int) bn_byte_of_col (pattern, max), pattern);
}

/* Go to the next match. */
static int
ne_find (const char *pattern, int back)
{
    long line = bn_cy, lines = (long) bn_b.n_lines;
    size_t at, len, from = (size_t) bn_cx;
    int wrapped = 0, skip = 0;
    bn_line *L = bn_curline ();
    if (!back) { if (from < L->len) from = (size_t) bn_grapheme_next (L->data, L->len, bn_cx); else skip = 1; }
    else if (from) from = (size_t) bn_line_grapheme_prev (L, bn_cx);
    else skip = 1;
    for (long i = 0; i <= lines; i++) {
        if ((i || !skip) && ne_match_line (line, from, back, pattern, &at, &len)
            && (i < lines || (back ? at >= (size_t) bn_cx : at <= (size_t) bn_cx))) {
            int same = line == bn_cy && at == (size_t) bn_cx;
            nq_clear ();
            if (same) bn_set_status ("This is the only occurrence");
            else if (wrapped) bn_set_status ("Search Wrapped");
            bn_cy = line;
            bn_cx = (long) at;
            nv_spot_lo = ne_here ();
            nv_spot_hi = nv_spot_lo + len;
            nv_center = 1;
            return 1;
        }
        line += back ? -1 : 1;
        if (line < 0) { line = lines - 1; wrapped = 1; }
        if (line >= lines) { line = 0; wrapped = 1; }
        from = back ? bn_b.lines[line].len : 0;
    }
    ne_not_found (pattern);
    return 0;
}

/* The replacement for the match on LINE, with what \1 to \9 stand for. */
static void
ne_replacement (bn_strbuf *out, long line, const char *text)
{
    const bn_line *L = &bn_b.lines[line];
    if (!nc_on[NF_REGEXP]) { bn_sb_add (out, text, strlen (text)); return; }
    for (; *text; text++) {
        if (*text == '\\' && text[1] >= '1' && text[1] <= '9') {
            const regmatch_t *part = &ne_parts[*++text - '0'];
            if (part->rm_so >= 0) bn_sb_add (out, L->data + part->rm_so, (size_t) (part->rm_eo - part->rm_so));
        } else bn_sb_add (out, text, 1);
    }
}

/* The match in [FROM, TO) that comes first, or with BACK last. */
static int
ne_scan (size_t from, size_t to, int back, const char *pattern, size_t *at, size_t *len, long *on)
{
    if (from > to || !bn_b.n_lines) return 0;
    long line = (long) bn_line_of_abs (back ? to : from), last = (long) bn_line_of_abs (back ? from : to);
    for (; back ? line >= last : line <= last; line += back ? -1 : 1) {
        size_t base = bn_labs ((size_t) line), col = back ? (to < base + bn_b.lines[line].len ? to - base : bn_b.lines[line].len) : from > base ? from - base : 0, a, n;
        while (ne_match_line (line, col, back, pattern, &a, &n)) {
            size_t s = base + a;
            if (back ? s < from : s + n > to || (s == to && n)) break;
            if (!back || s + n <= to) { *at = s; *len = n; *on = line; return 1; }
            if (!a) break;
            col = a - 1;
        }
    }
    return 0;
}

/* More matches than this are replaced as one change, so that the record of
   changes stays small. */
#define NE_SINGLE_CHANGES 300

static long
ne_replace_all (size_t from, size_t to, const char *pattern, const char *with, size_t *keep)
{
    bn_strbuf out = { 0 };
    size_t at, len, pos = from, copied = from, first = 0;
    long n = 0, line;
    while (ne_scan (pos, to, 0, pattern, &at, &len, &line)) {
        if (!n) { first = copied = at; }
        size_t k = 0;
        char *between = bn_pt_flatten_range (&bn_b.pt, copied, at, &k);
        if (!between) break;
        bn_sb_add (&out, between, k);
        free (between);
        ne_replacement (&out, line, with);
        copied = at + len;
        pos = len ? copied : at + 1;
        n++;
        if (pos > to) break;
    }
    if (n && !out.failed) {
        bn_edit_kind = BK_REPLACE;
        bn_edit_joins = 0;
        size_t was = *keep;
        bn_piece_replace (first, copied, out.v ? out.v : "", out.n, first);
        *keep = was <= first ? was : was >= copied ? was - (copied - first) + out.n : first;
    }
    free (out.v);
    return n;
}

static void
ne_replace_run (const char *pattern, const char *with, int back)
{
    size_t begin = ne_here (), lo = 0, hi = bn_b.pt.total_len, at, len;
    long count = 0, line, seen = 0, top = bn_view_top, chunk = nv_chunk;
    int all = 0, stop = 0, marked = bn_mark_active;
    if (marked) {
        lo = bn_abs_from_lc (bn_mark_cy, bn_mark_cx);
        hi = begin;
        if (lo > hi) { size_t t = lo; lo = hi; hi = t; }
    }
    bn_mark_active = 0;
    nv_was_marked = marked;
    for (int part = 0; part < (marked ? 1 : 2) && !stop; part++) {
        size_t from = marked ? lo : (part ^ back) ? 0 : begin, to = marked ? hi : (part ^ back) ? begin : hi;
        while (!stop && ne_scan (from, to, back, pattern, &at, &len, &line)) {
            int answer = 'Y';
            seen++;
            bn_set_cursor_abs (at);
            if (!all) {
                nv_spot_lo = at;
                nv_spot_hi = at + len;
                nv_center = 1;
                answer = nq_yes_no (1, "Replace this instance?");
                nv_spot_lo = nv_spot_hi = 0;
                if (!answer) { stop = 1; break; }
                if (answer == 'A') {
                    size_t a = from, l;
                    long many = 0, x;
                    all = 1;
                    while (many <= NE_SINGLE_CHANGES && ne_scan (a, to, 0, pattern, &a, &l, &x)) { a += l ? l : 1; many++; }
                    if (many > NE_SINGLE_CHANGES) {
                        size_t old = bn_b.pt.total_len;
                        count += ne_replace_all (from, to, pattern, with, &begin);
                        hi = hi - old + bn_b.pt.total_len;
                        break;
                    }
                }
                /* The parts of the match may be gone after the question. */
                if (answer != 'N') (void) ne_match_line (line, at - bn_labs ((size_t) line), 0, pattern, &(size_t) { 0 }, &(size_t) { 0 });
            }
            if (answer == 'N') {
                if (back) { if (!at) break; to = at - 1 + (len ? 0 : 0); }
                else from = at + 1;
                continue;
            }
            bn_strbuf text = { 0 };
            ne_replacement (&text, line, with);
            bn_edit_kind = BK_REPLACE;
            bn_edit_joins = 0;
            bn_piece_replace (at, at + len, text.v ? text.v : "", text.n, at + text.n);
            size_t grown = text.n - len;
            free (text.v);
            count++;
            if (at + len <= begin && at < begin) begin += grown;
            hi += grown;
            if (back) { if (!at) break; to = at - (len ? 0 : 1); if (to < from) break; }
            else { to += grown; from = at + len + grown + (len ? 0 : 1); }
        }
    }
    nv_was_marked = 0;
    bn_set_cursor_abs (begin);
    bn_edit_joins = 0;
    bn_view_top = top;
    nv_chunk = chunk;
    nv_center = 1;
    if (!seen) ne_not_found (pattern);
    else bn_set_status ("Replaced %ld occurrence%s", count, count == 1 ? "" : "s");
}

static void ne_goto_line (const char *answer);
static void ne_help (int menu);
static int ne_do (int id);

static void
ne_search (int back, int replacing)
{
    char *first = strdup (replacing && bn_mark_active ? "" : "");
    nc_on[NF_BACKWARDS] = (unsigned char) back;
    nq_set (first ? first : "");
    free (first);
    for (;;) {
        char was[200] = "";
        if (ne_pattern && *ne_pattern) {
            long third = bn_cols / 3;
            int whole = nv_text_width (ne_pattern) <= third;
            snprintf (was, sizeof was, " [%.*s%s]", (int) bn_byte_of_col (ne_pattern, third), ne_pattern, whole ? "" : "...");
        }
        int id = nq_ask (replacing ? NM_REPLACE : NM_SEARCH, &nq_searched, "Search%s%s%s%s%s", nc_on[NF_CASE] ? " [Case Sensitive]" : "",
                         nc_on[NF_REGEXP] ? " [Regexp]" : "", nc_on[NF_BACKWARDS] ? " [Backwards]" : "", replacing ? " (to replace)" : "", was);
        if (id == ND_F_CASE) nc_on[NF_CASE] ^= 1;
        else if (id == ND_F_REGEXP) nc_on[NF_REGEXP] ^= 1;
        else if (id == ND_F_BACKWARDS) nc_on[NF_BACKWARDS] ^= 1;
        else if (id == ND_F_REPLACE) { if (!nc_on[NF_VIEW]) replacing = !replacing; }
        else if (id == ND_HELP) ne_help (replacing ? NM_REPLACE : NM_SEARCH);
        else if (id == ND_F_GOTOTEXT) { ne_goto_line (NULL); return; }
        else if (id == ND_FIRSTLINE || id == ND_LASTLINE) { (void) ne_do (id); return; }
        else if (id != ND_ENTER || (!*nq_text () && !(ne_pattern && *ne_pattern))) { nq_quiet ("Cancelled"); return; }
        else break;
    }
    if (*nq_text ()) {
        nc_keep (&ne_pattern, nq_text ());
        nq_remember (&nq_searched, ne_pattern);
        nb_history_changed = 1;
    }
    if (!ne_prepare (ne_pattern)) return;
    back = nc_on[NF_BACKWARDS];
    if (!replacing) { ne_find (ne_pattern, back); return; }
    nq_set ("");
    int id;
    while ((id = nq_ask (NM_WITH, &nq_replaced, "Replace with")) == ND_HELP) ne_help (NM_WITH);
    if (id != ND_ENTER) { nq_quiet ("Cancelled"); return; }
    char *with = strdup (nq_text ());
    if (!with) return;
    nq_remember (&nq_replaced, with);
    ne_replace_run (ne_pattern, with, back);
    free (with);
}

static void
ne_again (int back)
{
    if (!ne_pattern || !*ne_pattern) {
        if (!nq_searched.n) { nq_alert ("No current search pattern"); return; }
        nc_keep (&ne_pattern, nq_searched.v[nq_searched.n - 1]);
    }
    if (ne_prepare (ne_pattern)) ne_find (ne_pattern, back);
}

/* ---- lines and columns ---- */

static void
ne_goto (long line, long col)
{
    long lines = (long) bn_b.n_lines;
    if (line < 0) line = lines + line + 1;
    if (line < 1) line = 1;
    if (line > lines) line = lines;
    bn_cy = line - 1;
    bn_line *L = bn_curline ();
    long width = bn_screen_col (L->data, L->len, (long) L->len);
    if (col < 0) col = width + col + 2;
    if (col < 1) col = 1;
    bn_cx = bn_byte_at_col (L, col - 1);
    ne_center ();
}

/* LINE, LINE,COLUMN or ,COLUMN; the zero that stands for what is not given
   is left as it was. */
static int
ne_parse_place (const char *text, long *line, long *col)
{
    while (*text == ' ') text++;
    size_t n = strcspn (text, ",.;:/ ");
    char number[32];
    if (n) {
        if (n >= sizeof number) return 0;
        snprintf (number, sizeof number, "%.*s", (int) n, text);
        if (!nc_number (number, line) || !*line) return 0;
    }
    if (!text[n]) return n != 0;
    text += n + 1;
    while (*text == ' ') text++;
    return *text ? nc_number (text, col) && *col : n != 0;
}

static void ne_paragraph (int id);

static void
ne_goto_line (const char *answer)
{
    long line = bn_cy + 1, col = 1;
    nq_set (answer ? answer : "");
    for (;;) {
        int id = nq_ask (NM_GOTO, &nq_none, "Enter line number, column number");
        if (id == ND_HELP) { ne_help (NM_GOTO); continue; }
        if (id == ND_F_GOTOTEXT) { ne_search (0, 0); return; }
        if (id == ND_BEGINPARA || id == ND_ENDPARA) { ne_paragraph (id); return; }
        if (id == ND_FIRSTLINE) { bn_cy = bn_cx = 0; return; }
        if (id == ND_LASTLINE) { bn_cy = (long) bn_b.n_lines - 1; bn_cx = (long) bn_curline ()->len; return; }
        if (id != ND_ENTER || !*nq_text ()) { nq_quiet ("Cancelled"); return; }
        break;
    }
    if (!ne_parse_place (nq_text (), &line, &col)) { nq_alert ("Invalid line or column number"); return; }
    ne_goto (line, col);
}

/* Move by rows of the screen, keeping the column. */
static void
ne_rows (long n)
{
    if (!bn_softwrap) { bn_move_vertical (n); return; }
    long line = bn_cy, chunk;
    struct nv_row row = nv_row_at (bn_cy, bn_cx, &chunk);
    bn_line *L = bn_curline ();
    if (bn_want_col < 0) bn_want_col = bn_screen_col (L->data, L->len, bn_cx) - row.col;
    if (nv_walk (&line, &chunk, n) == (n < 0 ? -n : n)) return;
    bn_cy = line;
    row = nv_row_number (line, chunk);
    L = bn_curline ();
    bn_cx = bn_byte_at_col (L, row.col + bn_want_col);
    if (bn_cx < (long) row.from) bn_cx = (long) row.from;
    if (bn_cx >= (long) row.to && row.to < L->len) bn_cx = bn_line_grapheme_prev (L, (long) row.to);
}

static void
ne_page (int down)
{
    nv_layout ();
    long step = nv.rows > 2 ? nv.rows - 2 : 1, line = bn_cy, chunk, top = bn_view_top, at = nv_chunk;
    (void) nv_row_at (bn_cy, bn_cx, &chunk);
    if (!down) {
        if (nv_walk (&line, &chunk, -step)) { bn_cy = bn_cx = bn_view_top = nv_chunk = 0; return; }
        (void) nv_walk (&top, &at, -step);
        ne_rows (-step);
        bn_view_top = top;
        nv_chunk = at;
        return;
    }
    if (nv_walk (&line, &chunk, step)) { bn_cy = (long) bn_b.n_lines - 1; bn_cx = (long) bn_curline ()->len; return; }
    ne_rows (step);
    nv_walk (&bn_view_top, &nv_chunk, step);
}

static void
ne_home (void)
{
    bn_line *L = bn_curline ();
    struct nv_row row = nv_row_at (bn_cy, bn_cx, NULL);
    size_t indent = 0;
    while (indent < L->len && bn_is_blank (L->data[indent])) indent++;
    if (nc_on[NF_SMARTHOME] && indent < L->len && (!bn_softwrap || !row.from) && (size_t) bn_cx != indent) bn_cx = (long) indent;
    else if (bn_softwrap && (size_t) bn_cx != row.from) bn_cx = (long) row.from;
    else bn_cx = 0;
}

static void
ne_end (void)
{
    bn_line *L = bn_curline ();
    struct nv_row row = nv_row_at (bn_cy, bn_cx, NULL);
    long last = row.to < L->len ? bn_line_grapheme_prev (L, (long) row.to) : (long) L->len;
    bn_cx = bn_softwrap && bn_cx != last ? last : (long) L->len;
}

static void
ne_left (void)
{
    if (bn_cx > 0) bn_cx = bn_line_grapheme_prev (bn_curline (), bn_cx);
    else if (bn_cy > 0) { bn_cy--; bn_cx = (long) bn_curline ()->len; }
}

static void
ne_right (void)
{
    bn_line *L = bn_curline ();
    if (bn_cx < (long) L->len) bn_cx = bn_grapheme_next (L->data, L->len, bn_cx);
    else if ((size_t) bn_cy + 1 < bn_b.n_lines) { bn_cy++; bn_cx = 0; }
}

/* Whether the character at byte AT of L is part of a word. */
static int
ne_word_at (const bn_line *L, long at)
{
    if (at < 0 || at >= (long) L->len) return 0;
    unsigned char c = (unsigned char) L->data[at];
    size_t n = 1;
    int letter;
    if (c < 0x80) letter = isalnum (c) != 0;
    else {
        uint_least32_t cp;
        n = grapheme_decode_utf8 (L->data + at, L->len - (size_t) at, &cp);
        letter = cp != GRAPHEME_INVALID_CODEPOINT && iswalnum ((wint_t) cp);
        if (cp >= 0x300 && cp < 0x370) letter = 1;
        if (nc_on[NF_WORDBOUNDS] && !letter) letter = iswpunct ((wint_t) cp) != 0;
    }
    if (nc_on[NF_WORDBOUNDS] && c < 0x80 && ispunct (c)) letter = 1;
    if (!letter && nc.wordchars && n <= L->len - (size_t) at && memmem (nc.wordchars, strlen (nc.wordchars), L->data + at, n)) letter = 1;
    return letter;
}

/* To the next word, or with ENDS to the end of one. */
static int
ne_next_word (int ends)
{
    int in = ne_word_at (bn_curline (), bn_cx), seen = in, at_word = in;
    for (;;) {
        bn_line *L = bn_curline ();
        if (bn_cx >= (long) L->len) {
            if ((size_t) bn_cy + 1 >= bn_b.n_lines) break;
            if (ends && seen) break;
            bn_cy++;
            bn_cx = 0;
            in = 0;
        } else bn_cx = bn_grapheme_next (L->data, L->len, bn_cx);
        int word = ne_word_at (bn_curline (), bn_cx);
        if (ends) { if (word) seen = 1; else if (seen) break; }
        else { if (!word) in = 0; else if (!in) break; }
    }
    return at_word;
}

static void
ne_prev_word (void)
{
    int seen = 0;
    for (;;) {
        long cy = bn_cy, cx = bn_cx;
        if (!bn_cx) {
            if (!bn_cy || seen) break;
            bn_cy--;
            bn_cx = (long) bn_curline ()->len;
            continue;
        }
        ne_left ();
        if (ne_word_at (bn_curline (), bn_cx)) seen = 1;
        else if (seen) { bn_cy = cy; bn_cx = cx; break; }
    }
}

static int
ne_blank_line (long line)
{
    const bn_line *L = &bn_b.lines[line];
    for (size_t i = 0; i < L->len; i++) if (!bn_is_blank (L->data[i])) return 0;
    return 1;
}

static void
ne_block (int down)
{
    long last = (long) bn_b.n_lines - 1;
    if (down) {
        while (bn_cy < last && !ne_blank_line (bn_cy)) bn_cy++;
        while (bn_cy < last && ne_blank_line (bn_cy)) bn_cy++;
    } else {
        if (bn_cy) bn_cy--;
        while (bn_cy && ne_blank_line (bn_cy)) bn_cy--;
        while (bn_cy && !ne_blank_line (bn_cy - 1)) bn_cy--;
    }
    bn_cx = 0;
    nv_center = 1;
}

static void
ne_paragraph (int id)
{
    long last = (long) bn_b.n_lines - 1;
    if (id == ND_BEGINPARA) {
        if (bn_cy) bn_cy--;
        while (bn_cy && !(bn_inpar ((size_t) bn_cy) && bn_begpar ((size_t) bn_cy))) bn_cy--;
        bn_cx = 0;
    } else {
        while (bn_cy < last && !bn_inpar ((size_t) bn_cy)) bn_cy++;
        while (bn_cy < last && bn_inpar ((size_t) bn_cy + 1) && !bn_begpar ((size_t) bn_cy + 1)) bn_cy++;
        if (bn_cy < last) { bn_cy++; bn_cx = 0; } else bn_cx = (long) bn_curline ()->len;
    }
    nv_center = 1;
}

/* To the bracket that belongs to the one at the cursor. */
static void
ne_bracket (void)
{
    const char *all = nc.match ? nc.match : "(<[{)>]}";
    size_t half = strlen (all) / 2;
    bn_line *L = bn_curline ();
    const char *here = bn_cx < (long) L->len && L->data[bn_cx] ? strchr (all, L->data[bn_cx]) : NULL;
    if (!here || !half) { nq_alert ("Not a bracket"); return; }
    size_t which = (size_t) (here - all), len = 0;
    int back = which >= half;
    char open = all[which], close = all[back ? which - half : which + half];
    char *text = bn_pt_flatten (&bn_b.pt, &len);
    long depth = 0;
    for (size_t at = ne_here (); text && at < len; at += back ? (size_t) -1 : 1) {
        if (text[at] == open) depth++;
        else if (text[at] == close && !--depth) { bn_set_cursor_abs (at); nv_center = 1; free (text); return; }
        if (back && !at) break;
    }
    free (text);
    nq_alert ("No matching bracket");
}

static void
ne_to_anchor (int down)
{
    long lines = (long) bn_b.n_lines, at = bn_cy;
    for (long i = 0; i < lines; i++) {
        at = down ? (at + 1) % lines : (at + lines - 1) % lines;
        if (!bn_b.lines[at].anchor) continue;
        if (at == bn_cy) { bn_set_status ("This is the only anchor"); return; }
        bn_cy = at;
        bn_cx = 0;
        nv_center = 1;
        bn_set_status ("Jumped to anchor");
        return;
    }
    nq_alert ("There are no anchors");
}

/* ---- changes ---- */

static void
ne_marked (size_t *from, size_t *to)
{
    *from = bn_abs_from_lc (bn_mark_cy, bn_mark_cx);
    *to = ne_here ();
    if (*from > *to) { size_t t = *from; *from = *to; *to = t; }
}

/* Keep [FROM, TO) for pasting, after what was kept just before. */
static void
ne_keep (size_t from, size_t to)
{
    size_t n = 0;
    char *text = bn_pt_flatten_range (&bn_b.pt, from, to, &n);
    if (!text) return;
    if (ne_keep_cut && bn_clip) {
        char *more = realloc (bn_clip, bn_clip_len + n + 1);
        if (more) { memcpy (more + bn_clip_len, text, n); bn_clip = more; bn_clip_len += n; more[bn_clip_len] = 0; }
        free (text);
    } else bn_clip_take (text, n);
}

static void
ne_erase (size_t from, size_t to, int kind)
{
    bn_edit_kind = kind;
    bn_piece_replace (from, to, NULL, 0, from);
}

/* Cut the line or the marked part; with KIND BK_ZAP it is not kept. */
static void
ne_cut (int kind)
{
    size_t from, to;
    bn_line *L = bn_curline ();
    int marked = bn_mark_active;
    if (marked) ne_marked (&from, &to);
    else {
        from = nc_on[NF_CUTEND] && kind == BK_CUT ? ne_here () : bn_labs ((size_t) bn_cy);
        to = bn_labs ((size_t) bn_cy) + L->len;
        if (!(nc_on[NF_CUTEND] && kind == BK_CUT) || from == to) to += (size_t) bn_cy + 1 < bn_b.n_lines;
    }
    bn_mark_active = 0;
    if (from == to) { nq_quiet ("Nothing was cut"); return; }
    if (marked) ne_keep_cut = 0;
    if (kind == BK_CUT) { ne_keep (from, to); ne_keep_cut = !marked; }
    nq_clear ();
    ne_erase (from, to, kind);
}

static void
ne_copy (void)
{
    size_t from, to;
    if (bn_mark_active) { ne_marked (&from, &to); ne_keep_cut = 0; ne_keep (from, to); bn_mark_active = 0; nq_clear (); return; }
    from = bn_labs ((size_t) bn_cy);
    to = from + bn_curline ()->len;
    if ((size_t) bn_cy + 1 < bn_b.n_lines) to++;
    if (from == to) { nq_quiet ("Copied nothing"); return; }
    if (nc_on[NF_CUTEND]) { from = ne_here (); if (from + 1 < to) to--; }
    ne_keep (from, to);
    ne_keep_cut = 1;
    nq_clear ();
    if ((size_t) bn_cy + 1 < bn_b.n_lines) { bn_cy++; bn_cx = 0; }
}

static void
ne_paste (void)
{
    size_t at = ne_here ();
    if (!bn_clip || !bn_clip_len) { nq_alert ("Cutbuffer is empty"); return; }
    nq_clear ();
    bn_mark_active = 0;
    bn_edit_kind = BK_PASTE;
    bn_piece_replace (at, at, bn_clip, bn_clip_len, at + bn_clip_len);
}

/* Whether the line below is what the last wrapping put there. */
static int ne_spilled;

/* Break the line at the cursor when it has become too long. */
static void
ne_hard_wrap (void)
{
    bn_line *L = bn_curline ();
    long fill = bn_fill_width (), col = 0;
    size_t at = 0, lead = bn_lead_len (L), cut = 0;
    size_t solid = L->len;
    while (solid && bn_is_blank (L->data[solid - 1])) solid--;
    if (bn_screen_col (L->data, L->len, (long) solid) <= fill) return;      /* blanks at the end may stand beyond it */
    /* After the last word that fits, with the blanks behind it, or after the first one. */
    long solid_col = 0;
    int blank = 0;
    while (at < L->len) {
        size_t adv = grapheme_next_character_break_utf8 (L->data + at, L->len - at);
        if (!adv) adv = 1;
        if (blank && at > lead && !bn_is_blank (L->data[at])) {
            if (cut && solid_col > fill) break;
            cut = at;
            if (solid_col > fill) break;
        }
        blank = adv == 1 && bn_is_blank (L->data[at]);
        col += bn_cluster_cells (L->data + at, adv, col, NULL);
        at += adv;
        if (!blank) solid_col = col;
        if (solid_col > fill && cut) break;
    }
    if (!cut || cut >= L->len) return;
    size_t base = bn_labs ((size_t) bn_cy), from = cut, here = ne_here (), indent = 0;
    if (nc_on[NF_TRIM]) while (from && bn_is_blank (L->data[from - 1])) from--;
    bn_strbuf text = { 0 };
    bn_sb_add (&text, "\n", 1);
    if (nc_on[NF_AUTOINDENT]) { while (indent < cut && bn_is_blank (L->data[indent])) indent++; bn_sb_add (&text, L->data, indent); }
    size_t cut_at = cut, after = here >= base + cut ? here - (cut - from) + text.n : here > base + from ? base + from : here;
    /* What was put on the next line before is taken together with the rest. */
    if (ne_spilled && (size_t) bn_cy + 1 < bn_b.n_lines) {
        const bn_line *next = L + 1;
        long rest = bn_screen_col (L->data, L->len, (long) L->len) - bn_screen_col (L->data, L->len, (long) cut);
        size_t skip = nc_on[NF_AUTOINDENT] ? bn_lead_len (next) : 0;
        if (rest + bn_screen_col (next->data, next->len, (long) next->len) <= fill) {
            bn_sb_add (&text, L->data + cut, L->len - cut);
            if (L->len && !bn_is_blank (L->data[L->len - 1])) bn_sb_add (&text, " ", 1);
            cut = L->len + 1 + skip;
        }
    }
    bn_edit_kind = BK_ADD;
    bn_edit_joins = 2;
    bn_piece_replace (base + from, base + cut, text.v, text.n, after);
    bn_edit_joins = 0;
    ne_spilled = here < base + cut_at;       /* the cursor stayed above it */
    free (text.v);
}

static void
ne_type (const char *text, size_t n)
{
    size_t at = ne_here (), to = at;
    if (bn_mark_active && bn_soft_mark) bn_mark_active = bn_soft_mark = 0;
    bn_edit_kind = BK_ADD;
    bn_piece_replace (at, to, text, n, at + n);
    if (nc_on[NF_HARDWRAP]) ne_hard_wrap ();
}

static void
ne_enter (void)
{
    size_t at = ne_here (), indent = 0;
    bn_line *L = bn_curline ();
    bn_strbuf text = { 0 };
    bn_sb_add (&text, "\n", 1);
    if (nc_on[NF_AUTOINDENT]) {
        while (indent < L->len && indent < (size_t) bn_cx && bn_is_blank (L->data[indent])) indent++;
        bn_sb_add (&text, L->data, indent);
    }
    bn_edit_kind = BK_ENTER;
    bn_piece_replace (at, at, text.v, text.n, at + text.n);
    free (text.v);
}

/* Rewrite the marked lines, or the current one, by STEP. */
static void
ne_each_line (int kind, void (*step) (bn_strbuf *out, const bn_line *L, long *moved))
{
    long a = bn_cy, z = bn_cy, cx = bn_cx, moved = 0, mark = 0;
    if (bn_mark_active) {
        a = bn_mark_cy < bn_cy ? bn_mark_cy : bn_cy;
        z = bn_mark_cy < bn_cy ? bn_cy : bn_mark_cy;
        if (z > a && !(bn_cy == z ? bn_cx : bn_mark_cx)) z--;
    }
    bn_strbuf out = { 0 };
    size_t from = bn_labs ((size_t) a), to = bn_labs ((size_t) z) + bn_b.lines[z].len, n = 0;
    for (long i = a; i <= z; i++) {
        long m = 0;
        if (i > a) bn_sb_add (&out, "\n", 1);
        step (&out, &bn_b.lines[i], &m);
        if (i == bn_cy) moved = m;
        if (i == bn_mark_cy) mark = m;
    }
    char *old = bn_pt_flatten_range (&bn_b.pt, from, to, &n);
    if (old && !out.failed && (n != out.n || memcmp (old, out.v ? out.v : "", n))) {
        long cy = bn_cy, my = bn_mark_cy, mx = bn_mark_cx;
        int marked = bn_mark_active;
        bn_mark_active = 0;
        bn_edit_kind = kind;
        bn_edit_joins = 0;
        bn_piece_replace (from, to, out.v ? out.v : "", out.n, from);
        bn_cy = cy;
        bn_cx = cx ? cx + moved : 0;
        bn_clamp_cx ();
        bn_b.undo.v[bn_b.undo.n - 1].cur_after = ne_here ();
        if (marked) { bn_mark_active = 1; bn_mark_cy = my; bn_mark_cx = mx && mx + mark > 0 ? mx + mark : 0; }
    }
    free (old);
    free (out.v);
}

static void
ne_step_indent (bn_strbuf *out, const bn_line *L, long *moved)
{
    size_t i = 0;
    while (i < L->len && bn_is_blank (L->data[i])) i++;
    if (i < L->len) {
        if (nc_on[NF_SPACES]) for (long k = 0; k < bn_tabsize; k++) bn_sb_add (out, " ", 1);
        else bn_sb_add (out, "\t", 1);
        *moved = nc_on[NF_SPACES] ? bn_tabsize : 1;
    }
    bn_sb_add (out, L->data, L->len);
}

static void
ne_step_unindent (bn_strbuf *out, const bn_line *L, long *moved)
{
    size_t i = 0;
    while (i < L->len && (long) i < bn_tabsize && L->data[i] == ' ') i++;
    if (i < L->len && (long) i < bn_tabsize && L->data[i] == '\t') i++;
    *moved = -(long) i;
    bn_sb_add (out, L->data ? L->data + i : "", L->len - i);
}

static const char *
ne_comment_sign (void)
{
    static const struct { const char *endings, *sign; } known[] = {
        { ".c.h.cc.cpp.cxx.hh.hpp.C.H.m.java.js.mjs.ts.go.rs.php.swift.kt.scala.cs.", "//" }, { ".sql.lua.hs.adb.ads.", "--" },
        { ".tex.sty.cls.erl.", "%" }, { ".el.lisp.scm.asm.s.S.ini.", ";" }, { ".html.htm.xml.svg.md.", "<!--|-->" }, { ".css.ml.mli.", "/*|*/" },
        { ".vim.", "\"" }, { ".f90.", "!" }, { NULL, NULL } };
    const char *dot = bn_b.path ? strrchr (bn_b.path, '.') : NULL;
    char ending[16];
    if (!dot || strlen (dot) > 12) return "#";
    snprintf (ending, sizeof ending, "%s.", dot);
    for (int i = 0; known[i].sign; i++) if (strstr (known[i].endings, ending)) return known[i].sign;
    return "#";
}

static int ne_uncomment;

/* The sign may have a part for the end of the line, after a bar. */
static int
ne_commented (const bn_line *L)
{
    const char *sign = ne_comment_sign (), *bar = strchr (sign, '|');
    size_t a = bar ? (size_t) (bar - sign) : strlen (sign), z = bar ? strlen (bar + 1) : 0;
    return L->len >= a + z && !memcmp (L->data, sign, a) && (!z || !memcmp (L->data + L->len - z, bar + 1, z));
}

static void
ne_step_comment (bn_strbuf *out, const bn_line *L, long *moved)
{
    const char *sign = ne_comment_sign (), *bar = strchr (sign, '|');
    size_t a = bar ? (size_t) (bar - sign) : strlen (sign), z = bar ? strlen (bar + 1) : 0, i = 0;
    while (i < L->len && bn_is_blank (L->data[i])) i++;
    if (ne_uncomment ? !ne_commented (L) : i == L->len) { bn_sb_add (out, L->data, L->len); return; }
    if (ne_uncomment) { bn_sb_add (out, L->data + a, L->len - a - z); *moved = -(long) a; return; }
    bn_sb_add (out, sign, a);
    bn_sb_add (out, L->data, L->len);
    if (z) bn_sb_add (out, bar + 1, z);
    *moved = (long) a;
}

static void
ne_comment (void)
{
    long a = bn_cy, z = bn_cy;
    int some = 0;
    if (bn_mark_active) {
        a = bn_mark_cy < bn_cy ? bn_mark_cy : bn_cy;
        z = bn_mark_cy < bn_cy ? bn_cy : bn_mark_cy;
        if (z > a && !(bn_cy == z ? bn_cx : bn_mark_cx)) z--;
    }
    ne_uncomment = 1;
    for (long i = a; i <= z; i++) if (!ne_blank_line (i)) { some = 1; if (!ne_commented (&bn_b.lines[i])) ne_uncomment = 0; }
    if (!some) { nq_alert ("Cannot comment past end of file"); return; }
    ne_each_line (BK_COMMENT, ne_step_comment);
}

static void
ne_tab (void)
{
    if (bn_mark_active && bn_mark_cy != bn_cy && !bn_soft_mark) { ne_each_line (BK_INDENT, ne_step_indent); return; }
    if (!nc_on[NF_SPACES]) { ne_type ("\t", 1); return; }
    bn_line *L = bn_curline ();
    long n = bn_tabsize - bn_screen_col (L->data, L->len, bn_cx) % bn_tabsize;
    bn_strbuf blanks = { 0 };
    while (n-- > 0) bn_sb_add (&blanks, " ", 1);
    ne_type (blanks.v, blanks.n);
    free (blanks.v);
}

static void
ne_count (void)
{
    size_t from = 0, to = bn_b.pt.total_len, n = 0, words = 0;
    if (bn_mark_active) ne_marked (&from, &to);
    char *text = bn_pt_flatten_range (&bn_b.pt, from, to, &n);
    if (!text) return;
    bn_line all = { .data = text, .len = n };
    int in = 0;
    for (size_t i = 0; i < n; i++) {
        if (((unsigned char) text[i] & 0xc0) == 0x80) continue;
        int word = ne_word_at (&all, (long) i);
        words += word && !in;
        in = word;
    }
    long lines = nb_count_lines (text, n);
    size_t characters = nv_characters (from, to);
    bn_set_status ("%s%ld %s,  %zu %s,  %zu %s", bn_mark_active ? "In Selection:  " : "", lines, lines == 1 ? "line" : "lines", words,
                   words == 1 ? "word" : "words", characters, characters == 1 ? "character" : "characters");
    free (text);
}

/* Type the next key as it is, or a character by its number: two to six
   hexadecimal digits that end with Enter or a blank. */
static void
ne_verbatim (void)
{
    char key[16];
    unsigned long code = 0;
    int digits = 0, n;
    bn_set_status ("Verbatim Input");
    bn_render ();
    while ((n = bn_read_key (key, sizeof key)) > 0) {
        if (n == 1 && isxdigit ((unsigned char) key[0]) && MB_CUR_MAX > 1 && (digits || key[0] <= '1' || isxdigit ((unsigned char) key[0]))) {
            code = code * 16 + (unsigned long) (isdigit ((unsigned char) key[0]) ? key[0] - '0' : tolower (key[0]) - 'a' + 10);
            if (code > 0x10ffff) { nq_clear (); return; }
            digits++;
            nv_no_cursor = 1;
            char show[8];
            snprintf (show, sizeof show, "%0*lX", digits, code);
            bn_set_status ("Unicode Input: %6s", show);
            if (digits == 6) break;
            bn_render ();
            continue;
        }
        if (digits && n == 1 && (key[0] == '\r' || key[0] == ' ')) break;
        if (digits) { nq_clear (); return; }
        nq_clear ();
        if (n == 1 && key[0] == '\n') key[0] = 0;
        ne_type (key, (size_t) n);
        return;
    }
    nq_clear ();
    if (!digits || n <= 0) return;
    if ((code >= 0xd800 && code < 0xe000) || !code) { nq_alert ("Invalid code"); return; }
    n = (int) grapheme_encode_utf8 ((uint_least32_t) code, key, sizeof key);
    ne_type (key, (size_t) n);
}

/* ---- commands ---- */

/* Run COMMAND in the user's shell, with the marked text or all of it when
   GIVE is set. Its output goes to *OUT; what it said last about a failure is
   told. ^C stops it. */
static int
ne_run_command (const char *command, const char *give, size_t given, bn_strbuf *out, char *trouble, size_t size)
{
    int in[2] = { -1, -1 }, result[2] = { -1, -1 }, errors[2] = { -1, -1 }, status = 0;
    const char *shell = nc_env ("SHELL");
    bn_strbuf complaint = { 0 };
    sigset_t block, old;
    if (!shell) shell = "/bin/sh";
    if (pipe2 (result, O_CLOEXEC) < 0 || pipe2 (errors, O_CLOEXEC) < 0 || (give && pipe2 (in, O_CLOEXEC) < 0)) {
        snprintf (trouble, size, "Could not create pipe: %s", strerror (errno));
        for (int i = 0; i < 2; i++) { if (result[i] >= 0) close (result[i]); if (errors[i] >= 0) close (errors[i]); }
        return -1;
    }
    sigemptyset (&block);
    sigaddset (&block, SIGCHLD);
    sigprocmask (SIG_BLOCK, &block, &old);
    maybe_make_export_env ();
    pid_t pid = fork ();
    if (!pid) {
        static const int plain[] = { SIGPIPE, SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH, SIGCHLD, SIGALRM };
        for (size_t i = 0; i < sizeof plain / sizeof plain[0]; i++) signal (plain[i], SIG_DFL);
        sigprocmask (SIG_SETMASK, &old, NULL);
        int input = give ? in[0] : open ("/dev/null", O_RDONLY);
        dup2 (input, 0);
        dup2 (result[1], 1);
        dup2 (errors[1], 2);
        if (export_env) environ = export_env;
        const char *base = strrchr (shell, '/');
        execl (shell, base ? base + 1 : shell, "-c", command, (char *) NULL);
        _exit (127);
    }
    close (result[1]);
    close (errors[1]);
    if (give) { close (in[0]); (void) fcntl (in[1], F_SETFL, O_NONBLOCK); }
    size_t sent = 0;
    int killed = 0;
    struct sigaction ignore = { .sa_handler = SIG_IGN }, was;
    sigaction (SIGPIPE, &ignore, &was);
    while (pid > 0 && (result[0] >= 0 || errors[0] >= 0)) {
        struct pollfd fds[4] = { { result[0], POLLIN, 0 }, { errors[0], POLLIN, 0 }, { in[1], POLLOUT, 0 }, { bn_keyq ? -1 : STDIN_FILENO, POLLIN, 0 } };
        char buf[8192];
        if (bn_poll (fds, 4, -1) < 0) { if (bn_term_signal) { kill (pid, SIGTERM); break; } continue; }
        for (int i = 0; i < 2; i++) {
            int *fd = i ? &errors[0] : &result[0];
            if (*fd < 0 || !fds[i].revents) continue;
            ssize_t n = read (*fd, buf, sizeof buf);
            if (n > 0) bn_sb_add (i ? &complaint : out, buf, (size_t) n);
            else if (!n || errno != EINTR) { close (*fd); *fd = -1; }
        }
        if (in[1] >= 0 && fds[2].revents) {
            ssize_t n = sent < given ? write (in[1], give + sent, given - sent) : 0;
            if (n > 0) sent += (size_t) n;
            if (sent >= given || (n < 0 && errno != EAGAIN && errno != EINTR)) { close (in[1]); in[1] = -1; }
        }
        if (fds[3].revents) {
            ssize_t n = read (STDIN_FILENO, buf, 1);
            if (n <= 0 || buf[0] == 3) { kill (pid, killed ? SIGKILL : SIGTERM); killed = 1; if (n <= 0) break; }
        }
    }
    if (in[1] >= 0) close (in[1]);
    if (result[0] >= 0) close (result[0]);
    if (errors[0] >= 0) close (errors[0]);
    while (pid > 0 && waitpid (pid, &status, 0) < 0 && errno == EINTR) { }
    sigaction (SIGPIPE, &was, NULL);
    sigprocmask (SIG_SETMASK, &old, NULL);
    trouble[0] = 0;
    if (pid < 0) snprintf (trouble, size, "Could not fork: %s", strerror (errno));
    else if (killed) snprintf (trouble, size, "Cancelled");
    else if (!WIFEXITED (status) || WEXITSTATUS (status)) {
        /* The complaint without the name of the shell before it. */
        char *text = complaint.v ? complaint.v : (char *) "", *colon = strstr (text, ": ");
        size_t n = strcspn (text, "\n");
        if (colon && colon < text + n) { n -= (size_t) (colon + 2 - text); text = colon + 2; }
        snprintf (trouble, size, "Error: %.*s", n ? (int) n : 3, n ? text : "---");
    }
    free (complaint.v);
    return pid < 0 ? -1 : 0;
}

/* Put TEXT, which was read from somewhere, at the cursor. */
static void
ne_insert_text (char *text, size_t n, int convert)
{
    size_t at = ne_here ();
    int format = convert ? nb_convert (text, &n) : 0;
    long lines = nb_count_lines (text, n);
    bn_edit_kind = BK_INSERT;
    bn_edit_joins = 0;
    if (n) bn_piece_replace (at, at, text, n, at + n);
    nb_tell_read (lines, format);
}

static void
ne_execute (const char *answer, int fresh)
{
    int pipe = *answer == '|';
    size_t from = 0, to = bn_b.pt.total_len, n = 0;
    char *give = NULL, trouble[256];
    bn_strbuf out = { 0 };
    if (pipe) {
        answer++;
        if (bn_mark_active) ne_marked (&from, &to);
        give = bn_pt_flatten_range (&bn_b.pt, from, to, &n);
        if (!give) return;
    }
    bn_set_status ("Executing...");
    bn_render ();
    nq_clear ();
    int bad = ne_run_command (answer, give, n, &out, trouble, sizeof trouble);
    free (give);
    if (!bad && !(pipe && *trouble && !out.n)) {
        if (!out.v) bn_sb_add (&out, " ", 1), out.n = 0;
        if (fresh) {
            if (nb_new () == 0) {
                nb_set_text (out.v, out.n);
                bn_b.dirty = bn_b.pt.dirty = 1;
                nb_tell_read (nb_count_lines (out.v, out.n), 0);
                nv_many = 1;
            }
        } else if (pipe) {
            long lines = nb_count_lines (out.v, out.n);
            bn_mark_active = 0;
            bn_edit_kind = BK_FILTER;
            bn_edit_joins = 0;
            bn_piece_replace (from, to, out.v, out.n, from);
            bn_set_status ("Read %ld line%s", lines, lines == 1 ? "" : "s");
        } else ne_insert_text (out.v, out.n, 0);
    }
    if (*trouble) nq_alert ("%s", trouble);
    free (out.v);
}

static char *nl_choose (const char *start);

/* A name from the list of files, or NULL. The questions of the list leave the
   answer to this one alone. */
static char *
nl_pick (void)
{
    bn_strbuf kept = nq_answer;
    size_t at = nq_cursor;
    memset (&nq_answer, 0, sizeof nq_answer);
    char *name = nl_choose (kept.v ? kept.v : "");
    free (nq_answer.v);
    nq_answer = kept;
    nq_cursor = at;
    return name;
}
static int ne_do (int id);

static void
ne_read_file (int command)
{
    static int fresh_set;
    int fresh = nc_on[NF_MULTI] || nc_on[NF_VIEW], convert = !nc_on[NF_NOCONVERT];
    (void) fresh_set;
    if (nc_on[NF_RESTRICTED]) { nq_alert ("This function is disabled in restricted mode"); return; }
    nq_set ("");
    for (;;) {
        int id = command ? nq_ask (NM_EXECUTE, &nq_executed, fresh ? "Command to execute in new buffer" : "Command to execute")
            : nq_ask (NM_INSERT, &nq_none, "File to %s%s [from %s%s]", fresh ? "read" : "insert",
                      fresh ? convert ? " into new buffer" : " unconverted into new buffer" : convert ? "" : " unconverted",
                      nc.operatingdir ? nc.operatingdir : ".", "/");
        if (id == ND_F_BUFFER) { if (!nc_on[NF_VIEW]) { fresh = !fresh; nc_on[NF_MULTI] = (unsigned char) fresh; } }
        else if (id == ND_F_CONVERT) { convert = !convert; nc_on[NF_NOCONVERT] ^= 1; }
        else if (id == ND_F_EXECUTE) { if (!nc_on[NF_VIEW]) { command = !command; nq_set (""); } }
        else if (id == ND_F_PIPE) {
            size_t at = nq_cursor;
            if (nq_text ()[0] == '|') { nq_splice (0, 1, "", 0); nq_cursor = at ? at - 1 : 0; }
            else { nq_splice (0, 0, "|", 1); nq_cursor = at + 1; }
        } else if (id == ND_HELP) ne_help (command ? NM_EXECUTE : NM_INSERT);
        else if (id == ND_BROWSE) {
            char *name = nl_pick ();
            if (!name && bn_status_error) return;
            if (!name) continue;
            nq_set (name);
            free (name);
            break;
        } else if (id == ND_ENTER && *nq_text ()) break;
        else if (id == ND_CANCEL || id == ND_ENTER) { nq_quiet ("Cancelled"); return; }
        else { (void) ne_do (id == ND_SUSPEND ? -ND_SUSPEND : id); return; }
    }
    char *answer = strdup (nq_text ());
    if (!answer) return;
    if (command) { nq_remember (&nq_executed, answer); nb_history_changed = 1; ne_execute (answer, fresh); free (answer); return; }
    if (answer[0] == '~' && answer[1] == '/' && nc_env ("HOME")) {
        char *whole;
        if (asprintf (&whole, "%s%s", nc_env ("HOME"), answer + 1) >= 0) { free (answer); answer = whole; }
    }
    if (fresh) { if (nb_open (answer)) nv_many = 1; }
    else {
        size_t n = 0;
        int missing = 0;
        char *text = nb_read_file (answer, &n, &missing);
        if (missing) nq_alert ("File \"%s\" not found", answer);
        if (text) ne_insert_text (text, n, convert);
        free (text);
    }
    free (answer);
}

/* ---- saving and leaving ---- */

static int
ne_changed_on_disk (const char *name)
{
    struct stat st;
    return nb_have_stat && stat (name, &st) == 0
        && (st.st_mtim.tv_sec != nb_stat.st_mtim.tv_sec || st.st_mtim.tv_nsec != nb_stat.st_mtim.tv_nsec || st.st_ino != nb_stat.st_ino || st.st_dev != nb_stat.st_dev);
}

/* Write the text, asking for a name unless SILENT. Returns 1 when it has been
   written, 2 when the text is to be given up. */
static int
ne_save (int leaving, int silent)
{
    static int how;
    int other = 0, marked = bn_mark_active && !leaving && !nc_on[NF_RESTRICTED] && !silent, named = bn_b.path && *bn_b.path;
    how = NB_WRITE;
    if (silent && named) {
        if (ne_changed_on_disk (bn_b.path) && nq_yes_no (0, "File was modified since you opened it; continue saving?") != 'Y') { nq_quiet ("Cancelled"); return 0; }
        return nb_write (bn_b.path, NB_WRITE, 0) == 0;
    }
    nq_set (marked || !named || (bn_mark_active && !leaving) ? "" : bn_b.path);
    for (;;) {
        nq_fixed = nc_on[NF_RESTRICTED] && named;
        int id = nq_ask (NM_WRITE, &nq_none, "%s%s to File%s%s", how == NB_APPEND ? "Append" : how == NB_PREPEND ? "Prepend" : "Write", marked ? " Selection" : "",
                         bn_format == 1 ? " [DOS Format]" : bn_format == 2 ? " [Mac Format]" : "", nc_on[NF_BACKUP] ? " [Backup]" : "");
        if (id == ND_F_DOS) { bn_format = bn_format == 1 ? 0 : 1; continue; }
        if (id == ND_F_MAC) { bn_format = bn_format == 2 ? 0 : 2; continue; }
        if (nc_on[NF_RESTRICTED] && id != ND_ENTER && id != ND_CANCEL && id != ND_HELP) continue;
        if (id == ND_F_APPEND) { how = how == NB_APPEND ? NB_WRITE : NB_APPEND; continue; }
        if (id == ND_F_PREPEND) { how = how == NB_PREPEND ? NB_WRITE : NB_PREPEND; continue; }
        if (id == ND_F_BACKUP) { nc_on[NF_BACKUP] ^= 1; continue; }
        if (id == ND_HELP) { ne_help (NM_WRITE); continue; }
        if (id == ND_DISCARD) { if (leaving) return 2; continue; }
        if (id == ND_BROWSE) { char *name = nl_pick (); if (!name && bn_status_error) return 0; if (!name) continue; nq_set (name); free (name); }
        else if (id != ND_ENTER || !*nq_text ()) { nq_quiet ("Cancelled"); return 0; }
        char *name = strdup (nq_text ());
        if (name && name[0] == '~' && name[1] == '/' && nc_env ("HOME")) {
            char *whole;
            if (asprintf (&whole, "%s%s", nc_env ("HOME"), name + 1) >= 0) { free (name); name = whole; }
        }
        if (!name) return 0;
        struct stat st;
        int there = stat (name, &st) == 0, answer = 'Y';
        if (how == NB_WRITE) {
            if (named && !marked && strcmp (name, bn_b.path)) {
                if (nc_on[NF_RESTRICTED]) { nq_alert ("File exists -- cannot overwrite"); free (name); return 0; }
                if (!other) answer = nq_yes_no (0, "Save file under DIFFERENT NAME?");
                if (answer == 'Y') other = 1;
                if (answer == 'Y' && there) answer = nq_yes_no (0, "File \"%s\" exists; OVERWRITE?", name);
            } else if ((!named || marked) && there) {
                answer = nq_yes_no (0, "File \"%s\" exists; OVERWRITE?", name);
            } else if (named && !marked && ne_changed_on_disk (name)) {
                nq_alert ("File on disk has changed");
                nv_no_cursor = 2;
                bn_render ();
                nv_no_cursor = 0;
                struct timespec nap = { 1, 200000000 };
                (void) nanosleep (&nap, NULL);
                answer = nq_yes_no (0, "File was modified since you opened it; continue saving?");
                if (answer != 'Y') { free (name); nq_quiet ("Cancelled"); return 0; }
            }
        }
        if (answer != 'Y') { free (name); continue; }
        int ok = nb_write (name, how, marked) == 0;
        free (name);
        return ok;
    }
}

/* Close the current text. Returns 1 when it was the last one. */
static int
ne_close (void)
{
    if (nc_on[NF_POSITIONS] && bn_b.path && *bn_b.path) {
        long line = bn_cy + 1, col = bn_screen_col (bn_curline ()->data, bn_curline ()->len, bn_cx) + 1;
        (void) nb_position (bn_b.path, &line, &col, 1);
    }
    nb_unlock ();
    if (bn_nbuffers == 1) return ne_done = 1;
    nb_free_text ();
    int at = bn_buffer;
    memmove (nb_all + at, nb_all + at + 1, (size_t) (bn_nbuffers - at - 1) * sizeof *nb_all);
    bn_nbuffers--;
    nb_fetch (at < bn_nbuffers ? at : 0);
    nb_announce ();
    return 0;
}

static int
ne_exit (void)
{
    if (bn_b.dirty && !nc_on[NF_VIEW]) {
        int answer = 'Y';
        if (!nc_on[NF_SAVEONEXIT] || !(bn_b.path && *bn_b.path)) answer = nq_yes_no (0, "Save modified buffer?");
        if (!answer) { nq_quiet ("Cancelled"); return 0; }
        if (answer == 'Y' && !ne_save (1, nc_on[NF_SAVEONEXIT])) return 0;
    }
    return ne_close () ? -1 : 0;
}

static void
ne_switch (int by)
{
    if (bn_nbuffers == 1) { nq_alert ("No more open file buffers"); return; }
    nb_store ();
    nb_fetch ((bn_buffer + by + bn_nbuffers) % bn_nbuffers);
    nb_announce ();
}

static void
ne_suspend (void)
{
    if (nc_on[NF_RESTRICTED]) { nq_alert ("This function is disabled in restricted mode"); return; }
    /* The program that would stop is the shell itself. */
    if (interactive_shell) { bn_set_status ("The shell cannot suspend a command of its own"); return; }
    bn_write (NR_KEYPAD_OFF "\033[?1000l\033[?2004l\033[?25h\033[?1049l");
    bn_restore_tio ();
    printf ("\n\nUse \"fg\" to return to nano.\n");
    fflush (stdout);
    kill (0, SIGSTOP);
    bn_set_raw ();
    bn_write ("\033[?1049h\033[?2004h" NR_KEYPAD_ON);
    bn_winch_pending = 1;
}

/* ---- on and off ---- */

static void
ne_flip (int id)
{
    static const struct { int id, flag; const char *what; } flips[] = {
        { ND_F_ZERO, NF_ZERO, "Hidden interface" }, { ND_F_NOHELP, NF_NOHELP, "Help mode" }, { ND_F_CONSTANT, NF_CONSTANT, NULL },
        { ND_F_SOFTWRAP, NF_SOFTWRAP, "Soft wrapping of overlong lines" }, { ND_F_NUMBERS, NF_NUMBERS, "Line numbering" },
        { ND_F_BLANKS, NF_BLANKS, "Whitespace display" }, { ND_F_NOCOLOR, NF_NOCOLOR, "Color syntax highlighting" },
        { ND_F_SMARTHOME, NF_SMARTHOME, "Smart home key" }, { ND_F_AUTOINDENT, NF_AUTOINDENT, "Auto indent" },
        { ND_F_CUTEND, NF_CUTEND, "Cut to end" }, { ND_F_HARDWRAP, NF_HARDWRAP, "Hard wrapping of overlong lines" },
        { ND_F_SPACES, NF_SPACES, "Conversion of typed tabs to spaces" }, { ND_F_MOUSE, NF_MOUSE, "Mouse support" } };
    for (size_t i = 0; i < sizeof flips / sizeof flips[0]; i++) {
        if (flips[i].id != id) continue;
        int on = nc_on[flips[i].flag] ^= 1;
        if (id == ND_F_SOFTWRAP) { bn_softwrap = on; nv_chunk = 0; bn_view_left = 0; }
        if (id == ND_F_MOUSE) bn_write (on ? "\033[?1000h\033[?1006h" : "\033[?1006l\033[?1000l");
        if (id == ND_F_NOHELP || id == ND_F_NOCOLOR) on = !on;
        if (id == ND_F_CONSTANT || id == ND_F_ZERO || (id == ND_F_NOHELP && nc_on[NF_ZERO])) nq_clear ();
        else { bn_set_status ("%s %s", flips[i].what, on ? "enabled" : "disabled"); if (!bn_status_error) bn_status_low = 2; }
    }
}

static void
ne_record (void)
{
    nr_recording = !nr_recording;
    if (nr_recording) { nr_nmacro = 0; bn_set_status ("Recording a macro..."); return; }
    if (nr_nmacro) nr_nmacro--;                 /* the key that ends it */
    bn_set_status ("Stopped recording");
}

/* Scroll the line of the cursor to the middle, the top, and the bottom in
   turn. */
static void
ne_cycle (void)
{
    static int next;
    nv_layout ();
    if (!ne_cycling) next = 0;
    nv_show_cursor_at (next == 0 ? nv.rows / 2 : next == 1 ? 0 : nv.rows - 1);
    next = (next + 1) % 3;
    ne_cycling = 2;
    bn_write ("\033[2J");
}

/* ---- the functions ---- */

/* Do what ID says. Returns -1 when the session ends. */
static int
ne_do (int id)
{
    char text[sizeof bn_status];
    int keep = ne_keep_cut, joins = bn_edit_joins;
    ne_keep_cut = ne_spilled = 0;
    if (id != ND_BACKSPACE && id != ND_DELETE && id != ND_CUT && id != ND_ZAP && id != ND_TAB && id != ND_COMPLETE) bn_edit_joins = 0;
    switch (id) {
    case ND_HELP: ne_help (NM_MAIN); break;
    case ND_EXIT: return ne_exit ();
    case ND_WRITE: (void) ne_save (0, 0); break;
    case ND_SAVE: (void) ne_save (0, 1); break;
    case ND_INSERT: ne_read_file (0); break;
    case ND_EXECUTE: ne_read_file (1); break;
    case ND_SEARCH: ne_search (0, 0); break;
    case ND_SEARCHBACK: ne_search (1, 0); break;
    case ND_REPLACE: ne_search (0, 1); break;
    case ND_NEXT: ne_again (0); break;
    case ND_PREVIOUS: ne_again (1); break;
    case ND_CUT: ne_keep_cut = keep; ne_cut (BK_CUT); break;
    case ND_ZAP: ne_cut (BK_ZAP); break;
    case ND_COPY: ne_keep_cut = keep; ne_copy (); break;
    case ND_PASTE: ne_paste (); break;
    case ND_CUTREST:
        if (ne_here () == bn_b.pt.total_len) { nq_quiet ("Nothing was cut"); break; }
        bn_mark_active = 0;
        ne_keep (ne_here (), bn_b.pt.total_len);
        nq_clear ();
        ne_erase (ne_here (), bn_b.pt.total_len, BK_CUT);
        bn_edit_joins = 0;
        break;
    case ND_JUSTIFY: bn_edit_kind = BK_JUSTIFY; bn_justify (0); bn_edit_kind = BK_CHANGE; nv_center = 1; break;
    case ND_JUSTIFYALL: bn_edit_kind = BK_JUSTIFY; bn_justify (1); bn_edit_kind = BK_CHANGE; nv_center = 1; break;
    case ND_LOCATION: nv_position (text, sizeof text); bn_set_status ("%s", text); break;
    case ND_GOTO: ne_goto_line (NULL); break;
    case ND_UNDO: bn_mark_active = 0; bn_undo (); nv_center = 1; break;
    case ND_REDO: bn_mark_active = 0; bn_redo (); nv_center = 1; break;
    case ND_MARK:
        bn_mark_active = !bn_mark_active;
        bn_soft_mark = 0;
        bn_mark_cy = bn_cy;
        bn_mark_cx = bn_cx;
        nq_quiet ("%s", bn_mark_active ? "Mark Set" : "Mark Unset");
        break;
    case ND_BRACKET: ne_bracket (); break;
    case ND_LEFT: ne_left (); break;
    case ND_RIGHT: ne_right (); break;
    case ND_PREVWORD: ne_prev_word (); break;
    case ND_NEXTWORD: ne_next_word (nc_on[NF_AFTERENDS]); break;
    case ND_HOME: ne_home (); break;
    case ND_END: ne_end (); break;
    case ND_UP: ne_rows (-1); break;
    case ND_DOWN: ne_rows (1); break;
    case ND_SCROLLUP: case ND_SCROLLDOWN: {
        nv_layout ();
        int down = id == ND_SCROLLDOWN;
        if (!nv_walk (&bn_view_top, &nv_chunk, down ? 1 : -1)) {
            long row = nv_cursor_row ();
            if (row < 0) ne_rows (1);
            else if (row >= nv.rows) ne_rows (-1);
        }
        break;
    }
    case ND_PREVBLOCK: ne_block (0); break;
    case ND_NEXTBLOCK: ne_block (1); break;
    case ND_BEGINPARA: case ND_ENDPARA: ne_paragraph (id); break;
    case ND_TOPROW: case ND_BOTTOMROW: {
        nv_layout ();
        long row = nv_cursor_row ();
        ne_rows (id == ND_TOPROW ? -row : nv.rows - 1 - row);
        break;
    }
    case ND_PAGEUP: ne_page (0); break;
    case ND_PAGEDOWN: ne_page (1); break;
    case ND_FIRSTLINE: bn_cy = bn_cx = 0; break;
    case ND_LASTLINE: bn_cy = (long) bn_b.n_lines - 1; bn_cx = (long) bn_curline ()->len; break;
    case ND_PREVBUF: ne_switch (-1); break;
    case ND_NEXTBUF: ne_switch (1); break;
    case ND_TAB: ne_tab (); break;
    case ND_ENTER: ne_enter (); break;
    case ND_BACKSPACE:
        if (nc_on[NF_ZAP] && bn_mark_active) { ne_cut (BK_ZAP); break; }
        bn_backspace ();
        break;
    case ND_DELETE:
        if (nc_on[NF_ZAP] && bn_mark_active) { ne_cut (BK_ZAP); break; }
        if (ne_here () + 1 == bn_b.pt.total_len && !bn_nonewlines && bn_curline ()->len) break;
        bn_delete_forward ();
        break;
    case ND_CHOPLEFT: case ND_CHOPRIGHT: {
        size_t from = ne_here (), to;
        bn_mark_active = 0;
        if (id == ND_CHOPLEFT) ne_prev_word (); else ne_next_word (nc_on[NF_AFTERENDS]);
        to = ne_here ();
        bn_set_cursor_abs (from);
        /* Not into the word of another line: first to the end of this one. */
        {
            size_t start = bn_labs ((size_t) bn_cy), end = start + bn_curline ()->len;
            if (to < start) {
                long there = bn_cy - 1;
                while (there && bn_labs ((size_t) there) > to) there--;
                to = from == start ? bn_labs ((size_t) there) + bn_b.lines[there].len : start;
            } else if (to > end) {
                long there = bn_cy + 1;
                while ((size_t) there + 1 < bn_b.n_lines && bn_labs ((size_t) there + 1) <= to) there++;
                to = from == end ? bn_labs ((size_t) there) : end;
            }
        }
        if (from == to) { nq_quiet ("Nothing was cut"); break; }
        ne_erase (from < to ? from : to, from < to ? to : from, BK_CHOP);
        break;
    }
    case ND_COUNT: ne_count (); break;
    case ND_VERBATIM: bn_edit_joins = joins; ne_verbatim (); nv_no_cursor = 0; break;
    case ND_INDENT: ne_each_line (BK_INDENT, ne_step_indent); break;
    case ND_UNINDENT: ne_each_line (BK_UNINDENT, ne_step_unindent); break;
    case ND_COMMENT: ne_comment (); break;
    case ND_COMPLETE: bn_complete (); break;
    case ND_RECORD: ne_record (); break;
    case ND_RUNMACRO:
        if (nr_recording) { if (nr_nmacro) nr_nmacro--; nq_alert ("Cannot run macro while recording"); break; }
        if (!nr_nmacro) { nq_alert ("Macro is empty"); break; }
        nr_enqueue (nr_macro, (size_t) nr_nmacro);
        break;
    case ND_ANCHOR:
        bn_b.lines[bn_cy].anchor ^= 1;
        bn_set_status (bn_b.lines[bn_cy].anchor ? "Placed anchor" : "Removed anchor");
        break;
    case ND_PREVANCHOR: ne_to_anchor (0); break;
    case ND_NEXTANCHOR: ne_to_anchor (1); break;
    case ND_SPELL:
        if (nc_on[NF_RESTRICTED]) { nq_alert ("This function is disabled in restricted mode"); break; }
        bn_edit_kind = BK_REPLACE;
        bn_spell ();
        bn_edit_kind = BK_CHANGE;
        break;
    case ND_LINTER: nq_alert ("No linter is defined for this type of file"); break;
    case ND_FORMATTER: nq_alert ("No formatter is defined for this type of file"); break;
    case ND_SUSPEND: nq_alert ("To suspend, type ^T^Z"); break;
    case -ND_SUSPEND: ne_suspend (); break;
    case ND_REFRESH: bn_write ("\033[2J"); break;
    case ND_CENTER: ne_center (); break;
    case ND_CYCLE: ne_cycle (); break;
    default: if (id >= ND_F_ZERO && id <= ND_F_MOUSE) ne_flip (id);
    }
    return 0;
}

/* Whether a key only moves the cursor, so that Shift can mark with it. */
static int
ne_moves (int id)
{
    return (id >= ND_LEFT && id <= ND_DOWN) || id == ND_PREVBLOCK || id == ND_NEXTBLOCK || (id >= ND_PAGEUP && id <= ND_LASTLINE);
}

static void
ne_click (void)
{
    nv_layout ();
    if (nr_click_button == 64 || nr_click_button == 65) { ne_rows (nr_click_button == 64 ? -3 : 3); return; }
    if (nr_click_button || nr_click_row <= nv.title || nr_click_row > nv.title + nv.rows) return;
    long line = bn_view_top, chunk = nv_chunk;
    int col = nr_click_col - 1 - nv_margin ();
    if (col < 0) col = 0;
    nv_walk (&line, &chunk, nr_click_row - 1 - nv.title);
    struct nv_row row = nv_row_number (line, chunk);
    bn_line *L = bn_curline ();
    long start = !bn_softwrap && line == bn_cy ? nv_page_start (bn_screen_col (L->data, L->len, bn_cx), nv_width ()) : row.col;
    long old_line = bn_cy, old_cx = bn_cx;
    bn_cy = line;
    bn_cx = bn_byte_at_col (bn_curline (), start + col);
    if (bn_cy == old_line && bn_cx == old_cx) (void) ne_do (ND_MARK);
}

/* One key in the main window. Returns -1 when the session ends. */
static int
ne_key (const struct nr_event *e)
{
    int rc = 0, id = nr_function (NM_MAIN, e);
    nv_spot_lo = nv_spot_hi = 0;
    if (nr_recording && nr_nmacro < NR_MACRO_MAX) nr_macro[nr_nmacro++] = *e;
    if (bn_status[0] && (nc_on[NF_QUICKBLANK] || nc_on[NF_CONSTANT] || nc_on[NF_ZERO] || nc_on[NF_MINIBAR] || --bn_status_until <= 0)) nq_clear ();
    if (bn_status_error) bn_status_error = 2;
    if (ne_cycling) ne_cycling--;
    int sideways = id != ND_UP && id != ND_DOWN && id != ND_PAGEUP && id != ND_PAGEDOWN && id != ND_SCROLLUP && id != ND_SCROLLDOWN && id != ND_TOPROW && id != ND_BOTTOMROW;
    if (e->code >= 0 && e->code & NK_SHIFT && ne_moves (id)) {
        if (!bn_mark_active) { bn_mark_active = bn_soft_mark = 1; bn_mark_cy = bn_cy; bn_mark_cx = bn_cx; }
    } else if (bn_soft_mark && ne_moves (id)) bn_mark_active = bn_soft_mark = 0;
    if (e->code == NR_TEXT || e->code == NR_PASTE) {
        ne_keep_cut = 0;
        if (nc_on[NF_VIEW]) nq_alert ("Key is invalid in view mode");
        else if (e->code == NR_TEXT) ne_type (e->text, (size_t) e->n);
        else if (nr_pasted.n) {
            size_t at = ne_here ();
            bn_edit_kind = BK_PASTE;
            bn_edit_joins = 0;
            bn_piece_replace (at, at, nr_pasted.v, nr_pasted.n, at + nr_pasted.n);
        }
    } else if (e->code == NR_CLICK) ne_click ();
    else if (id == -1) {
        /* A string that a key of nanorc stands for. */
        const char *text = "";
        for (int i = nc_nbinds - 1; i >= 0; i--) if (nc_binds[i].id == -1 && nc_binds[i].key == e->code) { text = nc_binds[i].text; break; }
        while (*text && rc == 0) {
            struct nr_event one = { NR_TEXT, 1, "" };
            size_t n = strcspn (text, "}");
            if (*text == '{' && text[n] && n > 1 && n < 30) {
                char name[32];
                snprintf (name, sizeof name, "%.*s", (int) n - 1, text + 1);
                const struct nc_function *f = nc_functions;
                while (f->name && strcmp (f->name, name)) f++;
                text += n + 1;
                if (f->name) rc = ne_do (f->id);
                continue;
            }
            one.text[0] = *text++;
            rc = ne_key (&one);
        }
    } else if (!id && e->code == 26) {
        (void) ne_do (ND_SUSPEND);
    } else if (!id && e->code == (9 | NK_ALT)) {
        /* Nothing, and no complaint. */
    } else if (!id) {
        nr_unbound (e->code);
    } else {
        const struct nc_function *f = nc_function_of (id);
        if (nc_on[NF_VIEW] && f && !f->view) nq_alert ("Key is invalid in view mode");
        else rc = ne_do (id);
    }
    if (sideways) bn_want_col = -1;
    if (!rc) nb_mark_lock ();
    return rc;
}

/* Bytes as they come from the terminal: one key. */
static int
bn_dispatch (const char *k, int klen)
{
    struct nr_event e;
    bn_push_key (k, klen);
    nr_next (&e);
    return e.code == NR_NONE || e.code == NR_END ? 0 : ne_key (&e);
}
#endif
