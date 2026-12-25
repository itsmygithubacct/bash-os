/* SPDX-License-Identifier: MIT */
/* nano's screen: the title, the text, the row for messages and questions, and
   the two rows of keys. The layout is what nano 8.4 was seen to draw in
   terminals of many sizes. */
#ifndef BASHOS_NANO_VIEW_H
#define BASHOS_NANO_VIEW_H

/* The question that stands in the row for messages, if any. */
static struct {
    int menu;               /* 0: no question */
    const char *text;
    const char *answer;
    size_t cursor;
    int all;                /* of a yes-or-no question: "All" is an answer too */
    int tight;              /* the cursor stands right after the question */
} nv_ask;

static int nv_menu = NM_MAIN;           /* whose keys the two rows show */
static const char *nv_title;            /* in place of a file's name: the help */
static long nv_chunk;                   /* which row of line bn_view_top is the first */
static int nv_center;                   /* bring a cursor out of sight to the middle */
static size_t nv_spot_lo, nv_spot_hi;   /* the match just found */
static int nv_first_frame;              /* the minibar still tells the number of lines */
static int bn_nbuffers = 1, bn_buffer = 0;
static char *bn_suggestions;            /* names that fit, above a question */

static int nv_many;                     /* there have been several buffers */
static int nr_recording;
static void (*nv_list) (bn_outbuf *out);    /* draws the list of files in place of the text */

/* The width of a piece of a line that starts at column COL. */
static long
bn_screen_col_from (const char *s, size_t n, long col)
{
    long start = col;
    for (size_t at = 0; at < n; ) {
        size_t adv = grapheme_next_character_break_utf8 (s + at, n - at);
        if (!adv) adv = 1;
        col += bn_cluster_cells (s + at, adv, col, NULL);
        at += adv;
    }
    return col - start;
}

/* How many bytes of S fit in COL columns. */
static size_t
bn_byte_of_col (const char *s, long col)
{
    size_t n = strlen (s), at = 0;
    long now = 0;
    while (at < n) {
        size_t adv = grapheme_next_character_break_utf8 (s + at, n - at);
        if (!adv) adv = 1;
        now += bn_cluster_cells (s + at, adv, now, NULL);
        if (now > col) break;
        at += adv;
    }
    return at;
}

/* The SGR parameters for a part of the screen. */
static const char *
nv_attr (int part)
{
    if (nc.colors[part]) return nc.colors[part];
    if (part == NC_SPOT) return "30;103";
    if (part == NC_FUNCTION) return "";
    if (part == NC_ERROR) return "1;37;41";
    return nc_on[NF_BOLD] ? "1" : "7";
}

static int nv_painted = 1;      /* an attribute is on, or may be */

static void
nv_paint (bn_outbuf *out, const char *attr)
{
    if (nv_painted) bn_out_cstr (out, "\033[0m");
    nv_painted = attr && *attr;
    if (nv_painted) bn_out_fmt (out, "\033[%sm", attr);
}

/* ---- layout ---- */

static struct { int title, rows, status, help; } nv;

static void
nv_layout (void)
{
    int zero = nc_on[NF_ZERO] && !nv_title, mini = nc_on[NF_MINIBAR] && !nv_title;
    /* The help always shows its keys. */
    nv.help = (!nc_on[NF_NOHELP] || (nv_title && !nv_list)) && bn_rows > 4;
    nv.title = bn_rows < 3 || zero || mini ? 0 : nc_on[NF_EMPTYLINE] && bn_rows > 5 ? 2 : 1;
    int foot = (nv.help ? 2 : 0) + (zero || bn_rows < 2 ? 0 : 1);
    if (nv_title) foot = nv.help ? 2 : 0;
    nv.rows = bn_rows - nv.title - foot;
    if (nv.rows < 1) nv.rows = 1;
    nv.status = bn_rows - (nv.help ? 3 : 1);
}

static int
nv_margin (void)
{
    if (!nc_on[NF_NUMBERS] || nv_title) return 0;
    int digits = 2;
    for (size_t n = bn_b.n_lines; n >= 100; n /= 10) digits++;
    return digits + 5 > bn_cols ? 0 : digits + 1;
}

static int
nv_width (void)
{
    int width = bn_cols - nv_margin () - (nc_on[NF_INDICATOR] && !nv_title && bn_cols > 1);
    return width < 1 ? 1 : width;
}

/* The first column shown of a line on one row, with the cursor at COL. */
static long
nv_page_start (long col, int width)
{
    if (!col || col + 2 < width) return 0;
    return width > 8 ? col - 6 - (col - 6) % (width - 8) : col - (width - 2);
}

/* ---- rows of long lines ---- */

struct nv_row { size_t from, to; long col; };

/* Move ROW to the next row of its line; 0 when it was the last one. A row of
   its own at the start is { 0, 0, 0 } made ready by nv_first_row. */
static void
nv_fill_row (const bn_line *L, struct nv_row *row, int width)
{
    long col = row->col;
    size_t at = row->from, blank = 0;
    while (at < L->len) {
        size_t adv = grapheme_next_character_break_utf8 (L->data + at, L->len - at);
        if (!adv) adv = 1;
        int w = bn_cluster_cells (L->data + at, adv, col, NULL);
        if (col + w - row->col > width && at > row->from) {
            if (nc_on[NF_ATBLANKS] && blank) at = blank;
            break;
        }
        col += w;
        at += adv;
        if (adv == 1 && (L->data[at - 1] == ' ' || L->data[at - 1] == '\t')) blank = at;
    }
    row->to = at;
}

static struct nv_row
nv_first_row (const bn_line *L, int width)
{
    struct nv_row row = { 0, L->len, 0 };
    if (bn_softwrap) nv_fill_row (L, &row, width);
    return row;
}

static int
nv_next_row (const bn_line *L, struct nv_row *row, int width)
{
    if (!bn_softwrap || row->to >= L->len) return 0;
    row->col += bn_screen_col_from (L->data + row->from, row->to - row->from, row->col);
    row->from = row->to;
    nv_fill_row (L, row, width);
    return 1;
}

static long
nv_row_count (long line)
{
    if (!bn_softwrap) return 1;
    int width = nv_width ();
    struct nv_row row = nv_first_row (&bn_b.lines[line], width);
    long n = 1;
    while (nv_next_row (&bn_b.lines[line], &row, width)) n++;
    return n;
}

/* The row of LINE that the byte CX is on; its number goes to *INDEX. */
static struct nv_row
nv_row_at (long line, long cx, long *index)
{
    int width = nv_width ();
    const bn_line *L = &bn_b.lines[line];
    struct nv_row row = nv_first_row (L, width);
    long n = 0;
    while ((size_t) cx >= row.to && nv_next_row (L, &row, width)) n++;
    if (index) *index = n;
    return row;
}

static struct nv_row
nv_row_number (long line, long index)
{
    int width = nv_width ();
    struct nv_row row = nv_first_row (&bn_b.lines[line], width);
    while (index-- > 0 && nv_next_row (&bn_b.lines[line], &row, width)) { }
    return row;
}

/* Go N rows up or down from row *CHUNK of *LINE; returns how many there were
   too few. */
static long
nv_walk (long *line, long *chunk, long n)
{
    long left = n < 0 ? -n : n;
    while (left && n < 0) {
        if (*chunk >= left) { *chunk -= left; return 0; }
        left -= *chunk;
        *chunk = 0;
        if (!*line) return left;
        (*line)--;
        left--;
        *chunk = nv_row_count (*line) - 1;
    }
    while (left && n > 0) {
        long last = nv_row_count (*line) - 1;
        if (*chunk + left <= last) { *chunk += left; return 0; }
        left -= last - *chunk;
        *chunk = last;
        if ((size_t) *line + 1 >= bn_b.n_lines) return left;
        (*line)++;
        *chunk = 0;
        left--;
    }
    return 0;
}

/* The rows from the top of the screen to the cursor: negative above it, and
   no more than one screen counted. */
static long
nv_cursor_row (void)
{
    long chunk;
    (void) nv_row_at (bn_cy, bn_cx, &chunk);
    if (bn_cy < bn_view_top || (bn_cy == bn_view_top && chunk < nv_chunk)) return -1;
    long line = bn_view_top, at = nv_chunk, row = 0;
    if (!bn_softwrap) return bn_cy - bn_view_top;
    while (row < nv.rows && line < bn_cy) { row += nv_row_count (line) - at; at = 0; line++; }
    return line < bn_cy ? nv.rows : row + chunk - at;
}

/* Put the row of the cursor at row WANT of the screen, as far as there is
   text above. */
static void
nv_show_cursor_at (long want)
{
    bn_view_top = bn_cy;
    (void) nv_row_at (bn_cy, bn_cx, &nv_chunk);
    nv_walk (&bn_view_top, &nv_chunk, -want);
}

static void
nv_adjust (void)
{
    nv_layout ();
    if (bn_view_top >= (long) bn_b.n_lines) { bn_view_top = (long) bn_b.n_lines - 1; nv_chunk = 0; }
    if (bn_view_top < 0) bn_view_top = 0;
    if (!bn_softwrap) nv_chunk = 0;
    else {
        long last = nv_row_count (bn_view_top) - 1;
        if (nv_chunk > last) nv_chunk = last;
    }
    long row = nv_cursor_row ();
    if (row < 0 || row >= nv.rows) {
        if (nv_center || nc_on[NF_JUMPY]) nv_show_cursor_at (nv.rows / 2);
        else nv_show_cursor_at (row < 0 ? 0 : nv.rows - 1);
    }
    nv_center = 0;
}

/* ---- text ---- */

struct nv_colors { const char **at; size_t lo, hi; size_t mark_lo, mark_hi; };

/* Draw the part of line LINENO in ROW from column START on, in WIDTH cells. */
static void
nv_draw_row (bn_outbuf *out, long lineno, const struct nv_row *row, long start, int width, const struct nv_colors *colors)
{
    const bn_line *L = &bn_b.lines[lineno];
    size_t base = bn_labs ((size_t) lineno), at = row->from;
    long col = row->col, cell = 0;
    const char *now = NULL;
    int before = start > row->col, cut = 0;
    long stripe = nc.stripe && !nv_title ? nc.stripe - 1 - start : -1;
    if (stripe >= width) stripe = -1;
    /* A line that goes on past an edge has a sign there. */
    if (!bn_softwrap) cut = bn_screen_col (L->data, L->len, (long) L->len) > start + width;
    int room = width - (cut ? 1 : 0);
    if (before) { nv_paint (out, now = nv_attr (NC_STATUS)); bn_out_cstr (out, "<"); cell = 1; }
    while (at <= row->to) {
        int end = at == row->to;
        size_t adv = 1;
        int w = 1;
        if (!end) {
            adv = grapheme_next_character_break_utf8 (L->data + at, L->len - at);
            if (!adv) adv = 1;
            w = bn_cluster_cells (L->data + at, adv, col, NULL);
        } else if (stripe < cell) break;
        else w = (int) (stripe - cell) + 1;
        long from = col - start;
        if (from + w <= (before ? 1 : 0) && !end) { col += w; at += adv; continue; }
        int hidden = end ? 0 : (int) (cell - from);
        if (cell + w - hidden > room && !end) { while (cell < room) { bn_out_cstr (out, " "); cell++; } break; }
        const char *want = NULL;
        size_t place = base + at;
        if (!end && nv_spot_lo <= place && place < nv_spot_hi) want = nv_attr (NC_SPOT);
        else if (!end && place >= colors->mark_lo && place < colors->mark_hi) want = nv_attr (NC_SELECTED);
        else if (!end && colors->at && place >= colors->lo && place < colors->hi) want = colors->at[place - colors->lo];
        int striped = stripe >= cell && stripe < cell + w - hidden;
        if (striped && (end || w > 1)) {
            /* Blanks up to the stripe; a wide character gives way to it. */
            for (int i = 0; i < w - hidden; i++) {
                const char *here = cell == stripe ? nv_attr (NC_STRIPE) : want;
                if (here != now) nv_paint (out, now = here);
                bn_out_cstr (out, " ");
                cell++;
            }
            if (end) break;
            col += w;
            at += adv;
            continue;
        }
        if (striped) want = nv_attr (NC_STRIPE);
        if (want != now) nv_paint (out, now = want);
        if (hidden) for (int i = 0; i < w - hidden; i++) bn_out_cstr (out, " ");
        else if (nc_on[NF_BLANKS] && adv == 1 && (L->data[at] == ' ' || L->data[at] == '\t')) {
            bn_out_cstr (out, L->data[at] == ' ' ? nc.blank : nc.tabulator);
            for (int i = 1; i < w; i++) bn_out_cstr (out, " ");
        } else bn_cluster_cells (L->data + at, adv, col, out);
        cell += w - hidden;
        col += w;
        at += adv;
    }
    if (cut) { if (now != nv_attr (NC_STATUS)) nv_paint (out, now = nv_attr (NC_STATUS)); bn_out_cstr (out, ">"); }
    if (now) nv_paint (out, NULL);
}

/* Colours for the lines that can be seen, with a screen of margin on both
   sides so that short ways use the same window. */
static void
nv_get_colors (struct nv_colors *colors)
{
    memset (colors, 0, sizeof *colors);
    if (bn_lang && !nc_on[NF_NOCOLOR] && bn_b.n_lines) {
        long a = bn_view_top - nv.rows, z = bn_view_top + 2L * nv.rows;
        if (a < 0) a = 0;
        if (z > (long) bn_b.n_lines) z = (long) bn_b.n_lines;
        size_t lo = bn_labs ((size_t) a), hi = (size_t) z < bn_b.n_lines ? bn_labs ((size_t) z) : bn_b.pt.total_len;
        if (bn_highlight_cache_ensure (lo, hi) == 0) { colors->at = bn_hl_cache.sgr_at; colors->lo = bn_hl_cache.lo; colors->hi = bn_hl_cache.hi; }
    } else if (!bn_lang) bn_highlight_release ();
    if (bn_mark_active) {
        size_t a = bn_abs_from_lc (bn_mark_cy, bn_mark_cx), b = bn_abs_from_lc (bn_cy, bn_cx);
        colors->mark_lo = a < b ? a : b;
        colors->mark_hi = a < b ? b : a;
    }
}

static void
nv_draw_text (bn_outbuf *out)
{
    struct nv_colors colors;
    int margin = nv_margin (), width = nv_width ();
    long line = bn_view_top, chunk = nv_chunk;
    nv_get_colors (&colors);
    /* The bar at the side stands for the part of the text that is seen. */
    long bar_lo = 0, bar_hi = -1;
    if (nc_on[NF_INDICATOR] && !nv_title && bn_cols > 1) {
        long all = (long) bn_b.n_lines, above = bn_view_top;
        if (bn_softwrap) {
            all = 0;
            above = nv_chunk;
            for (long i = 0; i < (long) bn_b.n_lines; i++) { long n = nv_row_count (i); all += n; if (i < bn_view_top) above += n; }
        }
        bar_lo = above * nv.rows / all;
        bar_hi = bar_lo + (long) nv.rows * nv.rows / all;
        if (all <= nv.rows) { bar_lo = 0; bar_hi = nv.rows; }
    }
    struct nv_row row = nv_row_number (line, chunk);
    for (int i = 0; i < nv.rows; i++) {
        bn_out_fmt (out, "\033[%d;1H", nv.title + i + 1);
        int there = line < (long) bn_b.n_lines;
        if (margin) {
            if (there) {
                nv_paint (out, nv_attr (NC_NUMBER));
                if (!row.from) bn_out_fmt (out, "%*ld", margin - 1, line + 1);
                else bn_out_fmt (out, "%*s", margin - 1, "");
                if (!row.from && bn_b.lines[line].anchor) bn_out_cstr (out, MB_CUR_MAX > 1 ? "\u2666" : "+");
                nv_paint (out, NULL);
                if (row.from || !bn_b.lines[line].anchor) bn_out_cstr (out, " ");
            } else bn_out_fmt (out, "%*s", margin, "");
        }
        if (there) {
            long start = row.col;
            if (!bn_softwrap && line == bn_cy) {
                bn_line *L = &bn_b.lines[line];
                start = nv_page_start (bn_screen_col (L->data, L->len, bn_cx), width);
            }
            nv_draw_row (out, line, &row, start, width, &colors);
            if (!nv_next_row (&bn_b.lines[line], &row, width)) {
                line++;
                if (line < (long) bn_b.n_lines) row = nv_first_row (&bn_b.lines[line], width);
            }
        }
        bn_out_cstr (out, "\033[K");
        if (i >= bar_lo && i <= bar_hi) {
            bn_out_fmt (out, "\033[%d;%dH", nv.title + i + 1, bn_cols);
            nv_paint (out, nv_attr (NC_SCROLLER));
            bn_out_cstr (out, " ");
            nv_paint (out, NULL);
        }
    }
}

/* ---- the other rows ---- */

static long
nv_text_width (const char *s)
{
    return bn_screen_col (s, strlen (s), (long) strlen (s));
}

/* TEXT at column COL of a row that is painted all over. */
static void
nv_put (bn_outbuf *out, int row, long col, const char *text, long room)
{
    if (room < 1) return;
    bn_out_fmt (out, "\033[%d;%ldH", row + 1, col + 1);
    bn_out_text (out, text, strlen (text), room);
}

static void
nv_blank_row (bn_outbuf *out, int row, const char *attr)
{
    bn_out_fmt (out, "\033[%d;1H", row + 1);
    nv_paint (out, attr);
    bn_out_fmt (out, "%*s", bn_cols, "");
}

/* The letters for what is on, in fixed places. */
static int nv_was_marked;       /* replacing in a part that was marked */

static void
nv_flags (char *flags)
{
    flags[0] = nc_on[NF_AUTOINDENT] ? 'I' : ' ';
    flags[1] = bn_mark_active || nv_was_marked ? 'M' : ' ';
    flags[2] = nc_on[NF_HARDWRAP] ? 'L' : ' ';
    flags[3] = nr_recording ? 'R' : ' ';
    flags[4] = bn_softwrap ? 'S' : ' ';
    flags[5] = 0;
}

static void
nv_draw_title (bn_outbuf *out)
{
    if (!nv.title) return;
    nv_blank_row (out, 0, nv_attr (NC_TITLE));
    long cols = bn_cols, left, state = 10, start;
    char lead[40], flags[8] = "";
    if (nv_title) {
        long w = nv_text_width (nv_title);
        nv_put (out, 0, w < cols ? (cols - w + 1) / 2 : 0, nv_title, cols);
        nv_paint (out, NULL);
        return;
    }
    if (bn_nbuffers > 1 || nv_many) snprintf (lead, sizeof lead, "[%d/%d]", bn_buffer + 1, bn_nbuffers);
    else snprintf (lead, sizeof lead, "GNU nano 8.4");
    const char *name = bn_b.path && *bn_b.path ? bn_b.path : "New Buffer", *word = "";
    if (nc_on[NF_VIEW]) { word = "View"; state = 7; }
    else if (nc_on[NF_FLAGS]) nv_flags (flags);
    else if (nc_on[NF_RESTRICTED]) word = "Restricted";
    else if (bn_b.dirty) word = "Modified";
    if (!nc_on[NF_VIEW] && !nc_on[NF_FLAGS]) state = *word == 'R' ? 13 : 11;
    left = 3 + (long) strlen (lead);
    long width = nv_text_width (name);
    if (left + width + state <= cols) nv_put (out, 0, 2, lead, cols);
    else left = 2;
    start = left + width + state <= cols ? left + (cols - left - state - width) / 2 : 0;
    /* A name that is too long loses its start. */
    long room = cols - state + 2, end;
    int tight = width + state > cols;
    if (width > room) {
        size_t n = strlen (name), at = 0;
        long w = width;
        while (at < n && w > room - 3) {
            size_t adv = grapheme_next_character_break_utf8 (name + at, n - at);
            if (!adv) adv = 1;
            w -= bn_cluster_cells (name + at, adv, 0, NULL);
            at += adv;
        }
        nv_put (out, 0, 0, "...", room);
        nv_put (out, 0, 3, name + at, room - 3);
        end = 3 + w;
    } else { nv_put (out, 0, start, name, room); end = start + width; }
    if (nc_on[NF_FLAGS] && !nc_on[NF_VIEW]) {
        if (bn_b.dirty) nv_put (out, 0, end, " *", cols - end);
        nv_put (out, 0, cols - (tight ? 5 : 7), flags, 5);
    } else if (*word) {
        long at = cols - 2 - (long) strlen (word) - (tight ? -2 : *word == 'V');
        if (*word == 'V') at = cols - (tight ? 4 : 6);
        nv_put (out, 0, at, word, cols - at);
    }
    nv_paint (out, NULL);
}

/* The two rows of keys for MENU. */
static void
nv_draw_keys (bn_outbuf *out, int menu)
{
    if (!nv.help) return;
    const struct nc_label *labels = nc_labels (menu);
    int all = 0, fit = (bn_cols + 40) / 20 * 2;
    const struct nc_label *shown[128];
    for (const struct nc_label *l = labels; l->text && all < 128; l++) if (nc_key_of (menu, l->id, NULL)) shown[all++] = l;
    if (all > fit) all = fit;
    int columns = (all + 1) / 2, width = columns ? bn_cols / columns : bn_cols;
    for (int row = 0; row < 2; row++) bn_out_fmt (out, "\033[%d;1H\033[K", bn_rows - 1 + row);
    for (int i = 0; i < all; i++) {
        long at = i / 2 * width, room = i + 2 >= all ? bn_cols - at : width;
        const char *key = nc_key_text (nc_key_of (menu, shown[i]->id, NULL)->text);
        const char *label = shown[i]->id == ND_EXIT && menu == NM_MAIN && bn_nbuffers > 1 ? "Close" : shown[i]->text;
        long keyw = nv_text_width (key);
        nv_paint (out, nv_attr (NC_KEY));
        nv_put (out, bn_rows - 2 + i % 2, at, key, room);
        nv_paint (out, nv_attr (NC_FUNCTION));
        if (room - keyw > 1) {
            nv_put (out, bn_rows - 2 + i % 2, at + keyw, " ", 1);
            nv_put (out, bn_rows - 2 + i % 2, at + keyw + 1, label, room - keyw - 1);
        }
        nv_paint (out, NULL);
    }
}

static void
nv_draw_answers (bn_outbuf *out)
{
    static const char *const words[3][2] = { { " Y", "Yes" }, { " N", "No" }, { " A", "All" } };
    if (!nv.help) return;
    long width = bn_cols < 32 ? bn_cols / 2 : 16;
    for (int row = 0; row < 2; row++) bn_out_fmt (out, "\033[%d;1H\033[K", bn_rows - 1 + row);
    for (int i = 0; i < 4; i++) {
        if (i == 2 && !nv_ask.all) continue;
        int row = bn_rows - 2 + (i == 1 || i == 3);
        long col = i < 2 ? 0 : width;
        nv_paint (out, nv_attr (NC_KEY));
        nv_put (out, row, col, i < 3 ? words[i][0] : "^C", 2);
        nv_paint (out, nv_attr (NC_FUNCTION));
        nv_put (out, row, col + 2, " ", 1);
        nv_put (out, row, col + 3, i < 3 ? words[i][1] : "Cancel", width - 3);
        nv_paint (out, NULL);
    }
}

/* Where the cursor is, in lines, columns and characters. */
static size_t
nv_characters (size_t from, size_t to)
{
    size_t n = 0, at = 0;
    for (size_t i = 0; i < bn_b.pt.n_pieces && at < to; i++) {
        const bn_pt_piece *piece = &bn_b.pt.pieces[i];
        const char *p = bn_pt_piece_data (&bn_b.pt, piece);
        size_t a = at < from ? from - at : 0, z = to - at < piece->length ? to - at : piece->length;
        for (; a < z; a++) n += MB_CUR_MAX == 1 || ((unsigned char) p[a] & 0xc0) != 0x80;
        at += piece->length;
    }
    return n;
}

static void
nv_position (char *text, size_t size)
{
    bn_line *L = bn_curline ();
    size_t here = nv_characters (0, bn_abs_from_lc (bn_cy, bn_cx)), all = nv_characters (0, bn_b.pt.total_len);
    long col = L ? bn_screen_col (L->data, L->len, bn_cx) + 1 : 1, cols = L ? bn_screen_col (L->data, L->len, (long) L->len) + 1 : 1;
    long line = bn_cy + 1, lines = (long) bn_b.n_lines;
    char a[24], b[24], c[24];
    int wa = snprintf (a, sizeof a, "%ld", lines), wb = snprintf (b, sizeof b, "%ld", cols), wc = snprintf (c, sizeof c, "%zu", all);
    snprintf (text, size, "line %*ld/%s (%2ld%%), col %*ld/%2s (%3ld%%), char %*zu/%s (%2zu%%)", wa < 2 ? 2 : wa, line, a, 100 * line / lines,
              wb < 2 ? 2 : wb, col, b, 100 * col / cols, wc < 2 ? 2 : wc, here, c, all ? 100 * here / all : 0);
}

static void
nv_draw_minibar (bn_outbuf *out)
{
    char text[128];
    const char *name = bn_b.path && *bn_b.path ? bn_b.path : "(nameless)";
    nv_blank_row (out, nv.status, nv_attr (NC_MINI));
    nv_put (out, nv.status, 2, name, bn_cols - 2);
    long at = 2 + nv_text_width (name);
    if (nv_first_frame) {
        long n = (long) bn_b.n_lines - 1;
        snprintf (text, sizeof text, "  (%ld line%s)", n, n == 1 ? "" : "s");
        if (at + 1 + (long) strlen (text) + 6 < bn_cols) nv_put (out, nv.status, at + 1, text, bn_cols - at);
        nv_first_frame = 0;
    }
    if (bn_b.dirty) nv_put (out, nv.status, at + 1, "*", bn_cols - at - 1);
    if (nc_on[NF_CONSTANT] && bn_cols > 40) {
        bn_line *L = bn_curline ();
        snprintf (text, sizeof text, "%ld,%ld", bn_cy + 1, bn_screen_col (L->data, L->len, bn_cx) + 1);
        nv_put (out, nv.status, bn_cols - 27 - (long) strlen (text), text, 24);
        /* The character at the cursor. */
        size_t left = L->len - (size_t) bn_cx;
        uint_least32_t code = '\n';
        if (!left && (size_t) bn_cy + 1 == bn_b.n_lines) snprintf (text, sizeof text, "  ----");
        else if (left && !L->data[bn_cx]) snprintf (text, sizeof text, "  0x00");
        else {
            size_t used = left ? grapheme_decode_utf8 (L->data + bn_cx, left, &code) : 1;
            if (left && (used > left || (code == GRAPHEME_INVALID_CODEPOINT && used < 3))) snprintf (text, sizeof text, "  0x%02X", (unsigned char) L->data[bn_cx]);
            else snprintf (text, sizeof text, "U+%04lX", (unsigned long) code);
        }
        nv_put (out, nv.status, bn_cols - 23, text, 8);
    }
    if (nc_on[NF_FLAGS] && bn_cols > 30) { nv_flags (text); nv_put (out, nv.status, bn_cols - 13, text, 5); }
    snprintf (text, sizeof text, "%3ld%%", 100 * (bn_cy + 1) / (long) bn_b.n_lines);
    if (bn_cols > 10) nv_put (out, nv.status, bn_cols - 6, text, 4);
    nv_paint (out, NULL);
}

/* The part of an answer that is seen, for a cursor at COL. */
static long
nv_answer_start (long lead, long col)
{
    if (col == 0 || lead + col < bn_cols - 1 || bn_cols <= lead + 2) return 0;
    return col - 1 - (col - 1) % (bn_cols - lead - 2);
}

static void
nv_draw_question (bn_outbuf *out, long *cursor)
{
    long lead = nv_text_width (nv_ask.text), room = bn_cols;
    nv_blank_row (out, nv.status, nv_attr (NC_PROMPT));
    if (nv_ask.menu == NM_YESNO) {
        nv_put (out, nv.status, 0, nv_ask.text, room - 1);
        lead += !nv_ask.tight;
        *cursor = lead < room ? lead : room - 1;
        nv_paint (out, NULL);
        return;
    }
    size_t n = strlen (nv_ask.answer);
    lead += 2;
    if (lead > room - 1) lead = room - 1;
    long col = bn_screen_col (nv_ask.answer, n, (long) nv_ask.cursor), start = nv_answer_start (lead, col), all = nv_text_width (nv_ask.answer);
    nv_put (out, nv.status, 0, nv_ask.text, lead - 2);
    nv_put (out, nv.status, lead - 2, ":", 1);
    size_t at = 0;
    long c = 0;
    while (at < n && c < start) {
        size_t adv = grapheme_next_character_break_utf8 (nv_ask.answer + at, n - at);
        if (!adv) adv = 1;
        c += bn_cluster_cells (nv_ask.answer + at, adv, c, NULL);
        at += adv;
    }
    int more = lead + all - start > room;
    if (start) nv_put (out, nv.status, lead - 1, "<", 1);
    nv_put (out, nv.status, lead + c - start, nv_ask.answer + at, room - lead - (c - start) - more);
    if (more) nv_put (out, nv.status, room - 1, ">", 1);
    *cursor = lead + col - start;
    nv_paint (out, NULL);
}

static void
nv_draw_message (bn_outbuf *out, const char *text, int error)
{
    long width = nv_text_width (text), room = bn_cols;
    bn_out_fmt (out, "\033[%d;1H", nv.status + 1);
    if (width + 4 > room) {
        nv_paint (out, nv_attr (error ? NC_ERROR : NC_STATUS));
        nv_put (out, nv.status, 0, text, room);
    } else {
        long at = (room - width - 4) / 2;
        bn_out_cstr (out, "\033[K");
        bn_out_fmt (out, "\033[%ldC", at);
        if (!at) bn_out_fmt (out, "\033[%d;1H", nv.status + 1);
        nv_paint (out, nv_attr (error ? NC_ERROR : NC_STATUS));
        bn_out_cstr (out, "[ ");
        bn_out_text (out, text, strlen (text), width);
        bn_out_cstr (out, " ]");
        nv_paint (out, NULL);
        if (bn_status_more && error) nv_put (out, nv.status, room - at, "...", at);
    }
    nv_paint (out, NULL);
}

static int nv_no_cursor;        /* 1: a message waits for a key, 2: it is shown for a moment, without the keys */

static void
bn_render (void)
{
    bn_outbuf out = { 0 };
    long question = -1;
    int told = 0;
    bn_apply_pending_resize ();
    int bare = !bn_b.n_lines;       /* a question before there is a text */
    if (bare && !nv_ask.menu) return;
    if (nv_list || bare) nv_layout ();
    else nv_adjust ();
    bn_out_cstr (&out, "\033[?25l");
    if (bare) bn_out_cstr (&out, "\033[2J");
    else if (!nv_list) {
        nv_draw_text (&out);
        nv_draw_title (&out);
    } else nv_list (&out);
    if (nv.title == 2) bn_out_cstr (&out, "\033[2;1H\033[K");
    if (nv_ask.menu) nv_draw_question (&out, &question);
    else if (!nv_title || bn_status[0]) {
        char text[sizeof bn_status];
        int zero = nc_on[NF_ZERO], bar = nc_on[NF_MINIBAR];
        told = bn_status[0] && !(bn_status_low == 1 && (zero || bar)) && !(bn_status_low == 2 && bar);
        if (told) nv_draw_message (&out, bn_status, bn_status_error); else if (nc_on[NF_MINIBAR] && !nv_list && !zero && bn_rows > 1) nv_draw_minibar (&out);
        else if (nc_on[NF_CONSTANT] && !nv_list && !zero && bn_rows > 1) {
            bn_out_fmt (&out, "\033[%d;1H\033[K", nv.status + 1);
            nv_position (text, sizeof text);
            nv_draw_message (&out, text, 0);
        } else if (!zero && bn_rows > 1) bn_out_fmt (&out, "\033[%d;1H\033[K", nv.status + 1);
    }
    if (nv_ask.menu == NM_YESNO) nv_draw_answers (&out);
    else if (nv_no_cursor == 2 && nv.help) for (int row = 0; row < 2; row++) bn_out_fmt (&out, "\033[%d;1H\033[K", bn_rows - 1 + row);
    else nv_draw_keys (&out, nv_ask.menu ? nv_ask.menu : nv_menu);
    if (bn_suggestions) {
        for (int row = nv.title; row < nv.status; row++) bn_out_fmt (&out, "\033[%d;1H\033[K", row + 1);
        /* Names that fit stand in the rows above the question. */
        int row = nv.status - 1;
        for (char *p = bn_suggestions; *p; p++) row -= *p == '\n';
        for (char *p = bn_suggestions; *p; ) {
            size_t n = strcspn (p, "\n");
            bn_out_fmt (&out, "\033[%d;1H", row + 1);
            bn_out_text (&out, p, n, bn_cols);
            bn_out_cstr (&out, "\033[K");
            p += n + (p[n] == '\n');
            row++;
        }
    }
    if (question >= 0) bn_out_fmt (&out, "\033[%d;%ldH%s", nv.status + 1, question + 1, nv_spot_lo < nv_spot_hi && nv_ask.menu == NM_YESNO ? "" : "\033[?25h");
    else if (!nv_list) {
        bn_line *cur = bn_curline ();
        long col = cur ? bn_screen_col (cur->data, cur->len, bn_cx) : 0, row = nv_cursor_row ();
        int width = nv_width ();
        if (bn_softwrap) { struct nv_row r = nv_row_at (bn_cy, bn_cx, NULL); col -= r.col; }
        else col -= bn_view_left = nv_page_start (col, width);
        if (col >= width) col = width - 1;
        bn_out_fmt (&out, "\033[%ld;%ldH%s", row + nv.title + 1, col + nv_margin () + 1,
                    nv_no_cursor || (told && bn_rows < 2) || ((nv_title || nv_spot_lo < nv_spot_hi) && !nc_on[NF_SHOWCURSOR]) ? "" : "\033[?25h");
    }
    bn_out_flush (&out);
}
#endif
