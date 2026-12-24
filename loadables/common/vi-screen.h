/* SPDX-License-Identifier: MIT */
/* vi-screen.h: the editor on a terminal.
 *
 * The commands are those of vi-normal.h. Where they need another key, vn_more()
 * ends up in vs_read() here, which shows the text as it is by then and waits
 * for one. So a command never sees half of its keys, and keys that it does not
 * know are dropped by the same rules as in a script.
 */
#ifndef BOS_VI_SCREEN_H
#define BOS_VI_SCREEN_H

#define VS_HISTORY 100

typedef struct {
    int fd, out;                /* the terminal; the shell's stdout meanwhile */
    int rows, cols, raw, stopped;
    struct termios saved;
    struct sigaction before[2];
    unsigned char back[64];     /* bytes that were read and not used */
    size_t nback;
    vn_keys *keys;              /* the typed ones */
    char **shown;               /* the rows as they stand on the terminal */
    int nshown;
    vn_ins *ins;                /* text that is being typed, */
    ve_buf text;                /* with the rest of its lines, */
    size_t more;                /* and so many lines more than it had */
    const char *line;           /* the command line, its sign first, */
    size_t line_n, line_at;     /* and the cursor in it */
    int once;                   /* CTRL-O of Insert mode */
    int wanted;                 /* Up and Down of Insert mode keep the column */
    size_t file;                /* the file that the view belongs to */
    size_t left;                /* columns that 'nowrap' has scrolled by */
    int half;                   /* CTRL-D and CTRL-U, or 0 */
    char *old[2][VS_HISTORY];   /* what was typed after : and / */
    int nold[2];
    int rec;                    /* the register of q, or 0 */
    ve_buf rec_keys;
} vs_state;

static vs_state vs = { .fd = -1, .out = -1 };
static volatile sig_atomic_t vs_winch;

static int vs_height (void) { return ve->screen && vs.rows > 1 ? vs.rows - 1 : 23; }

/* ---- the terminal ------------------------------------------------- */

static void
vs_write (const char *s, size_t n)
{
    while (n > 0 && vs.fd >= 0) {
        ssize_t w = write (vs.fd, s, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return;
        s += w;
        n -= (size_t) w;
    }
}

static void vs_puts (const char *s) { vs_write (s, strlen (s)); }

static void vs_on_winch (int sig) { (void) sig; vs_winch = 1; }

static void
vs_size (void)
{
    struct winsize ws;
    vs.rows = 24;
    vs.cols = 80;
    if (ioctl (vs.fd, TIOCGWINSZ, &ws) == 0 && ws.ws_row && ws.ws_col) {
        vs.rows = ws.ws_row;
        vs.cols = ws.ws_col;
    }
}

/* Nothing that was drawn is there any more. */
static void
vs_forget (void)
{
    for (int i = 0; i < vs.nshown; i++) free (vs.shown[i]);
    free (vs.shown);
    vs.shown = NULL;
    vs.nshown = 0;
}

static int
vs_raw (void)
{
    struct termios t;
    if (tcgetattr (vs.fd, &t) < 0) return -1;
    vs.saved = t;
    t.c_iflag &= (tcflag_t) ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    t.c_oflag &= (tcflag_t) ~OPOST;
    t.c_lflag &= (tcflag_t) ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.c_cflag = (t.c_cflag & (tcflag_t) ~(CSIZE | PARENB)) | CS8;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    if (tcsetattr (vs.fd, TCSANOW, &t) < 0) return -1;
    vs.raw = 1;
    return 0;
}

static void
vs_cooked (void)
{
    if (vs.raw) tcsetattr (vs.fd, TCSANOW, &vs.saved);
    vs.raw = 0;
}

/* A command gets the terminal as it was before the editor, and may leave it in
   another state. */
static void
vs_lend (void)
{
    if (vs.fd < 0) return;
    vs_puts ("\r\n");
    vs_cooked ();
}

static void
vs_take_back (void)
{
    if (vs.fd < 0) return;
    tcsetattr (vs.fd, TCSANOW, &vs.saved);
    vs_raw ();
    vs_forget ();
}

/* What SIGINT and SIGQUIT did before the screen. */
static const struct sigaction *vs_int_before (void) { return vs.before; }

/* Output of the ex commands goes into a file of its own, not on the text. */
static void
vs_catch (void)
{
    fflush (stdout);
    int fd = memfd_create ("vi", MFD_CLOEXEC);
    if (fd < 0) return;
    vs.out = fcntl (1, F_DUPFD_CLOEXEC, 10);
    dup2 (fd, 1);
    close (fd);
}

/* What came since vs_catch, or NULL. */
static char *
vs_caught (size_t *n)
{
    struct stat st;
    char *s = NULL;
    *n = 0;
    if (vs.out < 0) return NULL;
    fflush (stdout);
    if (fstat (1, &st) == 0 && st.st_size > 0) {
        s = xmalloc ((size_t) st.st_size + 1);
        ssize_t r = pread (1, s, (size_t) st.st_size, 0);
        *n = r > 0 ? (size_t) r : 0;
        s[*n] = '\0';
    }
    dup2 (vs.out, 1);
    close (vs.out);
    vs.out = -1;
    return s;
}

/* A byte from the terminal, -1 at its end, -2 when none comes in MS (-1: wait
   for ever). */
static int
vs_byte (int ms)
{
    if (vs.nback) {
        int c = vs.back[0];
        memmove (vs.back, vs.back + 1, --vs.nback);
        return c;
    }
    sigset_t with;
    sigprocmask (SIG_SETMASK, NULL, &with);
    sigdelset (&with, SIGWINCH);
    for (;;) {
        struct pollfd p = { vs.fd, POLLIN, 0 };
        struct timespec ts = { ms / 1000, (long) (ms % 1000) * 1000000 };
        if (vs_winch) return -3;
        int r = ppoll (&p, 1, ms < 0 ? NULL : &ts, &with);
        if (r == 0) return -2;
        if (r < 0) {
            if (errno != EINTR) return -1;
            if (terminating_signal) { vs_cooked (); vs_puts ("\r\n"); }
            CHECK_TERMSIG;
            continue;
        }
        unsigned char c;
        ssize_t n = read (vs.fd, &c, 1);
        if (n < 0 && errno == EINTR) continue;
        return n == 1 ? c : -1;
    }
}

static int
vs_waiting (void)
{
    struct pollfd p = { vs.fd, POLLIN, 0 };
    return vs.nback || poll (&p, 1, 0) > 0;
}

/* The name of the key whose sequence S (behind the escape) is, or NULL. */
static const char *
vs_key_name (const char *s)
{
    static const struct { const char *s, *name; } keys[] = {
        { "[A", "Up" }, { "[B", "Down" }, { "[C", "Right" }, { "[D", "Left" },
        { "OA", "Up" }, { "OB", "Down" }, { "OC", "Right" }, { "OD", "Left" },
        { "[H", "Home" }, { "[F", "End" }, { "OH", "Home" }, { "OF", "End" },
        { "[1~", "Home" }, { "[4~", "End" }, { "[7~", "Home" }, { "[8~", "End" },
        { "[2~", "Insert" }, { "[3~", "Del" }, { "[5~", "PageUp" }, { "[6~", "PageDown" },
        { "[1;2A", "S-Up" }, { "[1;2B", "S-Down" }, { "[1;2C", "S-Right" }, { "[1;2D", "S-Left" },
        { "[1;5C", "C-Right" }, { "[1;5D", "C-Left" }, { "[1;5H", "C-Home" }, { "[1;5F", "C-End" },
        { "OP", "F1" }, { "OQ", "F2" }, { "OR", "F3" }, { "OS", "F4" },
        { "[11~", "F1" }, { "[12~", "F2" }, { "[13~", "F3" }, { "[14~", "F4" }, { "[15~", "F5" },
        { "[17~", "F6" }, { "[18~", "F7" }, { "[19~", "F8" }, { "[20~", "F9" }, { "[21~", "F10" },
        { "[23~", "F11" }, { "[24~", "F12" }
    };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++)
        if (!strcmp (keys[i].s, s)) return keys[i].name;
    return NULL;
}

/* One key into OUT (32 bytes): a character, or VM_SPECIAL around the name of
   another one. Returns its length, or what vs_byte says. */
static int
vs_key (char *out, int ms)
{
    int c = vs_byte (ms), n = 0;
    if (c < 0) return c;
    out[n++] = (char) c;
    if (c == 27) {
        char s[24];
        int m = 0, d = vs_byte (50);
        if (d >= 0) {
            s[m++] = (char) d;
            if (d == '[' || d == 'O')
                while (m < 20 && (d = vs_byte (50)) >= 0) {
                    s[m++] = (char) d;
                    if (s[0] == 'O' || (d >= 0x40 && d < 0x7f) || d < 0x20) break;
                }
        }
        s[m] = '\0';
        const char *name = m > 1 ? vs_key_name (s) : NULL;
        if (name) return sprintf (out, "%c%s%c", VM_SPECIAL, name, VM_SPECIAL);
        /* Another key of the terminal has numbers in it. */
        if (m > 3 && s[0] == '[' && (isdigit ((unsigned char) s[1]) || strchr ("<?>", s[1]))
            && s[m - 1] >= 0x40)
            return sprintf (out, "%cIgnore%c", VM_SPECIAL, VM_SPECIAL);
        memmove (vs.back + m, vs.back, vs.nback);
        memcpy (vs.back, s, (size_t) m);
        vs.nback += (size_t) m;
        return 1;
    }
    if (ve->utf8 && c >= 0xc2 && c < 0xf5) {
        int len = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : 2;
        while (n < len) {
            int d = vs_byte (200);
            if (d < 0) break;
            if ((d & 0xc0) != 0x80) {
                memmove (vs.back + 1, vs.back, vs.nback++);
                vs.back[0] = (unsigned char) d;
                break;
            }
            out[n++] = (char) d;
        }
    }
    return n;
}

/* ---- the lines of the view ---------------------------------------- */

/* The line where text is being typed is shown with that in it. */
static void
vs_compose (void)
{
    vs.text.n = vs.more = 0;
    if (!vs.ins) return;
    vn_ins *i = vs.ins;
    ve_line *p = ve_at (i->at.l);
    ve_buf_add (&vs.text, p->s, i->at.c);
    ve_buf_add (&vs.text, i->o.n ? i->o.s : "", i->o.n);
    for (size_t j = 0; j < i->o.n; j++) vs.more += i->o.s[j] == '\n';
    size_t e = i->over ? vn_over_end (i) : i->at.c;
    ve_buf_add (&vs.text, p->s + e, p->n - e);
}

static size_t vs_count (void) { return ve->n + vs.more; }

/* Line L as it is shown. */
static const char *
vs_line (size_t l, size_t *n)
{
    if (vs.ins && l >= vs.ins->at.l) {
        size_t from = vs.ins->at.l;
        if (l <= from + vs.more) {
            const char *s = vs.text.s, *e = s + vs.text.n;
            for (;; from++) {
                const char *nl = memchr (s, '\n', (size_t) (e - s));
                if (l == from) { *n = (size_t) ((nl ? nl : e) - s); return s; }
                s = nl + 1;
            }
        }
        l -= vs.more;
    }
    ve_line *p = ve_at (l);
    *n = p->n;
    return p->s;
}

/* Where the cursor is in those lines. */
static ve_pos
vs_cursor (void)
{
    ve_pos a = { ve->l, ve->c };
    if (vs.ins) {
        vn_ins *i = vs.ins;
        const char *nl = i->o.n ? memrchr (i->o.s, '\n', i->o.n) : NULL;
        a.l = i->at.l + vs.more;
        a.c = nl ? (size_t) (i->o.s + i->o.n - nl - 1) : i->at.c + i->o.n;
    }
    return a;
}

static size_t
vs_number (void)
{
    if (!ve_on ("number")) return 0;
    size_t w = 1;
    for (size_t n = vs_count (); n > 9; n /= 10) w++;
    return (w < 7 ? 7 : w) + 1;
}

static size_t
vs_cell (uint32_t ch, size_t col, int list)
{
    if (ch == '\t' && !list) {
        size_t ts = (size_t) ve_num ("tabstop");
        return ts - col % ts;
    }
    return ch < 0x20 ? 2 : ch < 0x7f ? 1 : ve_cells (ch);
}

/* The screen column that the byte C of a line begins at, without wrapping. */
static size_t
vs_column (const char *s, size_t n, size_t c)
{
    size_t col = 0;
    int list = ve_on ("list");
    for (size_t i = 0; i < c && i < n; ) {
        uint32_t ch;
        i += (size_t) vr_decode (ve->utf8, s + i, n - i, &ch);
        col += vs_cell (ch, col, list);
    }
    return col;
}

/* Where the cursor is, as CTRL-G says it: the byte and the column. */
static void
vs_column_told (char *out, size_t size)
{
    size_t n;
    const char *s = vs_line (ve->l, &n);
    size_t v = vs_column (s, n, ve->c) + 1;
    snprintf (out, size, !n ? "0-1" : v != ve->c + 1 ? "%zu-%zu" : "%zu", ve->c + 1, v);
}

/* The rows that line L takes. */
static size_t
vs_rows (size_t l)
{
    size_t n, cols = (size_t) vs.cols, num = vs_number ();
    if (!ve_on ("wrap")) return 1;
    const char *s = vs_line (l, &n);
    if (n * 8 + num < cols && !memchr (s, '\t', n)) return 1;
    size_t w = vs_column (s, n, n) + (ve_on ("list") ? 1 : 0);
    cols = cols > num ? cols - num : 1;
    ve_pos at = vs_cursor ();
    if (vs.ins && at.l == l && at.c >= n) w++;
    return w <= cols ? 1 : (w + cols - 1) / cols;
}

/* The first line of the view so that L is in the middle of it. WHOLE: rows
   without a line at the end are fine. */
static size_t
vs_middle (size_t l, int whole)
{
    size_t h = (size_t) vs_height (), used = vs_rows (l), a = l, b = l, above = 0, below = 0;
    while (a > 1) {
        if (whole ? above < below : above <= below) {
            size_t r = vs_rows (a - 1);
            if (used + r > h) break;
            a--;
            used += r;
            above += r;
        } else if (b < vs_count ()) {
            size_t r = vs_rows (b + 1);
            if (used + r > h) break;
            b++;
            used += r;
            below += r;
        } else {
            below++;
            if (whole && ++used > h) break;
        }
    }
    return a;
}

/* The first line of the view so that L is the last one. */
static size_t
vs_bottom (size_t l)
{
    size_t h = (size_t) vs_height (), used = vs_rows (l);
    while (l > 1) {
        used += vs_rows (l - 1);
        if (used > h) break;
        l--;
    }
    return l;
}

/* The line behind the last one that is shown whole. */
static size_t
vs_end (void)
{
    size_t l = ve->top, used = 0, h = (size_t) vs_height ();
    for (; l <= vs_count (); l++) {
        used += vs_rows (l);
        if (used > h) break;
    }
    return l;
}

/* Move the view so that the cursor is in it. */
static void
vs_fit (void)
{
    size_t h = (size_t) vs_height (), l;
    vs_compose ();
    l = vs_cursor ().l;
    if (vs.file != ve->cur) {
        vs.file = ve->cur;
        ve->top = 1;
        vs.left = 0;
    }
    size_t so = (size_t) ve_num ("scrolloff");
    if (so > (h - 1) / 2) so = (h - 1) / 2;
    if (ve->top < 1) ve->top = 1;
    if (ve->top > vs_count ()) ve->top = vs_count ();
    if (l < ve->top + so && ve->top > 1) {
        size_t half = h / 2 > 3 ? h / 2 - 1 : 2, off = ve->top + so - l;
        if (off >= half) ve->top = vs_middle (l, 0);
        else ve->top = l > so ? l - so : 1;
    } else {
        size_t end = vs_end ();
        if (l + so >= end && end <= vs_count ()) {
            if (l + so + 1 - end <= h + 1) {
                size_t to = l + so < vs_count () ? l + so : vs_count (), t = vs_bottom (to);
                if (t > ve->top) ve->top = t < l ? t : l;
            } else ve->top = vs_middle (l, 0);
        }
    }
    ve->bot = vs_end ();
    if (ve->bot == ve->top) ve->bot++;
    ve->bot_ok = 1;
}

/* The line that is ROWS rows behind L (or before it, UP): whole lines, and at
   least one. */
static size_t
vs_move (size_t l, size_t rows, int up)
{
    size_t first = l, used = 0;
    while (up ? l > 1 : l < ve->n) {
        used += vs_rows (up ? l - 1 : l);
        if (used > rows && l != first) break;
        l = up ? l - 1 : l + 1;
        if (used >= rows) break;
    }
    return l;
}

/* CTRL-E CTRL-Y CTRL-D CTRL-U CTRL-F CTRL-B. */
static int
vs_scroll (vn_keys *k, int key)
{
    size_t n = k->count ? (size_t) k->count : 1, h = (size_t) vs_height ();
    size_t so = (size_t) ve_num ("scrolloff"), was = ve->top, l = ve->l;
    vs_fit ();
    switch (key) {
    case 0x05: case 0x19:
        if (key == 5) { if (ve->top >= ve->n) return -1; ve->top = ve->top + n > ve->n ? ve->n : ve->top + n; }
        else { if (ve->top <= 1) return -1; ve->top = ve->top > n ? ve->top - n : 1; }
        break;
    case 0x04: case 0x15:
        if (k->count) vs.half = k->count > (long) h ? (int) h : (int) k->count;
        n = vs.half ? (size_t) vs.half : h / 2 ? h / 2 : 1;
        if (key == 4) {
            if (l == ve->n) return -1;
            size_t last = vs_bottom (ve->n);
            size_t to = vs_move (ve->top, n, 0);
            ve->top = to <= last ? to : last > ve->top ? last : ve->top;
            l = vs_move (l, n, 0);
        } else {
            if (l == 1) return -1;
            ve->top = vs_move (ve->top, n, 1);
            l = vs_move (l, n, 1);
        }
        break;
    case 0x06: case 0x02: {
        size_t page = h > 2 ? h - 2 : 1;
        if (key == 6) {
            if (ve->top >= ve->n) return -1;
            /* From the end only the last line stays. */
            for (; n && ve->top < ve->n; n--) ve->top = vs_end () > ve->n ? ve->n : vs_move (ve->top, page, 0);
            ve->bot = vs_end ();
            if (l < ve->top) l = ve->top;
        } else {
            if (ve->top <= 1) return -1;
            for (; n && ve->top > 1; n--) {
                size_t full = vs_bottom (ve->n);
                int end = vs_end () > ve->n;
                ve->top = vs_move (ve->top, page, 1);
                if (end && ve->top >= full && full > 1) ve->top = full - 1;
            }
            ve->bot = vs_end ();
            l = ve->bot > ve->top ? ve->bot - 1 : ve->top;
        }
        break;
    }
    }
    (void) was;
    ve->bot = vs_end ();
    if (ve->bot == ve->top) ve->bot++;
    if (l < ve->top + so && ve->top > 1) l = ve->top + so;
    if (l + so >= ve->bot && ve->bot <= ve->n) l = ve->bot - 1 > so ? ve->bot - 1 - so : 1;
    if (l < ve->top) l = ve->top;
    if (l != ve->l || strchr ("\4\25\6\2", key)) {
        if (strchr ("\4\25\6\2", key) && ve_on ("startofline")) {
            ve->l = l;
            ve->c = ve_first_nonblank (l);
            vn_want_set = vn_want_end = 0;
        } else vn_to_line (l);
    }
    ve_check_cursor ();
    return 0;
}

/* z with a key that places the cursor line. */
static void
vs_place (int z)
{
    if (strchr ("t\r", z)) ve->top = ve->l;
    else if (strchr ("z.", z)) ve->top = vs_middle (ve->l, 1);
    else ve->top = vs_bottom (ve->l);
    ve->bot = vs_end ();
}

/* The line in the middle row of what is shown. */
static size_t
vs_centre (void)
{
    size_t used = 0, all = 0, l;
    for (l = ve->top; l < ve->bot && l <= ve->n; l++) all += vs_rows (l);
    for (l = ve->top; l < ve->bot && l < ve->n; l++) {
        used += vs_rows (l);
        if (used >= (all + 1) / 2) break;
    }
    return l;
}

/* ---- drawing ------------------------------------------------------- */

typedef struct { ve_buf *row; int n, at, col, rev; } vs_paper;

static void
vs_reverse (vs_paper *w, int on)
{
    if (w->rev == on) return;
    ve_buf_add (&w->row[w->at], on ? "\033[7m" : "\033[m", on ? 4 : 3);
    w->rev = on;
}

/* Is the byte C (screen column COL to END) of line L selected? */
static int
vs_selected (size_t l, size_t c, size_t col, size_t end)
{
    ve_pos a = ve->vis, b = { ve->l, ve->c };
    if (!ve->visual || vs.ins) return 0;
    if (a.l > b.l || (a.l == b.l && a.c > b.c)) { ve_pos x = a; a = b; b = x; }
    if (l < a.l || l > b.l) return 0;
    if (ve->visual == 'V') return 1;
    if (ve->visual == 0x16) {
        size_t from, to;
        vn_block_columns (&from, &to);
        return end > from && col < to;
    }
    return (l > a.l || c >= a.c) && (l < b.l || c <= b.c);
}

/* Line L on W. Returns the place of the cursor when that is in it. */
static void
vs_draw_line (vs_paper *w, size_t l, ve_pos at, int *cy, int *cx)
{
    size_t n, num = vs_number (), col = 0;
    const char *s = vs_line (l, &n);
    int wrap = ve_on ("wrap"), list = ve_on ("list"), row0 = w->at;
    if (num) {
        char t[32];
        int m = snprintf (t, sizeof t, "%*zu ", (int) num - 1, l);
        ve_buf_add (&w->row[w->at], t, (size_t) m);
    }
    w->col = (int) num;
    for (size_t i = 0;; ) {
        uint32_t ch = 0;
        size_t m = 0, cells = 1;
        char show[32] = " ";
        size_t shown = 1;
        int end = i >= n;
        if (!end) {
            m = (size_t) vr_decode (ve->utf8, s + i, n - i, &ch);
            cells = vs_cell (ch, col, list);
            if (ch == '\t' && !list) { shown = cells < sizeof show ? cells : sizeof show; memset (show, ' ', shown); }
            else if (ch < 0x20 || ch == 0x7f) { show[0] = '^'; show[1] = (char) (ch ^ 0x40); shown = 2; }
            else if (cells == 4 && ch < 0xa0) shown = (size_t) sprintf (show, "<%02x>", ch);
            else if (cells == 6) shown = (size_t) sprintf (show, "<%04x>", ch);
            else { memcpy (show, s + i, m); shown = m; }
        } else if (list) show[0] = '$';
        int here = l == at.l && i <= at.c && (end || at.c < i + m);
        int sel = !here && vs_selected (l, i, col, col + cells);
        if (end && !here && !list && !(sel && ve->visual != 0x16)) break;
        if (!wrap && (col < vs.left)) {
            /* Scrolled away; of a wide one the rest stays. */
            for (size_t x = col; x < col + cells; x++)
                if (x >= vs.left) { ve_buf_add (&w->row[w->at], " ", 1); w->col++; }
        } else {
            int text = !strncmp (show, " ", 1) || show[0] == '^' || cells >= 4;
            if (!text && cells == 2 && w->col + 2 > vs.cols && wrap) {
                /* A wide character does not go over the edge. */
                vs_reverse (w, 0);
                ve_buf_add (&w->row[w->at], ">", 1);
                w->col = vs.cols;
            }
            size_t cell = 0;
            do {
                if (w->col >= vs.cols) {
                    vs_reverse (w, 0);
                    if (!wrap || w->at + 1 >= w->n) { if (here && cell == 0) { *cy = w->at; *cx = vs.cols - 1; } w->at += wrap; return; }
                    w->at++;
                    w->col = 0;
                    for (; w->col < (int) num; w->col++) ve_buf_add (&w->row[w->at], " ", 1);
                }
                if (here && (cell == 0 || (ch == '\t' && !vs.ins && !list && ve->visual == 0))) { *cy = w->at; *cx = w->col; }
                if (end && !sel && !list) break;
                vs_reverse (w, sel);
                if (text) { ve_buf_add (&w->row[w->at], show + (cell < shown ? cell : shown - 1), 1); w->col++; cell++; }
                else { ve_buf_add (&w->row[w->at], show, shown); w->col += (int) cells; cell = cells; }
            } while (cell < cells);
        }
        if (end) break;
        col += cells;
        i += m;
    }
    vs_reverse (w, 0);
    (void) row0;
}

/* The words at the bottom left when nothing else stands there. */
static const char *
vs_mode (void)
{
    if (vs.once) return ve->visual ? "-- (insert) VISUAL --" : vs.once == 2 ? "-- (replace) --" : "-- (insert) --";
    if (!ve_on ("showmode")) return "";
    if (vs.ins && *vs.ins->said) return vs.ins->said;
    if (vs.ins) return vs.ins->over ? "-- REPLACE --" : "-- INSERT --";
    return ve->visual == 'v' ? "-- VISUAL --" : ve->visual == 'V' ? "-- VISUAL LINE --"
         : ve->visual ? "-- VISUAL BLOCK --" : "";
}

/* TEXT as it can be shown in COLS columns. */
static size_t
vs_plain (ve_buf *b, const char *s, size_t n, size_t cols)
{
    size_t col = 0;
    for (size_t i = 0; i < n; ) {
        uint32_t ch;
        size_t m = (size_t) vr_decode (ve->utf8, s + i, n - i, &ch);
        size_t w = ch == '\t' ? 8 - col % 8 : ch < 0x20 ? 2 : ve_cells (ch);
        if (col + w > cols) break;
        if (ch == '\t') for (size_t j = 0; j < w; j++) ve_buf_add (b, " ", 1);
        else if (ch < 0x20 || ch == 0x7f) { char t[2] = { '^', (char) (ch ^ 0x40) }; ve_buf_add (b, t, 2); }
        else ve_buf_add (b, s + i, m);
        col += w;
        i += m;
    }
    return col;
}

static void vs_menu (ve_buf *row, int h, int cy, int cx);

static void
vs_show (void)
{
    if (vs.fd < 0) return;
    if (vs_winch) { vs_winch = 0; vs_size (); vs_forget (); }
    vs_fit ();
    int h = vs_height (), cy = 0, cx = 0;
    ve_pos at = vs_cursor ();
    if (!ve_on ("wrap")) {
        size_t n, w = (size_t) vs.cols > vs_number () ? (size_t) vs.cols - vs_number () : 1;
        const char *s = vs_line (at.l, &n);
        size_t col = vs_column (s, n, at.c);
        if (col < vs.left || col >= vs.left + w) vs.left = col > w / 2 ? col - w / 2 : 0;
    } else vs.left = 0;
    ve_buf *row = xmalloc ((size_t) (h + 1) * sizeof *row);
    memset (row, 0, (size_t) (h + 1) * sizeof *row);
    vs_paper w = { row, h, 0, 0, 0 };
    size_t l = ve->top;
    for (; l <= vs_count () && w.at < h; l++) {
        size_t need = vs_rows (l);
        if (w.at + (int) need > h && w.at) {
            /* It does not fit any more. */
            for (; w.at < h; w.at++) ve_buf_add (&row[w.at], "@", 1);
            break;
        }
        int from = w.at;
        vs_draw_line (&w, l, at, &cy, &cx);
        w.at = from + (int) need;
        w.rev = 0;
    }
    for (; w.at < h; w.at++) ve_buf_add (&row[w.at], "~", 1);
    if (vs.ins && vs.ins->comp && vs.ins->comp->menu) vs_menu (row, h, cy, cx);
    ve_buf *last = &row[h];
    ve_buf_add (last, "", 0);
    if (vs.line) {
        size_t skip = 0, used;
        while ((used = vs_column (vs.line + skip, vs.line_at - skip, vs.line_at - skip)) + 1 > (size_t) vs.cols) skip++;
        vs_plain (last, vs.line + skip, vs.line_n - skip, (size_t) vs.cols - 1);
        cy = h;
        cx = (int) used;
    } else {
        const char *mode = vs_mode ();
        size_t col = vs_plain (last, *mode ? mode : vi_status, strlen (*mode ? mode : vi_status), (size_t) vs.cols - 1);
        if (vs.rec) { ve_buf_add (last, "recording @", 11); char r = (char) vs.rec; ve_buf_add (last, &r, 1); col += 12; }
        if (ve_on ("ruler") && vs.cols > 40 && col < (size_t) vs.cols - 18) {
            char t[64], pos[40];
            size_t n;
            const char *s = vs_line (at.l, &n);
            size_t v = vs_column (s, n, at.c) + 1;
            snprintf (pos, sizeof pos, !n ? "%zu,0-1" : v != at.c + 1 ? "%zu,%zu-%zu" : "%zu,%zu", at.l, at.c + 1, v);
            int all = ve->bot > vs_count ();
            snprintf (t, sizeof t, all ? ve->top == 1 ? "%-13s All" : "%-13s Bot" : ve->top == 1 ? "%-13s Top" : "%-13s %2zu%%",
                      pos, all ? 0 : (ve->top - 1) * 100 / (ve->top - 1 + vs_count () + 1 - ve->bot));
            for (; col < (size_t) vs.cols - 18; col++) ve_buf_add (last, " ", 1);
            ve_buf_add (last, t, strlen (t));
        }
    }
    /* Only what is different goes out. */
    ve_buf o = { NULL, 0, 0 };
    char t[48];
    if (vs.nshown != h + 1) {
        vs_forget ();
        vs.nshown = h + 1;
        vs.shown = xmalloc ((size_t) vs.nshown * sizeof *vs.shown);
        memset (vs.shown, 0, (size_t) vs.nshown * sizeof *vs.shown);
        ve_buf_add (&o, "\033[m\033[H\033[2J", 10);
    }
    for (int i = 0; i <= h; i++) {
        ve_buf_add (&row[i], "", 0);
        if (vs.shown[i] ? strcmp (vs.shown[i], row[i].s) != 0 : row[i].n != 0) {
            /* First empty it: behind a full row there is no end to clear. */
            ve_buf_add (&o, t, (size_t) snprintf (t, sizeof t, "\033[%d;1H\033[K", i + 1));
            ve_buf_add (&o, row[i].s, row[i].n);
        }
        free (vs.shown[i]);
        vs.shown[i] = row[i].s;
    }
    free (row);
    ve_buf_add (&o, t, (size_t) snprintf (t, sizeof t, "\033[%d;%dH", cy + 1, (cx < vs.cols ? cx : vs.cols - 1) + 1));
    vs_write (o.s, o.n);
    free (o.s);
}

/* The matches of a completion, over the H rows below or above the cursor. */
static void
vs_menu (ve_buf *row, int h, int cy, int cx)
{
    struct vn_comp *m = vs.ins->comp;
    int below = h - cy - 1, up = below < 3 && cy > below, room = up ? cy : below;
    size_t show = m->n < (size_t) room ? m->n : (size_t) room, wide = 14, now = vs_column (m->now, strlen (m->now), strlen (m->now));
    if (!show) return;
    if (m->sel && m->sel <= m->top) m->top = m->sel - 1;
    if (m->sel > m->top + show) m->top = m->sel - show;
    if (m->top + show > m->n) m->top = m->n - show;
    for (size_t j = m->top; j < m->top + show; j++) {
        size_t w = vs_column (m->v[j].s, m->v[j].n, m->v[j].n);
        if (w > wide) wide = w;
    }
    if (wide + 1 > (size_t) vs.cols) wide = (size_t) vs.cols - 1;
    size_t col = (size_t) cx > now ? (size_t) cx - now : 0;
    if (col + wide + 1 > (size_t) vs.cols) col = (size_t) vs.cols - wide - 1;
    for (size_t j = 0; j < show; j++) {
        ve_buf *r = &row[up ? cy - (int) show + (int) j : cy + 1 + (int) j];
        char t[48];
        size_t n = m->top + j;
        ve_buf_add (r, t, (size_t) snprintf (t, sizeof t, "\033[m\033[%zuG\033[30;4%dm", col + 1, n + 1 == m->sel ? 7 : 5));
        for (size_t c = vs_plain (r, m->v[n].s, m->v[n].n, wide); c <= wide; c++) ve_buf_add (r, " ", 1);
        ve_buf_add (r, "\033[m", 3);
    }
}

/* Put one more key behind those of K: 1, or 0 when there is none any more.
   MS: how long to wait. */
static int
vs_read (vn_keys *k, int ms)
{
    char key[32];
    int n;
    if (ve->quit) return 0;
    do {
        if (!vs_waiting ()) vs_show ();
        n = vs_key (key, ms);
    } while (n == -3);
    if (n == -2) return 0;
    if (n <= 0) { ve->quit = 1; ve->status = 1 | 256; return 0; }
    if (*key == 3 && !(k->p && k->k[k->p - 1] == 0x16)) *key = 27;      /* ^C */
    if (vs.rec) ve_buf_add (&vs.rec_keys, key, (size_t) n);
    vn_splice (k, k->n, 0, key, (size_t) n, 0);
    return 1;
}

/* ---- the command line --------------------------------------------- */

static void
vs_remember (int kind, const char *s)
{
    char **v = vs.old[kind];
    int n = vs.nold[kind];
    if (!*s) return;
    for (int i = 0; i < n; i++)
        if (!strcmp (v[i], s)) {
            char *same = v[i];
            memmove (v + i, v + i + 1, (size_t) (n - i - 1) * sizeof *v);
            v[n - 1] = same;
            return;
        }
    if (n == VS_HISTORY) { free (v[0]); memmove (v, v + 1, (size_t) --n * sizeof *v); }
    v[n++] = savestring (s);
    vs.nold[kind] = n;
}

static void
vs_buf_put (ve_buf *b, size_t *at, const char *s, size_t n)
{
    ve_buf_add (b, s, n);
    memmove (b->s + *at + n, b->s + *at, b->n - n - *at);
    memcpy (b->s + *at, s, n);
    *at += n;
}

static void
vs_buf_cut (ve_buf *b, size_t a, size_t e)
{
    memmove (b->s + a, b->s + e, b->n - e + 1);
    b->n -= e - a;
}

/* Tab: the file names that begin with the word at the cursor, one by one. */
static void
vs_complete (ve_buf *b, size_t *at, glob_t *g, size_t *which, size_t *from)
{
    if (*which == (size_t) -1) {
        size_t s = *at;
        while (s > 1 && b->s[s - 1] != ' ') s--;
        if (s <= 1) return;     /* the name of the command */
        char *pat = xmalloc (*at - s + 2);
        memcpy (pat, b->s + s, *at - s);
        strcpy (pat + (*at - s), "*");
        int rc = glob (pat, GLOB_MARK | GLOB_TILDE, NULL, g);
        free (pat);
        if (rc) { vs_puts ("\a"); return; }
        *from = s;
        *which = 0;
    } else *which = (*which + 1) % g->gl_pathc;
    const char *name = g->gl_pathv[*which];
    vs_buf_cut (b, *from, *at);
    *at = *from;
    vs_buf_put (b, at, name, strlen (name));
}

/* Read a command line that begins with SIGN and FIRST. The keys are taken out
   of K and its text and a return put in their place, for the "." command.
   NULL when it was given up. */
static char *
vs_command_line (vn_keys *k, int sign, const char *first)
{
    size_t from = k->p, at, which = (size_t) -1, word = 0;
    int kind = sign != ':', now = vs.nold[kind], done = 0;
    ve_buf b = { NULL, 0, 0 };
    glob_t g;
    char c = (char) sign, *kept = NULL;
    ve_buf_add (&b, &c, 1);
    ve_buf_add (&b, first, strlen (first));
    at = b.n;
    vi_status[0] = '\0';
    while (!done) {
        vs.line = b.s;
        vs.line_n = b.n;
        vs.line_at = at;
        vn_map (k, VM_C);
        if (k->fail || !vn_more (k)) { done = -1; break; }
        const char *s;
        char name[24];
        if (vn_special (k, name)) {
            if (!strcmp (name, "Left")) { if (at > 1) { at--; while (at > 1 && ve->utf8 && ((unsigned char) b.s[at] & 0xc0) == 0x80) at--; } }
            else if (!strcmp (name, "Right")) { if (at < b.n) { at++; while (at < b.n && ve->utf8 && ((unsigned char) b.s[at] & 0xc0) == 0x80) at++; } }
            else if (!strcmp (name, "Home")) at = 1;
            else if (!strcmp (name, "End")) at = b.n;
            else if (!strcmp (name, "Del")) { size_t e = at + 1; while (e < b.n && ((unsigned char) b.s[e] & 0xc0) == 0x80 && ve->utf8) e++; if (at < b.n) vs_buf_cut (&b, at, e); }
            else if (!strcmp (name, "Up") || !strcmp (name, "Down")) {
                /* The ones that begin with what was typed. */
                int d = *name == 'U' ? -1 : 1, i = now;
                if (!kept) kept = savestring (b.s + 1);
                do i += d; while (i >= 0 && i < vs.nold[kind] && strncmp (vs.old[kind][i], kept, strlen (kept)));
                if (i < 0 || i > vs.nold[kind]) { vs_puts ("\a"); continue; }
                now = i;
                const char *t = i == vs.nold[kind] ? kept : vs.old[kind][i];
                vs_buf_cut (&b, 1, b.n);
                at = 1;
                vs_buf_put (&b, &at, t, strlen (t));
                continue;
            }
            free (kept);
            kept = NULL;
            continue;
        }
        int key = (unsigned char) k->k[k->p];
        if (key != '\t' && which != (size_t) -1) { globfree (&g); which = (size_t) -1; }
        if (key != 16 && key != 14) { free (kept); kept = NULL; }
        switch (key) {
        case '\r': case '\n': k->p++; done = 1; continue;
        case 27: k->p++; done = -1; continue;
        case 8: case 0x7f:
            k->p++;
            if (b.n == 1) { done = -1; continue; }
            if (at > 1) {
                size_t e = at--;
                while (at > 1 && ve->utf8 && ((unsigned char) b.s[at] & 0xc0) == 0x80) at--;
                vs_buf_cut (&b, at, e);
            }
            continue;
        case 0x17: {
            size_t e = at;
            k->p++;
            while (at > 1 && b.s[at - 1] == ' ') at--;
            if (at > 1) {
                int w = vr_iskeyword (ve->utf8, 1, (unsigned char) b.s[at - 1]);
                while (at > 1 && b.s[at - 1] != ' ' && vr_iskeyword (ve->utf8, 1, (unsigned char) b.s[at - 1]) == w) at--;
            }
            vs_buf_cut (&b, at, e);
            continue;
        }
        case 0x15: k->p++; vs_buf_cut (&b, 1, at); at = 1; continue;
        case 2: k->p++; at = 1; continue;
        case 5: k->p++; at = b.n; continue;
        case 16: case 14: {
            /* One back or on. */
            int i = now + (key == 16 ? -1 : 1);
            k->p++;
            if (!kept) kept = savestring (b.s + 1);
            if (i < 0 || i > vs.nold[kind]) { vs_puts ("\a"); continue; }
            now = i;
            const char *t = i == vs.nold[kind] ? kept : vs.old[kind][i];
            vs_buf_cut (&b, 1, b.n);
            at = 1;
            vs_buf_put (&b, &at, t, strlen (t));
            continue;
        }
        case '\t':
            k->p++;
            if (sign == ':') vs_complete (&b, &at, &g, &which, &word);
            continue;
        case 0x12: {            /* CTRL-R: a register, or the word at the cursor */
            k->p++;
            int r = vn_key (k), lines;
            size_t n;
            if (r < 0 || r == 27) continue;
            if (r == 0x17) {
                ve_line *p = ve_at (ve->l);
                size_t a = ve->c, e;
                while (a < p->n && vn_class (ve->l, a, 0) != 2) a = vn_next (ve->l, a);
                while (a && vn_class (ve->l, vn_prev (ve->l, a), 0) == 2) a = vn_prev (ve->l, a);
                for (e = a; e < p->n && vn_class (ve->l, e, 0) == 2; ) e = vn_next (ve->l, e);
                vs_buf_put (&b, &at, p->s + a, e - a);
                continue;
            }
            const char *t = ve_reg_valid (r, 0) ? ve_reg_get (r, &n, &lines) : NULL;
            if (!t) { vs_puts ("\a"); continue; }
            if (n && t[n - 1] == '\n') n--;
            char *copy = xmalloc (n + 1);
            memcpy (copy, t, n);
            for (size_t i = 0; i < n; i++) if (copy[i] == '\n') copy[i] = '\r';
            vs_buf_put (&b, &at, copy, n);
            free (copy);
            continue;
        }
        case 0x16: k->p++; if (!vn_more (k)) { done = -1; continue; } break;
        default: if (key < 0x20) { k->p++; continue; }
        }
        size_t n = vn_char (k, &s);
        if (n) vs_buf_put (&b, &at, s, n);
        else if (k->fail) done = -1;
    }
    if (which != (size_t) -1) globfree (&g);
    free (kept);
    vs.line = NULL;
    char *text = NULL;
    snprintf (vi_status, sizeof vi_status, "%s", done > 0 ? b.s : "");
    if (done > 0) {
        text = savestring (b.s + 1);
        vs_remember (kind, text);
        vn_splice (k, k->p, 0, "\r", 1, 0);
        vn_splice (k, k->p, 0, text, strlen (text), 0);
        vn_splice (k, from, k->p - from, "", 0, 0);
        k->p = from + strlen (text) + 1;
    }
    free (b.s);
    return text;
}

/* ---- ex commands -------------------------------------------------- */

/* Show TEXT, a screen at a time, and wait for a key. */
static void
vs_page (const char *s, size_t n)
{
    char key[32];
    int row = 0;
    char last[32];
    snprintf (last, sizeof last, "\033[m\033[%d;1H\033[K", vs.rows);
    vs_puts (last);
    while (n) {
        const char *nl = memchr (s, '\n', n);
        size_t len = nl ? (size_t) (nl - s) : n;
        ve_buf b = { NULL, 0, 0 };
        ve_buf_add (&b, "", 0);
        size_t w = vs_plain (&b, s, len, (size_t) -1);
        vs_write (b.s, b.n);
        vs_puts ("\r\n");
        free (b.s);
        row += 1 + (int) (w ? (w - 1) / (size_t) vs.cols : 0);
        len += nl != NULL;
        s += len;
        n -= len;
        if (row >= vs.rows - 1 && n) {
            vs_puts ("-- More --");
            int c = vs_key (key, -1);
            vs_puts ("\r\033[K");
            if (c == -1 || (c == 1 && strchr ("q\033\003", *key))) break;
            if (c == 1 && strchr ("\r\nj", *key)) row--;
            else row = 0;
        }
    }
    vs_puts ("Press ENTER or type command to continue");
    int c;
    while ((c = vs_key (key, -1)) == -3) vs_winch = 0, vs_size ();
    /* Any other key is the start of a command. */
    if (c > 0 && c < 32 && !strchr ("\r\n \033\003", *key)) {
        if (*key == VM_SPECIAL) c = 0;
        memcpy (vs.back, key, (size_t) c);
        vs.nback = (size_t) c;
    }
    vs_forget ();
}

/* Run CMD, a line of the user's or what a key stands for. */
static int
vs_ex (char *cmd)
{
    if (!ve->screen || vs.fd < 0 || vs.out >= 0) return ve_do_text (cmd, NULL, 1);
    char typed[sizeof vi_status];
    size_t had = ve->n;
    strcpy (typed, vi_status);
    vi_status[0] = '\0';
    vi_printed = 0;
    vs_catch ();
    int rc = ve_do_text (cmd, NULL, 1);
    /* Lines of the text take the place of what was typed. */
    size_t head = vi_printed ? 0 : strlen (typed) + 1;
    size_t n;
    char *s = vs_caught (&n);
    if (!*vi_status) ve_note_lines ((long) ve->n - (long) had);
    if (!*vi_status && !(s && n)) strcpy (vi_status, typed);
    if (s && n) {
        char *nl = memchr (s, '\n', n);
        if (!ve->quit && (nl && nl < s + n - 1)) {
            char *all = xmalloc (n + strlen (typed) + 2);
            if (head) sprintf (all, "%s\n", typed);
            memcpy (all + head, s, n);
            n += head;
            free (s);
            s = all;
            if (*vi_status) {
                s = xrealloc (s, n + strlen (vi_status) + 2);
                n += (size_t) sprintf (s + n, "%s\n", vi_status);
                vi_status[0] = '\0';
            }
            vs_page (s, n);
        } else if (!*vi_status) snprintf (vi_status, sizeof vi_status, "%.*s", (int) strcspn (s, "\n"), s);
    }
    free (s);
    return rc;
}

/* Around a program that :! runs. */
static void
vs_leave (void)
{
    if (vs.fd < 0) return;
    size_t n;
    char *s = vs_caught (&n);
    vs_cooked ();
    vs_puts ("\033[m\033[H\033[2J");
    if (s) { fwrite (s, 1, n, stdout); fflush (stdout); }
    free (s);
}

static void
vs_enter (void)
{
    int c;
    if (vs.fd < 0) return;
    vs_puts ("\r\nPress ENTER to continue");
    tcsetattr (vs.fd, TCSANOW, &vs.saved);
    vs_raw ();
    while ((c = vs_byte (-1)) == -3) vs_winch = 0, vs_size ();
    /* Any other key is one for the editor. */
    if (c >= 0 && c != '\r' && c != '\n' && c != ' ') {
        memmove (vs.back + 1, vs.back, vs.nback++);
        vs.back[0] = (unsigned char) c;
    }
    vs_forget ();
    vs_catch ();
}

/* ^Z: give the terminal back and stop, as a job of the shell. */
static void
vs_stop (void)
{
    struct sigaction now;
    if (vs.fd < 0 || sigaction (SIGTSTP, NULL, &now) < 0 || now.sa_handler == SIG_IGN) return;
    vs_cooked ();
    vs_puts ("\033[m\033[H\033[2J");
    kill (0, SIGTSTP);
    vs_raw ();
    vs_size ();
    vs_forget ();
}

/* Ask about the match at LINE, COL for the c flag of :s. */
static int
vs_confirm (size_t line, size_t col)
{
    char ask[160], key[32];
    ve->l = line;
    ve->c = col < ve_at (line)->n ? col : 0;
    snprintf (ask, sizeof ask, "replace with %.100s (y/n/a/q/l)?", ve->sub ? ve->sub : "");
    for (;;) {
        snprintf (vi_status, sizeof vi_status, "%s", ask);
        vs_show ();
        int n = vs_key (key, -1);
        if (n == -3) continue;
        vi_status[0] = '\0';
        if (n <= 0) { ve->quit = 1; return 'q'; }
        if (n == 1 && strchr ("ynaql", *key)) return *key;
        if (n == 1 && strchr ("\033\003", *key)) return 'q';
    }
}

static int
vs_yes (const char *question)
{
    char key[32];
    for (;;) {
        snprintf (vi_status, sizeof vi_status, "%s (y/n)?", question);
        vs_show ();
        int n = vs_key (key, -1);
        if (n == -3) continue;
        if (n > 0 && !(n == 1 && strchr ("yYnN\033\003", *key))) continue;
        vi_status[0] = '\0';
        return n == 1 && (*key == 'y' || *key == 'Y');
    }
}

/* A line of text for :append and the like, into the input of the engine. */
static int
vs_input (void)
{
    char key[32];
    ve->ipos = ve->ilen = 0;
    vs_puts ("\r\n");
    for (;;) {
        int n = vs_key (key, -1);
        if (n == -3) continue;
        if (n <= 0 || *key == 3 || *key == 27) return 0;
        if (*key == '\r' || *key == '\n') { ve->ibuf[ve->ilen++] = '\n'; return 1; }
        if (*key == 0x7f || *key == 8) {
            if (!ve->ilen) continue;
            do ve->ilen--; while (ve->ilen && ve->utf8 && ((unsigned char) ve->ibuf[ve->ilen] & 0xc0) == 0x80);
            vs_puts ("\b \b");
            continue;
        }
        if (*key == VM_SPECIAL || ve->ilen + 8 > sizeof ve->ibuf) continue;
        memcpy (ve->ibuf + ve->ilen, key, (size_t) n);
        ve->ilen += (size_t) n;
        vs_write (key, (size_t) n);
    }
}

/* ---- q ------------------------------------------------------------ */

static int vs_recording (void) { return vs.rec; }

static int
vs_record (vn_keys *k, int reg)
{
    if (vs.rec) {
        size_t n = vs.rec_keys.n;
        if (n) n--;             /* without the q */
        ve_reg_store (vs.rec, vs.rec_keys.s ? vs.rec_keys.s : "", n, 0, 0);
        vs.rec = 0;
        return 0;
    }
    (void) k;
    vi_status[0] = '\0';
    vs.rec = reg;
    vs.rec_keys.n = 0;
    return 0;
}

static void vs_typing (vn_ins *i) { vs.ins = i; vi_status[0] = '\0'; }
static int vs_typing_now (void) { return vs.ins != NULL; }

/* CTRL-O of Insert mode. */
static void
vs_one_command (vn_keys *k, int over)
{
    size_t start = k->start;
    vs.once = 1 + over;
    do {
        vn_command (k, 0);
        if (k->fail == 1) { vs_puts ("\a"); k->fail = 0; }
    } while (ve->visual && !ve->quit && !k->fail);
    vs.once = 0;
    k->start = start;
}

/* ---- the editor ---------------------------------------------------- */

/* The keys from the terminal, one command after the other. */
static void
vs_loop (void)
{
    vn_keys k = { "", 0, 0, 0, 0, 0, 1, 1, NULL, NULL, 0 };
    k.live = 1;
    vs.keys = &k;
    ve->typed = 1;
    vn_want_set = vn_want_end = 0;
    ve_check_cursor ();
    while (!ve->quit) {
        /* What a mapping or a register still has comes first. */
        if (k.own) {
            memmove (k.own, k.own + k.p, k.n - k.p);
            memmove (k.flag, k.flag + k.p, k.n - k.p);
        }
        k.n -= k.p;
        k.p = 0;
        ve->err = ve->abort = ve->unsup = 0;
        ve_sync ();
        ve->mapped = 0;
        if (!vn_more (&k)) break;
        unsigned long told = vi_told;
        size_t lines = ve->n, top = ve->top;
        int empty = ve->empty;
        if (k.k[k.p] == 0x0c) vi_status[0] = '\0';
        vn_one (&k);
        ve_jump_check ();
        if (!ve->visual) ve_check_cursor ();
        vs_fit ();
        /* A message goes with the text it was about. */
        if (told == vi_told && (ve->n != lines || ve->top != top || ve->empty != empty)) vi_status[0] = '\0';
        if (k.fail) {
            if (k.fail == 1) vs_puts ("\a");
            /* The rest of a macro is not run. */
            while (k.p < k.n && k.flag && (k.flag[k.p] & VN_STUFFED)) k.p++;
        }
        k.fail = 0;
    }
    vn_done (&k);
    vs.keys = NULL;
}

/* Edit the text of the engine on the terminal. */
static int
vs_main (void)
{
    for (size_t l = 1; l <= ve->n && !ve_on ("binary"); l++)
        if (memchr (ve_at (l)->s, '\0', ve_at (l)->n)) {
            builtin_error ("vi: NUL byte in the text; use -b to open anyway");
            return 1;
        }
    memset (&vs, 0, sizeof vs);
    vs.out = -1;
    vs.fd = open ("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    int own = vs.fd >= 0;
    if (!own) {
        if (!isatty (STDIN_FILENO)) { builtin_error ("vi: not a terminal"); return 1; }
        vs.fd = STDIN_FILENO;
    }
    vs_size ();
    if (vs_raw () < 0) {
        builtin_error ("vi: tcsetattr: %s", strerror (errno));
        if (own) close (vs.fd);
        vs.fd = -1;
        return 1;
    }
    /* SIGWINCH only comes in while a key is waited for. */
    struct sigaction sa, old_sa;
    sigset_t winch, old_mask;
    memset (&sa, 0, sizeof sa);
    sa.sa_handler = vs_on_winch;
    sigemptyset (&sa.sa_mask);
    sigemptyset (&winch);
    sigaddset (&winch, SIGWINCH);
    vs_winch = 0;
    sigprocmask (SIG_BLOCK, &winch, &old_mask);
    sigaction (SIGWINCH, &sa, &old_sa);
    /* ^C comes as a key; a signal from elsewhere does not end the editor. */
    sa.sa_handler = SIG_IGN;
    sigaction (SIGINT, &sa, &vs.before[0]);
    sigaction (SIGQUIT, &sa, &vs.before[1]);
    ve->screen = ve->tostatus = 1;
    char num[16];
    snprintf (num, sizeof num, "%d", vs.rows > 1 ? vs.rows - 1 : 1);
    ve_opt_put ("window", num);
    vs.file = ve->cur;
    ve->top = 1;
    vs_loop ();
    sigaction (SIGWINCH, &old_sa, NULL);
    sigaction (SIGINT, &vs.before[0], NULL);
    sigaction (SIGQUIT, &vs.before[1], NULL);
    sigprocmask (SIG_SETMASK, &old_mask, NULL);
    vs_cooked ();
    char t[32];
    snprintf (t, sizeof t, "\033[m\033[%d;1H\033[K", vs.rows);
    vs_puts (t);
    vs_forget ();
    free (vs.text.s);
    free (vs.rec_keys.s);
    for (int j = 0; j < 2; j++) for (int i = 0; i < vs.nold[j]; i++) free (vs.old[j][i]);
    if (own) close (vs.fd);
    vs.fd = -1;
    ve->screen = 0;
    return ve->status & 255;
}

#endif
