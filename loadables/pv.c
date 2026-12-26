/* SPDX-License-Identifier: MIT */
/* pv: copy the input to the output and show how far it is. Written for bash-os
   from pv(1) and the observed behaviour of pv 1.9.31. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include <ctype.h>
#include <math.h>
#include <poll.h>
#include <stdint.h>
#include <termios.h>
#include <time.h>
#include <langinfo.h>
#include <dirent.h>
#include <linux/fs.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/time.h>

enum { PV_USAGE = 64, PV_ACCESS = 2, PV_SAME = 4, PV_TRANSFER = 16, PV_SIGNAL = 32 };
enum { PV_PLAIN, PV_BLOCK, PV_GRANULAR, PV_SHADED };

static struct {
    /* what is shown */
    char shown[128];                    /* the letters of the options in use */
    const char *form, *name, *title;
    int last, style, numeric, quiet, bits, si, wait, gauge, lines, zero, force, cursor, stats, width, height;
    double interval, delay, window;
    /* the copying */
    const char *size_text, *rate_text, *output, *store, *watch, *pidfile;
    int64_t size, rate, buffer, skip_block;
    int stop, sync, direct, discard, skip, remote;
} pv = { .interval = 1, .window = 30 };

static int pv_status, pv_copied;
static volatile sig_atomic_t pv_ended, pv_told;
static double pv_stopped;       /* seconds that the command stood still */

static double
pv_clock (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9 - pv_stopped;
}

__attribute__ ((noreturn)) static void
pv_try (void)
{
    mu_die (PV_USAGE, "Try `pv --help' for more information.");
}

/* ---- numbers ---- */

/* TEXT, a number that may have a fraction and one of the letters K, M, G, T. */
static int64_t
pv_amount (const char *text, char option, int check)
{
    const char *at = text;
    double value = 0, part = 1;
    while (*at == ' ' || *at == '\t') at++;
    if (!isdigit ((unsigned char) *at)) goto bad;
    for (; isdigit ((unsigned char) *at); at++) value = value * 10 + *at - '0';
    if (*at == '.' || *at == ',')
        while (isdigit ((unsigned char) *++at)) value += (*at - '0') * (part /= 10);
    if (*at) {
        const char *units = "kmgt", *unit = strchr (units, tolower ((unsigned char) *at));
        if (!unit || at[1]) goto bad;
        for (int i = unit - units; i >= 0; i--) value *= pv.si && !check ? 1000 : 1024;
    }
    return value >= 9e18 ? INT64_MAX : (int64_t) value;
  bad:
    mu_die (PV_USAGE, "pv: -%c: %s: numeric value not understood", option, text);
}

static double
pv_seconds (const char *text, char option)
{
    if (!*text || strspn (text, "0123456789.,") != strlen (text)) mu_die (PV_USAGE, "pv: -%c: %s: numeric argument expected", option, text);
    double value = 0, part = 0;
    for (; *text; text++)
        if (!isdigit ((unsigned char) *text)) part = 1;
        else if (part) value += (*text - '0') * (part /= 10);
        else value = value * 10 + *text - '0';
    return value;
}

static int
pv_integer (const char *text, char option)
{
    if (!*text || strspn (text, "0123456789") != strlen (text)) mu_die (PV_USAGE, "pv: -%c: %s: integer argument expected", option, text);
    long value = strtol (text, NULL, 10);
    return value > 1 << 30 ? 1 << 30 : value;
}

/* VALUE in four places with its prefix: " 575KiB", "10.0  B", "98.7M". */
static char *
pv_scaled (double value, char *to)
{
    double base = pv.si || pv.lines ? 1000 : 1024;
    static const char large[] = " kMGTPEZY", small[] = " munp";
    char letter = ' ';
    if (value > 0 && value < 1) {
        for (int i = 1; value < 1 && small[i]; i++) value *= base, letter = small[i];
    } else
        for (int i = 1; value >= base && large[i]; i++) value /= base, letter = large[i];
    if (letter == 'k' && base == 1024) letter = 'K';
    int n = value > 99.9 ? sprintf (to, "%4ld", (long) value) : sprintf (to, "%#.3g", value);
    if (value <= 0) n = sprintf (to, "0.00");
    if (pv.lines) sprintf (to + n, "%c", letter);
    else sprintf (to + n, "%c%s%c", letter, base == 1000 ? "" : letter == ' ' ? " " : "i", pv.bits ? 'b' : 'B');
    return to;
}

static char *
pv_time (char *to, const char *before, int64_t s)
{
    if (s < 0) s = 0;
    if (s > 100000LL * 86400) s = 100000LL * 86400;
    long days = s / 86400;
    int rest = s % 86400, n = sprintf (to, "%s", before);
    if (days) n += sprintf (to + n, "%ld:%02d", days, rest / 3600);
    else n += sprintf (to + n, "%d", rest / 3600);
    sprintf (to + n, ":%02d:%02d", rest / 60 % 60, rest % 60);
    return to;
}

/* ---- what was copied ---- */

struct pv_flow {
    int64_t done, size;                 /* bytes or lines; size 0: not known */
    double begun, seen_at, rate, highest;
    int64_t seen;
    int known, turns;                   /* turns: where the "<=>" is */
    int64_t moved;                      /* what was there at the last turn */
    struct { double at; int64_t done; } *past;  /* for the average */
    int pasts, room;
    double least, most, sum, squares;   /* of the rates */
    int64_t rates;
    char name[300];
};
static struct pv_flow pv_flow;
static char *pv_recent;                 /* the last bytes written, a ring */
static size_t pv_recent_at;
static char pv_line[512], pv_next_line[512];    /* the last whole line, and the one that grows */
static int pv_line_size, pv_next_size, pv_wants_recent, pv_wants_line;
static int64_t pv_waiting;              /* bytes in the buffer */

static void
pv_measure (struct pv_flow *f, double now)
{
    double passed = now - f->seen_at;
    if (passed > 0.01) {
        f->rate = (f->done - f->seen) / passed;
        if (f->rate < 0) f->rate = 0;
        if (!f->rates || f->rate < f->least) f->least = f->rate;
        if (!f->rates || f->rate > f->most) f->most = f->rate;
        f->sum += f->rate, f->squares += f->rate * f->rate, f->rates++;
        f->seen = f->done, f->seen_at = now;
    }
    if (f->pasts == f->room) f->past = xrealloc (f->past, (f->room = f->room * 2 + 16) * sizeof *f->past);
    if (!f->pasts) f->past[f->pasts].at = f->begun, f->past[f->pasts++].done = 0;
    if (f->pasts == f->room) f->past = xrealloc (f->past, (f->room *= 2) * sizeof *f->past);
    f->past[f->pasts].at = now, f->past[f->pasts++].done = f->done;
    int old = 0;
    while (old + 2 < f->pasts && f->past[old + 1].at <= now - pv.window) old++;
    if (old) memmove (f->past, f->past + old, (f->pasts -= old) * sizeof *f->past);
}

static double
pv_average (const struct pv_flow *f)
{
    if (!f->pasts) return 0;
    double passed = f->past[f->pasts - 1].at - f->past[0].at;
    return passed > 0 ? (f->past[f->pasts - 1].done - f->past[0].done) / passed : 0;
}

static void
pv_written (const char *data, size_t size)
{
    if (pv_wants_recent)
        for (size_t i = size > (size_t) pv_wants_recent ? size - pv_wants_recent : 0; i < size; i++)
            pv_recent[pv_recent_at++ % pv_wants_recent] = data[i];
    if (!pv_wants_line) return;
    /* Only the last two lines of a block matter. */
    const char *from = data, *end = data + size, *last = memrchr (data, '\n', size), *before = last && last > data ? memrchr (data, '\n', last - data) : NULL;
    if (before) from = before + 1, pv_next_size = 0;
    for (; from < end; from++) {
        if (*from == '\n') memcpy (pv_line, pv_next_line, pv_line_size = pv_next_size), pv_next_size = 0;
        else if (pv_next_size < (int) sizeof pv_next_line) pv_next_line[pv_next_size++] = *from;
    }
}

/* ---- the line that is shown ---- */

struct pv_out { char *at; size_t size, room; int width; };

static void
pv_put (struct pv_out *o, const char *text, size_t size, int width)
{
    if (o->size + size + 1 > o->room) o->at = xrealloc (o->at, o->room = (o->size + size) * 2 + 64);
    memcpy (o->at + o->size, text, size);
    o->at[o->size += size] = 0;
    o->width += width;
}

static void
pv_say (struct pv_out *o, const char *text)
{
    int width = 0;
    for (const char *c = text; *c; c++) width += (*c & 0xC0) != 0x80;
    pv_put (o, text, strlen (text), width);
}

/* PERCENT of WIDTH places. */
static void
pv_bar (struct pv_out *o, int style, double percent, int width)
{
    static const char *const parts[][9] = {
        [PV_BLOCK] = { " " }, [PV_GRANULAR] = { " ", "▏", "▎", "▍", "▌", "▋", "▊", "▉" }, [PV_SHADED] = { "░", "▒", "▓" }
    };
    static const int steps[] = { 1, 1, 8, 3 };
    double places = percent * width / 100;
    int whole = places > width * 2 ? width * 2 : (int) places;
    if (style != PV_PLAIN && !strcmp (nl_langinfo (CODESET), "UTF-8")) {
        for (int i = 0; i < width; i++)
            pv_say (o, i < whole ? "█" : parts[style][i == whole ? (int) ((places - whole) * steps[style]) : 0]);
        return;
    }
    int i = 0;
    for (; i < whole - 1 && i < width; i++) pv_put (o, "=", 1, 1);
    if (i < width) pv_put (o, ">", 1, 1), i++;
    for (; i < width; i++) pv_put (o, " ", 1, 1);
}

/* The colours and kinds of letters NAMES as numbers; 0 when none is known. */
static int
pv_letters (const char *names, int size, char *to)
{
    static const struct { const char *name; int code; } known[] = {
        { "reset", 0 }, { "none", 0 }, { "bold", 1 }, { "dim", 2 }, { "italic", 3 }, { "underscore", 4 }, { "underline", 4 }, { "blink", 5 },
        { "reverse", 7 }, { "no-bold", 22 }, { "no-dim", 22 }, { "no-italic", 23 }, { "no-underscore", 24 }, { "no-underline", 24 },
        { "no-blink", 25 }, { "no-reverse", 27 }, { "black", 30 }, { "red", 31 }, { "green", 32 }, { "brown", 33 }, { "yellow", 33 },
        { "blue", 34 }, { "magenta", 35 }, { "cyan", 36 }, { "white", 37 }, { "default", 39 }
    };
    int n = 0;
    while (size > 0) {
        int part = 0, code = -1, more = 0;
        while (part < size && !strchr (",;", names[part])) part++;
        if (part && (int) strspn (names, "0123456789") >= part) code = atoi (names);
        else {
            const char *name = names;
            int left = part, side = part > 3 && (!strncmp (names, "fg-", 3) || !strncmp (names, "bg-", 3));
            if (side) more = *names == 'b' ? 10 : 0, name += 3, left -= 3;
            for (size_t i = 0; i < sizeof known / sizeof *known; i++)
                if ((int) strlen (known[i].name) == left && !strncmp (known[i].name, name, left) && (side ? known[i].code >= 30 : known[i].code != 39)) code = known[i].code + more;
        }
        if (code >= 0 && code < 256 && n < 100) n += sprintf (to + n, "%s%d", n ? ";" : "", code);
        names += part + 1, size -= part + 1;
    }
    return n;
}

static const struct { const char *name; char kind; int style; } pv_words[] = {
    { "progress", 'p', -1 }, { "progress-amount-only", '#', 0 }, { "progress-bar-only", '=', -1 }, { "bar-plain", '=', PV_PLAIN },
    { "bar-block", '=', PV_BLOCK }, { "bar-granular", '=', PV_GRANULAR }, { "bar-shaded", '=', PV_SHADED }, { "timer", 't', 0 }, { "eta", 'e', 0 },
    { "fineta", 'I', 0 }, { "rate", 'r', 0 }, { "average-rate", 'a', 0 }, { "bytes", 'b', 0 }, { "transferred", 'b', 0 },
    { "buffer-percent", 'T', 0 }, { "last-written", 'A', 0 }, { "previous-line", 'L', 0 }, { "name", 'N', 0 }
};

struct pv_piece { const char *text; int size, width, style; char kind; };

/* The next piece of the form at *AT. */
static struct pv_piece
pv_piece (const char **at)
{
    const char *from = *at, *c = from + 1;
    struct pv_piece piece = { .text = from, .style = -1, .kind = '"' };
    if (*from != '%') {
        piece.size = strcspn (from, "%");
        *at = from + piece.size;
        return piece;
    }
    while (isdigit ((unsigned char) *c)) {
        if (piece.width < 10000) piece.width = piece.width * 10 + *c - '0';
        c++;
    }
    const char *end;
    if (*c == '%') piece.text = c, piece.size = 1, *at = c + 1;
    else if (*c == '{' && (end = strchr (c, '}'))) {
        int size = end - ++c;
        if (size > 4 && !strncmp (c, "sgr:", 4)) piece.kind = 's', piece.text = c + 4, piece.size = size - 4;
        for (size_t i = 0; i < sizeof pv_words / sizeof *pv_words; i++)
            if ((int) strlen (pv_words[i].name) == size && !strncmp (pv_words[i].name, c, size)) piece.kind = pv_words[i].kind, piece.style = pv_words[i].style;
        if (piece.kind == '"') piece.size = end + 1 - from;
        *at = end + 1;
    } else if (*c && strchr ("pteIrabTALN", *c)) piece.kind = *c, *at = c + 1;
    else piece.size = c - from, *at = c;
    return piece;
}

/* Everything of a fixed width; the rest is shared by the others. */
static int
pv_flexible (const struct pv_piece *piece)
{
    return !piece->width && strchr ("p=L", piece->kind);
}

static void
pv_piece_out (struct pv_out *o, struct pv_flow *f, const struct pv_piece *piece, int width, double now, int final, int *letters)
{
    char text[400], number[128];
    int style = piece->style < 0 ? pv.style : piece->style, unit = pv.bits && !pv.lines ? 8 : 1;
    double rate = final && now > f->begun && !pv.watch ? f->done / (now - f->begun) : f->rate, percent = f->known ? f->size ? f->done * 100.0 / f->size : 100 : 0;
    if (percent > 100000) percent = 100000;
    if (piece->width && strchr ("p=LA", piece->kind)) width = piece->width;
    *text = 0;
    switch (piece->kind) {
    case '"':
        for (int i = 0; i < piece->size; i++) pv_put (o, piece->text + i, 1, (piece->text[i] & 0xC0) != 0x80);
        return;
    case 's': {
        int n = pv_letters (piece->text, piece->size, number);
        if (!n) return;
        sprintf (text, "\033[%sm", number);
        *letters = strcmp (number, "0") != 0;
        pv_put (o, text, strlen (text), 0);
        return;
    }
    case 'b': pv_scaled ((double) f->done * unit, text); break;
    case 't': pv_time (text, "", now - f->begun); break;
    case 'r': sprintf (text, "[%s/s]", pv_scaled (rate * unit, number)); break;
    case 'a': sprintf (text, "(%s/s)", pv_scaled (pv_average (f) * unit, number)); break;
    case 'T': sprintf (text, "{%3d%%}", (int) (pv_waiting * 100 / (pv.buffer ? pv.buffer : 1))); break;
    case 'N': if (*f->name) snprintf (text, sizeof text, "%9s:", f->name); break;
    case 'e':
    case 'I': {
        if (!f->known) return;
        double each = pv_average (f);
        int64_t left = each > 0 && f->size > f->done ? (f->size - f->done) / each < 1e10 ? (f->size - f->done) / each : 10000000000 : 0;
        if (piece->kind == 'e') {
            if (final) strcpy (text, "           ");
            else pv_time (text, "ETA ", left);
        } else {
            time_t when = time (NULL) + (final ? 0 : left);
            strftime (text, 40, left > 6 * 3600 && !final ? "FIN %Y-%m-%d %H:%M:%S" : "FIN %H:%M:%S", localtime (&when));
        }
        break;
    }
    case 'A': {
        int count = piece->width ? piece->width : pv.last;
        for (int i = 0; i < count; i++) {
            size_t back = count - i;
            char c = back > pv_recent_at || back > (size_t) pv_wants_recent ? ' ' : pv_recent[(pv_recent_at - back) % pv_wants_recent];
            pv_put (o, isprint ((unsigned char) c) && isascii (c) ? &c : ".", 1, 1);
        }
        return;
    }
    case 'L':
        for (int i = 0; i < width; i++) {
            char c = i < pv_line_size ? pv_line[i] : ' ';
            pv_put (o, isprint ((unsigned char) c) && isascii (c) ? &c : ".", 1, 1);
        }
        return;
    case '#': if (f->known) sprintf (text, "%3d%%", (int) percent); break;
    case '=': case 'p': {
        int frame = piece->kind == 'p';
        if (f->known) {
            if (frame) sprintf (text, "] %3d%%", (int) percent);
        } else if (pv.gauge) {
            if (f->rate > f->highest) f->highest = f->rate;
            percent = f->highest > 0 ? fmin (rate * 100 / f->highest, 100) : 0;
            if (frame) sprintf (text, "]/%s/s", pv_scaled (f->highest * unit, number));
        } else {
            int room = width - (frame ? 2 : 0), at = f->turns > 100 ? 200 - f->turns : f->turns;
            if (room < 3 + frame) return;
            if (frame) pv_say (o, "[");
            at = at * (room - 3) / 100;
            for (int i = 0; i < room; i++) pv_put (o, i == at ? "<" : i == at + 1 ? "=" : i == at + 2 ? ">" : " ", 1, 1);
            if (frame) pv_say (o, "]");
            return;
        }
        int room = width - frame - (int) strlen (text);
        if (room < 0) return;
        if (frame) pv_say (o, "[");
        pv_bar (o, style, f->known ? (int) percent : percent, room);
    }
    }
    pv_say (o, text);
}

/* The form that the options ask for. */
static const char *
pv_usual_form (const struct pv_flow *f)
{
    static const char order[] = "NbTtrapeIA";
    static char form[80];
    int n = 0;
    for (const char *c = order; *c; c++) {
        if (*c == 'N' ? !*f->name : !strchr (pv.shown, *c)) continue;
        if ((*c == 'e' || *c == 'I') && !f->known) continue;
        n += sprintf (form + n, "%s%%%c", n ? " " : "", *c);
    }
    form[n] = 0;
    return form;
}

static char *
pv_text (struct pv_flow *f, const char *form, double now, int final, int *width)
{
    static struct pv_out fixed, line;
    int flexible = 0, letters = 0;
    fixed.size = line.size = 0, fixed.width = line.width = 0;
    pv_put (&line, "", 0, 0);
    for (const char *at = form; *at;) {
        struct pv_piece piece = pv_piece (&at);
        if (pv_flexible (&piece)) flexible++;
        else pv_piece_out (&fixed, f, &piece, 0, now, final, &letters);
    }
    int each = flexible ? (pv.width - fixed.width) / flexible : 0;
    letters = 0;
    for (const char *at = form; *at;) {
        struct pv_piece piece = pv_piece (&at);
        pv_piece_out (&line, f, &piece, each < 0 ? 0 : each, now, final, &letters);
    }
    if (letters) pv_put (&line, "\033[m", 3, 0);
    *width = line.width;
    return line.at;
}

/* ---- more than one of them on a terminal (-c) ---- */

static struct { int fd, mine; char path[80]; } pv_rows = { .fd = -1 };
struct pv_row { int first, count, alive; };

static int
pv_cursor_row (void)
{
    int tty = open ("/dev/tty", O_RDWR | O_CLOEXEC), row = 0;
    struct termios before, raw;
    if (tty < 0) return 0;
    if (!tcgetattr (tty, &before)) {
        raw = before;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 0, raw.c_cc[VTIME] = 10;
        tcsetattr (tty, TCSANOW, &raw);
        char answer[32];
        int n = 0;
        mu_write (tty, "\033[6n", 4);
        while (n < 31 && mu_read (tty, answer + n, 1) == 1 && answer[n++] != 'R')
            ;
        answer[n] = 0;
        char *mark = strchr (answer, '[');
        if (mark) row = atoi (mark + 1);
        tcsetattr (tty, TCSANOW, &before);
    }
    close (tty);
    return row;
}

static void
pv_rows_begin (void)
{
    struct stat st;
    struct pv_row row = { 0 };
    sprintf (pv_rows.path, "/tmp/.pv-%ld-%ld", (long) geteuid (), (long) getpgrp ());
    for (;;) {
        pv_rows.fd = open (pv_rows.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (pv_rows.fd < 0) return;
        while (flock (pv_rows.fd, LOCK_EX) && errno == EINTR)
            ;
        if (fstat (pv_rows.fd, &st) || st.st_uid != geteuid () || !S_ISREG (st.st_mode)) {
            close (pv_rows.fd);
            pv_rows.fd = -1;
            return;
        }
        if (st.st_nlink) break;
        close (pv_rows.fd);     /* the last one took it away */
    }
    if (pread (pv_rows.fd, &row, sizeof row, 0) != sizeof row) memset (&row, 0, sizeof row);
    if (!row.alive && (row.count = 0, (row.first = pv_cursor_row ()) < 1)) {
        unlink (pv_rows.path);
        close (pv_rows.fd);
        pv_rows.fd = -1;
        return;
    }
    pv_rows.mine = row.count++;
    row.alive++;
    if (row.first + pv_rows.mine > pv.height && row.first > 1) {
        char move[40];
        mu_write (STDERR_FILENO, move, sprintf (move, "\033[%d;1H\n", pv.height));
        row.first--;
    }
    pwrite (pv_rows.fd, &row, sizeof row, 0);
    flock (pv_rows.fd, LOCK_UN);
}

static void
pv_rows_end (void)
{
    struct pv_row row;
    if (pv_rows.fd < 0) return;
    while (flock (pv_rows.fd, LOCK_EX) && errno == EINTR)
        ;
    if (pread (pv_rows.fd, &row, sizeof row, 0) == sizeof row && !--row.alive) {
        char move[40];
        mu_write (STDERR_FILENO, move, sprintf (move, "\033[%d;1H\n", row.first + row.count - 1));
        unlink (pv_rows.path);
    }
    pwrite (pv_rows.fd, &row, sizeof row, 0);
    close (pv_rows.fd);
    pv_rows.fd = -1;
}

/* ---- showing ---- */

static double pv_next;
static int pv_shown, pv_before;         /* anything shown yet; how wide it was */

static int
pv_visible (void)
{
    if (pv.quiet) return 0;
    if (pv.numeric || pv.force) return 1;
    return isatty (STDERR_FILENO) && tcgetpgrp (STDERR_FILENO) == getpgrp ();
}

static void
pv_size_of_screen (void)
{
    static int fixed_width = -1, fixed_height;
    struct winsize size;
    if (fixed_width < 0) fixed_width = pv.width, fixed_height = pv.height;
    if (ioctl (STDERR_FILENO, TIOCGWINSZ, &size) < 0) size.ws_col = size.ws_row = 0;
    if (!fixed_width) pv.width = size.ws_col ? size.ws_col : 80;
    if (!fixed_height) pv.height = size.ws_row ? size.ws_row : 25;
}

static void
pv_show (struct pv_flow *f, double now, int final)
{
    pv_measure (f, now);
    if (f->done != f->moved || final) f->turns = (f->turns + 2) % 200, f->moved = f->done;
    if (!pv_visible ()) return;
    char text[200];
    if (pv.numeric) {
        int n = 0;
        if (strchr (pv.shown, 't')) n += sprintf (text + n, "%.4f ", now - f->begun);
        if (strchr (pv.shown, 'b')) n += sprintf (text + n, "%lld ", (long long) f->done * (pv.bits && !pv.lines ? 8 : 1));
        if (strchr (pv.shown, 'r')) n += sprintf (text + n, "%.4f ", (final ? f->done / (now - f->begun) : f->rate) * (pv.bits && !pv.lines ? 8 : 1));
        if (!strpbrk (pv.shown, "br")) n += sprintf (text + n, "%d ", f->known ? f->size ? (int) (f->done * 100.0 / f->size) : 100 : f->done ? f->turns : 0);
        text[n - 1] = '\n';
        mu_write (STDERR_FILENO, text, n);
        return;
    }
    int width;
    pv_size_of_screen ();
    char *line = pv_text (f, pv.form ? pv.form : pv_usual_form (f), now, final, &width);
    static struct pv_out all;
    all.size = 0;
    if (pv.cursor && pv_rows.fd < 0 && !pv_shown && isatty (STDERR_FILENO)) pv_rows_begin ();
    if (pv_rows.fd >= 0) {
        struct pv_row row = { 0 };
        while (flock (pv_rows.fd, LOCK_EX) && errno == EINTR)
            ;
        pread (pv_rows.fd, &row, sizeof row, 0);
        pv_put (&all, text, sprintf (text, "\033[%d;1H", row.first + pv_rows.mine), 0);
    }
    pv_say (&all, line);
    for (int i = width; i < pv_before; i++) pv_put (&all, " ", 1, 1);
    pv_put (&all, "\r", 1, 0);
    pv_before = width, pv_shown = 1;
    if (pv.title) {
        int window = !strncmp (pv.title, "windowtitle", 11);
        const char *form = strchr (pv.title, ':');
        line = pv_text (f, form ? form + 1 : pv.form ? pv.form : pv_usual_form (f), now, final, &width);
        if (window) pv_say (&all, "\033]2;"), pv_say (&all, line), pv_say (&all, "\033\\");
        else {
            snprintf (text, 16, "pv: %s", line);
            prctl (PR_SET_NAME, text);
        }
    }
    mu_write (STDERR_FILENO, all.at, all.size);
    if (pv_rows.fd >= 0) flock (pv_rows.fd, LOCK_UN);
}

/* ---- signals and other processes ---- */

static void
pv_note (int sig)
{
    if (sig == SIGUSR2) pv_told = 1;
    else if (sig != SIGALRM) pv_ended = 1;
}

static void
pv_pause (int sig __attribute__ ((unused)))
{
    int error = errno;
    double at = pv_clock ();
    raise (SIGSTOP);
    pv_stopped += pv_clock () - at;
    errno = error;
}

static void
pv_message_path (char *to, pid_t pid)
{
    sprintf (to, "/tmp/.pv-message-%ld", (long) pid);
}

/* -R: tell the pv PID to use the options in WORDS from now on. */
static void
pv_tell (pid_t pid, WORD_LIST *words)
{
    char path[80], name[32] = "", line[200];
    if (pid < 1 || (kill (pid, 0) && errno == ESRCH)) mu_die (EXECUTION_FAILURE, "pv: %d: No such process", (int) pid);
    /* It has to be a pv that waits for the signal: another program would end. */
    unsigned long long caught = 0;
    sprintf (path, "/proc/%d/status", (int) pid);
    FILE *status = fopen (path, "re");
    while (status && fgets (line, sizeof line, status)) sscanf (line, "Name: %31s", name), sscanf (line, "SigCgt: %llx", &caught);
    if (status) fclose (status);
    if (strncmp (name, "pv", 2) || (name[2] && name[2] != ':') || !(caught >> (SIGUSR2 - 1) & 1)) mu_die (EXECUTION_FAILURE, "pv: %d: message not received", (int) pid);
    pv_message_path (path, pid);
    int fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) mu_die (EXECUTION_FAILURE, "pv: %s: %s", path, strerror (errno));
    struct stat it;
    sprintf (line, "/proc/%d", (int) pid);
    if (!geteuid () && !stat (line, &it)) fchown (fd, it.st_uid, -1);
    for (; words; words = words->next) mu_write (fd, words->word->word, strlen (words->word->word) + 1);
    close (fd);
    int sent = !kill (pid, SIGUSR2);
    for (int i = 0; sent && i < 30; i++) {
        if (access (path, F_OK)) return;
        usleep (100000);
    }
    unlink (path);
    mu_die (EXECUTION_FAILURE, "pv: %d: message not received", (int) pid);
}

static int pv_options (WORD_LIST *words, bos_getopt *g, int remote);
static void pv_prepare (void);

static void
pv_listen (void)
{
    char path[80];
    struct stat st;
    struct mu_text text = { 0 };
    pv_told = 0;
    pv_message_path (path, getpid ());
    int fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    if (!fstat (fd, &st) && S_ISREG (st.st_mode) && (st.st_uid == geteuid () || !st.st_uid) && st.st_size < 1 << 16) mu_read_all (fd, &text);
    close (fd);
    unlink (path);
    WORD_LIST *words = NULL;
    for (size_t i = 0; i < text.size; i += strlen (text.at + i) + 1) {
        text.at[text.size] = 0;
        words = make_word_list (make_word (text.at + i), words);
    }
    bos_getopt g;
    pv_options (words ? REVERSE_LIST (words, WORD_LIST *) : NULL, &g, 1);
    pv_prepare ();
}

/* What has to be done now and then; the time. */
static double
pv_tick (void)
{
    double now = pv_clock ();
    if (pv_told) pv_listen ();
    if (now < pv_next) return now;
    if (pv_flow.begun) pv_show (&pv_flow, now, 0);
    while (pv_next <= now) pv_next += pv.interval;
    return now;
}

/* ---- copying ---- */

static int64_t
pv_count_lines (int fd, off_t from)
{
    static char block[1 << 17];
    int64_t lines = 0;
    ssize_t n;
    char end = pv.zero ? 0 : '\n';
    while ((n = pread (fd, block, sizeof block, from)) > 0) {
        from += n;
        for (char *at = block; (at = memchr (at, end, block + n - at)); at++) lines++;
    }
    return lines;
}

/* What there is to read in FD; -1 when nobody knows. */
static int64_t
pv_size_of (int fd)
{
    struct stat st;
    uint64_t size = 0;
    if (fstat (fd, &st)) return -1;
    if (S_ISBLK (st.st_mode)) return ioctl (fd, BLKGETSIZE64, &size) || pv.lines ? -1 : (int64_t) size;
    if (!S_ISREG (st.st_mode) || !st.st_size) return -1;
    off_t at = lseek (fd, 0, SEEK_CUR);
    if (at < 0) at = 0;
    if (pv.lines) return pv_count_lines (fd, at);
    return st.st_size > at ? st.st_size - at : 0;
}

static void
pv_find_size (char **files, int count, int out)
{
    int64_t all = 0;
    if (pv.size >= 0) {
        pv_flow.size = pv.size, pv_flow.known = 1;
        return;
    }
    for (int i = 0; i < count && all >= 0; i++) {
        int input = !strcmp (files[i], "-"), fd = input ? STDIN_FILENO : open (files[i], O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        int64_t size = fd < 0 ? -1 : pv_size_of (fd);
        if (fd >= 0 && !input) close (fd);
        all = size < 0 ? -1 : all + size;
    }
    struct stat st;
    if (all < 0 && !pv.discard && !fstat (out, &st) && S_ISBLK (st.st_mode)) all = pv_size_of (out);
    if (all > 0) pv_flow.size = all, pv_flow.known = 1;
}

/* -L: what may be written now. There is more of it ten times a second, a little
   before the line is shown. */
#define PV_EARLY 0.05
static double pv_tokens, pv_tokens_at;

/* How much of the SIZE bytes at DATA may go out now: *UNITS bytes or lines.
   -1 when the end is reached. */
static ssize_t
pv_allowed (const char *data, size_t size, double now, int64_t *units)
{
    int64_t most = INT64_MAX;
    if (pv.stop && pv_flow.known) {
        most = pv_flow.size - pv_flow.done;
        if (most <= 0) return -1;
    }
    if (pv.rate > 0) {
        double passed = now - pv_tokens_at;
        if (passed >= 0.1) {
            passed = floor (passed * 10) / 10;
            pv_tokens += passed * pv.rate;
            pv_tokens_at += passed;
            double limit = pv.rate * 0.5 > 1 ? pv.rate * 0.5 : 1;
            if (pv_tokens > limit) pv_tokens = limit;
        }
        if (most > (int64_t) (pv_tokens + 1e-6)) most = (int64_t) (pv_tokens + 1e-6);
        if (!most) return 0;
    }
    if (!pv.lines) return *units = most < (int64_t) size ? most : (int64_t) size;
    char end = pv.zero ? 0 : '\n';
    int64_t lines = 0;
    const char *at = data, *stop = data + size;
    while (lines < most && (at = memchr (at, end, stop - at))) lines++, at++;
    *units = lines;
    return at ? at - data : (ssize_t) size;
}

static void
pv_wait (int fd, int events)
{
    struct pollfd one = { fd, events, 0 };
    poll (&one, 1, 100);
}

static void
pv_flags (int fd, int add, int remove)
{
    int flags = fcntl (fd, F_GETFL);
    if (flags >= 0) fcntl (fd, F_SETFL, (flags | add) & ~remove);
}

/* Go past what cannot be read in FD: how many zeros take its place; 0 when that
   is not possible. */
static size_t
pv_skip (int fd, const char *name, size_t room)
{
    static int64_t errors, last = -1, step;
    int error = errno;
    off_t at = lseek (fd, 0, SEEK_CUR);
    if (at < 0) return 0;
    if (!errors++) fprintf (stderr, "pv: %s: warning: read errors detected: %s\n", name, strerror (error));
    if (pv.skip_block > 0) step = pv.skip_block - at % pv.skip_block;
    else if (at == last) step = step < 4096 ? step * 2 : 4096;
    else step = 1;
    if (step > (int64_t) room) step = room;
    struct stat st;
    if (!fstat (fd, &st) && S_ISREG (st.st_mode) && st.st_size && at + step > st.st_size) step = st.st_size - at;
    if (step < 1 || lseek (fd, at + step, SEEK_SET) < 0) return 0;
    last = at + step;
    if (pv.skip < 2) fprintf (stderr, "pv: %s: skipped past read error: %lld - %lld (%lld B)\n", name, (long long) at, (long long) last, (long long) step);
    return step;
}

/* Copy FD to OUT; 0 when nothing more is to be copied. */
static int
pv_copy (int fd, const char *name, int out, char *buffer)
{
    for (;;) {
        double now = pv_tick ();
        if (pv_ended) return 0;
        size_t want = pv.buffer;
        if (pv.stop && pv_flow.known && !pv.lines) {
            int64_t left = pv_flow.size - pv_flow.done;
            if (left <= 0) return 0;
            if (left < (int64_t) want && !pv.direct) want = left;
        }
        ssize_t n = read (fd, buffer, want);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) {
            pv_wait (fd, POLLIN);
            continue;
        }
        if (n < 0 && errno == EINVAL && pv.direct) {
            pv_flags (fd, 0, O_DIRECT);
            n = mu_read (fd, buffer, want);
        }
        if (n < 0 && pv.skip && errno != EISDIR) {
            size_t zeros = pv_skip (fd, name, want);
            if (zeros) memset (buffer, 0, n = zeros);
        }
        if (n < 0) {
            fprintf (stderr, "pv: %s: read failed: %s\n", name, strerror (errno));
            pv_status |= PV_TRANSFER;
            return 1;
        }
        if (!n) return 1;
        if (!pv_flow.begun) {
            /* -W: the time begins now. */
            pv_flow.begun = pv_flow.seen_at = now = pv_clock ();
            pv_tokens_at = now - PV_EARLY;
            pv_next = now + (pv.delay > pv.interval ? pv.delay : pv.interval);
        }
        for (char *at = buffer, *end = buffer + n; at < end;) {
            int64_t units;
            ssize_t part = pv_allowed (at, end - at, now, &units), gone = part;
            pv_waiting = end - at;
            if (part < 0) return 0;
            if (!part) {
                double next = pv_tokens_at + 0.1 - now;
                struct timespec rest = { 0, next > 0 ? next * 1e9 : 1000000 };
                if (rest.tv_nsec > 100000000) rest.tv_nsec = 100000000;
                nanosleep (&rest, NULL);
            } else if (!pv.discard) gone = write (out, at, part);
            if (gone < 0) {
                if (errno == EPIPE) return 0;
                if (errno == EAGAIN) pv_wait (out, POLLOUT);
                else if (errno == EINVAL && pv.direct) pv_flags (out, 0, O_DIRECT);
                else if (errno != EINTR) {
                    fprintf (stderr, "pv: write failed: %s\n", strerror (errno));
                    pv_status |= PV_TRANSFER;
                    return 0;
                }
                gone = 0;
            }
            if (gone) {
                if (pv.sync) fdatasync (out);
                if (pv.lines && gone < part) {
                    units = 0;
                    for (char *c = at; (c = memchr (c, pv.zero ? 0 : '\n', at + gone - c)); c++) units++;
                } else if (!pv.lines) units = gone;
                if (pv_wants_recent || pv_wants_line) pv_written (at, gone);
                pv_flow.done += units, at += gone, pv_waiting -= gone;
                if (pv.rate > 0) pv_tokens -= units;
            }
            /* What is allowed by now goes out before the next line shows it. */
            now = pv_clock ();
            if (pv.rate <= 0 || at == end || now - pv_tokens_at < 0.1) now = pv_tick ();
            if (pv_ended) return 0;
        }
    }
}

static void
pv_begin (void)
{
    double now = pv_clock ();
    pv_shown = pv_before = 0;
    pv_tokens = 0, pv_tokens_at = now - PV_EARLY;
    pv_next = now + (pv.delay > pv.interval ? pv.delay : pv.interval);
    pv_flow.seen_at = now;
    if (!pv.wait) pv_flow.begun = now;
}

static void
pv_finish (void)
{
    double now = pv_clock ();
    if (pv_flow.begun && !pv_ended && (now - pv_flow.begun >= pv.delay || pv_shown)) pv_show (&pv_flow, now, 1);
    else if (pv_flow.begun) pv_measure (&pv_flow, now);
    if (pv_rows.fd >= 0) pv_rows_end ();
    else if (pv_shown) mu_write (STDERR_FILENO, "\n", 1);
}

static void
pv_statistics (void)
{
    struct pv_flow *f = &pv_flow;
    if (!f->rates) {
        fputs ("rate not measured\n", stderr);
        return;
    }
    double mean = f->sum / f->rates, spread = f->squares / f->rates - mean * mean;
    int unit = pv.bits && !pv.lines ? 8 : 1;
    fprintf (stderr, "rate min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f %s/s\n", f->least * unit, mean * unit, f->most * unit, spread > 0 ? sqrt (spread) * unit : 0.0, pv.bits ? "b" : "B");
}

static void
pv_copy_all (char **files, int count, int out, char *buffer)
{
    struct stat to, from;
    int regular = !pv.discard && !fstat (out, &to) && S_ISREG (to.st_mode);
    pv_find_size (files, count, out);
    pv_begin ();
    if (pv.direct) pv_flags (out, O_DIRECT, 0);
    int copied = 0;
    for (int i = 0, more = 1; i < count && more; i++) {
        int input = !strcmp (files[i], "-"), fd = STDIN_FILENO;
        if (!input) {
            while ((fd = open (files[i], O_RDONLY | O_CLOEXEC)) < 0 && errno == EINTR && !pv_ended) pv_tick ();
            if (fd < 0) {
                if (pv_ended) break;
                fprintf (stderr, "pv: failed to read file: %s: %s\n", files[i], strerror (errno));
                pv_status |= PV_ACCESS;
                continue;
            }
        }
        if (fstat (fd, &from)) {
            fprintf (stderr, "pv: failed to stat file: %s: %s\n", files[i], strerror (errno));
            pv_status |= PV_ACCESS;
        } else if (regular && from.st_dev == to.st_dev && from.st_ino == to.st_ino) {
            fprintf (stderr, "pv: input file is output file: %s\n", files[i]);
            pv_status |= PV_SAME;
        } else {
            if (pv.direct) pv_flags (fd, O_DIRECT, 0);
            more = pv_copy (fd, input ? "(stdin)" : files[i], out, buffer), pv_copied = copied = 1;
            if (pv.direct && input) pv_flags (fd, 0, O_DIRECT);
        }
        if (!input) close (fd);
    }
    if (pv.direct) pv_flags (out, 0, O_DIRECT);
    if (copied) pv_finish ();
}

/* ---- the files of another process (-d) ---- */

struct pv_file { int fd; struct pv_flow flow; char path[300]; };

/* What the descriptor FD of PID has read or written; 0 when it is no file. */
static int
pv_look (pid_t pid, int fd, struct pv_file *file)
{
    char path[80], name[4200], line[200];
    struct stat st;
    sprintf (path, "/proc/%d/fd/%d", (int) pid, fd);
    ssize_t n = readlink (path, name, sizeof name - 1);
    if (n < 0) return -1;
    name[n] = 0;
    if (stat (path, &st)) return -1;
    if (!S_ISREG (st.st_mode) && !S_ISBLK (st.st_mode)) {
        snprintf (file->path, sizeof file->path, "%s", name);
        return 0;
    }
    if (*file->path && strncmp (file->path, name, sizeof file->path - 1)) return -1;
    snprintf (file->path, sizeof file->path, "%s", name);
    long long at = 0;
    unsigned flags = 0;
    sprintf (path, "/proc/%d/fdinfo/%d", (int) pid, fd);
    FILE *info = fopen (path, "re");
    if (!info) return -1;
    while (fgets (line, sizeof line, info)) sscanf (line, "pos: %lld", &at), sscanf (line, "flags: %o", &flags);
    fclose (info);
    struct pv_flow *f = &file->flow;
    f->done = at;
    f->size = st.st_size;
    f->known = pv.size >= 0 || ((flags & O_ACCMODE) == O_RDONLY && st.st_size > 0);
    if (pv.size >= 0) f->size = pv.size;
    else if (S_ISBLK (st.st_mode)) {
        uint64_t size = 0;
        sprintf (path, "/proc/%d/fd/%d", (int) pid, fd);
        int device = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (device >= 0 && !ioctl (device, BLKGETSIZE64, &size)) f->size = size, f->known = 1;
        if (device >= 0) close (device);
    }
    return 1;
}

static void
pv_sleep_to (double when)
{
    for (double now; !pv_ended && (now = pv_clock ()) < when;) {
        double left = when - now > 0.1 ? 0.1 : when - now;
        struct timespec rest = { 0, left * 1e9 };
        nanosleep (&rest, NULL);
    }
}

static void
pv_watch_one (pid_t pid, int fd)
{
    static struct pv_file file;
    int kind = pv_look (pid, fd, &file);
    if (kind < 0) mu_die (PV_ACCESS, "pv: pid %d: fd %d: %s", (int) pid, fd, strerror (errno));
    if (!kind) mu_die (PV_ACCESS, "pv: pid %d: fd %d: %s: not a regular file or block device", (int) pid, fd, file.path);
    pv_flow = file.flow;
    pv.wait = 0;
    pv_begin ();
    pv_flow.seen = pv_flow.done;
    snprintf (pv_flow.name, sizeof pv_flow.name, "%s", pv.name ? pv.name : "");
    for (;;) {
        double now = pv_clock ();
        pv_sleep_to (now + 0.1 < pv_next ? now + 0.1 : pv_next);
        if (pv_ended || pv_look (pid, fd, &file) < 1) break;
        pv_flow.done = file.flow.done, pv_flow.size = file.flow.size, pv_flow.known = file.flow.known;
        pv_tick ();
    }
    if (!pv_ended) pv_show (&pv_flow, pv_clock (), 1);
    if (pv_shown) mu_write (STDERR_FILENO, "\n", 1);
}

static void
pv_watch_all (pid_t pid)
{
    char path[80], folder[4200];
    static struct pv_file *files;
    int count = 0, shown = 0;
    double begun = pv_clock ();
    for (double next = begun + pv.interval;; next += pv.interval) {
        pv_sleep_to (next);
        if (pv_ended || (kill (pid, 0) && errno == ESRCH)) break;
        sprintf (path, "/proc/%d/fd", (int) pid);
        DIR *d = opendir (path);
        if (!d) break;
        int open_files = 0;
        for (struct dirent *e; (e = readdir (d));) {
            int known = 0, fd = atoi (e->d_name);
            if (!isdigit ((unsigned char) *e->d_name)) continue;
            open_files++;
            for (int i = 0; i < count; i++) known |= files[i].fd == fd;
            if (known) continue;
            files = xrealloc (files, (count + 1) * sizeof *files);
            memset (files + count, 0, sizeof *files);
            files[count].fd = fd;
            if (pv_look (pid, fd, files + count) < 1) continue;
            files[count].flow.begun = files[count].flow.seen_at = pv_clock () - 0.02;
            files[count].flow.seen = files[count].flow.done;
            count++;
        }
        closedir (d);
        if (!open_files) break;         /* it has ended */
        sprintf (path, "/proc/%d/cwd", (int) pid);
        ssize_t n = readlink (path, folder, sizeof folder - 1);
        folder[n < 0 ? 0 : n] = 0;
        double now = pv_clock ();
        pv_size_of_screen ();
        struct pv_out all = { 0 };
        for (int i = 1; i < shown; i++) pv_say (&all, "\033[A");
        int lines = 0;
        for (int i = 0; i < count; i++) {
            if (pv_look (pid, files[i].fd, files + i) < 1) {
                free (files[i].flow.past);
                memmove (files + i, files + i + 1, (--count - i) * sizeof *files);
                i--;
                continue;
            }
            struct pv_flow *f = &files[i].flow;
            const char *name = files[i].path;
            if (n > 1 && !strncmp (name, folder, n) && name[n] == '/') name += n + 1;
            snprintf (f->name, sizeof f->name, "%4d:%s", files[i].fd, name);
            pv_measure (f, now);
            if (f->done != f->moved) f->turns = (f->turns + 2) % 200, f->moved = f->done;
            int width;
            char *text = pv_text (f, pv.form ? pv.form : pv_usual_form (f), now, 0, &width);
            pv_say (&all, lines++ ? "\n" : "");
            pv_say (&all, text);
            pv_say (&all, isatty (STDERR_FILENO) ? "\033[K\r" : "\r");
        }
        for (; lines < shown; lines++) pv_say (&all, lines ? "\n\033[K" : "\033[K");
        shown = lines;
        if (pv_visible ()) mu_write (STDERR_FILENO, all.at, all.size);
        free (all.at);
    }
    if (shown && pv_visible ()) mu_write (STDERR_FILENO, "\n", 1);
}

/* ---- the options ---- */

static const char pv_usage[] =
    "Usage: pv [OPTION] [FILE]...\n"
    "Copy the FILEs, or the standard input, to the standard output and show on the\n"
    "standard error how far that is.\n\n"
    "  -p, --progress           a bar\n"
    "  -t, --timer              the time that has passed\n"
    "  -e, --eta                the time that is left\n"
    "  -I, --fineta             the time of day at which it ends\n"
    "  -r, --rate               how much comes through in a second now\n"
    "  -a, --average-rate       the same on average\n"
    "  -b, --bytes              how much came through\n"
    "  -T, --buffer-percent     how full the buffer is\n"
    "  -A, --last-written NUM   the last NUM bytes\n"
    "  -F, --format FORMAT      all of this in a form of your own\n"
    "  -n, --numeric            only the percentage, one on each line\n"
    "  -q, --quiet              nothing\n\n"
    "  -8, --bits               bits and not bytes\n"
    "  -k, --si                 a k is 1000 and not 1024\n"
    "  -W, --wait               show nothing before the first byte\n"
    "  -D, --delay-start SEC    show nothing in the first SEC seconds\n"
    "  -s, --size SIZE          how much there will be; @FILE is the size of FILE\n"
    "  -g, --gauge              the bar compares with the highest rate\n"
    "  -l, --line-mode          count lines\n"
    "  -0, --null               lines end with a zero byte\n"
    "  -i, --interval SEC       show it again after SEC seconds\n"
    "  -m, --average-rate-window SEC\n"
    "                           the average is that of the last SEC seconds (30)\n"
    "  -w, --width WIDTH        the terminal has WIDTH columns\n"
    "  -H, --height HEIGHT      the terminal has HEIGHT lines\n"
    "  -N, --name NAME          put NAME in front\n"
    "  -u, --bar-style STYLE    plain, block, granular or shaded\n"
    "  -x, --extra-display SPEC show it in the windowtitle or processtitle too\n"
    "  -v, --stats              at the end, a line about the rates\n"
    "  -f, --force              show it although this is no terminal\n"
    "  -c, --cursor             for more than one pv: each has its line\n\n"
    "  -o, --output FILE        write to FILE\n"
    "  -L, --rate-limit RATE    at most RATE bytes in a second\n"
    "  -B, --buffer-size BYTES  the size of the buffer\n"
    "  -C, --no-splice          for compatibility; it always reads and writes\n"
    "  -E, --skip-errors        write zeros for what cannot be read; twice: silently\n"
    "  -Z, --error-skip-block BYTES\n"
    "                           ... in blocks of this size\n"
    "  -S, --stop-at-size       stop after the SIZE of -s\n"
    "  -Y, --sync               have every write on the disk before the next\n"
    "  -K, --direct-io          go around the cache of the system\n"
    "  -X, --discard            read only, write nothing\n"
    "  -U, --store-and-forward FILE\n"
    "                           take it all into FILE first; - is a passing file\n"
    "  -d, --watchfd PID[:FD]   show how far another process is in its files\n"
    "  -R, --remote PID         give the pv PID the other options\n\n"
    "  -P, --pidfile FILE       write the process id to FILE\n"
    "  -h, --help               show this text\n"
    "  -V, --version            show the version\n\n"
    "A FORMAT has %p %t %e %I %r %a %b %T %A %L (the last line) %N, or the long names in\n"
    "braces: %{progress} %{progress-amount-only} %{progress-bar-only} %{bar-plain}\n"
    "%{bar-block} %{bar-granular} %{bar-shaded} %{timer} %{eta} %{fineta} %{rate}\n"
    "%{average-rate} %{bytes} %{transferred} %{buffer-percent} %{last-written}\n"
    "%{previous-line} %{name} and %{sgr:COLOUR,...}. A number after % is the width.\n";

static const struct bos_longopt pv_longs[] = {
    { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { "progress", BOS_NO_ARG, 'p' }, { "timer", BOS_NO_ARG, 't' },
    { "eta", BOS_NO_ARG, 'e' }, { "fineta", BOS_NO_ARG, 'I' }, { "rate", BOS_NO_ARG, 'r' }, { "average-rate", BOS_NO_ARG, 'a' },
    { "bytes", BOS_NO_ARG, 'b' }, { "buffer-percent", BOS_NO_ARG, 'T' }, { "last-written", BOS_REQ_ARG, 'A' }, { "force", BOS_NO_ARG, 'f' },
    { "numeric", BOS_NO_ARG, 'n' }, { "quiet", BOS_NO_ARG, 'q' }, { "cursor", BOS_NO_ARG, 'c' }, { "wait", BOS_NO_ARG, 'W' },
    { "delay-start", BOS_REQ_ARG, 'D' }, { "bits", BOS_NO_ARG, '8' }, { "si", BOS_NO_ARG, 'k' }, { "size", BOS_REQ_ARG, 's' },
    { "gauge", BOS_NO_ARG, 'g' }, { "line-mode", BOS_NO_ARG, 'l' }, { "null", BOS_NO_ARG, '0' }, { "interval", BOS_REQ_ARG, 'i' },
    { "width", BOS_REQ_ARG, 'w' }, { "height", BOS_REQ_ARG, 'H' }, { "name", BOS_REQ_ARG, 'N' }, { "format", BOS_REQ_ARG, 'F' },
    { "bar-style", BOS_REQ_ARG, 'u' }, { "extra-display", BOS_REQ_ARG, 'x' }, { "stats", BOS_NO_ARG, 'v' }, { "rate-limit", BOS_REQ_ARG, 'L' },
    { "buffer-size", BOS_REQ_ARG, 'B' }, { "no-splice", BOS_NO_ARG, 'C' }, { "skip-errors", BOS_NO_ARG, 'E' },
    { "error-skip-block", BOS_REQ_ARG, 'Z' }, { "stop-at-size", BOS_NO_ARG, 'S' }, { "sync", BOS_NO_ARG, 'Y' }, { "direct-io", BOS_NO_ARG, 'K' },
    { "discard", BOS_NO_ARG, 'X' }, { "store-and-forward", BOS_REQ_ARG, 'U' }, { "watchfd", BOS_REQ_ARG, 'd' }, { "remote", BOS_REQ_ARG, 'R' },
    { "output", BOS_REQ_ARG, 'o' }, { "pidfile", BOS_REQ_ARG, 'P' }, { "average-rate-window", BOS_REQ_ARG, 'm' }, { NULL, 0, 0 }
};

/* Take the options of WORDS; REMOTE: those that came from another pv. */
static int
pv_options (WORD_LIST *words, bos_getopt *g, int remote)
{
    int fresh = remote;
    bos_getopt_init (g, "pv", "hVpteIrabTA:fnqcWD:8ks:gl0i:w:H:N:F:u:x:vL:B:CEZ:SYKXU:d:R:o:P:m:", pv_longs, words);
    g->no_hint = 1;
    for (int c; (c = bos_getopt_next (g)) != -1;) {
        const char *arg = g->optarg ? savestring (g->optarg) : NULL;
        char one[2] = { c, 0 };
        if (c < 128 && strchr ("pteIrabTAnF", c) && fresh) fresh = 0, *pv.shown = 0, pv.form = NULL, pv.numeric = 0;
        switch (c) {
        case 'h': fputs (pv_usage, stdout); exit (0);
        case 'V': puts ("pv (bash-os) 1.9.31"); exit (0);
        case 'A': pv.last = pv_integer (arg, c);
        __attribute__ ((fallthrough));
        case 'p': case 't': case 'e': case 'I': case 'r': case 'a': case 'b': case 'T':
            if (!strchr (pv.shown, c)) strcat (pv.shown, one);
            break;
        case 'F': pv.form = arg; break;
        case 'n': pv.numeric = 1; break;
        case 'q': pv.quiet = 1; break;
        case '8': pv.bits = 1; if (!strchr (pv.shown, 'b')) strcat (pv.shown, "b"); break;
        case 'k': pv.si = 1; break;
        case 'W': pv.wait = 1; break;
        case 'D': pv.delay = pv_seconds (arg, c); break;
        case 's': if (*arg != '@') pv_amount (arg, c, 1); pv.size_text = arg; break;
        case 'g': pv.gauge = 1; break;
        case '0': pv.zero = 1;
        __attribute__ ((fallthrough));
        case 'l': pv.lines = 1; break;
        case 'i': pv.interval = pv_seconds (arg, c); break;
        case 'm': pv.window = pv_integer (arg, c); break;
        case 'w': pv.width = pv_integer (arg, c); break;
        case 'H': pv.height = pv_integer (arg, c); break;
        case 'N': pv.name = arg; break;
        case 'u': pv.style = !strcmp (arg, "block") ? PV_BLOCK : !strcmp (arg, "granular") ? PV_GRANULAR : !strcmp (arg, "shaded") ? PV_SHADED : PV_PLAIN; break;
        case 'x': if (!strncmp (arg, "windowtitle", 11) || !strncmp (arg, "processtitle", 12)) pv.title = arg; break;
        case 'v': pv.stats = 1; break;
        case 'f': pv.force = 1; break;
        case 'c': pv.cursor = 1; break;
        case 'o': pv.output = arg; break;
        case 'L': pv_amount (arg, c, 1); pv.rate_text = arg; break;
        case 'B': pv.buffer = pv_amount (arg, c, 1); break;
        case 'C': break;
        case 'E': pv.skip++; break;
        case 'Z': pv.skip_block = pv_amount (arg, c, 1); break;
        case 'S': pv.stop = 1; break;
        case 'Y': pv.sync = 1; break;
        case 'K': pv.direct = 1; break;
        case 'X': pv.discard = 1; break;
        case 'U': pv.store = arg; break;
        case 'd': pv.watch = arg, pv.force = 1; break;
        case 'R': if (!remote) pv.remote = pv_integer (arg, c); break;
        case 'P': pv.pidfile = arg; break;
        default: if (!remote) pv_try ();
        }
    }
    return 0;
}

/* What follows from the options. */
static void
pv_prepare (void)
{
    if (!*pv.shown && !pv.form && !pv.numeric) strcpy (pv.shown, "btrpe");
    if (pv.interval < 0.1) pv.interval = 0.1;
    if (pv.interval > 600) pv.interval = 600;
    if (pv.window < 1) pv.window = 1;
    if (pv.width > 100000) pv.width = 100000;
    pv.rate = pv.rate_text ? pv_amount (pv.rate_text, 'L', 0) : 0;
    pv.size = -1;
    if (pv.size_text && *pv.size_text == '@') {
        struct stat st;
        if (stat (pv.size_text + 1, &st)) mu_die (PV_USAGE, "pv: %s: failed to stat file: %s", pv.size_text + 1, strerror (errno));
        pv.size = st.st_size;
    } else if (pv.size_text) pv.size = pv_amount (pv.size_text, 's', 0);
    if (!pv.size) pv.size = -1;
    if (pv.size >= 0) pv_flow.size = pv.size, pv_flow.known = 1;
    snprintf (pv_flow.name, sizeof pv_flow.name, "%s", pv.name ? pv.name : "");
    /* What the form wants to know of the data. */
    int recent = strchr (pv.shown, 'A') ? pv.last : 0;
    pv_wants_line = 0;
    for (const char *at = pv.form ? pv.form : ""; *at;) {
        struct pv_piece piece = pv_piece (&at);
        if (piece.kind == 'L') pv_wants_line = 1;
        if (piece.kind == 'A' && (piece.width ? piece.width : pv.last) > recent) recent = piece.width ? piece.width : pv.last;
    }
    if (recent > 10000) recent = 10000;
    if (recent != pv_wants_recent) pv_recent = xrealloc (pv_recent, recent + 1), pv_recent_at = 0, pv_wants_recent = recent;
}

static void
pv_main (int argc __attribute__ ((unused)), char **argv __attribute__ ((unused)))
{
    bos_getopt g;
    pv_options (mu_list, &g, 0);
    if (pv.remote) {
        pv_prepare ();
        pv_tell (pv.remote, mu_list);
        return;
    }
    long pid = 0, fd = -1;
    if (pv.watch) {
        char *end;
        pid = strtol (pv.watch, &end, 10);
        if (end == pv.watch || pid < 1 || pid > INT32_MAX || (*end && *end != ':')) mu_die (PV_USAGE, "pv: -d: process ID or pid:fd pair expected");
        if (*end && isdigit ((unsigned char) end[1])) fd = strtol (end + 1, NULL, 10);
    }
    if (pv.watch && g.noperands) mu_die (PV_USAGE, "pv: cannot transfer files when watching file descriptors");
    pv_prepare ();
    /* A signal wakes what waits, so that the line stays fresh. */
    static const int ends[] = { SIGINT, SIGTERM, SIGHUP };
    struct sigaction act = { .sa_handler = pv_note };
    prctl (PR_SET_NAME, "pv");
    for (int i = 0; i < 3; i++) sigaction (ends[i], &act, NULL);
    sigaction (SIGALRM, &act, NULL);
    sigaction (SIGUSR2, &act, NULL);
    act.sa_handler = pv_pause;
    sigaction (SIGTSTP, &act, NULL);
    signal (SIGPIPE, SIG_IGN);
    signal (SIGTTOU, SIG_IGN);
    sigset_t open_set;
    sigemptyset (&open_set);
    sigaddset (&open_set, SIGALRM), sigaddset (&open_set, SIGUSR2);
    sigprocmask (SIG_UNBLOCK, &open_set, NULL);
    if (pv.watch) {
        if (kill (pid, 0) && errno == ESRCH) mu_die (PV_ACCESS, "pv: pid %ld: %s", pid, strerror (errno));
        if (fd >= 0) pv_watch_one (pid, fd);
        else pv_watch_all (pid);
        exit (pv_ended ? PV_SIGNAL : 0);
    }
    if (pv.pidfile) {
        FILE *to = fopen (pv.pidfile, "we");
        if (!to || fprintf (to, "%ld\n", (long) getpid ()) < 0 || fclose (to)) mu_die (EXECUTION_FAILURE, "pv: %s: %s", pv.pidfile, strerror (errno));
    }
    static char *input[] = { "-" };
    char **files = g.noperands ? g.operands : input;
    int count = g.noperands ? g.noperands : 1, out = STDOUT_FILENO;
    if (pv.output && strcmp (pv.output, "-") && (out = open (pv.output, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666)) < 0)
        mu_die (PV_ACCESS, "pv: %s: %s", pv.output, strerror (errno));
    if (pv.buffer < 1) pv.buffer = 1 << 17;
    if (pv.buffer > 1 << 30) pv.buffer = 1 << 30;
    char *buffer;
    if (posix_memalign ((void **) &buffer, 4096, pv.buffer)) mu_die (EXECUTION_FAILURE, "pv: buffer allocation failed: %s", strerror (ENOMEM));
    struct itimerval beat = { { 0, 100000 }, { 0, 100000 } };
    setitimer (ITIMER_REAL, &beat, NULL);
    if (pv.store) {
        int passing = !strcmp (pv.store, "-"), store;
        char form[4200];
        if (passing) {
            snprintf (form, sizeof form, "%s/pv.XXXXXX", mu_temp_folder ());
            store = mkostemp (form, O_CLOEXEC);
            if (store >= 0) unlink (form);
        } else store = open (pv.store, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (store < 0) mu_die (PV_ACCESS, "pv: %s: %s", passing ? form : pv.store, strerror (errno));
        strcpy (pv_flow.name, "(input)");
        int discard = pv.discard;
        pv.discard = 0;
        pv_copy_all (files, count, store, buffer);
        pv.discard = discard;
        if (!pv_ended && !(pv_status & PV_TRANSFER)) {
            free (pv_flow.past);
            memset (&pv_flow, 0, sizeof pv_flow);
            snprintf (pv_flow.name, sizeof pv_flow.name, "%s", pv.name ? pv.name : "");
            lseek (store, 0, SEEK_SET);
            int before = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 10);
            dup2 (store, STDIN_FILENO);
            pv_copy_all (input, 1, out, buffer);
            if (before >= 0) dup2 (before, STDIN_FILENO);
        }
    } else pv_copy_all (files, count, out, buffer);
    if (out != STDOUT_FILENO && close (out)) pv_status |= 8;
    if (pv.stats && pv_copied) pv_statistics ();
    if (pv.pidfile) unlink (pv.pidfile);
    if (pv_ended) pv_status |= PV_SIGNAL;
    exit (pv_status);
}

int
pv_builtin (WORD_LIST *list)
{
    return mu_start (list, pv_main);
}

char *pv_doc[] = {
    "Copy the input to the output and show how far that is.",
    "",
    "It reads the FILEs, or the standard input, and shows on the standard error how",
    "much came through, the time, the rate and, when the size is known, a bar and the",
    "time that is left. `pv --help' lists the options. Often used:",
    "",
    "  -s SIZE     how much there will be, when that cannot be seen",
    "  -L RATE     at most RATE bytes in a second",
    "  -l          count lines and not bytes",
    "  -n          only the percentage, for programs",
    "  -N NAME, -c a name in front, and a line for each pv of a pipeline",
    "  -d PID      show how far another process is in its files",
    "",
    "Exit status: 0, or the sum of 1 for other faults, 2 when a file cannot be opened,",
    "4 when it is the output as well, 16 when reading or writing fails, 32 when a",
    "signal ended it; 64 for wrong use.",
    (char *) NULL
};

struct builtin pv_struct = {
    "pv", pv_builtin, BUILTIN_ENABLED, pv_doc, "pv [OPTION]... [FILE]...", 0
};
