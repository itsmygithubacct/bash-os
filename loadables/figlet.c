/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Legacy layouts, font search order, input modes and word wrapping adapted
   from figlet.c in FIGlet 2.2.5.

  FIGlet Copyright 1991, 1993, 1994 Glenn Chappell and Ian Chai
  FIGlet Copyright 1996, 1997, 1998, 1999, 2000, 2001 John Cowan
  FIGlet Copyright 2002 Christiaan Keet
  FIGlet Copyright 2011, 2012 Claudio Matsuoka
  Portions written by Paul Burton and Christiaan Keet

Copyright (C) 1991, 1993, 1994 Glenn Chappell and Ian Chai
Copyright (C) 1996, 1997, 1998, 1999, 2000, 2001 John Cowan
Copyright (C) 2002 Christiaan Keet
Copyright (C) 2011 Claudio Matsuoka
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
3. Neither the name of the copyright holders nor the names of their
   contributors may be used to endorse or promote products derived
   from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* FIGfont renderer. All font, translation and line state belongs to the
   command process started by bos_run_apart. */
#include <config.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <zlib.h>
#include "loadables.h"
#include "run-apart.h"

typedef uint32_t Cell;
enum { FIT = 64, SMUSH = 128, BUCKETS = 4096, LIMIT = 8 << 20 };
static const char fig_usage[] =
    "Usage: figlet [ -cklnoprstvxDELNRSWX ] [ -d fontdirectory ]\n"
    "              [ -f fontfile ] [ -m smushmode ] [ -w outputwidth ]\n"
    "              [ -C controlfile ] [ -I infocode ] [ message ]\n";
static char *directory;
static int width = 80, height, rtl = -1, justify, layout = -2, paragraph, german;
static Cell hard;

static void __attribute__((noreturn)) fig_error(const char *name, const char *what)
{
    fprintf(stderr, "figlet: %s%s%s\n", name ? name : "", name ? ": " : "", what);
    _exit(1);
}

static void *fig_alloc(size_t n, size_t size)
{
    static size_t total;
    if (n > ((128u << 20) - total) / size)
        fig_error(NULL, "Out of memory");
    total += n * size;
    void *p = calloc(n ? n : 1, size);
    if (!p) fig_error(NULL, "Out of memory");
    return p;
}

static char *strip_suffix(char *s, int font)
{
    size_t n = strlen(s);
    if (n >= 4 && (font ? (!strcasecmp(s+n-4, ".flf") || !strcasecmp(s+n-4, ".tlf"))
                        : !strcasecmp(s+n-4, ".flc")))
        s[n-4] = 0;
    return s;
}

static unsigned le16(const unsigned char *p)
{
    return p[0] | (p[1] << 8);
}

/* A compressed FIGfile uses only the first local entry of a ZIP. */
static char *read_file(char *name, int font, int *toilet)
{
    size_t cap = strlen(directory) + strlen(name) + 8;
    char *path = fig_alloc(cap, 1);
    FILE *fp = NULL;
    for (int i = 0; i <= font && !fp; i++) {
        for (int local = strchr(name, '/') != NULL; local <= 1 && !fp; local++) {
            snprintf(path, cap, "%s%s%s.%s", local ? "" : directory,
                     local ? "" : "/", name, !font ? "flc" : i ? "tlf" : "flf");
            fp = fopen(path, "rb");
            if (toilet) *toilet = i;
        }
    }
    if (!fp) fig_error(name, font ? "Unable to open font file" : "Unable to open control file");
    size_t n = 0, size = 4096;
    unsigned char *buf = fig_alloc(size+1, 1);
    for (;;) {
        n += fread(buf+n, 1, size-n, fp);
        if (n < size) break;
        if (size >= LIMIT) fig_error(name, "File too large");
        size *= 2;
        unsigned char *more = fig_alloc(size+1, 1);
        memcpy(more, buf, n);
        free(buf);
        buf = more;
    }
    fclose(fp);
    buf[n] = 0;
    if (n >= 30 && !memcmp(buf, "PK\003\004", 4)) {
        size_t start = 30 + le16(buf+26) + le16(buf+28);
        if (start > n) return "";
        if (le16(buf+8) == 0) {
            uint32_t len = le16(buf+18) | ((uint32_t)le16(buf+20) << 16);
            if (len > n-start) return "";
            buf[start+len] = 0;
            return (char *)buf+start;
        }
        if (le16(buf+8) != 8) return "";
        z_stream z = {0};
        z.next_in = buf + start;
        z.avail_in = n-start;
        z.next_out = fig_alloc(LIMIT+1, 1);
        char *out = (char *)z.next_out;
        z.avail_out = LIMIT;
        if (inflateInit2(&z, -MAX_WBITS) != Z_OK) return "";
        int rc = inflate(&z, Z_FINISH);
        inflateEnd(&z);
        return rc == Z_STREAM_END ? out : "";
    }
    return (char *)buf;
}

static char *next_line(char **data)
{
    char *s = *data;
    if (!s || !*s) return NULL;
    char *end = s + strcspn(s, "\r\n");
    *data = *end ? end + 1 + (*end == '\r' && end[1] == '\n') : end;
    *end = 0;
    return s;
}

typedef struct Glyph {
    int code, len;
    Cell *pixels;
    struct Glyph *next;
} Glyph;
static Glyph *glyphs[BUCKETS], missing;

static Glyph *find_glyph(int c)
{
    for (Glyph *g = glyphs[c & (BUCKETS-1)]; g; g = g->next)
        if (g->code == c) return g;
    return c ? find_glyph(0) : &missing;
}

static int continuation_count(int c)
{
    return c < 128 ? 0 : c < 194 ? -1 : c < 224 ? 1 : c < 240 ? 2 : c < 245 ? 3 : -1;
}

static int valid_code(unsigned code, int extra)
{
    static const unsigned minimum[] = {0, 0x80, 0x800, 0x10000};
    return code >= minimum[extra] && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff);
}

static int decode_row(char *s, Cell *row)
{
    unsigned char *p = (unsigned char *)s;
    int n = 0;
    while (*p) {
        unsigned c = *p++;
        int count = continuation_count(c);
        if (count < 0) break;
        if (count) c &= 63 >> count;
        for (int i = 0; i < count; i++) {
            if ((*p & 192) != 128) return n;
            c = c*64 + (*p++ & 63);
        }
        if (!valid_code(c, count)) break;
        row[n++] = c;
    }
    return n;
}

static void load_font(char *name)
{
    static const int extra[] = {196,214,220,228,246,252,223};
    int toilet = 0;
    char *data = read_file(name, 1, &toilet), *line = next_line(&data);
    int old, comments, maxlen, direction = 0, mode = -1;
    if (!line || strlen(line) < 6 || strncmp(line, toilet ? "tlf2" : "flf2", 4) ||
        sscanf(line+6,"%d %*d %d %d %d %d %d", &height, &maxlen, &old, &comments,
               &direction, &mode) < 4 || height < 1 || height > 1024 || comments < 0)
        fig_error(name, "Not a FIGlet 2 font file");
    if (maxlen > 255) fig_error(name, "character is too wide");
    hard = (unsigned char)line[5];
    if (mode < 0) mode = old < 0 ? 0 : old ? SMUSH | (old & 31) : FIT;
    if (layout == -2) layout = mode;
    else if (layout == -3) layout = mode | SMUSH;
    if (rtl < 0) rtl = direction != 0;
    if (!justify) justify = rtl ? 'r' : 'l';
    while (comments-- && next_line(&data)) {}
    char **rows = fig_alloc(height, sizeof *rows);
    for (int i = 0; *data; i++) {
        int code;
        /* Printable ASCII and the seven German letters have fixed slots.
           Further glyphs begin with a decimal, octal or hex code tag. */
        if (i < 95) code = i+32;
        else if (i < 102) code = extra[i-95];
        else {
            char *end;
            line = next_line(&data);
            code = strtol(line, &end, 0);
            if (end == line) break;
        }
        int max = 0;
        for (int r = 0; r < height; r++) {
            line = next_line(&data);
            if (!line) {
                rows[r] = NULL;
                continue;
            }
            int len = strlen(line);
            while (len && (line[len-1] == ' ' || line[len-1] == '\t')) len--;
            if (len) {
                char marker = line[--len];
                while (len && line[len-1] == marker) len--;
            }
            line[len] = 0;
            rows[r] = line;
            if (len > max) max = len;
        }
        Glyph *g = fig_alloc(1, sizeof *g);
        int slot = code & (BUCKETS-1);
        g->next = glyphs[slot];
        glyphs[slot] = g;
        g->code = code;
        g->pixels = fig_alloc((size_t)max*height, sizeof(Cell));
        for (int r = 0; r < height; r++) {
            Cell *p = g->pixels + r*g->len;
            int n = rows[r] ? decode_row(rows[r], p) : 0;
            if (!r) g->len = n;
            while (n < g->len) p[n++] = rows[r] ? ' ' : UINT32_MAX;
        }
    }
}

/* Each translation table acts on the result of the preceding one. */
typedef struct Pair {
    int from, to;
    struct Pair *next;
} Pair;
typedef struct Table {
    Pair *bucket[256];
    struct Table *next;
} Table;
static Table *tables, **tail = &tables;
enum input_mode { ISO2022, UTF8, DOUBLE_BYTE, HZ };
static enum input_mode input_mode;
static int sets[4] = {0,128,0,0}, paired[4], gl, gr = 1, single;

static int control_symbol(char **s)
{
    unsigned char c = *(*s)++;
    if (c != '\\' || !**s) return c;
    char *end;
    int v = strtol(*s, &end, 0);
    if (end == *s) return (unsigned char)*(*s)++;
    *s = end;
    return v;
}

static void translate_pair(Table *t, int a, int b)
{
    Pair **head = &t->bucket[a & 255];
    for (Pair *old = *head; old; old = old->next)
        if (old->from == a) return;
    Pair *p = fig_alloc(1, sizeof *p);
    *p = (Pair){a, b, *head};
    *head = p;
}

static void load_control(char *name)
{
    char *data = read_file(strip_suffix(name,0), 0, NULL), *line;
    Table *t = NULL;
    while ((line = next_line(&data))) {
        char *save, *a = strtok_r(line, " \t", &save);
        if (!a || *a == '#' || !strncmp(a,"flc2",4)) continue;
        if (!strcmp(a,"u")) { input_mode = UTF8; continue; }
        if (!strcmp(a,"h")) { input_mode = HZ; continue; }
        if (!strcmp(a,"b") || !strcmp(a,"j")) { input_mode = DOUBLE_BYTE; continue; }
        if (*a == 'g') {
            input_mode = ISO2022;
            char *which = a[1] ? a+1 : strtok_r(NULL, " \t", &save);
            char *kind = strtok_r(NULL, " \t", &save);
            if (!which || !kind) continue;
            if (strchr("lLrR", *which)) {
                if (*kind >= '0' && *kind <= '3') {
                    if (*which == 'l' || *which == 'L') gl = *kind-'0';
                    else gr = *kind-'0';
                }
            } else if (*which >= '0' && *which <= '3') {
                int slot = *which-'0';
                char *id = strtok_r(NULL, " \t", &save);
                unsigned code = id ? (unsigned)control_symbol(&id) & 255 : 0;
                sets[slot] = (code << 16) | (!strcmp(kind,"96") ? 128 : 0);
                paired[slot] = !strcmp(kind,"94x94");
            }
            continue;
        }
        if (!strcmp(a,"f")) { t = NULL; continue; }
        if (!t) {
            t = *tail = fig_alloc(1, sizeof *t);
            tail = &t->next;
        }
        if (!strcmp(a,"t")) {
            a = strtok_r(NULL, " \t", &save);
            if (!a) continue;
            int first = control_symbol(&a), last = first;
            if (*a == '-' && a[1]) {
                a++;
                last = control_symbol(&a);
            }
            if (!*a) a = strtok_r(NULL, " \t", &save);
            if (!a) continue;
            int dest = control_symbol(&a);
            for (int i = 0; i < 4096 && (int64_t)first+i <= last; i++)
                translate_pair(t,first+i,(int)((int64_t)dest+i));
        } else {
            char *b = strtok_r(NULL, " \t", &save);
            if (b && *a >= '0' && *a <= '9' && *b >= '0' && *b <= '9')
                translate_pair(t, strtol(a,NULL,0), strtol(b,NULL,0));
        }
    }
}

static int translate(int c)
{
    if (german && c > 0 && c < 128) {
        static const char keys[] = "[\\]{|}~";
        static const int values[] = {196,214,220,228,246,252,223};
        const char *p = strchr(keys,c);
        if (p) c = values[p-keys];
    }
    for (Table *t = tables; t; t = t->next)
        for (Pair *p = t->bucket[c & 255]; p; p = p->next)
            if (p->from == c) { c = p->to; break; }
    return c;
}

static int rank_of(Cell c)
{
    switch (c) {
    case '|': return 1;
    case '/': case '\\': return 2;
    case '[': case ']': return 3;
    case '{': case '}': return 4;
    case '(': case ')': return 5;
    case '<': case '>': return 6;
    default: return 0;
    }
}

/* Zero means these cells may not occupy the same column. */
static Cell smush(Cell a, Cell b)
{
    if (a == ' ') return b;
    if (b == ' ') return a;
    if (!(layout & SMUSH)) return 0;
    if (!(layout & 63)) {
        if (a == hard) return b;
        if (b == hard) return a;
        return rtl ? a : b;
    }
    if (a == hard || b == hard)
        return (layout & 32) && a == b ? a : 0;
    if ((layout & 1) && a == b) return a;
    int x = rank_of(a), y = rank_of(b);
    if (layout & 2) {
        if (a == '_' && y) return b;
        if (b == '_' && x) return a;
    }
    if ((layout & 4) && x && y && x != y) return x > y ? a : b;
    if ((layout & 8) && x == y && x >= 3 && x <= 5 && a != b) return '|';
    if (layout & 16) {
        if (a == '/' && b == '\\') return '|';
        if (a == '\\' && b == '/') return 'Y';
        if (a == '>' && b == '<') return 'X';
    }
    return 0;
}

static Cell *canvas;
static int used, stride, previous;

static int overlap(Glyph *g)
{
    /* Every row must fit. Measure from the last ink on the left to
       the first ink on the right, then try to share one more column. */
    if (!(layout & (FIT | SMUSH))) return 0;
    int best = g->len;
    for (int r = 0; r < height && best; r++) {
        Cell *a = canvas + r*stride, *b = g->pixels + r*g->len;
        int left = used, right = g->len;
        if (rtl) {
            Cell *tmp = a; a = b; b = tmp;
            left = g->len; right = used;
        }
        int i = left, j = 0;
        while (i && a[i-1] == ' ') i--;
        while (j < right && b[j] == ' ') j++;
        int fit = left-i+j;
        if (i && j < right && previous > 1 && g->len > 1 && smush(a[i-1],b[j]))
            fit++;
        if (fit < best) best = fit;
    }
    return best;
}

static int append_glyph(Glyph *g)
{
    int shared = overlap(g), added = g->len-shared;
    if (used + added >= width) return 0;
    for (int r = 0; r < height; r++) {
        Cell *row = canvas + r*stride;
        if (!g->len) break;
        Cell *src = g->pixels + r*g->len;
        if (rtl) memmove(row+added,row,used*sizeof(Cell));
        for (int j = 0; j < g->len; j++) {
            int pos = rtl ? j : used-shared+j;
            if (pos < 0 || pos >= used+added) continue;
            if (rtl ? j < added : pos >= used) row[pos] = src[j];
            else row[pos] = rtl ? smush(src[j],row[pos]) : smush(row[pos],src[j]);
        }
    }
    used += added;
    previous = g->len;
    return 1;
}

static void emit_cell(Cell c)
{
    if (c == UINT32_MAX) return; /* A truncated glyph has no such row. */
    if (c == hard) c = ' ';
    if (c < 128) { putchar(c); return; }
    if (c >= 65536) {
        putchar(240 | (c >> 18));
        putchar(128 | ((c >> 12) & 63));
    } else if (c >= 2048) putchar(224 | (c >> 12));
    if (c >= 2048) putchar(128 | ((c >> 6) & 63));
    else putchar(192 | (c >> 6));
    putchar(128 | (c & 63));
}

static void print_rows(Cell *pixels, int len, int pitch)
{
    int n = width == 1 || len < width ? len : width-1;
    int pad = justify == 'r' ? width-1-len : justify == 'c' ? (width-len)/2 : 0;
    for (int r = 0; r < height; r++) {
        for (int i = 0; i < pad; i++) putchar(' ');
        for (int i = 0; i < n; i++)
            emit_cell(pixels[r*pitch+i+(rtl ? len-n : 0)]);
        putchar('\n');
    }
    if (fflush(stdout) || ferror(stdout)) _exit(1);
}

/* Keep the current line's input so a word can be moved intact when the
   next character no longer fits. Spaces inside a line keep their widths. */
static int *codes, count, capacity, wrapped;

static void flush_line(void)
{
    print_rows(canvas,used,stride);
    used = previous = count = 0;
}

static void feed(int c)
{
    if (c == '\n') {
        if (!wrapped || count) flush_line();
        wrapped = 0;
        return;
    }
    if (wrapped && c == ' ') return;
    wrapped = 0;
    Glyph *g = find_glyph(c);
    while (count >= capacity || !append_glyph(g)) {
        if (!used) {
            /* Missing glyphs consume input but cannot fill a line. */
            count = previous = 0;
            print_rows(g->pixels,g->len,g->len);
            wrapped = 1;
            return;
        }
        int word = count;
        if (c != ' ') while (word && codes[word-1] != ' ') word--;
        int cut = word;
        while (cut && codes[cut-1] == ' ') cut--;
        if (cut && cut < count) {
            int end = count;
            used = previous = 0;
            for (int i = 0; i < cut; i++) append_glyph(find_glyph(codes[i]));
            flush_line();
            /* This suffix contains no spaces, so replay cannot split
               another word. Each code is read before its slot is reused. */
            for (int i = word; i < end; i++) feed(codes[i]);
        } else flush_line();
        if (c == ' ') { wrapped = 1; return; }
    }
    codes[count++] = c;
}

static char **fig_words;
static int read_byte(void)
{
    if (!fig_words) return getchar();
    if (!*fig_words) return EOF;
    static size_t pos;
    if ((*fig_words)[pos]) return (unsigned char)(*fig_words)[pos++];
    int sep = pos ? ' ' : '\n';
    pos = 0;
    return *++fig_words ? sep : EOF;
}

/* ISO 2022 designations select a character set for GL or GR. The high
   bits in the mapping files identify the designated set. */

static int input_code(void)
{
    static int shifted, pending = EOF;
    int c;
    for (;;) {
        c = pending == EOF ? read_byte() : pending;
        pending = EOF;
        if (c == EOF) return EOF;
        if (input_mode == UTF8 && c >= 128) {
            int n = continuation_count(c);
            if (n < 0) return 0x80;
            c &= 63 >> n;
            for (int i = 0; i < n; i++) {
                int b = read_byte();
                if ((b & 192) != 128) {
                    pending = b;  /* Preserve the next character after bad input. */
                    return 0x80;
                }
                c = c*64 + (b & 63);
            }
            if (!valid_code(c, n)) return 0x80;
        }
        if (input_mode == DOUBLE_BYTE && ((c >= 128 && c <= 159) || (c >= 224 && c <= 239))) {
            int low = read_byte();
            if (low == EOF) return EOF;
            c = c*256 + low;
        }
        if (input_mode == ISO2022) {
            if (c == 27) {
                c = read_byte();
                if (c == EOF) return EOF;
                int pair = c == '$';
                if (pair && (c = read_byte()) == EOF) return EOF;
                int upper = !pair && c >= '-' && c <= '/';
                if (pair || upper || (c >= '(' && c <= '+')) {
                    int legacy = pair && (c < '(' || c > '+');
                    int slot = legacy ? 0 : upper ? c-',' : c-'(';
                    int set = legacy ? c : read_byte();
                    if (set == EOF) return EOF;
                    if (!pair && set == (upper ? 'A' : 'B')) set = 0;
                    paired[slot] = pair;
                    sets[slot] = (set << 16) | (upper ? 128 : 0);
                    continue;
                }
                if (c == 'n' || c == 'o') { gl = c-'n'+2; continue; }
                if (c >= '|' && c <= '~') { gr = '~'-c+1; continue; }
                if (c >= 64 && c < 96) c += 64;
                else continue;
            }
            if (c == 14 || c == 15) { gl = c == 14; continue; }
            if (c == 142 || c == 143) { single = c-140; continue; }
            if ((c > 32 && c < 127) || c >= 160) {
                int set = single ? single : c < 128 ? gl : gr;
                if (paired[set]) {
                    int low = read_byte();
                    if (low == EOF) return EOF;
                    c = sets[set] | (c << 8) | low;
                } else c = sets[set] | (c & 127);
            }
            single = 0;
        }
        if (input_mode == HZ && !shifted && c == '~') {
            c = read_byte();
            if (c == EOF) return EOF;
            if (c == '{') shifted = 1;
            if (c != '~') continue;
        } else if (shifted) {
            int b = read_byte();
            if (b == EOF) return EOF;
            if (c == '}' && b == '~') { shifted = 0; continue; }
            c = (c & 255)*256+b;
        }
        if (c == '\t') return ' ';
        if (c >= '\n' && c <= '\r') return c;
        if (c >= 32 && c != 127) return c;
    }
}

static void render(void)
{
    if (width > (1<<20)) fig_error(NULL,"Out of memory");
    stride = width;
    canvas = fig_alloc((size_t)height*stride, sizeof(Cell));
    capacity = width*4+100;
    codes = fig_alloc(capacity, sizeof(int));
    int last = 0, pending = 0, c;
    while ((c = input_code()) != EOF) {
        int newline = c >= '\n' && c <= '\r';
        if (pending) feed(c == ' ' || newline ? '\n' : ' ');
        pending = paragraph && c == '\n' && !last;
        if (!pending) feed(newline ? '\n' : translate(c));
        last = newline;
    }
    if (pending) feed(' ');
    if (used) flush_line();
}

static void __attribute__((noreturn)) options_error(int c, int missing_arg)
{
    if (c == 'F') fputs("figlet: illegal option -- F\n",stderr);
    else fprintf(stderr, "figlet: %s -- '%c'\n",
                 missing_arg ? "option requires an argument" : "invalid option", c);
    fputs(fig_usage,stderr);
    if (c == 'F') fputs("\nUse figlist to list fonts. The -F option was removed.\n",stderr);
    _exit(1);
}

static void figlet_main(int argc, char **argv)
{
    bos_pipe_as_given();
    directory = getenv("FIGLET_FONTDIR");
    if (!directory) directory = "/usr/share/figlet";
    char *font = "standard", **controls = fig_alloc(argc,sizeof(char *));
    int info = -1, files = 0, operands = 0, stop = 0, args_only = 0;
    /* Like the Debian short-option parser, accept options between words.
       Compact operands in argv so long input can be read without joining it. */
    for (int i = 1; i < argc; i++) {
        char *s = argv[i];
        if (stop || s[0] != '-' || !s[1]) {
            argv[operands++] = s;
            continue;
        }
        if (!strcmp(s,"--")) { stop = 1; continue; }
        s++;
        while (*s) {
            int c = *s++;
            char *arg = NULL;
            if (strchr("dfmwCI",c)) {
                arg = *s ? s : argv[++i];
                if (!arg) options_error(c,1);
                s += strlen(s);
            }
            switch (c) {
            case 'A': args_only = 1; break;
            case 'v': info = 0; break;
            case 'I': info = atoi(arg); break;
            case 'd': directory = arg; break;
            case 'f': font = strip_suffix(arg,1); break;
            case 'C': controls[files++] = arg; break;
            case 'N': files = 0; break;
            case 'D': case 'E': german = c == 'D'; break;
            case 'l': case 'r': case 'c': justify = c; break;
            case 'x': justify = 0; break;
            case 'L': case 'R': rtl = c == 'R'; break;
            case 'X': rtl = -1; break;
            case 'n': case 'p': paragraph = c == 'p'; break;
            case 'w': if (atoi(arg) > 0) width = atoi(arg); break;
            case 't': {
                struct winsize ws;
                int fd = open("/dev/tty", O_RDONLY | O_NOCTTY);
                if (!ioctl(fd < 0 ? 1 : fd,TIOCGWINSZ,&ws) && ws.ws_col)
                    width = ws.ws_col;
                if (fd >= 0) close(fd);
                break;
            }
            case 's': layout = -2; break;
            case 'S': layout = -3; break;
            case 'k': layout = FIT; break;
            case 'W': layout = 0; break;
            case 'o': layout = SMUSH; break;
            case 'm': {
                int m = atoi(arg);
                layout = m < -1 ? -2 : m == -1 ? 0 : m ? ((m & 63) | SMUSH) : FIT;
                break;
            }
            default: options_error(c,0);
            }
        }
    }
    switch (info) {
    case 0: puts("FIGlet Copyright (C) 1991-2012 Glenn Chappell, Ian Chai, John Cowan,\n"
                 "Christiaan Keet and Claudio Matsuoka\n"
                 "Version: 2.2.5, date: 31 May 2012\n");
            fputs(fig_usage,stdout); return;
    case 1: puts("20205"); return;
    case 2: puts(directory); return;
    case 3: puts(font); return;
    case 4: printf("%d\n",width); return;
    case 5: puts("flf2 tlf2"); return;
    default: if (info >= 0) return;
    }
    for (int i = 0; i < files; i++) load_control(controls[i]);
    load_font(font);
    argv[operands] = NULL;
    if (operands || args_only) fig_words = argv;
    render();
    if (ferror(stdin) || ferror(stdout)) _exit(1);
}

int figlet_builtin(WORD_LIST *list)
{
    return bos_run_apart(list, figlet_main);
}

char *figlet_doc[] = {
    "Draw large text from arguments or standard input using FIGfonts.",
    "Use -f FONT and -d DIR to select a font, -C FILE to translate input,",
    "-w N to set the width, -c to center, and -R for right-to-left text.",
    "Use -W for full spacing, -k for kerning, or -s for the font default.",
    NULL
};
struct builtin figlet_struct = {
    "figlet", figlet_builtin, BUILTIN_ENABLED, figlet_doc,
    "figlet [OPTION]... [MESSAGE]...", 0
};
