/* SPDX-License-Identifier: MIT */
/* Wi-Fi sharing for nmcli. QR Code Model 2, byte mode, level L.
   Versions 1 to 9 cover the escaped SSID (32 bytes) and key (64 bytes).
   Within this range, blocks of a given version have equal lengths. */
#define _GNU_SOURCE
#include "nm-cli.h"
#include <stdlib.h>
#include <string.h>

enum { NQ_SIDE = 53, NQ_DATA = 232, NQ_CHECK = 30, NQ_FIXED = 2 };

struct nq {
    int width, used;
    unsigned char data[NQ_DATA], stream[NQ_DATA + 2 * NQ_CHECK];
    unsigned char cell[NQ_SIDE][NQ_SIDE];  /* low bit is dark, next bit excludes masking */
};

/* A segment starts with four mode bits and an eight-bit count. Leave
   space for them and the four zero bits that terminate the segment. */
static void
nq_byte (struct nq *q, unsigned char c)
{
    if (q->used >= NQ_DATA - 2) { q->used = NQ_DATA; return; }
    q->data[q->used + 1] |= c >> 4;
    q->data[q->used + 2] = c << 4;
    q->used++;
}

static void
nq_text (struct nq *q, const char *s)
{
    while (*s) nq_byte (q, *s++);
}

static void
nq_value (struct nq *q, const char *s)
{
    int quote = *s && !s[strspn (s, "0123456789abcdefABCDEF")];
    if (quote) nq_byte (q, '"');
    for (; *s; s++) {
        if (strchr ("\\;,:\"", *s)) nq_byte (q, '\\');
        nq_byte (q, *s);
    }
    if (quote) nq_byte (q, '"');
    nq_byte (q, ';');
}

/* Reed-Solomon symbols are bytes in the field with polynomial 0x11d. */
static unsigned char
nq_mul (unsigned a, unsigned b)
{
    unsigned product = 0;
    for (; b; b >>= 1) {
        if (b & 1) product ^= a;
        a <<= 1;
        if (a & 256) a ^= 0x11d;
    }
    return product;
}

static int
nq_stream (struct nq *q)
{
    /* Data codewords and check codewords per block, indexed by version. */
    static const int count[] = { 0, 19, 34, 55, 80, 108, 136, 156, 194, 232 };
    static const int checks[] = { 0, 7, 10, 15, 20, 26, 18, 20, 24, 30 };
    int version = 1;
    if (q->used > NQ_DATA - 2) return 0;
    while (count[version] < q->used + 2) version++;
    int n = count[version], blocks = version < 6 ? 1 : 2, k = checks[version];
    q->data[0] = 0x40 | (q->used >> 4);
    q->data[1] |= q->used << 4;
    for (int i = q->used + 2; i < n; i++) q->data[i] = (i - q->used) % 2 ? 0x11 : 0xec;

    /* Multiply by (x + root) for successive powers of two. */
    unsigned char divisor[NQ_CHECK + 1] = { 1 }, root = 1;
    for (int i = 1; i <= k; i++) {
        for (int j = i; j; j--) divisor[j] ^= nq_mul (divisor[j - 1], root);
        root = nq_mul (root, 2);
    }
    for (int part = 0; part < blocks; part++) {
        unsigned char rem[NQ_CHECK + 1] = { 0 };
        for (int i = 0; i < n / blocks; i++) {
            unsigned char word = q->data[part * (n / blocks) + i], top = word ^ rem[0];
            q->stream[i * blocks + part] = word;
            for (int j = 0; j < k; j++) rem[j] = rem[j + 1] ^ nq_mul (top, divisor[j + 1]);
        }
        for (int j = 0; j < k; j++) q->stream[n + j * blocks + part] = rem[j];
        explicit_bzero (rem, sizeof rem);
    }
    return version;
}

static int
nq_label (int value, int shift, int polynomial)
{
    int bits = value << shift, rest = bits;
    for (int k = 5; k >= 0; k--) if ((rest >> (shift + k)) & 1) rest ^= polynomial << k;
    return bits | rest;
}

static void
nq_format (struct nq *q, int mask)
{
    int w = q->width, label = nq_label (8 + mask, 10, 0x537) ^ 0x5412;
    for (int i = 0; i < 15; i++) {
        unsigned char bit = NQ_FIXED | ((label >> i) & 1);
        if (i < 8) q->cell[i < 6 ? i : i + 1][8] = q->cell[8][w - i - 1] = bit;
        else q->cell[8][i == 8 ? 7 : 14 - i] = q->cell[w - 15 + i][8] = bit;
    }
    q->cell[w - 8][8] = NQ_FIXED | 1;
}

/* Concentric squares. The larger ones include a white separator. */
static void
nq_target (struct nq *q, int x, int y, int radius)
{
    for (int j = -radius; j <= radius; j++) for (int i = -radius; i <= radius; i++) {
        if (x + i < 0 || x + i >= q->width || y + j < 0 || y + j >= q->width) continue;
        int d = abs (i) > abs (j) ? abs (i) : abs (j);
        q->cell[y + j][x + i] = NQ_FIXED | (radius == 4 ? d != 2 && d != 4 : d != 1);
    }
}

static void
nq_layout (struct nq *q, int version)
{
    int w = q->width = 17 + 4 * version;
    for (int i = 0; i < w; i++) q->cell[i][6] = q->cell[6][i] = NQ_FIXED | !(i % 2);
    nq_target (q, 3, 3, 4);
    nq_target (q, w - 4, 3, 4);
    nq_target (q, 3, w - 4, 4);
    if (version > 1) nq_target (q, w - 7, w - 7, 2);
    if (version >= 7) {
        int label = nq_label (version, 12, 0x1f25);
        for (int i = 0; i < 18; i++) {
            int x = w - 11 + i % 3, y = i / 3;
            q->cell[y][x] = q->cell[x][y] = NQ_FIXED | ((label >> i) & 1);
        }
        for (int i = 6; i < w; i += w / 2 - 6) {
            nq_target (q, i, w / 2, 2);
            if (i != w / 2) nq_target (q, w / 2, i, 2);
        }
    }
    nq_format (q, 0);

    /* Pairs of columns, going up and down in turn. The unused tail
       of the stream is zero for the versions with remainder bits. */
    int bit = 0, up = 1;
    for (int right = w - 1; right > 0; right -= 2) {
        if (right == 6) right--;
        for (int row = 0; row < w; row++) {
            int y = up ? w - 1 - row : row;
            for (int x = right; x >= right - 1; x--) if (!(q->cell[y][x] & NQ_FIXED)) {
                q->cell[y][x] = (q->stream[bit / 8] >> (7 - bit % 8)) & 1;
                bit++;
            }
        }
        up = !up;
    }
}

static int
nq_flip (int x, int y, int mask)
{
    int p = x * y;
    switch (mask) {
    case 0: return (x + y) % 2 == 0;
    case 1: return y % 2 == 0;
    case 2: return x % 3 == 0;
    case 3: return (x + y) % 3 == 0;
    case 4: return (x / 3 + y / 2) % 2 == 0;
    case 5: return p % 6 == 0;
    case 6: return (p % 2 + p % 3) % 2 == 0;
    default: return (x + y + p % 3) % 2 == 0;
    }
}

static void
nq_mask (struct nq *q, int mask)
{
    for (int y = 0; y < q->width; y++) for (int x = 0; x < q->width; x++)
        if (!(q->cell[y][x] & NQ_FIXED)) q->cell[y][x] ^= nq_flip (x, y, mask);
    nq_format (q, mask);
}

/* Long runs and patterns that look like the middle of a finder. Count
   a dark 1:1:3:1:1 pattern once when there is enough white on either side. */
static int
nq_line (const struct nq *q, int i, int down)
{
    int run[NQ_SIDE + 2] = { 0 }, last = 0, score = 0;
    for (int j = 0; j < q->width; j++) {
        int dark = (down ? q->cell[j][i] : q->cell[i][j]) & 1;
        if (dark != last % 2) last++;
        run[last]++;
        if (run[last] >= 5) score += run[last] == 5 ? 3 : 1;
    }
    for (int j = 1; j + 4 <= last; j += 2) {
        int unit = run[j];
        if (run[j + 1] == unit && run[j + 2] == 3 * unit && run[j + 3] == unit &&
            run[j + 4] == unit && (run[j - 1] >= 4 * unit || run[j + 5] >= 4 * unit)) score += 40;
    }
    return score;
}

static int
nq_score (const struct nq *q)
{
    int w = q->width, score = 0, dark = 0;
    for (int y = 0; y < w; y++) {
        score += nq_line (q, y, 0) + nq_line (q, y, 1);
        for (int x = 0; x < w; x++) {
            int dot = q->cell[y][x] & 1;
            dark += dot;
            if (x && y && dot == (q->cell[y - 1][x] & 1) && dot == (q->cell[y][x - 1] & 1)
                && dot == (q->cell[y - 1][x - 1] & 1)) score += 3;
        }
    }
    return score + 10 * (abs (20 * dark - 10 * w * w) / (w * w));
}

static int
nq_dark (const struct nq *q, int x, int y)
{
    return x >= 0 && x < q->width && y >= 0 && y < q->width && (q->cell[y][x] & 1);
}

static void
nq_print (const struct nq *q, int console)
{
    static const char *const pair[] = { "█", "▄", "▀", " " };
    int border = console ? 1 : 2, end = q->width + border;
    for (int y = -border; y < end; y += console ? 1 : 2) {
        fputs (console ? "  \033[37;40;1m\016" : "  \033[37;40m", stdout);
        for (int x = -border; x < end; x++) {
            int top = nq_dark (q, x, y);
            if (console) fputs (top ? "  " : "00", stdout);
            else if (y == end - 1) fputs ("\033[0;37m▀", stdout);
            else fputs (pair[top + 2 * nq_dark (q, x, y + 1)], stdout);
        }
        if (console) putchar ('\017');
        puts ("\033[0m");
    }
    putchar ('\n');
}

void
nq_wifi (const char *security, const char *ssid, const char *password, int hidden)
{
    const char *term = getenv ("TERM");
    int console = term && !strcmp (term, "linux");
    if (!console && nt_plain_signs ()) return;
    struct nq q = { 0 };
    nq_text (&q, "WIFI:");
    if (security) {
        nq_text (&q, "T:");
        nq_text (&q, !strcmp (security, "OWE") ? "nopass" : security);
        nq_byte (&q, ';');
    }
    nq_text (&q, "S:");
    nq_value (&q, ssid);
    if (password) { nq_text (&q, "P:"); nq_value (&q, password); }
    if (hidden) nq_text (&q, "H:true;");
    nq_byte (&q, ';');
    int version = nq_stream (&q);
    if (version) {
        nq_layout (&q, version);
        int best = 0, score = 0;
        for (int mask = 0; mask < 8; mask++) {
            nq_mask (&q, mask);
            int cost = nq_score (&q);
            if (!mask || cost < score) { best = mask; score = cost; }
            nq_mask (&q, mask);
        }
        nq_mask (&q, best);
        nq_print (&q, console);
    }
    explicit_bzero (&q, sizeof q);
}
