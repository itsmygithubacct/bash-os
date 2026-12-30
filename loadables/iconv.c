/* SPDX-License-Identifier: MIT */
/* iconv.c — convert text between character sets, as glibc iconv(1) does
 * for the common Western and Unicode encodings.
 *
 *   iconv [-c] [-s] [-f FROM] [-t TO[//TRANSLIT][//IGNORE]] [-o FILE] [FILE...]
 *   iconv -l
 *   iconv -?, --help
 *   iconv --usage
 *
 * Charsets: UTF-7, UTF-8, ASCII, ISO-8859-1, ISO-8859-2, ISO-8859-15, SHIFT_JIS, CP1252,
 * MACINTOSH, MAC-UK (MACCYRILLIC), IBM852, the EBCDIC code pages IBM037, IBM500,
 * IBM1047, IBM273 and EBCDIC-US, ISO-2022-KR, UTF-16,
 * UTF-16LE/BE, UCS-2, UCS-2LE/BE, UTF-32, UTF-32LE/BE, UCS-4 and their usual
 * aliases, built in; any other charset the C library's iconv(3) can read
 * (KOI8-R, ISO-8859-5, CP866, EUC-JP, GB18030, BIG5, EUC-KR, ...) goes
 * through it one character at a time, and a charset the library reads but
 * cannot write (musl: GB18030, GBK, GB2312, BIG5, EUC-KR) is written from a table
 * inverted from its decoder. GBK (CP936) and GB2312 (EUC-CN) are cut down
 * to glibc's tables, with the euro at 80 in GBK. ISO-2022-JP is written here
 * from the library's EUC-JP, escaping once per character-set run as glibc does,
 * and EUC-JP adds glibc's JIS X 0212 plane (8F R C). UTF-16, UCS-2 and UTF-32 input without a byte order mark is
 * read little-endian, the host order glibc assumes on these targets. Names compare without case. FROM and TO default to the locale's
 * charset.
 *
 * Errors follow glibc: input that is not valid in FROM, or a character TO
 * cannot hold, stops the conversion with "illegal input sequence at
 * position N" (exit 1) after writing what was converted, even with -s; a truncated final
 * character reports "incomplete character or shift sequence at end of
 * buffer". -c and //IGNORE drop such characters and exit 1 at the end.
 * //TRANSLIT replaces a character TO lacks as glibc does in the C.UTF-8
 * locale (here any UTF-8 locale) or the C locale (any other): by the first
 * of glibc's replacements TO can hold (iconv-translit.h: accented and
 * comma-below letters by their base letters, fullwidth forms, super- and
 * subscripts, circled and roman numerals, ligatures, symbols such as
 * +- / ! GBP), or by '?' when there is none.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdint.h>
#include <langinfo.h>
#include <iconv.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "read-all.h"
#include "utility-signal.h"
#include "shim-prog-name.h"
#include "iconv/iconv-sjis.h"
#include "iconv/iconv-sbcs.h"
#include "iconv/iconv-cjk.h"
#include "iconv-translit.h"
#include "base64-codec.h"
#include "byte-order.h"

enum { CS_UTF7, CS_UTF8, CS_ASCII, CS_LATIN1, CS_LATIN9, CS_CP1252, CS_UTF16, CS_UTF16LE,
       CS_UTF16BE, CS_UCS2, CS_UCS2LE, CS_UCS2BE, CS_UTF32, CS_UTF32LE, CS_UTF32BE,
       CS_LATIN2, CS_SJIS, CS_CP437, CS_CP1251, CS_MAC, CS_IBM037, CS_IBM500,
       CS_IBM1047, CS_EBCDICUS, CS_CP852, CS_MACUK, CS_IBM273, CS_ISO2022KR, CS_LIBC };

static const struct { const char *name; int cs; } bic_names[] = {
    { "UTF-7", CS_UTF7 }, { "UTF7", CS_UTF7 },
    { "UTF-8", CS_UTF8 }, { "UTF8", CS_UTF8 },
    { "ASCII", CS_ASCII }, { "US-ASCII", CS_ASCII }, { "ANSI_X3.4-1968", CS_ASCII },
    { "646", CS_ASCII }, { "US", CS_ASCII }, { "ISO646-US", CS_ASCII }, { "CSASCII", CS_ASCII },
    { "ISO-8859-1", CS_LATIN1 }, { "ISO8859-1", CS_LATIN1 }, { "ISO_8859-1", CS_LATIN1 },
    { "ISO88591", CS_LATIN1 }, { "LATIN1", CS_LATIN1 }, { "L1", CS_LATIN1 },
    { "CP819", CS_LATIN1 }, { "IBM819", CS_LATIN1 }, { "ISO_8859-1:1987", CS_LATIN1 },
    { "ISO-IR-100", CS_LATIN1 }, { "CSISOLATIN1", CS_LATIN1 },
    { "ISO-8859-2", CS_LATIN2 }, { "ISO8859-2", CS_LATIN2 }, { "ISO_8859-2", CS_LATIN2 },
    { "ISO88592", CS_LATIN2 }, { "ISO_8859-2:1987", CS_LATIN2 }, { "ISO-IR-101", CS_LATIN2 },
    { "LATIN2", CS_LATIN2 }, { "L2", CS_LATIN2 }, { "CSISOLATIN2", CS_LATIN2 },
    { "CP912", CS_LATIN2 }, { "IBM912", CS_LATIN2 },
    { "SHIFT_JIS", CS_SJIS }, { "SHIFT-JIS", CS_SJIS }, { "SJIS", CS_SJIS },
    { "MS_KANJI", CS_SJIS }, { "CSSHIFTJIS", CS_SJIS },
    { "ISO-8859-15", CS_LATIN9 }, { "ISO8859-15", CS_LATIN9 }, { "ISO_8859-15", CS_LATIN9 },
    { "ISO885915", CS_LATIN9 }, { "LATIN-9", CS_LATIN9 }, { "LATIN9", CS_LATIN9 },
    { "CP437", CS_CP437 }, { "IBM437", CS_CP437 }, { "437", CS_CP437 }, { "CSPC8CODEPAGE437", CS_CP437 },
    { "CP1251", CS_CP1251 }, { "WINDOWS-1251", CS_CP1251 }, { "MS-CYRL", CS_CP1251 },
    { "CP1252", CS_CP1252 }, { "WINDOWS-1252", CS_CP1252 }, { "MS-ANSI", CS_CP1252 },
    /* Mac Roman and EBCDIC with glibc's gconv-modules aliases. */
    { "MACINTOSH", CS_MAC }, { "MAC", CS_MAC }, { "CSMACINTOSH", CS_MAC },
    { "IBM037", CS_IBM037 }, { "CP037", CS_IBM037 }, { "CSIBM037", CS_IBM037 },
    { "EBCDIC-CP-US", CS_IBM037 }, { "EBCDIC-CP-CA", CS_IBM037 }, { "EBCDIC-CP-WT", CS_IBM037 },
    { "EBCDIC-CP-NL", CS_IBM037 }, { "OSF10020025", CS_IBM037 }, { "CP1070", CS_IBM037 },
    { "CP282", CS_IBM037 },
    { "IBM500", CS_IBM500 }, { "CP500", CS_IBM500 }, { "500", CS_IBM500 }, { "500V1", CS_IBM500 },
    { "CSIBM500", CS_IBM500 }, { "EBCDIC-CP-BE", CS_IBM500 }, { "EBCDIC-CP-CH", CS_IBM500 },
    { "OSF100201F4", CS_IBM500 }, { "CP1084", CS_IBM500 },
    { "IBM1047", CS_IBM1047 }, { "IBM-1047", CS_IBM1047 }, { "CP1047", CS_IBM1047 },
    { "1047", CS_IBM1047 }, { "OSF10020417", CS_IBM1047 },
    { "EBCDIC-US", CS_EBCDICUS }, { "EBCDICUS", CS_EBCDICUS }, { "CSEBCDICUS", CS_EBCDICUS },
    { "IBM273", CS_IBM273 }, { "CP273", CS_IBM273 }, { "CSIBM273", CS_IBM273 },
    { "OSF10020111", CS_IBM273 },
    { "IBM852", CS_CP852 }, { "CP852", CS_CP852 }, { "852", CS_CP852 }, { "CSPCP852", CS_CP852 },
    { "OSF10020354", CS_CP852 },
    { "MAC-UK", CS_MACUK }, { "MACUK", CS_MACUK }, { "MACUKRAINIAN", CS_MACUK },
    { "MAC-CYRILLIC", CS_MACUK }, { "MACCYRILLIC", CS_MACUK },
    /* ISO-2022-KR: ASCII plus KS X 1001 shifted in with SO, after an
       ESC $ ) C header (RFC 1557). */
    { "ISO-2022-KR", CS_ISO2022KR }, { "ISO2022KR", CS_ISO2022KR }, { "CSISO2022KR", CS_ISO2022KR },
    { "UTF-16", CS_UTF16 }, { "UTF16", CS_UTF16 },
    { "UTF-16LE", CS_UTF16LE }, { "UTF16LE", CS_UTF16LE },
    { "UTF-16BE", CS_UTF16BE }, { "UTF16BE", CS_UTF16BE },
    { "UCS-2", CS_UCS2 }, { "UCS2", CS_UCS2 }, { "ISO-10646-UCS-2", CS_UCS2 },
    { "UCS-2LE", CS_UCS2LE }, { "UNICODELITTLE", CS_UCS2LE },
    { "UCS-2BE", CS_UCS2BE }, { "UNICODEBIG", CS_UCS2BE },
    { "UTF-32", CS_UTF32 }, { "UTF32", CS_UTF32 },
    { "UTF-32LE", CS_UTF32LE }, { "UTF32LE", CS_UTF32LE },
    { "UTF-32BE", CS_UTF32BE }, { "UTF32BE", CS_UTF32BE },
    { "UCS-4", CS_UTF32BE }, { "UCS4", CS_UTF32BE }, { "ISO-10646-UCS-4", CS_UTF32BE },
    { "UCS-4LE", CS_UTF32LE }, { "UCS-4BE", CS_UTF32BE },
};

static const uint16_t bic_cp437[128] = {
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7,
    0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
    0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
    0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
    0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
    0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
};

static const uint16_t bic_cp1251[128] = {
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021,
    0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
    0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x0000, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
    0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7,
    0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7,
    0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457,
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
    0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F,
    0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
    0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
    0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437,
    0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
    0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F,
};

/* CP1252 0x80..0x9F; 0 marks the five undefined bytes. */
static const uint16_t bic_cp1252[32] = {
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
    0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178
};

/* ISO-8859-2 0xA0..0xFF. */
static const uint16_t bic_latin2[96] = {
    0x00A0, 0x0104, 0x02D8, 0x0141, 0x00A4, 0x013D, 0x015A, 0x00A7,
    0x00A8, 0x0160, 0x015E, 0x0164, 0x0179, 0x00AD, 0x017D, 0x017B,
    0x00B0, 0x0105, 0x02DB, 0x0142, 0x00B4, 0x013E, 0x015B, 0x02C7,
    0x00B8, 0x0161, 0x015F, 0x0165, 0x017A, 0x02DD, 0x017E, 0x017C,
    0x0154, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0139, 0x0106, 0x00C7,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x011A, 0x00CD, 0x00CE, 0x010E,
    0x0110, 0x0143, 0x0147, 0x00D3, 0x00D4, 0x0150, 0x00D6, 0x00D7,
    0x0158, 0x016E, 0x00DA, 0x0170, 0x00DC, 0x00DD, 0x0162, 0x00DF,
    0x0155, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x013A, 0x0107, 0x00E7,
    0x010D, 0x00E9, 0x0119, 0x00EB, 0x011B, 0x00ED, 0x00EE, 0x010F,
    0x0111, 0x0144, 0x0148, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x00F7,
    0x0159, 0x016F, 0x00FA, 0x0171, 0x00FC, 0x00FD, 0x0163, 0x02D9
};

/* Shift_JIS double-byte index: -1 for a byte that is not a lead (or trail). */
static int
bic_sjis_lead (unsigned char c)
{
    return c >= 0x81 && c <= 0x9F ? c - 0x81 : c >= 0xE0 && c <= 0xFC ? c - 0xE0 + 31 : -1;
}
static int
bic_sjis_trail (unsigned char c)
{
    return c >= 0x40 && c <= 0x7E ? c - 0x40 : c >= 0x80 && c <= 0xFC ? c - 0x80 + 63 : -1;
}

/* Code point -> Shift_JIS bytes (high byte 0 for one byte), built on first use. */
static uint16_t *bic_sjis_rev;

static int
bic_sjis_encode (uint32_t cp, unsigned char *b)
{
    if (cp < 0x80 && cp != 0x5C && cp != 0x7E) { b[0] = (unsigned char) cp; return 1; }
    if (cp == 0xA5) { b[0] = 0x5C; return 1; }
    if (cp == 0x203E) { b[0] = 0x7E; return 1; }
    if (cp >= 0xFF61 && cp <= 0xFF9F) { b[0] = (unsigned char) (cp - 0xFF61 + 0xA1); return 1; }
    /* glibc's encoder also takes these, with no decoding counterpart. */
    static const uint16_t extra[][2] = { { 0x5C, 0x5C }, { 0x7E, 0x7E }, { 0xFFE0, 0x8191 },
                                         { 0xFFE1, 0x8192 }, { 0xFFE2, 0x81CA } };
    for (size_t i = 0; i < sizeof extra / sizeof extra[0]; i++)
        if (extra[i][0] == cp) {
            if (extra[i][1] < 0x100) { b[0] = (unsigned char) extra[i][1]; return 1; }
            b[0] = extra[i][1] >> 8; b[1] = extra[i][1] & 0xFF; return 2;
        }
    if (cp > 0xFFFF) return 0;
    if (!bic_sjis_rev) {
        bic_sjis_rev = calloc (0x10000, sizeof *bic_sjis_rev);
        if (!bic_sjis_rev) return 0;
        for (int l = 0; l < 60; l++)
            for (int t = 0; t < 188; t++) {
                uint16_t v = bic_sjis_dbl[l * 188 + t];
                if (v && !bic_sjis_rev[v])
                    bic_sjis_rev[v] = (uint16_t) (((l < 31 ? 0x81 + l : 0xE0 + l - 31) << 8)
                                                  | (t < 63 ? 0x40 + t : 0x80 + t - 63));
            }
    }
    uint16_t code = bic_sjis_rev[cp];
    if (!code) return 0;
    b[0] = code >> 8; b[1] = code & 0xFF;
    return 2;
}

/* ISO-8859-15 differs from Latin-1 at eight positions. */
static const uint16_t bic_latin9[][2] = {
    { 0xA4, 0x20AC }, { 0xA6, 0x0160 }, { 0xA8, 0x0161 }, { 0xB4, 0x017D },
    { 0xB8, 0x017E }, { 0xBC, 0x0152 }, { 0xBD, 0x0153 }, { 0xBE, 0x0178 }
};

/* The full-byte table of a CS_MAC..CS_IBM273 charset. */
static const uint16_t *
bic_sbcs (int cs)
{
    switch (cs) {
    case CS_MAC: return bic_mac;
    case CS_IBM037: return bic_ibm037;
    case CS_IBM500: return bic_ibm500;
    case CS_IBM1047: return bic_ibm1047;
    case CS_CP852: return bic_cp852;
    case CS_MACUK: return bic_mac_uk;
    case CS_IBM273: return bic_ibm273;
    default: return bic_ebcdic_us;
    }
}

typedef struct {
    int from, to, translit, ignore, omit, utf8_locale;
    int bom_done, in_order;      /* UTF-16/32 input: 1 big-endian, 2 little */
    int in_shift, out_shift, in_bits, out_bits;
    int iso_out;                 /* ISO-2022 output set: 0 ASCII, else another */
    unsigned in_carry, out_carry, high_surrogate;
    FILE *out;
    int from_kind, to_kind;      /* CS_LIBC: BIC_K_* where glibc differs */
    int failed;                  /* a character was dropped or invalid */
    int dry;                     /* bic_put writes nothing (bic_fits) */
    int enc_dropped;             /* //IGNORE dropped an unconvertible one */
    char from_name[64], to_name[64];   /* CS_LIBC charset names */
    iconv_t dcd, ecd, probe, rcd; /* CS_LIBC: decoder, encoder, encoder probe,
                                    TO decoder checking inverted codes */
    const uint32_t *rev;         /* CS_LIBC TO without a libc encoder */
    int from_plain, to_plain;    /* bic_plain of a CS_LIBC charset: 1, no: -1, not asked: 0 */
    int learnt;                  /* bic_known.from is filled */
    int puts, last_n;            /* calls of bic_put, and what the last one wrote */
    unsigned char last[4];
} bic_state;

/* Most charsets need nothing but the character itself to convert it. For the
   ones without a formula in bic_quick, what bic_decode and bic_encode said
   before is kept here. */
static struct {
    uint16_t from[256];          /* the character of a byte, 0xFFFF: see pair */
    struct { uint16_t bytes, cp; } pair[8192];     /* of two bytes, the first from 0x80 */
    struct { uint16_t cp; unsigned char n, b[4]; } to[2048];   /* n bytes, 0: ask */
} bic_known;

/* glibc names the C library (musl) does not know, for charsets it does. */
static const struct { const char *alias, *name; } bic_libc_aliases[] = {
    { "BIG-5", "BIG5" }, { "BIG-FIVE", "BIG5" }, { "BIGFIVE", "BIG5" }, { "CN-BIG5", "BIG5" },
    { "CP936", "GBK" }, { "MS936", "GBK" }, { "WINDOWS-936", "GBK" }, { "GB13000", "GBK" },
    { "EUC-CN", "GB2312" }, { "EUCCN", "GB2312" }, { "CSGB2312", "GB2312" }, { "CN-GB", "GB2312" },
    { "CSISO2022JP", "ISO-2022-JP" }, { "ISO2022JP", "ISO-2022-JP" },
    { "EUCJP", "EUC-JP" }, { "UJIS", "EUC-JP" }, { "CSEUCPKDFMTJAPANESE", "EUC-JP" },
    { "OSF00030010", "EUC-JP" },
};

/* C library charsets whose tables are adjusted to glibc's. */
enum { BIC_K_NONE, BIC_K_GBK, BIC_K_GB2312, BIC_K_ISO2022JP, BIC_K_EUCJP, BIC_K_BIG5 };

static int
bic_libc_kind (const char *name)
{
    char k[16];
    size_t n = 0;
    /* musl matches names without case and without punctuation. */
    for (; *name; name++) {
        char c = *name >= 'A' && *name <= 'Z' ? (char) (*name + 32) : *name;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z'))) continue;
        if (n == sizeof k - 1) return BIC_K_NONE;
        k[n++] = c;
    }
    k[n] = '\0';
    if (!strcmp (k, "gbk")) return BIC_K_GBK;
    if (!strcmp (k, "gb2312")) return BIC_K_GB2312;
    if (!strcmp (k, "iso2022jp")) return BIC_K_ISO2022JP;
    if (!strcmp (k, "big5")) return BIC_K_BIG5;
    if (!strcmp (k, "eucjp")) return BIC_K_EUCJP;
    return BIC_K_NONE;
}

static int
bic_u16_cmp (const void *a, const void *b)
{
    return (int) *(const uint16_t *) a - (int) *(const uint16_t *) b;
}

/* glibc's GBK and GB2312 are subsets of the C library's GB18030-based
   tables: a code the C library maps into the private use area, or one in
   the reject lists, is undefined; and glibc's GB2312 maps A1A4 and A1AA to
   U+30FB and U+2015. Returns 1 when CODE is undefined, else adjusts *CP. */
static int
bic_gb_fix (int kind, unsigned code, uint32_t *cp)
{
    uint16_t key = (uint16_t) code;
    int gbk = kind == BIC_K_GBK;
    if (*cp >= 0xE000 && *cp < 0xF900) return 1;
    if (bsearch (&key, gbk ? bic_gbk_reject : bic_gb2312_reject,
                 gbk ? sizeof bic_gbk_reject / sizeof bic_gbk_reject[0]
                     : sizeof bic_gb2312_reject / sizeof bic_gb2312_reject[0],
                 sizeof key, bic_u16_cmp))
        return 1;
    if (!gbk && code == 0xA1A4) *cp = 0x30FB;
    if (!gbk && code == 0xA1AA) *cp = 0x2015;
    return 0;
}

/* The length of the bad character at P as glibc's GBK and EUC-CN decoders
   judge it, which -c drops: both bytes when the lead and trail byte are in
   range but name no character, else the lead byte alone. */
static size_t
bic_gb_bad_len (int kind, const unsigned char *p, size_t n)
{
    if (n < 2) return 1;
    if (kind == BIC_K_GBK)
        return p[0] >= 0x81 && p[0] <= 0xFE && p[1] >= 0x40 && !(p[0] == 0xFE && p[1] > 0xA0) ? 2 : 1;
    return p[1] >= 0xA1 && ((p[0] >= 0xA1 && p[0] <= 0xFE) || p[0] == 0x8E || p[0] == 0x8F) ? 2 : 1;
}

/* Charsets the C library's iconv(3) may provide beyond the built-in tables
   (the Cyrillic, Greek, Baltic and CJK sets glibc and musl share); -l lists
   those this libc can read. Any other name the libc accepts also works. */
static const char *const bic_libc_names[] = {
    "BIG5", "CP1250", "CP1253", "CP1254", "CP1255", "CP1256", "CP1257", "CP1258",
    "CP850", "CP866", "EUC-JP", "EUC-KR", "GB18030", "GB2312", "GBK", "ISO-2022-JP",
    "ISO-8859-3", "ISO-8859-4", "ISO-8859-5", "ISO-8859-6", "ISO-8859-7", "ISO-8859-8",
    "ISO-8859-9", "ISO-8859-10", "ISO-8859-13", "ISO-8859-14", "ISO-8859-16",
    "KOI8-R", "KOI8-U",
};

/* A libc charset is usable when the libc can decode it; encoding falls back
   to a table inverted from the decoder when the libc has no encoder (musl
   reads GB18030, BIG5 and EUC-KR but cannot write them). */
static int
bic_libc_usable (const char *name)
{
    if (!*name || strlen (name) >= 64) return 0;
    iconv_t cd = iconv_open ("UTF-32LE", name);
    if (cd == (iconv_t) -1) return 0;
    iconv_close (cd);
    return 1;
}

/* Decode exactly one character at P (N bytes) with CD from its initial state.
   Returns the code point, or (uint32_t) -1. */
static uint32_t
bic_libc_decode_whole (iconv_t cd, const unsigned char *p, size_t n)
{
    unsigned char o[8];
    char *ip = (char *) p, *op = (char *) o;
    size_t il = n, ol = sizeof o;
    iconv (cd, NULL, NULL, NULL, NULL);
    size_t r = iconv (cd, &ip, &il, &op, &ol);
    if (r == (size_t) -1 || il || sizeof o - ol != 4) return (uint32_t) -1;
    return (uint32_t) o[0] | (uint32_t) o[1] << 8 | (uint32_t) o[2] << 16 | (uint32_t) o[3] << 24;
}

/* Code point -> charset bytes for a libc charset without an encoder, built
   by decoding every one-, two- and (GB18030-style) four-byte sequence. Each
   entry packs the bytes big-endian; 0 is unmapped (U+0000 is always 00).
   The first, lowest sequence for a code point wins. BMP only; four-byte
   supplementary codes are computed in bic_libc_rev_encode. */
static uint32_t *bic_rev_table;
static char bic_rev_name[64];

/* Big5 on musl includes HKSCS assignments. These are the differences
   observed by decoding the byte pairs with both libraries. */
static int
bic_big5_fix (unsigned code, uint32_t *cp)
{
    unsigned lead = code >> 8, trail = code & 0xFF;
    if (lead < 0xA1 || lead > 0xF9 || (code >= 0xA3C0 && code <= 0xA3E0))
        return 1;
    if (lead >= 0xC6 && lead <= 0xC8 && code >= 0xC6A1) {
        if (!((trail >= 0x40 && trail <= 0x7E) || (trail >= 0xA1 && trail <= 0xFE)))
            return 1;
        unsigned column = trail < 0xA1 ? trail - 0x40 : trail - 0xA1 + 63;
        *cp = 0xF6B1 + (lead - 0xC6) * 157 + column - 63;
    }
    return 0;
}

static const uint32_t *
bic_libc_rev_build (const char *name, int kind)
{
    if (bic_rev_table && !strcmp (bic_rev_name, name)) return bic_rev_table;
    iconv_t cd = iconv_open ("UTF-32LE", name);
    if (cd == (iconv_t) -1) return NULL;
    uint32_t *t = calloc (0x10000, sizeof *t);
    if (!t) { iconv_close (cd); return NULL; }
    unsigned char b[4];
    uint32_t cp;
    for (unsigned c = 1; c < 0x100; c++) {
        b[0] = (unsigned char) c;
        cp = bic_libc_decode_whole (cd, b, 1);
        if (cp < 0x10000 && !t[cp]) t[cp] = c;
    }
    for (unsigned l = 0x80; l < 0x100; l++) {
        b[0] = (unsigned char) l;
        for (unsigned c = 0x40; c < 0xFF; c++) {
            b[1] = (unsigned char) c;
            cp = bic_libc_decode_whole (cd, b, 2);
            unsigned code = l << 8 | c;
            if (kind == BIC_K_BIG5 && bic_big5_fix (code, &cp)) continue;
            if (cp < 0x10000 && (kind == BIC_K_GBK || kind == BIC_K_GB2312)
                && bic_gb_fix (kind, code, &cp)) continue;
            if (cp < 0x10000 && !t[cp]) t[cp] = code;
        }
        /* Four-byte form LEAD 30-39 81-FE 30-39 for the BMP (leads 81-84). */
        if (kind == BIC_K_BIG5 || l < 0x81 || l > 0x84) continue;
        for (unsigned c2 = 0x30; c2 <= 0x39; c2++)
            for (unsigned c3 = 0x81; c3 < 0xFF; c3++)
                for (unsigned c4 = 0x30; c4 <= 0x39; c4++) {
                    b[1] = (unsigned char) c2; b[2] = (unsigned char) c3; b[3] = (unsigned char) c4;
                    cp = bic_libc_decode_whole (cd, b, 4);
                    if (cp < 0x10000 && !t[cp]) t[cp] = l << 24 | c2 << 16 | c3 << 8 | c4;
                }
    }
    iconv_close (cd);
    /* glibc's GBK (Windows code page 936) has the euro at 80. */
    if (kind == BIC_K_GBK) t[0x20AC] = 0x80;
    if (kind == BIC_K_BIG5) {
        t[0x80] = 0x80;
        t[0x5341] = 0xA451;
        t[0x5345] = 0xA4CA;
    }
    free (bic_rev_table);
    bic_rev_table = t;
    snprintf (bic_rev_name, sizeof bic_rev_name, "%s", name);
    return t;
}

/* Bytes for CP in the inverted table's charset; 0 when it has none. */
static int
bic_libc_rev_encode (bic_state *st, uint32_t cp, unsigned char *b)
{
    uint32_t v = cp < 0x10000 ? st->rev[cp] : 0;
    if (cp >= 0x10000 && cp <= 0x10FFFF) {
        /* GB18030 maps the supplementary planes linearly from 90 30 81 30. */
        uint32_t lin = cp - 0x10000;
        b[3] = (unsigned char) (0x30 + lin % 10); lin /= 10;
        b[2] = (unsigned char) (0x81 + lin % 126); lin /= 126;
        b[1] = (unsigned char) (0x30 + lin % 10); lin /= 10;
        b[0] = (unsigned char) (0x90 + lin);
        return bic_libc_decode_whole (st->rcd, b, 4) == cp ? 4 : 0;
    }
    if (!v) {
        if (cp) return 0;
        b[0] = 0;
        return 1;
    }
    int k = v > 0xFFFFFF ? 4 : v > 0xFFFF ? 3 : v > 0xFF ? 2 : 1;
    for (int i = 0; i < k; i++)
        b[i] = (unsigned char) (v >> (8 * (k - 1 - i)));
    return k;
}

static int
bic_lookup (const char *spec, int *cs, int *translit, int *ignore, char *libc_name, int *kind)
{
    char name[64];
    size_t n = strcspn (spec, "/");
    if (n >= sizeof name) return -1;
    memcpy (name, spec, n);
    name[n] = '\0';
    for (const char *s = spec + n; *s; ) {
        while (*s == '/') s++;
        size_t len = strcspn (s, "/,");
        if (len == 8 && !strncasecmp (s, "TRANSLIT", 8)) { if (translit) *translit = 1; }
        else if (len == 6 && !strncasecmp (s, "IGNORE", 6)) { if (ignore) *ignore = 1; }
        s += len;
        while (*s == ',') s++;
    }
    if (!*name) {
        const char *codeset = nl_langinfo (CODESET);
        snprintf (name, sizeof name, "%s", codeset && *codeset ? codeset : "ANSI_X3.4-1968");
    }
    for (size_t i = 0; i < sizeof bic_names / sizeof bic_names[0]; i++)
        if (!strcasecmp (name, bic_names[i].name)) { *cs = bic_names[i].cs; return 0; }
    for (size_t i = 0; i < sizeof bic_libc_aliases / sizeof bic_libc_aliases[0]; i++)
        if (!strcasecmp (name, bic_libc_aliases[i].alias)) {
            snprintf (name, sizeof name, "%s", bic_libc_aliases[i].name);
            break;
        }
    if (libc_name && bic_libc_usable (name)) {
        memcpy (libc_name, name, strlen (name) + 1);
        *cs = CS_LIBC;
        *kind = bic_libc_kind (name);
        return 0;
    }
    return -1;
}

static int
bic_put (bic_state *st, const void *p, size_t n)
{
    const unsigned char *b = p;
    if (st->dry) return 0;
    st->puts++;
    st->last_n = n > sizeof st->last ? 0 : (int) n;
    if (!st->last_n) return fwrite_unlocked (p, 1, n, st->out) == n ? 0 : -1;
    for (int i = 0; i < st->last_n; i++)
        if (putc_unlocked (st->last[i] = b[i], st->out) == EOF) return -1;
    return 0;
}

/* UTF-7 packs big-endian UTF-16 units into a continuous base64 run.
   A following direct character can terminate the run implicitly. */
static int
bic_utf7_end (bic_state *st, int dash)
{
    if (!st->out_shift) return 0;
    char buf[2];
    size_t n = 0;
    if (st->out_bits) buf[n++] = bos_base64_letters[st->out_carry << (6 - st->out_bits)];
    if (dash) buf[n++] = '-';
    st->out_shift = st->out_bits = st->out_carry = 0;
    return bic_put (st, buf, n);
}

static int
bic_utf7_encode (bic_state *st, uint32_t cp)
{
    char out[8];
    size_t n = 0;
    int digit = cp < 128 ? bos_base64_value ((unsigned char) cp, 0) : -1;
    if ((digit >= 0 && cp != '+') || (cp && cp < 128 && strchr (" \t\r\n'(),-.:?", cp))) {
        if (bic_utf7_end (st, digit >= 0 || cp == '-') < 0) return -1;
        out[0] = (char) cp;
        return bic_put (st, out, 1);
    }
    if (!st->out_shift && cp == '+') return bic_put (st, "+-", 2);
    if (!st->out_shift) { out[n++] = '+'; st->out_shift = 1; }
    unsigned units[2] = { cp, 0 };
    int count = 1;
    if (cp >= 0x10000) {
        units[0] = 0xd800 + ((cp - 0x10000) >> 10);
        units[1] = 0xdc00 + (cp & 0x3ff);
        count = 2;
    }
    for (int i = 0; i < count; i++) {
        st->out_carry = (st->out_carry << 16) | units[i];
        st->out_bits += 16;
        while (st->out_bits >= 6) {
            st->out_bits -= 6;
            out[n++] = bos_base64_letters[(st->out_carry >> st->out_bits) & 63];
        }
        st->out_carry &= (1U << st->out_bits) - 1;
    }
    return bic_put (st, out, n);
}

/* JIS X 0208 bytes (21-7E each) for CP from the C library's EUC-JP
   encoder in ST->probe; 0 when it has none. glibc has 21 40 as U+FF3C,
   which musl reads as a backslash and cannot write. */
static unsigned
bic_jis0208 (bic_state *st, uint32_t cp)
{
    unsigned char in[4] = { cp & 0xFF, (cp >> 8) & 0xFF, (cp >> 16) & 0xFF, cp >> 24 }, o[8];
    char *ip = (char *) in, *op = (char *) o;
    size_t il = 4, ol = sizeof o;
    if (cp == 0xFF3C) return 0x2140;
    iconv (st->probe, NULL, NULL, NULL, NULL);
    if (iconv (st->probe, &ip, &il, &op, &ol) != 0 || il || sizeof o - ol != 2
        || o[0] < 0xA1 || o[1] < 0xA1)
        return 0;
    return (unsigned) (o[0] & 0x7F) << 8 | (o[1] & 0x7F);
}

/* Code point -> JIS X 0212 row and cell (A1-FE each), built on first use. */
static uint16_t *bic_x0212_rev;

/* EUC-JP bytes glibc writes for CP where musl's encoder has none: the C1
   controls as single bytes, the yen sign and overline as JIS-Roman's 5C
   and 7E, U+FF3C as A1 C0, and JIS X 0212 as 8F R C. Returns the length,
   0 for none. */
static int
bic_eucjp_extra (uint32_t cp, unsigned char *b, int x0212)
{
    if (cp >= 0x80 && cp <= 0x9F && cp != 0x8E && cp != 0x8F) { b[0] = (unsigned char) cp; return 1; }
    if (cp == 0xA5 || cp == 0x203E) { b[0] = cp == 0xA5 ? 0x5C : 0x7E; return 1; }
    if (cp == 0xFF3C) { b[0] = 0xA1; b[1] = 0xC0; return 2; }
    if (!x0212 || cp > 0xFFFF) return 0;
    if (!bic_x0212_rev) {
        bic_x0212_rev = calloc (0x10000, sizeof *bic_x0212_rev);
        if (!bic_x0212_rev) return 0;
        for (int r = 0; r < BIC_JISX0212_ROWS; r++)
            for (int c = 0; c < 94; c++)
                if (bic_jisx0212[r][c])
                    bic_x0212_rev[bic_jisx0212[r][c]] = (uint16_t) ((0xA1 + r) << 8 | (0xA1 + c));
    }
    uint16_t code = bic_x0212_rev[cp];
    if (!code) return 0;
    b[0] = 0x8F; b[1] = code >> 8; b[2] = code & 0xFF;
    return 3;
}

/* ISO-2022-JP as glibc writes it: an escape only when the character set
   changes (musl's encoder wraps every character in ESC $ B ... ESC ( B).
   Sets: 0 ASCII (ESC ( B), 1 JIS X 0201 Roman (ESC ( J), 2 JIS X 0208
   (ESC $ B). JIS-Roman stays in force for the graphic characters it shares
   with ASCII. */
static int
bic_iso2022jp_encode (bic_state *st, uint32_t cp)
{
    static const char esc[3][4] = { "\033(B", "\033(J", "\033$B" };
    unsigned char b[8];
    unsigned code;
    int set;
    size_t k = 0;
    if (cp < 0x80 && st->iso_out == 1 && cp > 0x20 && cp < 0x7F && cp != 0x5C && cp != 0x7E) {
        set = 1; code = cp;
    } else if (cp < 0x80) {
        set = 0; code = cp;
    } else if (cp == 0xA5 || cp == 0x203E) {
        set = 1; code = cp == 0xA5 ? 0x5C : 0x7E;
    } else if ((code = bic_jis0208 (st, cp)))
        set = 2;
    else
        return 1;
    if (set != st->iso_out) {
        memcpy (b, esc[set], 3);
        k = 3;
        st->iso_out = set;
    }
    if (set == 2) b[k++] = (unsigned char) (code >> 8);
    b[k++] = (unsigned char) code;
    return bic_put (st, b, k);
}

/* Encode one code point in TO. Returns 0, 1 if TO cannot hold it, -1 on a
   write error. */
static int
bic_encode_one (bic_state *st, uint32_t cp)
{
    unsigned char b[8];
    switch (st->to) {
    case CS_UTF7: return bic_utf7_encode (st, cp);
    case CS_UTF8:
        if (cp < 0x80) { b[0] = (unsigned char) cp; return bic_put (st, b, 1); }
        if (cp < 0x800) { b[0] = 0xC0 | (cp >> 6); b[1] = 0x80 | (cp & 0x3F); return bic_put (st, b, 2); }
        if (cp < 0x10000) {
            b[0] = 0xE0 | (cp >> 12); b[1] = 0x80 | ((cp >> 6) & 0x3F); b[2] = 0x80 | (cp & 0x3F);
            return bic_put (st, b, 3);
        }
        b[0] = 0xF0 | (cp >> 18); b[1] = 0x80 | ((cp >> 12) & 0x3F);
        b[2] = 0x80 | ((cp >> 6) & 0x3F); b[3] = 0x80 | (cp & 0x3F);
        return bic_put (st, b, 4);
    case CS_ASCII:
        if (cp >= 0x80) return 1;
        b[0] = (unsigned char) cp;
        return bic_put (st, b, 1);
    case CS_LATIN1:
        if (cp >= 0x100) return 1;
        b[0] = (unsigned char) cp;
        return bic_put (st, b, 1);
    case CS_LATIN9:
        for (size_t i = 0; i < sizeof bic_latin9 / sizeof bic_latin9[0]; i++) {
            if (bic_latin9[i][1] == cp) { b[0] = (unsigned char) bic_latin9[i][0]; return bic_put (st, b, 1); }
            if (bic_latin9[i][0] == cp) return 1;
        }
        if (cp >= 0x100) return 1;
        b[0] = (unsigned char) cp;
        return bic_put (st, b, 1);
    case CS_LATIN2:
        if (cp < 0xA0) { b[0] = (unsigned char) cp; return bic_put (st, b, 1); }
        for (int i = 0; i < 96; i++)
            if (bic_latin2[i] == cp) { b[0] = (unsigned char) (0xA0 + i); return bic_put (st, b, 1); }
        return 1;
    case CS_SJIS: {
        int k = bic_sjis_encode (cp, b);
        return k ? bic_put (st, b, (size_t) k) : 1;
    }
    case CS_CP437: case CS_CP1251: {
        const uint16_t *table = st->to == CS_CP437 ? bic_cp437 : bic_cp1251;
        if (cp < 0x80) b[0] = (unsigned char) cp;
        else {
            int i = 0;
            while (i < 128 && table[i] != cp) i++;
            if (i == 128) return 1;
            b[0] = (unsigned char) (0x80 + i);
        }
        return bic_put (st, b, 1);
    }
    case CS_MAC: case CS_IBM037: case CS_IBM500: case CS_IBM1047: case CS_EBCDICUS:
    case CS_CP852: case CS_MACUK: case CS_IBM273: {
        const uint16_t *table = bic_sbcs (st->to);
        int i = 0;
        /* 0xFFFF marks an undefined byte in a table, so U+FFFF (and
           anything above the BMP) has no encoding, as in glibc. */
        if (cp >= 0xFFFF) return 1;
        while (i < 256 && table[i] != cp) i++;
        if (i == 256) return 1;
        b[0] = (unsigned char) i;
        return bic_put (st, b, 1);
    }
    case CS_ISO2022KR: {
        /* KS X 1001 is the two-byte A1-FE part of EUC-KR, less its high
           bits; musl lacks the 2002 addition 22 68 (U+327E). */
        uint32_t v = cp == 0x327E ? 0xA2E8 : cp < 0x10000 ? st->rev[cp] : 0;
        size_t k = 0;
        if (cp < 0x80) {
            if (st->iso_out) b[k++] = 0x0F;
            st->iso_out = 0;
            b[k++] = (unsigned char) cp;
            return bic_put (st, b, k);
        }
        if (v < 0xA1A1 || v > 0xFEFE || (v & 0xFF) < 0xA1) return 1;
        if (!st->iso_out) b[k++] = 0x0E;
        st->iso_out = 1;
        b[k++] = (v >> 8) & 0x7F;
        b[k++] = v & 0x7F;
        return bic_put (st, b, k);
    }
    case CS_LIBC: {
        unsigned char in[4] = { cp & 0xFF, (cp >> 8) & 0xFF, (cp >> 16) & 0xFF, cp >> 24 };
        unsigned char o[32];
        char *ip, *op;
        size_t il, ol, r;
        if (st->to_kind == BIC_K_ISO2022JP) return bic_iso2022jp_encode (st, cp);
        if (st->to_kind == BIC_K_EUCJP) {
            int k = bic_eucjp_extra (cp, b, 0);
            if (k) return bic_put (st, b, (size_t) k);
        }
        if (st->rev) {
            int k = bic_libc_rev_encode (st, cp, b);
            return k ? bic_put (st, b, (size_t) k) : 1;
        }
        /* Probe from the initial state first: glibc fails on a character
           the charset lacks, but musl writes '*' and counts it as an
           irreversible conversion, and a stateful encoder must not see a
           character whose output would be dropped. */
        ip = (char *) in; il = 4; op = (char *) o; ol = sizeof o;
        iconv (st->probe, NULL, NULL, NULL, NULL);
        r = iconv (st->probe, &ip, &il, &op, &ol);
        if (r != 0 || il) {
            /* EUC-JP: musl has no JIS X 0212 (glibc's 8F plane). */
            int k = st->to_kind == BIC_K_EUCJP ? bic_eucjp_extra (cp, b, 1) : 0;
            return k ? bic_put (st, b, (size_t) k) : 1;
        }
        if (st->dry) return 0;
        ip = (char *) in; il = 4; op = (char *) o; ol = sizeof o;
        r = iconv (st->ecd, &ip, &il, &op, &ol);
        if (r != 0 || il) return 1;
        return bic_put (st, o, sizeof o - ol);
    }
    case CS_CP1252:
        if (cp < 0x80 || (cp >= 0xA0 && cp < 0x100)) { b[0] = (unsigned char) cp; return bic_put (st, b, 1); }
        for (int i = 0; i < 32; i++)
            if (bic_cp1252[i] && bic_cp1252[i] == cp) { b[0] = (unsigned char) (0x80 + i); return bic_put (st, b, 1); }
        return 1;
    case CS_UTF16: case CS_UTF16LE: case CS_UTF16BE:
    case CS_UCS2: case CS_UCS2LE: case CS_UCS2BE: {
        int ucs2 = st->to == CS_UCS2 || st->to == CS_UCS2LE || st->to == CS_UCS2BE;
        /* glibc's UTF-16 and UCS-2 write host (little) order; UTF-16 adds a BOM. */
        int be = st->to == CS_UTF16BE || st->to == CS_UCS2BE;
        if (st->to == CS_UTF16 && !st->bom_done) {
            unsigned char bom[2] = { 0xFF, 0xFE };
            st->bom_done = 1;
            if (bic_put (st, bom, 2) < 0) return -1;
        }
        uint16_t units[2];
        int count = 1;
        if (cp >= 0x10000) {
            if (ucs2) return 1;
            cp -= 0x10000;
            units[0] = (uint16_t) (0xD800 | (cp >> 10));
            units[1] = (uint16_t) (0xDC00 | (cp & 0x3FF));
            count = 2;
        } else units[0] = (uint16_t) cp;
        for (int i = 0; i < count; i++) {
            b[2 * i] = be ? units[i] >> 8 : units[i] & 0xFF;
            b[2 * i + 1] = be ? units[i] & 0xFF : units[i] >> 8;
        }
        return bic_put (st, b, (size_t) count * 2);
    }
    default: {   /* UTF-32 */
        int be = st->to == CS_UTF32BE;
        if (st->to == CS_UTF32 && !st->bom_done) {
            unsigned char bom[4] = { 0xFF, 0xFE, 0, 0 };
            st->bom_done = 1;
            if (bic_put (st, bom, 4) < 0) return -1;
        }
        for (int i = 0; i < 4; i++)
            b[i] = (unsigned char) (be ? cp >> (24 - 8 * i) : cp >> (8 * i));
        return bic_put (st, b, 4);
    }
    }
}

/* 1 when TO can hold the N code points at P, written from the current
   state; nothing is written and the state is left as it was. */
static int
bic_fits (bic_state *st, const uint16_t *p, unsigned n)
{
    bic_state save = *st;
    int ok = 1;
    st->dry = 1;
    for (unsigned i = 0; i < n && ok; i++)
        ok = bic_encode_one (st, p[i]) == 0;
    *st = save;
    return ok;
}

/* Encode with //TRANSLIT fallbacks: glibc's replacements for CP in order,
   the first TO can hold, else '?'. 0, 1 (cannot), -1 (write error). */
static int
bic_encode (bic_state *st, uint32_t cp)
{
    int rc = bic_encode_one (st, cp);
    if (rc != 1 || !st->translit) return rc;
    const uint16_t *p = bic_translit (cp, st->utf8_locale);
    unsigned k = *p++;
    /* glibc's ISO-2022-JP takes the tag characters as language tags and
       writes '?' for them where other charsets drop them. */
    if (st->to == CS_LIBC && st->to_kind == BIC_K_ISO2022JP && cp >= 0xE0000 && cp <= 0xE007F) k = 0;
    for (; k; k--, p += 1 + *p) {
        if (!bic_fits (st, p + 1, *p)) continue;
        for (unsigned i = 1; i <= *p; i++)
            if ((rc = bic_encode_one (st, p[i])) != 0) return rc;
        return 0;
    }
    return bic_encode_one (st, '?');
}

/* Return 3 when shift bytes have been consumed without a scalar. */
static int
bic_utf7_decode (bic_state *st, const unsigned char *p, size_t n, uint32_t *cp, size_t *used)
{
    size_t i = 0;
    if (!st->in_shift && *p == '+') {
        if (n < 2) return 2;
        if (p[1] == '-') { *used = 2; *cp = '+'; return 0; }
        st->in_shift = 1;
        i++;
    }
    if (st->in_shift) {
        while (i < n) {
            int digit = bos_base64_value (p[i], 0);
            if (digit < 0) break;
            i++;
            st->in_carry = (st->in_carry << 6) | digit;
            st->in_bits += 6;
            if (st->in_bits < 16) continue;
            st->in_bits -= 16;
            unsigned unit = st->in_carry >> st->in_bits;
            st->in_carry &= (1U << st->in_bits) - 1;
            *used = i;
            if (st->high_surrogate) {
                if (unit < 0xdc00 || unit > 0xdfff) {
                    st->high_surrogate = st->in_shift = st->in_bits = st->in_carry = 0;
                    *used = 1;
                    return 1;
                }
                *cp = 0x10000 + ((st->high_surrogate - 0xd800) << 10) + (unit - 0xdc00);
                st->high_surrogate = 0;
            } else if (unit >= 0xd800 && unit <= 0xdbff) {
                st->high_surrogate = unit;
                return 3;
            } else if (unit >= 0xdc00 && unit <= 0xdfff) return 1;
            else *cp = unit;
            return 0;
        }
        if (i) { *used = i; return 3; }
        int invalid = st->in_bits > 4 || st->in_carry || st->high_surrogate;
        st->in_shift = st->in_bits = st->in_carry = st->high_surrogate = 0;
        if (invalid) return 1;
        if (*p == '-') { *used = 1; return 3; }
    }
    if (!(*p == '\t' || *p == '\n' || *p == '\r' ||
          (*p >= ' ' && *p < '~' && *p != '\\'))) return 1;
    *cp = *p;
    *used = 1;
    return 0;
}

/* Decode one character at P (N bytes left). Sets *used. Returns 0, 1 for an
   invalid sequence, 2 for a truncated one at the end of the input. */
static int
bic_decode (bic_state *st, const unsigned char *p, size_t n, uint32_t *cp, size_t *used)
{
    switch (st->from) {
    case CS_UTF7: return bic_utf7_decode (st, p, n, cp, used);
    case CS_UTF8: {
        unsigned char c = p[0];
        size_t len;
        uint32_t v, min;
        if (c < 0x80) { *cp = c; *used = 1; return 0; }
        if (c >= 0xC2 && c <= 0xDF) { len = 2; v = c & 0x1F; min = 0x80; }
        else if (c >= 0xE0 && c <= 0xEF) { len = 3; v = c & 0x0F; min = 0x800; }
        else if (c >= 0xF0 && c <= 0xF4) { len = 4; v = c & 0x07; min = 0x10000; }
        else if (c >= 0xF5 && c <= 0xFD) {
            /* glibc: the start of an old 4-6 byte form; it is cut off when
               only continuation bytes follow to the end of the input. */
            len = c < 0xF8 ? 4 : c < 0xFC ? 5 : 6;
            if (n >= len) return 1;
            for (size_t i = 1; i < n; i++)
                if ((p[i] & 0xC0) != 0x80) return 1;
            return 2;
        }
        else return 1;
        for (size_t i = 1; i < len; i++) {
            if (i >= n) return 2;
            if ((p[i] & 0xC0) != 0x80) return 1;
            v = (v << 6) | (p[i] & 0x3F);
        }
        if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 1;
        *cp = v; *used = len;
        return 0;
    }
    case CS_ASCII:
        if (p[0] >= 0x80) return 1;
        *cp = p[0]; *used = 1;
        return 0;
    case CS_LATIN1:
        *cp = p[0]; *used = 1;
        return 0;
    case CS_LATIN9:
        *cp = p[0]; *used = 1;
        for (size_t i = 0; i < sizeof bic_latin9 / sizeof bic_latin9[0]; i++)
            if (bic_latin9[i][0] == p[0]) *cp = bic_latin9[i][1];
        return 0;
    case CS_LATIN2:
        *cp = p[0] < 0xA0 ? p[0] : bic_latin2[p[0] - 0xA0]; *used = 1;
        return 0;
    case CS_SJIS: {
        unsigned char c = p[0];
        if (c < 0x80) { *cp = c == 0x5C ? 0xA5 : c == 0x7E ? 0x203E : c; *used = 1; return 0; }
        if (c >= 0xA1 && c <= 0xDF) { *cp = 0xFF61 + (c - 0xA1); *used = 1; return 0; }
        /* As glibc: leads past EA are bad even as the last byte, and -c
           drops an undefined pair whole when its trail byte is 40 or more. */
        int l = c > 0xEA ? -1 : bic_sjis_lead (c);
        if (l < 0) return 1;
        if (n < 2) return 2;
        if (p[1] < 0x40) return 1;
        int t = bic_sjis_trail (p[1]);
        *used = 2;
        if (t < 0 || !bic_sjis_dbl[l * 188 + t]) return 1;
        *cp = bic_sjis_dbl[l * 188 + t];
        return 0;
    }
    case CS_CP437: case CS_CP1251: {
        const uint16_t *table = st->from == CS_CP437 ? bic_cp437 : bic_cp1251;
        *used = 1;
        *cp = p[0] < 0x80 ? p[0] : table[p[0] - 0x80];
        return p[0] >= 0x80 && !*cp;
    }
    case CS_MAC: case CS_IBM037: case CS_IBM500: case CS_IBM1047: case CS_EBCDICUS:
    case CS_CP852: case CS_MACUK: case CS_IBM273:
        *used = 1;
        *cp = bic_sbcs (st->from)[p[0]];
        return *cp == 0xFFFF;
    case CS_ISO2022KR: {
        /* As glibc: the header may come anywhere, another escape is an
           ordinary character, and shifted text is pairs of 21-7E bytes. */
        static const unsigned char hdr[4] = { 0x1B, '$', ')', 'C' };
        if (p[0] == 0x1B && !memcmp (p, hdr, n < 4 ? n : 4)) {
            if (n < 4) return 2;
            *used = 4;
            return 3;
        }
        if (p[0] == 0x0E || p[0] == 0x0F) {
            st->in_shift = p[0] == 0x0E;
            *used = 1;
            return 3;
        }
        if (!st->in_shift) {
            if (p[0] >= 0x80) return 1;
            *cp = p[0]; *used = 1;
            return 0;
        }
        /* glibc wants both bytes of a pair before it checks the first. */
        if (p[0] >= 0x80) return 1;
        if (n < 2) return 2;
        if (p[0] < 0x21 || p[0] > 0x7E || p[1] < 0x21 || p[1] > 0x7E) return 1;
        unsigned char e[2] = { p[0] | 0x80, p[1] | 0x80 };
        uint32_t v = p[0] == 0x22 && p[1] == 0x68 ? 0x327E : bic_libc_decode_whole (st->dcd, e, 2);
        if (v == (uint32_t) -1) return 1;
        *cp = v; *used = 2;
        return 0;
    }
    case CS_LIBC: {
        if (st->from_kind == BIC_K_GBK && p[0] == 0x80) { *cp = 0x20AC; *used = 1; return 0; }
        /* glibc's EUC-CN takes 8E and 8F as lead bytes: alone at the end
           they are a truncated character. */
        if (st->from_kind == BIC_K_GB2312 && n == 1 && (p[0] == 0x8E || p[0] == 0x8F)) return 2;
        if (st->from_kind == BIC_K_EUCJP) {
            /* What glibc's EUC-JP reads and musl's does not: C1 controls,
               A1 C0 as U+FF3C, and JIS X 0212 as 8F R C. FF is never a
               lead byte, even as the last byte. */
            if (p[0] >= 0x80 && p[0] <= 0x9F && p[0] != 0x8E && p[0] != 0x8F) {
                *cp = p[0]; *used = 1;
                return 0;
            }
            if (p[0] == 0xFF) return 1;
            if (p[0] == 0xA1 && n >= 2 && p[1] == 0xC0) { *cp = 0xFF3C; *used = 2; return 0; }
            if (p[0] == 0x8F) {
                if (n < 2) return 2;
                /* glibc rejects a row outside A2-ED before it wants the
                   third byte. */
                if (p[1] < 0xA2 || p[1] - 0xA1 >= BIC_JISX0212_ROWS) return 1;
                if (n < 3) return 2;
                if (p[2] < 0xA1 || p[2] == 0xFF) return 1;
                if (!(*cp = bic_jisx0212[p[1] - 0xA1][p[2] - 0xA1])) return 1;
                *used = 3;
                return 0;
            }
        }
        if (st->from_kind == BIC_K_BIG5) {
            if (p[0] <= 0x80) {
                *cp = p[0];
                *used = 1;
                return 0;
            }
            if (p[0] < 0xA1 || p[0] > 0xF9) return 1;
            if (n < 2) return 2;
            uint32_t mapped = 0;
            if (bic_big5_fix ((unsigned) p[0] << 8 | p[1], &mapped)) return 1;
            if (mapped) {
                *cp = mapped;
                *used = 2;
                return 0;
            }
        }
        /* One character per call: a four-byte output buffer makes iconv
           stop after a single code point. glibc converts all that it is
           given each time and then goes back, so it gets little: more than
           any character or shift sequence needs. */
        unsigned char o[4];
        char *ip = (char *) p, *op = (char *) o;
        size_t il = n < 16 ? n : 16, ol = sizeof o;
        errno = 0;
        size_t r = iconv (st->dcd, &ip, &il, &op, &ol);
        int e = errno;
        *used = (size_t) (ip - (const char *) p);
        if (ol == 0) {
            *cp = (uint32_t) o[0] | (uint32_t) o[1] << 8 | (uint32_t) o[2] << 16 | (uint32_t) o[3] << 24;
            /* JIS X 0208 21 40 is U+FF3C in glibc, a backslash in musl.
               The call may have consumed escapes around the character. */
            if (st->from_kind == BIC_K_ISO2022JP && *cp == 0x5C) {
                size_t j = 0;
                while (j + 3 <= *used && p[j] == 0x1B) j += 3;
                if (j + 2 <= *used && p[j] == 0x21 && p[j + 1] == 0x40) *cp = 0xFF3C;
            }
            if ((st->from_kind == BIC_K_GBK || st->from_kind == BIC_K_GB2312) && *used == 2
                && bic_gb_fix (st->from_kind, (unsigned) p[0] << 8 | p[1], cp)) {
                *used = bic_gb_bad_len (st->from_kind, p, n);
                return 1;
            }
            return 0;
        }
        if (*used) return 3;   /* shift sequence */
        if (r == (size_t) -1 && e == EINVAL) return 2;
        if (st->from_kind == BIC_K_GBK || st->from_kind == BIC_K_GB2312)
            *used = bic_gb_bad_len (st->from_kind, p, n);
        return 1;
    }
    case CS_CP1252:
        *used = 1;
        if (p[0] >= 0x80 && p[0] < 0xA0) {
            if (!bic_cp1252[p[0] - 0x80]) return 1;
            *cp = bic_cp1252[p[0] - 0x80];
        } else *cp = p[0];
        return 0;
    case CS_UTF16: case CS_UTF16LE: case CS_UTF16BE:
    case CS_UCS2: case CS_UCS2LE: case CS_UCS2BE: {
        int ucs2 = st->from == CS_UCS2 || st->from == CS_UCS2LE || st->from == CS_UCS2BE;
        int order = st->from == CS_UTF16BE || st->from == CS_UCS2BE ? 1
                  : st->from == CS_UTF16LE || st->from == CS_UCS2LE ? 2 : st->in_order;
        if (n < 2) return 2;
        if (!order) {
            /* A BOM sets the order; without one glibc reads host order. */
            if (p[0] == 0xFE && p[1] == 0xFF) { st->in_order = 1; *used = 2; *cp = 0xFEFF; return 3; }
            if (p[0] == 0xFF && p[1] == 0xFE) { st->in_order = 2; *used = 2; *cp = 0xFEFF; return 3; }
            st->in_order = order = 2;
        }
        uint32_t u = order == 1 ? (uint32_t) (p[0] << 8 | p[1]) : (uint32_t) (p[1] << 8 | p[0]);
        *used = 2;   /* -c drops a bad unit whole, as glibc */
        if (u >= 0xD800 && u <= 0xDBFF && !ucs2) {
            if (n < 4) return 2;
            uint32_t l = order == 1 ? (uint32_t) (p[2] << 8 | p[3]) : (uint32_t) (p[3] << 8 | p[2]);
            if (l < 0xDC00 || l > 0xDFFF) return 1;
            *cp = 0x10000 + ((u - 0xD800) << 10) + (l - 0xDC00);
            *used = 4;
            return 0;
        }
        if (u >= 0xD800 && u <= 0xDFFF) return 1;
        *cp = u; *used = 2;
        return 0;
    }
    default: {
        int order = st->from == CS_UTF32BE ? 1 : st->from == CS_UTF32LE ? 2 : st->in_order;
        if (n < 4) return 2;
        if (!order) {
            if (!p[0] && !p[1] && p[2] == 0xFE && p[3] == 0xFF) { st->in_order = 1; *used = 4; *cp = 0xFEFF; return 3; }
            if (p[0] == 0xFF && p[1] == 0xFE && !p[2] && !p[3]) { st->in_order = 2; *used = 4; *cp = 0xFEFF; return 3; }
            st->in_order = order = 2;
        }
        uint32_t v = order == 1 ? (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3]
                                : (uint32_t) p[3] << 24 | (uint32_t) p[2] << 16 | (uint32_t) p[1] << 8 | p[0];
        *used = 4;
        if (v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 1;
        *cp = v; *used = 4;
        return 0;
    }
    }
}


/* The charsets that bic_quick knows. UTF-16 and UTF-32 have the bytes of a
   unit, negative when the most significant one comes first. */
enum { BIC_ASCII = 1, BIC_LATIN1 = 3, BIC_UTF8 = 8, BIC_OTHER = 16 };

/* The kind of charset CS, or 0 when a character depends on those before it.
   BIC_ASCII: known only as far as it is ASCII; BIC_OTHER: not even that.
   UTF-16 and UTF-32 without an order in their name have ORDER: 0 not known
   yet, 1 big, 2 little. */
static int
bic_kind (int cs, int order)
{
    switch (cs) {
    case CS_UTF8: return BIC_UTF8;
    case CS_LATIN1: return BIC_LATIN1;
    case CS_ASCII: case CS_LATIN2: case CS_LATIN9: case CS_CP1251: case CS_CP1252: return BIC_ASCII;
    case CS_UTF16LE: case CS_UCS2LE: return 2;
    case CS_UTF16BE: case CS_UCS2BE: return -2;
    case CS_UTF16: case CS_UCS2: return order ? order == 1 ? -2 : 2 : 0;
    case CS_UTF32LE: return 4;
    case CS_UTF32BE: return -4;
    case CS_UTF32: return order ? order == 1 ? -4 : 4 : 0;
    case CS_UTF7: case CS_ISO2022KR: return 0;
    default: return BIC_OTHER;
    }
}

/* Whether each character of the C library's charset NAME stands for itself:
   no byte changes what the next ones mean or waits for one to join it, and
   none below 0x80 begins a longer sequence. */
static int
bic_plain (const char *name)
{
    /* In these it is a pair that can join with the next one. */
    if (strcasestr (name, "HKSCS") || strstr (name, "0213")) return -1;
    iconv_t cd = iconv_open ("UTF-32LE", name);
    int plain = cd == (iconv_t) -1 ? -1 : 1;
    for (int i = 0; i < 256 && plain > 0; i++) {
        char byte = (char) i, out[16], *ip = &byte, *op = out;
        size_t il = 1, ol = sizeof out;
        errno = 0;
        iconv (cd, &ip, &il, &op, &ol);
        if (op == out ? !il || (errno != EILSEQ && i < 0x80) : op - out != 4) plain = -1;
        iconv (cd, NULL, NULL, NULL, NULL);
    }
    if (cd != (iconv_t) -1) iconv_close (cd);
    return plain;
}

/* The kind of the input or the output for bic_quick, with N bytes to go. For
   a little of a charset of the C library it is not worth the questions. */
static int
bic_kind_of (bic_state *st, int input, size_t n)
{
    int cs = input ? st->from : st->to;
    int kind = bic_kind (cs, input ? st->in_order : st->bom_done ? 2 : 0);
    int *plain = input ? &st->from_plain : &st->to_plain;
    if (cs == CS_LIBC) {
        if (n < 1024) return 0;
        if (!*plain) *plain = bic_plain (input ? st->from_name : st->to_name);
        if (*plain < 0) return 0;
    }
    if (input && !st->learnt && (kind == BIC_ASCII || kind == BIC_OTHER)) {
        st->learnt = 1;
        memset (bic_known.pair, 0, sizeof bic_known.pair);
        for (int i = 0; i < 256; i++) {
            unsigned char byte = (unsigned char) i;
            uint32_t cp = 0;
            size_t used = 0;
            int rc = bic_decode (st, &byte, 1, &cp, &used);
            bic_known.from[i] = !rc && used == 1 && cp < 0xFFFF ? (uint16_t) cp : 0xFFFF;
        }
        if (st->dcd != (iconv_t) -1) iconv (st->dcd, NULL, NULL, NULL, NULL);
    }
    return kind;
}

/* How many bytes of ASCII are at P? */
static size_t
bic_ascii_run (const unsigned char *p, size_t n)
{
    size_t i = 0;
    uint64_t eight;
    for (; n - i >= sizeof eight; i += sizeof eight) {
        memcpy (&eight, p + i, sizeof eight);
        if (eight & UINT64_C (0x8080808080808080)) break;
    }
    while (i < n && p[i] < 0x80) i++;
    return i;
}

/* Convert characters at P that are the same for every option, up to one that
   is not, or as many as fit. FROM and TO are kinds. Returns how many bytes of
   P are done, or -1 when the result cannot be written. */
static ssize_t
bic_quick (bic_state *st, const unsigned char *p, size_t n, int from, int to)
{
    enum { AT_ONCE = 8 };                   /* characters; the longest has 4 bytes */
    unsigned char out[4096], *o = out;
    const unsigned char *start = p, *end = p + n;
    int from_ascii = from & 1 || from == BIC_UTF8, to_ascii = to & 1 || to == BIC_UTF8;
    if (from_ascii && to_ascii && (n = bic_ascii_run (p, n)) >= sizeof out / 8)
        return bic_put (st, p, n) < 0 ? -1 : (ssize_t) n;
    while (end - p >= AT_ONCE && o <= out + sizeof out - 4 * AT_ONCE) {
        const unsigned char *q = p;
        uint32_t c;
        uint64_t eight;
        memcpy (&eight, p, sizeof eight);
        if (from_ascii && to != BIC_OTHER && !(eight & UINT64_C (0x8080808080808080))) {
            switch (to) {
            case 2: for (int i = 0; i < AT_ONCE; i++) bos_put_le16 (o + 2 * i, p[i]); o += 2 * AT_ONCE; break;
            case -2: for (int i = 0; i < AT_ONCE; i++) bos_put_be16 (o + 2 * i, p[i]); o += 2 * AT_ONCE; break;
            case 4: for (int i = 0; i < AT_ONCE; i++) bos_put_le32 (o + 4 * i, p[i]); o += 4 * AT_ONCE; break;
            case -4: for (int i = 0; i < AT_ONCE; i++) bos_put_be32 (o + 4 * i, p[i]); o += 4 * AT_ONCE; break;
            default: memcpy (o, p, AT_ONCE); o += AT_ONCE;     /* ASCII is the same in all of these */
            }
            p += AT_ONCE;
            continue;
        }
        switch (from) {
        case 2: c = bos_le16 (q); q += 2; break;
        case -2: c = bos_be16 (q); q += 2; break;
        case 4: c = bos_le32 (q); q += 4; break;
        case -4: c = bos_be32 (q); q += 4; break;
        case BIC_ASCII: case BIC_OTHER:
            if ((c = bic_known.from[*q++]) == 0xFFFF) {
                uint16_t bytes = (uint16_t) (q[-1] << 8 | q[0]);
                size_t at = bytes % (sizeof bic_known.pair / sizeof *bic_known.pair);
                if (bytes < 0x8000 || bic_known.pair[at].bytes != bytes) goto done;
                c = bic_known.pair[at].cp;
                q++;
            }
            break;
        case BIC_UTF8:
            c = *q++;
            if (c >= 0xC2 && c < 0xE0 && (q[0] & 0xC0) == 0x80)
                c = (c & 0x1F) << 6 | (*q++ & 0x3F);
            else if ((c & 0xF0) == 0xE0 && (q[0] & 0xC0) == 0x80 && (q[1] & 0xC0) == 0x80) {
                c = (c & 0x0F) << 12 | (uint32_t) (q[0] & 0x3F) << 6 | (q[1] & 0x3F);
                if (c < 0x800) goto done;
                q += 2;
            } else if (c >= 0x80) goto done;
            break;
        default: c = *q++;
        }
        if (c > 0xFFFF || (c & 0xF800) == 0xD800) goto done;
        switch (to) {
        case 2: bos_put_le16 (o, (uint16_t) c); o += 2; break;
        case -2: bos_put_be16 (o, (uint16_t) c); o += 2; break;
        case 4: bos_put_le32 (o, c); o += 4; break;
        case -4: bos_put_be32 (o, c); o += 4; break;
        case BIC_UTF8:
            if (c < 0x80) *o++ = (unsigned char) c;
            else {
                if (c < 0x800) *o++ = 0xC0 | c >> 6;
                else {
                    *o++ = 0xE0 | c >> 12;
                    *o++ = 0x80 | (c >> 6 & 0x3F);
                }
                *o++ = 0x80 | (c & 0x3F);
            }
            break;
        case BIC_LATIN1:
            if (c >= 0x100) goto done;
            *o++ = (unsigned char) c;
            break;
        default: {
            size_t at = c % (sizeof bic_known.to / sizeof *bic_known.to);
            if (bic_known.to[at].cp != c || !bic_known.to[at].n) goto done;
            memcpy (o, bic_known.to[at].b, 4);
            o += bic_known.to[at].n;
        }
        }
        p = q;
    }
done:
    return o > out && bic_put (st, out, (size_t) (o - out)) < 0 ? -1 : p - start;
}

/* Convert one input. Returns 0, 1 (stopped on bad input), 2 (write error),
   3 (truncated at the end: glibc reports it, with -c too, drops the partial
   character and goes on with the next input). Positions count from the
   start of this input, as glibc's do. */
static int
bic_convert (bic_state *st, const unsigned char *p, size_t n)
{
    size_t i = 0;
    int from = 0, to = 0;
    st->in_order = 0;
    while (i < n) {
        uint32_t cp;
        size_t used = 0;
        /* The first character finds the order and writes the mark for it. */
        if (!from) from = bic_kind_of (st, 1, n - i);
        if (!to) to = bic_kind_of (st, 0, n - i);
        if (from && to) {
            ssize_t done = bic_quick (st, p + i, n - i, from, to);
            if (done < 0) return 2;
            if (done) { i += (size_t) done; continue; }
        }
        int d = bic_decode (st, p + i, n - i, &cp, &used);
        if (d == 3) { i += used; continue; }   /* shift bytes or byte order mark */
        if (d == 2) {
            fflush (st->out);
            /* glibc: after //IGNORE dropped a character the output cannot
               hold, a truncated end is bad input. */
            if (st->ignore && !st->omit && st->enc_dropped) {
                builtin_error ("illegal input sequence at position %llu", (unsigned long long) i);
                return 1;
            }
            builtin_error ("incomplete character or shift sequence at end of buffer");
            return 3;
        }
        if (d == 1) {
            if (st->omit || st->ignore) {
                st->failed = 1;
                i += used ? used : 1;   /* UTF-7, GBK, SJIS: the whole bad sequence */
                continue;
            }
            fflush (st->out);
            builtin_error ("illegal input sequence at position %llu", (unsigned long long) i);
            return 1;
        }
        if ((from == BIC_ASCII || from == BIC_OTHER) && used == 2 && p[i] >= 0x80 && cp < 0xFFFF) {
            uint16_t bytes = (uint16_t) (p[i] << 8 | p[i + 1]);
            size_t at = bytes % (sizeof bic_known.pair / sizeof *bic_known.pair);
            bic_known.pair[at].bytes = bytes;
            bic_known.pair[at].cp = (uint16_t) cp;
        }
        st->puts = 0;
        int e = bic_encode (st, cp);
        if (e < 0) return 2;
        if (!e && (to == BIC_ASCII || to == BIC_OTHER) && st->puts == 1 && st->last_n && cp <= 0xFFFF) {
            size_t at = cp % (sizeof bic_known.to / sizeof *bic_known.to);
            bic_known.to[at].cp = (uint16_t) cp;
            bic_known.to[at].n = (unsigned char) st->last_n;
            memcpy (bic_known.to[at].b, st->last, sizeof st->last);
        }
        if (e == 1) {
            if (st->omit || st->ignore) { st->failed = st->enc_dropped = 1; i += used; continue; }
            fflush (st->out);
            builtin_error ("illegal input sequence at position %llu", (unsigned long long) i);
            return 1;
        }
        i += used;
    }
    return 0;
}

/* Return a stateful libc encoder to its initial shift state. */
static int
bic_libc_end (bic_state *st)
{
    unsigned char o[32];
    char *op = (char *) o;
    size_t ol = sizeof o;
    if (iconv (st->ecd, NULL, NULL, &op, &ol) == (size_t) -1) return 0;
    return sizeof o - ol ? bic_put (st, o, sizeof o - ol) : 0;
}

/* Shift an ISO-2022 output back to ASCII. glibc does so after an
   unconvertible character too. */
static int
bic_iso2022_end (bic_state *st)
{
    if (!st->iso_out) return 0;
    st->iso_out = 0;
    return st->to == CS_ISO2022KR ? bic_put (st, "\017", 1) : bic_put (st, "\033(B", 3);
}

static void
bic_close_cds (bic_state *st)
{
    iconv_t *cds[] = { &st->dcd, &st->ecd, &st->probe, &st->rcd };
    for (size_t i = 0; i < sizeof cds / sizeof cds[0]; i++)
        if (*cds[i] != (iconv_t) -1) { iconv_close (*cds[i]); *cds[i] = (iconv_t) -1; }
}

static int
bic_name_cmp (const void *a, const void *b)
{
    return strverscmp (*(const char *const *) a, *(const char *const *) b);
}

/* Sorted as glibc's iconv -l sorts: one NAME// per line into a pipe or
   file, and a wrapped comma-separated list under a heading on a terminal
   (a6-063). */
static void
bic_list (void)
{
    enum { NB = sizeof bic_names / sizeof bic_names[0],
           NL = sizeof bic_libc_names / sizeof bic_libc_names[0],
           NA = sizeof bic_libc_aliases / sizeof bic_libc_aliases[0] };
    const char *names[NB + NL + NA];
    size_t N = 0;
    for (size_t i = 0; i < NB; i++)
        names[N++] = bic_names[i].name;
    for (size_t i = 0; i < NL; i++)
        if (bic_libc_usable (bic_libc_names[i]))
            names[N++] = bic_libc_names[i];
    for (size_t i = 0; i < NA; i++)
        if (bic_libc_usable (bic_libc_aliases[i].name))
            names[N++] = bic_libc_aliases[i].alias;
    qsort (names, N, sizeof names[0], bic_name_cmp);
    if (!isatty (fileno (stdout))) {
        for (size_t i = 0; i < N; i++)
            printf ("%s//\n", names[i]);
        return;
    }
    puts ("The following list contains the supported coded character sets.");
    puts ("Each name below can be given to -f and -t.");
    puts ("");
    size_t col = 2;
    fputs ("  ", stdout);
    for (size_t i = 0; i < N; i++) {
        size_t len = strlen (names[i]);
        if (i) {
            if (col + len + 2 > 80) {
                fputs (",\n  ", stdout);
                col = 2;
            } else {
                fputs (", ", stdout);
                col += 2;
            }
        }
        fputs (names[i], stdout);
        col += len;
    }
    putchar ('\n');
}

/* glibc argp's short synopsis (iconv --usage). -? is --help. */
static const char iconv_usage_text[] =
    "Usage: iconv [-lcs?V] [-f NAME] [-t NAME] [-o FILE] [--from-code=NAME]\n"
    "            [--to-code=NAME] [--list] [--output=FILE] [--silent] [--verbose]\n"
    "            [--help] [--usage] [--version] [FILE...]\n";

/* glibc iconv's (argp's) usage-error tail, naming the command as invoked. */
static void
iconv_try_help (void)
{
    const char *name = bos_shim_prog_name ("iconv");
    fflush (stdout);
    fprintf (stderr, "Try `%s --help' or `%s --usage' for more information.\n", name, name);
}

enum { ICONV_USAGE = BOS_OPT_FIRST, ICONV_BUFFER };

static int
iconv_main (bos_getopt *g)
{
    const char *from = "", *to = "", *output = NULL;
    int omit = 0, list_only = 0, verbose = 0;
    int opt;

    g->no_hint = 1;
    while ((opt = bos_getopt_next (g)) != -1)
        switch (opt) {
        case 'f': from = g->optarg; break;
        case 't': to = g->optarg; break;
        case 'o': output = g->optarg; break;
        case 'c': omit = 1; break;
        case 'l': list_only = 1; break;
        case 'v': verbose = 1; break;
        case 's': break;        /* glibc still reports errors */
        case ICONV_BUFFER: {    /* undocumented; only checked here */
            long size = strtol (g->optarg, NULL, 10);
            if (size <= 0 || size > INT_MAX) {
                builtin_error ("invalid buffer size: %s", g->optarg);
                return 1;
            }
            break;
        }
        case ICONV_USAGE: fputs (iconv_usage_text, stdout); return EXECUTION_SUCCESS;
        case BOS_OPT_HELP: builtin_help (); return EXECUTION_SUCCESS;
        case 'V':
        case BOS_OPT_VERSION: puts ("iconv (bash-os) 0.1.5"); return EXECUTION_SUCCESS;
        default:                /* -? is --help, or it was an error */
            if (g->word[1] != '-' && g->optopt == '?') { builtin_help (); return EXECUTION_SUCCESS; }
            iconv_try_help ();
            return 64;
        }
    if (list_only) { bic_list (); return fflush (stdout) == EOF ? 1 : EXECUTION_SUCCESS; }

    bic_state st;
    memset (&st, 0, sizeof st);
    memset (bic_known.to, 0, sizeof bic_known.to);
    st.dcd = st.ecd = st.probe = st.rcd = (iconv_t) -1;
    int bad_from = bic_lookup (from, &st.from, NULL, NULL, st.from_name, &st.from_kind) < 0;
    int bad_to = bic_lookup (to, &st.to, &st.translit, &st.ignore, st.to_name, &st.to_kind) < 0;
    if (!bad_from && st.from == CS_LIBC
        && (st.dcd = iconv_open ("UTF-32LE", st.from_name)) == (iconv_t) -1)
        bad_from = 1;
    /* ISO-2022-KR goes through the C library's EUC-KR (musl has no
       ISO-2022-KR, and no EUC-KR encoder: invert its decoder). */
    if (!bad_from && st.from == CS_ISO2022KR
        && (st.dcd = iconv_open ("UTF-32LE", "EUC-KR")) == (iconv_t) -1)
        bad_from = 1;
    if (!bad_to && st.to == CS_ISO2022KR) {
        st.rcd = iconv_open ("UTF-32LE", "EUC-KR");
        if (st.rcd != (iconv_t) -1) st.rev = bic_libc_rev_build ("EUC-KR", BIC_K_NONE);
        if (!st.rev) bad_to = 1;
    }
    if (!bad_to && st.to == CS_LIBC) {
        /* ISO-2022-JP is written here, with JIS X 0208 from EUC-JP. */
        const char *enc = st.to_kind == BIC_K_ISO2022JP ? "EUC-JP" : st.to_name;
        st.ecd = iconv_open (enc, "UTF-32LE");
        if (st.ecd != (iconv_t) -1) st.probe = iconv_open (enc, "UTF-32LE");
        if (st.ecd == (iconv_t) -1 || st.probe == (iconv_t) -1) {
            /* No libc encoder: invert the decoder. */
            st.rcd = iconv_open ("UTF-32LE", st.to_name);
            if (st.rcd != (iconv_t) -1) st.rev = bic_libc_rev_build (st.to_name, st.to_kind);
            if (!st.rev) bad_to = 1;
        }
    }
    if (bad_from || bad_to) {
        if (bad_from && bad_to)
            builtin_error ("conversions from `%.*s' and to `%.*s' are not supported",
                           (int) strcspn (from, "/"), from, (int) strcspn (to, "/"), to);
        else if (bad_from)
            builtin_error ("conversion from `%.*s' is not supported", (int) strcspn (from, "/"), from);
        else
            builtin_error ("conversion to `%.*s' is not supported", (int) strcspn (to, "/"), to);
        iconv_try_help ();
        bic_close_cds (&st);
        return 1;
    }
    st.omit = omit;
    const char *codeset = nl_langinfo (CODESET);
    st.utf8_locale = codeset && (!strcasecmp (codeset, "UTF-8") || !strcasecmp (codeset, "UTF8"));

    int rc = 0;
    static char *standard_input[] = { "-", NULL };
    char **files = g->noperands ? g->operands : standard_input;
    if (!g->noperands) verbose = 0;
    /* Defer writing a named destination until all its inputs are read:
       -o may name any input, even through another link. */
    int named_output = output && strcmp (output, "-");
    char *converted = NULL;
    size_t converted_len = 0;
    st.out = named_output ? open_memstream (&converted, &converted_len) : stdout;
    if (!st.out) { builtin_error ("out of memory"); bic_close_cds (&st); return 1; }
    int write_failed = 0, missing = 0, unread = 0, broken = 0;
    /* glibc writes the ISO-2022-KR header first, even for empty input. */
    if (st.to == CS_ISO2022KR && bic_put (&st, "\033$)C", 4) < 0) write_failed = 1;

    for (int i = 0; files[i]; i++) {
        if (verbose) fprintf (stderr, "%s:\n", files[i]);
        int fd = strcmp (files[i], "-") ? open (files[i], O_RDONLY | O_CLOEXEC) : STDIN_FILENO;
        if (fd < 0) { builtin_error ("cannot open input file `%s': %s", files[i], strerror (errno)); rc = 1; missing = 1; continue; }
        size_t len;
        unsigned char *data = (unsigned char *) bos_read_all (fd, 0, &len);
        if (!data) { builtin_error ("error while reading the input: %s", strerror (errno)); rc = unread = 1; }
        if (fd != STDIN_FILENO) close (fd);
        if (!data) break;       /* what came before it is still written */
        int c = write_failed ? 2 : bic_convert (&st, data, len);
        free (data);
        if (c == 3) { rc = broken = 1; st.failed = 0; continue; }   /* glibc: no //IGNORE report then */
        if (c == 2) { builtin_error ("conversion stopped due to problem in writing the output: %s", strerror (errno ? errno : EIO)); write_failed = 1; }
        if (c) { rc = 1; broken = c != 2; break; }
        /* glibc reports //IGNORE drops at the end of the input that had
           them, at its end position, and stops there. */
        if (st.failed && st.ignore && !omit) {
            fflush (st.out);
            builtin_error ("illegal input sequence at position %llu", (unsigned long long) len);
            rc = broken = 1;
            break;
        }
    }
    /* glibc returns the output to its initial state however the input
       ended: after bad or truncated input and unreadable files too. */
    if (!write_failed && bic_iso2022_end (&st) < 0) {
        builtin_error ("conversion stopped due to problem in writing the output: %s", strerror (errno ? errno : EIO));
        rc = 1;
        write_failed = 1;
    }
    if (!write_failed && st.to == CS_UTF7 && bic_utf7_end (&st, 1) < 0) {
        builtin_error ("conversion stopped due to problem in writing the output: %s", strerror (errno ? errno : EIO));
        rc = 1;
        write_failed = 1;
    }
    if (!write_failed && st.ecd != (iconv_t) -1 && bic_libc_end (&st) < 0) {
        builtin_error ("conversion stopped due to problem in writing the output: %s", strerror (errno ? errno : EIO));
        rc = 1;
        write_failed = 1;
    }
#ifdef BASHOS_ICONV_OMIT_SUCCEEDS
    if (omit) st.failed = 0;
#endif
    if (rc == 0 && st.failed) rc = 1;
    if (named_output) {
        if (fclose (st.out) == EOF) {
            builtin_error ("conversion stopped due to problem in writing the output: %s", strerror (errno));
            free (converted);
            bic_close_cds (&st);
            return 1;
        }
        /* When an input could not be opened, a file that is there keeps its
           text, whatever the other inputs gave; a new one gets that. So does
           one for which nothing could be read: it may be the input. */
        if ((unread && !converted_len) || bos_program_is_dead ()) missing = 1;
        /* A conversion that broke off has only the beginning: an input that is
           the output as well stays as it is. */
        struct stat to_st, in_st;
        int there = stat (output, &to_st) == 0;
        if (broken && there)
            for (int i = 0; files[i]; i++)
                if ((strcmp (files[i], "-") ? stat (files[i], &in_st) : fstat (STDIN_FILENO, &in_st)) == 0
                    && in_st.st_dev == to_st.st_dev && in_st.st_ino == to_st.st_ino) {
                    missing = 1;
                    break;
                }
        int out = open (output, O_WRONLY | O_CREAT | O_CLOEXEC | (missing ? 0 : O_TRUNC), 0666);
        FILE *dest = out < 0 ? NULL : fdopen (out, "wb");
        if (missing && (there || bos_program_is_dead ())) converted_len = 0;
        if (!dest) { builtin_error ("cannot open output file: %s", strerror (errno)); rc = 1; }
        else {
            int failed = fwrite (converted, 1, converted_len, dest) != converted_len;
            if (fclose (dest) == EOF || failed) { builtin_error ("conversion stopped due to problem in writing the output: %s", strerror (errno ? errno : EIO)); rc = 1; }
        }
        free (converted);
    } else if (fflush (stdout) == EOF || ferror (stdout)) {
        if (!write_failed)
            builtin_error ("conversion stopped due to problem in writing the output: %s", strerror (errno ? errno : EIO));
        clearerr (stdout);
        rc = 1;
    }
    bic_close_cds (&st);
    return rc;
}

int
iconv_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "from-code", BOS_REQ_ARG, 'f' },
        { "to-code", BOS_REQ_ARG, 't' },
        { "list", BOS_NO_ARG, 'l' },
        { "output", BOS_REQ_ARG, 'o' },
        { "silent", BOS_NO_ARG, 's' },
        { "verbose", BOS_NO_ARG, 'v' },
        { "buffer-size", BOS_REQ_ARG, ICONV_BUFFER },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "usage", BOS_NO_ARG, ICONV_USAGE },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;

    bos_getopt_init (&g, "iconv", "f:t:o:csl?V", longopts, list);
    int rc = iconv_main (&g);
    bos_getopt_free (&g);
    return rc;
}

char *iconv_doc[] = {
    "Convert text from one character set to another.",
    "",
    "    iconv [-c] [-s] [-f FROM] [-t TO[//TRANSLIT][//IGNORE]] [-o FILE] [FILE...]",
    "    iconv -l",
    "",
    "    -f, --from-code=NAME   input charset (default: the locale's)",
    "    -t, --to-code=NAME     output charset; //TRANSLIT approximates and",
    "                           //IGNORE drops characters it cannot hold",
    "    -c                     drop characters that cannot be converted",
    "    -o, --output=FILE      write to FILE",
    "        --verbose          report each named input on standard error",
    "    -s, --silent           accepted; errors are still reported, as in glibc",
    "    -l, --list             list the supported charsets",
    "    -?, --help             print this help and exit",
    "        --usage            print a short usage message and exit",
    "",
    "Charsets: UTF-7, UTF-8, ASCII, ISO-8859-1, ISO-8859-2, ISO-8859-15, CP437, CP1251, CP1252, SHIFT_JIS,",
    "MACINTOSH, MAC-UK, IBM852, IBM037, IBM500, IBM1047, IBM273, EBCDIC-US,",
    "ISO-2022-KR, UTF-16[LE|BE],",
    "UCS-2[LE|BE], UTF-32[LE|BE], UCS-4 and common aliases, plus the sets the",
    "C library's iconv reads, such as KOI8-R, ISO-8859-5, CP866, EUC-JP,",
    "ISO-2022-JP, GBK, GB18030, BIG5 and EUC-KR (iconv -l lists them).",
    (char *)NULL
};

struct builtin iconv_struct = {
    "iconv",
    iconv_builtin,
    BUILTIN_ENABLED,
    iconv_doc,
    "iconv [-cs] [-f FROM] [-t TO] [-o FILE] [FILE...]",
    0
};
