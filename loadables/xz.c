/* SPDX-License-Identifier: MIT AND 0BSD */
/* Block scheduling, filter selection, index decoding, file handling and
   messages adapted from XZ Utils 5.8.1, src/xz/{args,coder,file_io,
   hardware,list,main,message,options,util}.c by Lasse Collin and Jia Tan
   (0BSD).

Permission to use, copy, modify, and/or distribute this
software for any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL
THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
*/
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <lzma.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <limits.h>
#include "lzma-older.h"
#include "xz-name.h"
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "rename-noreplace.h"
#include "temp-files.h"
#include "utility-signal.h"
#include "write-all.h"

extern char *this_command_name;
extern volatile sig_atomic_t interrupt_state, terminating_signal;

enum { XF_AUTO, XF_XZ, XF_LZMA, XF_LZIP, XF_RAW };
enum { XM_COMPRESS, XM_DECOMPRESS, XM_TEST, XM_LIST };
enum {
    XO_LZMA1 = BOS_OPT_FIRST, XO_LZMA2, XO_DELTA, XO_BCJ, XO_FILTERS = XO_BCJ + 10, XO_FILTERS_HELP = XO_FILTERS + 10,
    XO_BLOCK_SIZE = XO_BCJ + 32, XO_SINGLE, XO_NO_SPARSE, XO_IGNORE_CHECK, XO_FILES, XO_FILES0,
    XO_MEM_COMPRESS, XO_MEM_DECOMPRESS, XO_MEM_MT, XO_INFO_MEMORY, XO_ROBOT, XO_NO_ADJUST,
    XO_FLUSH, XO_NO_SYNC, XO_BLOCK_LIST
};

struct xz_part {
    uint64_t size;
    unsigned chain;
};

struct xz_opt {
    int mode, format, to_stdout, keep, force, quiet, verbose, no_warn, robot;
    int single_stream, ignore_check, no_adjust;
    uint32_t preset;
    lzma_check check;
    int no_sparse, no_sync, string_filters;
    uint64_t flush_ms;
    struct xz_part *parts;
    size_t count;
    lzma_filter extra[9][LZMA_FILTERS_MAX + 1];
    unsigned defined;
    FILE *names;
    int names_stdin;
    uint32_t threads;           /* 0 is one per processor */
    int threads_auto, threads_mt;
    uint64_t block_size, mem_compress, mem_decompress, mem_threads;
    const char *suffix;
    lzma_filter chain[LZMA_FILTERS_MAX + 1];
    int filters;
    const char *files_from;
    int files_nul;
    int nfiles;                 /* for the "(1/2)" headings */
    int index;
};

/* One name per filter, in the order of the option values from XO_BCJ. */
static const lzma_vli xz_bcj[] = {
    LZMA_FILTER_X86, LZMA_FILTER_POWERPC, LZMA_FILTER_IA64, LZMA_FILTER_ARM,
    LZMA_FILTER_ARMTHUMB, LZMA_FILTER_SPARC, LZMA_FILTER_ARM64, LZMA_FILTER_RISCV
};

static lzma_filter *xz_chain(struct xz_opt *o, unsigned slot)
{
    return slot ? o->extra[slot - 1] : o->chain;
}

/* Status 2 is a warning, which a later error outranks. */
static int xz_merge(int rc, int one)
{
    return rc == 1 || one == 1 ? 1 : one > rc ? one : rc;
}

static int xz_warn(const struct xz_opt *o, const char *fmt, ...)
{
    char text[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (o->quiet < 1)
        builtin_error("%s", text);
    return o->no_warn ? 0 : 2;
}

static int xz_fail(const struct xz_opt *o, const char *fmt, ...)
{
    char text[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (o->quiet < 2)
        builtin_error("%s", text);
    return 1;
}

static const char *xz_text(lzma_ret ret)
{
    switch (ret) {
    case LZMA_FORMAT_ERROR: return "File format not recognized";
    case LZMA_OPTIONS_ERROR: return "Unsupported options";
    case LZMA_DATA_ERROR: return "Compressed data is corrupt";
    case LZMA_BUF_ERROR: return "Unexpected end of input";
    case LZMA_MEM_ERROR: return "Cannot allocate memory";
    case LZMA_MEMLIMIT_ERROR: return "Memory usage limit reached";
    case LZMA_UNSUPPORTED_CHECK: return "Unsupported type of integrity check; not verifying file integrity";
    default: return "Internal error (bug)";
    }
}

/* ---- sizes ---- */

/* "80 B", "106.3 KiB". WITH_BYTES adds the exact count after a rounded one. */
static const char *xz_size(char *out, size_t room, uint64_t v, int with_bytes)
{
    static const char *const units[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    if (v < 10000) {
        snprintf(out, room, "%'llu B", (unsigned long long)v);
        return out;
    }
    double d = (double)v;
    int unit = 0;
    do {
        d /= 1024;
        unit++;
    } while (d > 9999.9 && unit < 4);
    int n = snprintf(out, room, "%'.1f %s", d, units[unit]);
    if (with_bytes && n > 0 && (size_t)n < room)
        snprintf(out + n, room - (size_t)n, " (%'llu B)", (unsigned long long)v);
    return out;
}

static const char *xz_mib(char *out, size_t room, uint64_t v)
{
    uint64_t mib = (v >> 20) + ((v & 0xFFFFF) != 0);
    if (v < (UINT64_C(1) << 20))
        snprintf(out, room, "%'llu B", (unsigned long long)v);
    else
        snprintf(out, room, "%'llu MiB", (unsigned long long)mib);
    return out;
}

/* The memory that something needs is given in whole MiB, rounded upwards. */
static const char *xz_need(char *out, size_t room, uint64_t v)
{
    snprintf(out, room, "%'llu MiB", (unsigned long long)((v >> 20) + ((v & 0xFFFFF) != 0)));
    return out;
}

static const char *xz_ratio(char *out, size_t room, uint64_t packed, uint64_t plain)
{
    double r = plain ? (double)packed / (double)plain : 0;
    if (!plain || r > 9.999)
        snprintf(out, room, "---");
    else
        snprintf(out, room, "%.3f", r);
    return out;
}

static uint64_t xz_physmem(void)
{
    uint64_t bytes = lzma_physmem();
    return bytes ? bytes : UINT64_C(128) << 20;
}

static uint32_t xz_cpus(void)
{
    uint32_t n = lzma_cputhreads();
    return n ? n : 1;
}

/* A number with an optional k, M or G (powers of 1024). NAME, when given,
   is the option the range error names. */
static int xz_number(const struct xz_opt *o, const char *text, const char *name, uint64_t min, uint64_t max, uint64_t *out)
{
    const char *p = text;
    uint64_t v = 0;
    while (*p == ' ' || *p == '\t')
        p++;
    if (!strcmp(p, "max")) {
        *out = max;
        return 0;
    }
    if (*p < '0' || *p > '9') {
        xz_fail(o, "%s: Value is not a non-negative decimal integer", p);
        return -1;
    }
    int over = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (v > (UINT64_MAX - (unsigned)(*p - '0')) / 10)
            over = 1;
        else
            v = v * 10 + (uint64_t)(*p - '0');
    }
    if (*p) {
        int shift = *p == 'k' || *p == 'K' ? 10 : *p == 'm' || *p == 'M' ? 20 : *p == 'g' || *p == 'G' ? 30 : 0;
        const char *rest = p + 1;
        if (!shift || (*rest && strcmp(rest, "i") && strcmp(rest, "iB") && strcmp(rest, "B"))) {
            xz_fail(o, "%s: Invalid multiplier suffix", p);
            xz_fail(o, "Valid suffixes are 'KiB' (2^10), 'MiB' (2^20), and 'GiB' (2^30).");
            return -1;
        }
        if (v > UINT64_MAX >> shift)
            over = 1;
        else
            v <<= shift;
    }
    if (over || v < min || v > max) {
        xz_fail(o, "Value of the option '%s' must be in the range [%llu, %llu]", name,
                      (unsigned long long)min, (unsigned long long)max);
        return -1;
    }
    *out = v;
    return 0;
}

/* A memory limit: a size, or a percentage of physical memory. 0 is none. */
static int xz_limit(const struct xz_opt *o, const char *text, const char *name, uint64_t *out)
{
    size_t n = strlen(text);
    uint64_t v;
    if (n && text[n - 1] == '%') {
        char *copy = strndup(text, n - 1);
        char percent[48];
        snprintf(percent, sizeof percent, "%s%%", name);
        int bad = !copy || xz_number(o, copy, percent, 1, 100, &v) < 0;
        free(copy);
        if (bad)
            return -1;
        v = xz_physmem() * v / 100;
    } else if (xz_number(o, text, name, 0, UINT64_MAX, &v) < 0)
        return -1;
    *out = v ? v : UINT64_MAX;
    return 0;
}

/* What decoding in several threads may use: a quarter of the memory unless
   an option says otherwise, and never more than decoding may use at all. */
static uint64_t xz_thread_limit(const struct xz_opt *o)
{
    uint64_t v = o->mem_threads == UINT64_MAX ? xz_physmem() / 4 : o->mem_threads;
    return v < o->mem_decompress ? v : o->mem_decompress;
}

/* ---- filter options ---- */

static int xz_word(const struct xz_opt *o, const char *value, const char *const *names, const int *vals, uint32_t *out)
{
    for (int i = 0; names[i]; i++)
        if (!strcmp(value, names[i])) {
            *out = (uint32_t)vals[i];
            return 0;
        }
    xz_fail(o, "%s: Invalid option value", value);
    return -1;
}

/* Take the next NAME=VALUE of a comma-separated list. 1 found, 0 end, -1 bad. */
static int xz_pair(const struct xz_opt *o, const char *original, char **at, char **name, char **value)
{
    while (**at == ',')
        ++*at;
    if (!**at)
        return 0;
    *name = *at;
    char *comma = strchr(*at, ',');
    if (comma)
        *comma = 0;
    *at = comma ? comma + 1 : *at + strlen(*at);
    *value = strchr(*name, '=');
    if (!*value || !(*value)[1]) {
        xz_fail(o, "%s: Options must be 'name=value' pairs separated with commas", xz_shown(original));
        return -1;
    }
    *(*value)++ = 0;
    return 1;
}

static int xz_lzma_options(const struct xz_opt *o, const char *arg, char *text, lzma_options_lzma *l)
{
    static const char *const modes[] = { "fast", "normal", NULL };
    static const int mode_vals[] = { LZMA_MODE_FAST, LZMA_MODE_NORMAL };
    static const char *const finders[] = { "hc3", "hc4", "bt2", "bt3", "bt4", NULL };
    static const int finder_vals[] = { LZMA_MF_HC3, LZMA_MF_HC4, LZMA_MF_BT2, LZMA_MF_BT3, LZMA_MF_BT4 };
    char *name, *value;
    int got;
    while ((got = xz_pair(o, arg, &text, &name, &value)) > 0) {
        uint64_t v;
        uint32_t w;
        if (!strcmp(name, "preset")) {
            uint32_t preset = 99;
            const char *p = value;
            if (*p >= '0' && *p <= '9' && (!p[1] || (p[1] == 'e' && !p[2])))
                preset = (uint32_t)(*p - '0') | (p[1] ? LZMA_PRESET_EXTREME : 0);
            if (preset == 99 || lzma_lzma_preset(l, preset)) {
                xz_fail(o, "Unsupported LZMA1/LZMA2 preset: %s", value);
                return -1;
            }
        } else if (!strcmp(name, "dict")) {
            if (xz_number(o, value, name, LZMA_DICT_SIZE_MIN, (UINT32_C(1) << 30) + (UINT32_C(1) << 29), &v) < 0)
                return -1;
            l->dict_size = (uint32_t)v;
        } else if (!strcmp(name, "lc") || !strcmp(name, "lp") || !strcmp(name, "pb")) {
            if (xz_number(o, value, name, 0, 4, &v) < 0)
                return -1;
            *(name[1] == 'c' ? &l->lc : name[0] == 'l' ? &l->lp : &l->pb) = (uint32_t)v;
        } else if (!strcmp(name, "nice")) {
            if (xz_number(o, value, name, 2, 273, &v) < 0)
                return -1;
            l->nice_len = (uint32_t)v;
        } else if (!strcmp(name, "depth")) {
            if (xz_number(o, value, name, 0, UINT32_MAX, &v) < 0)
                return -1;
            l->depth = (uint32_t)v;
        } else if (!strcmp(name, "mode")) {
            if (xz_word(o, value, modes, mode_vals, &w) < 0)
                return -1;
            l->mode = (lzma_mode)w;
        } else if (!strcmp(name, "mf")) {
            if (xz_word(o, value, finders, finder_vals, &w) < 0)
                return -1;
            l->mf = (lzma_match_finder)w;
        } else {
            xz_fail(o, "%s: Invalid option name", name);
            return -1;
        }
    }
    if (got < 0)
        return -1;
    if (l->lc + l->lp > LZMA_LCLP_MAX) {
        xz_fail(o, "The sum of lc and lp must not exceed 4");
        return -1;
    }
    return 0;
}

static void xz_drop_filters(struct xz_opt *o)
{
    for (int i = 0; i < o->filters; i++)
        free(o->chain[i].options);
    o->filters = o->string_filters = 0;
    o->chain[0].id = LZMA_VLI_UNKNOWN;
}

static int xz_add_filter(struct xz_opt *o, int c, const char *arg)
{
    char *text = strdup(arg ? arg : ""), *at = text, *name, *value;
    void *options = NULL;
    lzma_vli id;
    int got;
    uint64_t v;
    if (!text)
        goto memory;
    if (o->filters == LZMA_FILTERS_MAX) {
        xz_fail(o, "Maximum number of filters is four");
        goto bad;
    }
    if (o->string_filters)
        xz_drop_filters(o);
    o->preset = LZMA_PRESET_DEFAULT;
    if (c == XO_LZMA1 || c == XO_LZMA2) {
        lzma_options_lzma *l = calloc(1, sizeof *l);
        if (!l)
            goto memory;
        options = l;
        lzma_lzma_preset(l, LZMA_PRESET_DEFAULT);
        if (xz_lzma_options(o, arg, text, l) < 0)
            goto bad;
        id = c == XO_LZMA1 ? LZMA_FILTER_LZMA1 : LZMA_FILTER_LZMA2;
    } else if (c == XO_DELTA) {
        lzma_options_delta *d = calloc(1, sizeof *d);
        if (!d)
            goto memory;
        options = d;
        d->type = LZMA_DELTA_TYPE_BYTE;
        d->dist = LZMA_DELTA_DIST_MIN;
        while ((got = xz_pair(o, arg, &at, &name, &value)) > 0) {
            if (strcmp(name, "dist")) {
                xz_fail(o, "%s: Invalid option name", name);
                goto bad;
            }
            if (xz_number(o, value, name, LZMA_DELTA_DIST_MIN, LZMA_DELTA_DIST_MAX, &v) < 0)
                goto bad;
            d->dist = (uint32_t)v;
        }
        if (got < 0)
            goto bad;
        id = LZMA_FILTER_DELTA;
    } else {
        lzma_options_bcj *b = NULL;
        while ((got = xz_pair(o, arg, &at, &name, &value)) > 0) {
            if (strcmp(name, "start")) {
                xz_fail(o, "%s: Invalid option name", name);
                goto bad;
            }
            if (xz_number(o, value, name, 0, UINT32_MAX, &v) < 0)
                goto bad;
            if (!b && !(options = b = calloc(1, sizeof *b)))
                goto memory;
            b->start_offset = (uint32_t)v;
        }
        if (got < 0)
            goto bad;
        id = xz_bcj[c - XO_BCJ];
    }
    o->chain[o->filters].id = id;
    o->chain[o->filters++].options = options;
    o->chain[o->filters].id = LZMA_VLI_UNKNOWN;
    o->chain[o->filters].options = NULL;
    free(text);
    return 0;
memory:
    xz_fail(o, "%s", strerror(ENOMEM));
bad:
    free(options);
    free(text);
    return -1;
}

/* A missing entry repeats the preceding one. The last entry repeats
   indefinitely, with a final zero meaning all remaining bytes. */
static int xz_blocks(struct xz_opt *o, const char *arg)
{
    if (!*arg || *arg == ',')
        return xz_fail(o, "%s: Invalid argument to --block-list", arg);
    size_t count = 1;
    for (const char *p = arg; *p; p++)
        count += *p == ',';
    free(o->parts);
    o->parts = calloc(count, sizeof *o->parts);
    char *copy = strdup(arg), *at = copy;
    int rc = 1;
    if (!copy || !o->parts) {
        xz_fail(o, "%s", strerror(ENOMEM));
        goto out;
    }
    for (size_t i = 0; i < count; i++) {
        char *p = strsep(&at, ",");
        struct xz_part *part = &o->parts[i];
        if (!*p) {
            *part = part[-1];
            continue;
        }
        if (*p >= '0' && *p <= '9' && p[1] == ':') {
            if (!p[2]) {
                xz_fail(o, "In --block-list, block size is missing after filter chain number '%c:'", *p);
                goto out;
            }
            part->chain = (unsigned)(*p - '0');
            p += 2;
        }
        if (xz_number(o, p, "block-list", 0, UINT64_MAX, &part->size))
            goto out;
        if (!part->size) {
            if (i + 1 != count) {
                xz_fail(o, "0 can only be used as the last element in --block-list");
                goto out;
            }
            part->size = UINT64_MAX;
        }
    }
    o->count = count;
    rc = 0;
out:
    free(copy);
    return rc;
}

static int xz_filters(struct xz_opt *o, unsigned slot, const char *arg)
{
    lzma_filter *chain = xz_chain(o, slot);
    if (!slot) {
        xz_drop_filters(o);
        o->preset = LZMA_PRESET_DEFAULT;
    } else if (o->defined & (1U << slot)) {
        lzma_filters_free(chain, NULL);
        o->defined &= ~(1U << slot);
    }
    int at = 0;
    const char *bad = lzma_str_to_filters(arg, &at, chain, slot ? 0 : LZMA_STR_ALL_FILTERS, NULL);
    if (bad) {
        xz_fail(o, "Error in --filters%s=FILTERS option:", slot ? (char[2]){ '0' + slot, 0 } : "");
        xz_fail(o, "%s", arg);
        xz_fail(o, "%*s^", at, "");
        return xz_fail(o, "%s", bad);
    }
    if (slot)
        o->defined |= 1U << slot;
    else {
        o->string_filters = 1;
        while (chain[o->filters].id != LZMA_VLI_UNKNOWN)
            o->filters++;
    }
    return 0;
}

/* ---- the coder ---- */

struct xz_job {
    struct xz_opt *o;
    lzma_options_lzma preset;
    lzma_mt mt;
    int use_mt;
    unsigned used;
};

static uint64_t xz_memory(struct xz_job *j, int encode)
{
    uint64_t peak = 0;
    for (unsigned i = 0; i < 10; i++) {
        if (!(j->used & (1U << i)))
            continue;
        lzma_filter *chain = xz_chain(j->o, i);
        lzma_mt mt = j->mt;
        mt.filters = chain;
        uint64_t n = !encode ? lzma_raw_decoder_memusage(chain) :
                     j->use_mt ? lzma_stream_encoder_mt_memusage(&mt) : lzma_raw_encoder_memusage(chain);
        if (n > peak)
            peak = n;
    }
    return peak;
}

static void xz_memory_message(const struct xz_opt *o, uint64_t need, uint64_t limit)
{
    char a[64], b[64];
    if (limit == UINT64_MAX)
        xz_fail(o, "%s of memory is required. The limiter is disabled.", xz_need(a, sizeof a, need));
    else
        xz_fail(o, "%s of memory is required. The limit is %s.", xz_need(a, sizeof a, need),
                xz_mib(b, sizeof b, limit));
}

static int xz_prepare(struct xz_job *j, struct xz_opt *o)
{
    char a[64], b[64], c[64];
    int encode = o->mode == XM_COMPRESS;
    j->o = o;
    if (!encode && o->format != XF_RAW)
        return 0;
    j->used = o->count ? 0 : 1;
    uint64_t largest = 0;
    for (size_t i = 0; i < o->count; i++) {
        j->used |= 1U << o->parts[i].chain;
        if (o->parts[i].size > largest)
            largest = o->parts[i].size;
    }
    for (unsigned i = 1; i < 10; i++)
        if (j->used & ~o->defined & (1U << i))
            return xz_fail(o, "filter chain %u used by --block-list but not specified with --filters%u=", i, i);
    if (j->used & 1) {
        if (!o->filters) {
            if (lzma_lzma_preset(&j->preset, o->preset))
                return xz_fail(o, "Unsupported LZMA1/LZMA2 preset: %u", o->preset & LZMA_PRESET_LEVEL_MASK);
            if (o->format == XF_RAW && !o->quiet) {
                builtin_error("Using a preset in raw mode is discouraged.");
                builtin_error("The exact options of the presets may vary between software versions.");
            }
            o->chain[0].id = o->format == XF_LZMA ? LZMA_FILTER_LZMA1 : LZMA_FILTER_LZMA2;
            o->chain[0].options = &j->preset;
            o->chain[1].id = LZMA_VLI_UNKNOWN;
        }
        if (o->format == XF_LZMA && (o->chain[0].id != LZMA_FILTER_LZMA1 || o->chain[1].id != LZMA_VLI_UNKNOWN))
            return xz_fail(o, "The .lzma format supports only the LZMA1 filter");
        if (o->format == XF_XZ)
            for (int i = 0; i < o->filters; i++)
                if (o->chain[i].id == LZMA_FILTER_LZMA1)
                    return xz_fail(o, "LZMA1 cannot be used with the .xz format");
        if (o->verbose >= 2) {
            char *text = NULL;
            if (lzma_str_from_filters(&text, o->chain, LZMA_STR_ENCODER | LZMA_STR_GETOPT_LONG, NULL) == LZMA_OK) {
                builtin_error("Filter chain: %s", text);
                free(text);
            }
        }
    }
    uint32_t threads = o->threads ? o->threads : xz_cpus();
    int mt = threads > 1 || o->threads_mt || o->threads_auto;
    if (encode && o->flush_ms) {
        for (unsigned i = 0; i < 10; i++)
            if (j->used & (1U << i))
                for (lzma_filter *f = xz_chain(o, i); f->id != LZMA_VLI_UNKNOWN; f++)
                    if (f->id != LZMA_FILTER_LZMA2 && f->id != LZMA_FILTER_DELTA)
                        return xz_fail(o, "Filter chain %u is incompatible with --flush-timeout", i);
        if (mt && !o->quiet)
            builtin_error("Switching to single-threaded mode due to --flush-timeout");
        mt = 0;
    }
    j->use_mt = encode && mt && o->format == XF_XZ;
    j->mt.threads = threads;
    j->mt.check = o->check;
    j->mt.block_size = o->block_size;
    j->mt.timeout = 300;
    if (j->use_mt && !o->block_size) {
        for (unsigned i = 0; i < 10; i++) {
            if (!(j->used & (1U << i)))
                continue;
            uint64_t n = bos_lzma_block_size(xz_chain(o, i));
            if (n == UINT64_MAX)
                return xz_fail(o, "Unsupported options in filter chain %u", i);
            if (n > j->mt.block_size)
                j->mt.block_size = n;
        }
        if (largest && j->mt.block_size > largest)
            j->mt.block_size = largest;
    }
    uint64_t limit = encode ? o->mem_compress : o->mem_decompress;
    uint64_t need = xz_memory(j, encode);
    if (need == UINT64_MAX)
        return xz_fail(o, "Unsupported filter chain or filter options");
    if (o->verbose >= 2) {
        if (j->use_mt)
            builtin_error("Using up to %'u threads.", threads);
        xz_memory_message(o, need, limit);
        if (encode)
            builtin_error("Decompression will need %s of memory.", xz_need(a, sizeof a, xz_memory(j, 0)));
    }
    int automatic = j->use_mt && o->threads_auto && limit == UINT64_MAX;
    if (automatic)
        limit = xz_physmem() / 4;
    if (need <= limit)
        return 0;
    if (j->use_mt) {
        while (j->mt.threads > 1 && need > limit) {
            j->mt.threads--;
            need = xz_memory(j, 1);
        }
        if (need <= limit || automatic) {
            if (o->verbose >= 2) {
                if (need <= limit)
                    builtin_error("Reduced the number of threads from %'u to %'u to not exceed the memory usage limit of %s",
                                  threads, j->mt.threads, xz_need(a, sizeof a, limit));
                else
                    builtin_error("Reduced the number of threads from %'u to one. The automatic memory usage limit of %s "
                                  "is still being exceeded. %s of memory is required. Continuing anyway.",
                                  threads, xz_need(a, sizeof a, limit), xz_need(b, sizeof b, need));
            }
            return 0;
        }
        if (o->no_adjust)
            goto too_small;
        j->use_mt = 0;
        if (!o->quiet)
            builtin_error("Switching to single-threaded mode to not exceed the memory usage limit of %s",
                          xz_need(a, sizeof a, limit));
    }
    if (o->no_adjust || o->format == XF_RAW)
        goto too_small;
    for (unsigned i = 0; i < 10; i++) {
        if (!(j->used & (1U << i)))
            continue;
        lzma_filter *chain = xz_chain(o, i), *last = chain;
        need = lzma_raw_encoder_memusage(chain);
        if (need <= limit)
            continue;
        while (last[1].id != LZMA_VLI_UNKNOWN)
            last++;
        if (last->id != LZMA_FILTER_LZMA1 && last->id != LZMA_FILTER_LZMA2)
            goto too_small;
        lzma_options_lzma *l = last->options;
        uint32_t before = l->dict_size;
        l->dict_size &= ~((1U << 20) - 1);
        while (l->dict_size >= (1U << 20)) {
            need = lzma_raw_encoder_memusage(chain);
            if (need <= limit)
                break;
            l->dict_size -= 1U << 20;
        }
        if (need > limit)
            goto too_small;
        if (!o->quiet) {
            char which[32] = "";
            if (i)
                snprintf(which, sizeof which, " for --filters%u", i);
            builtin_error("Adjusted LZMA%c dictionary size%s from %s to %s to not exceed the memory usage limit of %s",
                          o->format == XF_LZMA ? '1' : '2', which, xz_need(a, sizeof a, before),
                          xz_need(b, sizeof b, l->dict_size), xz_need(c, sizeof c, limit));
        }
    }
    return 0;
too_small:
    xz_fail(o, "Memory usage limit is too low for the given filter setup.");
    xz_memory_message(o, need, limit);
    return 1;
}

static int xz_write_all(int fd, const unsigned char *buf, size_t n)
{
    return bos_write_until(fd, buf, n, bos_stopped) == n ? 0 : -1;
}

/* Fill BUF from FD. *GOT is short only at the end of the input. */
static int xz_read_full(int fd, unsigned char *buf, size_t want, size_t *got)
{
    *got = 0;
    while (*got < want) {
        ssize_t n = read(fd, buf + *got, want - *got);
        if (n < 0) {
            if (errno == EINTR && !bos_stopped ())
                continue;
            return -1;
        }
        if (!n)
            break;
        *got += (size_t)n;
    }
    return 0;
}

#define XZ_CHUNK 65536

struct xz_input {
    int fd;
    int eof;
    size_t have;
    uint64_t size, started;
    const char *dest;
    unsigned char buf[XZ_CHUNK];
};

static int xz_is_xz(const unsigned char *b, size_t n)
{
    return n >= 6 && !memcmp(b, "\3757zXZ\0", 6);
}

static int xz_is_lzip(const unsigned char *b, size_t n)
{
    return n >= 4 && !memcmp(b, "LZIP", 4);
}

/* A .lzma file has no magic. Its header holds the lc/lp/pb byte, a
   dictionary size of 2^n or 2^n + 2^(n-1), and a plausible size. */
static int xz_is_lzma(const unsigned char *b, size_t n)
{
    if (n < 13 || b[0] >= 9 * 5 * 5)
        return 0;
    if (b[0] / 9 % 5 + b[0] % 9 > LZMA_LCLP_MAX)
        return 0;
    uint32_t dict = (uint32_t)b[1] | (uint32_t)b[2] << 8 | (uint32_t)b[3] << 16 | (uint32_t)b[4] << 24;
    if (dict != UINT32_MAX) {
        uint32_t d = dict - 1;
        d |= d >> 2;
        d |= d >> 3;
        d |= d >> 4;
        d |= d >> 8;
        d |= d >> 16;
        if (d + 1 != dict || !dict)
            return 0;
    }
    uint64_t size = 0;
    for (int i = 0; i < 8; i++)
        size |= (uint64_t)b[5 + i] << (8 * i);
    return size == UINT64_MAX || size <= (UINT64_C(1) << 38);
}

/* Set up STRM. Returns 1 to copy the input unchanged, 0 when ready, -1
   after a message. */
static int xz_start(struct xz_job *j, lzma_stream *strm, const struct xz_input *in, const char *name, int *format)
{
    const struct xz_opt *o = j->o;
    lzma_ret ret;
    *format = o->format;
    lzma_filter *chain = xz_chain(j->o, o->count ? o->parts[0].chain : 0);
    j->mt.filters = chain;
    if (o->mode == XM_COMPRESS) {
        if (*format == XF_LZMA)
            ret = lzma_alone_encoder(strm, chain[0].options);
        else if (*format == XF_RAW)
            ret = lzma_raw_encoder(strm, chain);
        else if (j->use_mt)
            ret = lzma_stream_encoder_mt(strm, &j->mt);
        else
            ret = lzma_stream_encoder(strm, chain, o->check);
    } else {
        int detected = xz_is_xz(in->buf, in->have) ? XF_XZ : xz_is_lzip(in->buf, in->have) ? XF_LZIP :
                       xz_is_lzma(in->buf, in->have) ? XF_LZMA : XF_AUTO;
        if (*format == XF_AUTO)
            *format = detected;
        if (*format != XF_RAW && o->force && o->to_stdout && o->mode == XM_DECOMPRESS &&
            (detected == XF_AUTO || detected != *format))
            return 1;
        uint32_t flags = o->ignore_check ? LZMA_IGNORE_CHECK : LZMA_TELL_UNSUPPORTED_CHECK;
        if (!o->single_stream)
            flags |= LZMA_CONCATENATED;
        ret = LZMA_FORMAT_ERROR;
        if (*format == XF_XZ && detected == XF_XZ) {
            /* Blocks with their sizes in the header are decoded at once, in
               at most a quarter of the memory. */
            lzma_mt mt = { .flags = flags, .threads = o->threads ? o->threads : xz_cpus(),
                           .memlimit_threading = xz_thread_limit(o), .memlimit_stop = o->mem_decompress };
            if (mt.threads > 1)
                ret = lzma_stream_decoder_mt(strm, &mt);
            else
                ret = lzma_stream_decoder(strm, o->mem_decompress, flags);
        } else if (*format == XF_LZMA && detected == XF_LZMA)
            ret = lzma_alone_decoder(strm, o->mem_decompress);
        else if (*format == XF_LZIP && detected == XF_LZIP)
            ret = lzma_lzip_decoder(strm, o->mem_decompress, flags);
        else if (*format == XF_RAW)
            ret = lzma_raw_decoder(strm, chain);
    }
    if (ret != LZMA_OK) {
        xz_fail(o, "%s: %s", xz_shown(name), xz_text(ret));
        return -1;
    }
    return 0;
}

static volatile sig_atomic_t xz_requested;

static void xz_request(int sig)
{
    (void)sig;
    xz_requested = 1;
}

static uint64_t xz_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void xz_progress(const struct xz_opt *o, const struct xz_input *in, const char *name,
                        uint64_t read_count, uint64_t written, int finished, int update)
{
    uint64_t packed = o->mode == XM_COMPRESS ? written : read_count;
    uint64_t plain = o->mode == XM_COMPRESS ? read_count : written;
    if (!update && (!o->verbose || (!finished && (!packed || !plain))))
        return;
    char a[64], b[64], ratio[40], sizes[192], percent[32] = "--- %", speed[32] = "", elapsed[32] = "";
    if (finished)
        strcpy(percent, "100 %");
    else if (in->size && read_count <= in->size)
        snprintf(percent, sizeof percent, "%.1f %%", (double)read_count / in->size * 99.9);
    if (plain && (double)packed / plain <= 9.999)
        snprintf(ratio, sizeof ratio, "= %.3f", (double)packed / plain);
    else
        strcpy(ratio, "> 9.999");
    if (update) {
        snprintf(a, sizeof a, "%.1f MiB", (double)packed / 1048576);
        snprintf(b, sizeof b, "%.1f MiB", (double)plain / 1048576);
    } else {
        xz_size(a, sizeof a, packed, 0);
        xz_size(b, sizeof b, plain, 0);
    }
    snprintf(sizes, sizeof sizes, "%s / %s %s", a, b, ratio);
    uint64_t ms = xz_now() - in->started;
    if (ms >= 1000 && ms < 36000000000ULL) {
        unsigned sec = (unsigned)(ms / 1000);
        if (sec >= 3600)
            snprintf(elapsed, sizeof elapsed, "%u:%02u:%02u", sec / 3600, sec / 60 % 60, sec % 60);
        else
            snprintf(elapsed, sizeof elapsed, "%u:%02u", sec / 60, sec % 60);
    }
    if (ms >= 3000) {
        double rate = (double)plain * 1000 / (1024.0 * ms);
        int unit = 0;
        while (rate > 999 && unit < 3) {
            rate /= 1024;
            unit++;
        }
        if (unit < 3)
            snprintf(speed, sizeof speed, "%.*f %ciB/s", rate > 9.9 ? 0 : 1, rate, "KMG"[unit]);
    }
    int tty = isatty(STDERR_FILENO);
    if (tty || update) {
        fprintf(stderr, "\r %6s %35s   %9s %10s   %10s%c", percent, sizes, speed, elapsed, "",
                update ? '\r' : '\n');
        if (update && !(tty && o->verbose))
            fputc('\n', stderr);
    } else {
        fprintf(stderr, "%s: ", xz_shown(name));
        if (!finished && *percent != '-')
            fprintf(stderr, "%s, ", percent);
        fprintf(stderr, "%s%s%s%s%s\n", sizes, *speed ? ", " : "", speed, *elapsed ? ", " : "", elapsed);
    }
}

/* Seek only at the end of a regular file. Leave the caller's descriptor
   flags alone, including O_APPEND. */
static int xz_sparse(int fd)
{
    struct stat st;
    return fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) &&
           !(fcntl(fd, F_GETFL) & O_APPEND) && lseek(fd, 0, SEEK_CUR) == st.st_size;
}

static int xz_output(int fd, const unsigned char *buf, size_t n, int sparse, int last)
{
    static const unsigned char zeros[8192];
    if (fd < 0 || !n)
        return 0;
    if (sparse && n == sizeof zeros && !memcmp(buf, zeros, n)) {
        if (lseek(fd, (off_t)n - last, SEEK_CUR) < 0)
            return -1;
        return last ? xz_write_all(fd, buf, 1) : 0;
    }
    return xz_write_all(fd, buf, n);
}

/* One buffered read can span many --block-list entries. Limit what the
   encoder sees, then change filters only after a completed barrier. */
static int xz_run(struct xz_job *j, lzma_stream *strm, struct xz_input *in, int fd, const char *name,
                  int format, int copy)
{
    const struct xz_opt *o = j->o;
    unsigned char out[8192];
    int encode = o->mode == XM_COMPRESS;
    int sparse = !o->no_sparse && o->mode == XM_DECOMPRESS && xz_sparse(fd);
    size_t pos = 0, part = 0;
    uint64_t limit = encode && format == XF_XZ && !j->use_mt && o->block_size ? o->block_size : UINT64_MAX;
    uint64_t left = o->count ? o->parts[0].size : UINT64_MAX, block = limit;
    uint64_t flush = 0, next = in->started + 1000;
    int automatic = o->verbose && isatty(STDERR_FILENO);
    int rc = 0, hole = 0;
    lzma_action action = LZMA_RUN;
    strm->next_out = out;
    strm->avail_out = sizeof out;
    while (!bos_stopped()) {
        if (xz_requested || (automatic && xz_now() >= next)) {
            uint64_t a = strm->total_in, b = strm->total_out;
            if (!copy)
                lzma_get_progress(strm, &a, &b);
            xz_requested = 0;
            xz_progress(o, in, name, a, b, 0, 1);
            next = xz_now() + 1000;
        }
        if (!strm->avail_in && action == LZMA_RUN) {
            if (pos == in->have && !in->eof) {
                if (flush) {
                    uint64_t elapsed = xz_now() - flush;
                    if (elapsed >= o->flush_ms)
                        action = LZMA_SYNC_FLUSH;
                    else {
                        uint64_t wait = o->flush_ms - elapsed;
                        struct pollfd p = { .fd = in->fd, .events = POLLIN };
                        int ready = poll(&p, 1, wait > INT_MAX ? INT_MAX : (int)wait);
                        if (ready == 0 || (ready < 0 && errno == EINTR))
                            continue;
                        if (ready < 0)
                            goto read_error;
                    }
                }
                if (action == LZMA_RUN) {
                    ssize_t n = read(in->fd, in->buf, encode ? sizeof in->buf : sizeof out);
                    if (n < 0 && errno == EINTR)
                        continue;
                    if (n < 0)
                        goto read_error;
                    in->eof = n == 0;
                    in->have = (size_t)n;
                    pos = 0;
                    if (n && encode && o->flush_ms && !flush)
                        flush = xz_now();
                }
            }
            size_t take = in->have - pos;
            if (take > left)
                take = (size_t)left;
            if (take > block)
                take = (size_t)block;
            if (copy) {
                if (xz_write_all(fd, in->buf + pos, take) < 0)
                    goto write_error;
                strm->total_in += take;
                strm->total_out += take;
                pos += take;
                if (in->eof)
                    break;
                continue;
            }
            strm->next_in = in->buf + pos;
            strm->avail_in = take;
            pos += take;
            if (left != UINT64_MAX)
                left -= take;
            if (block != UINT64_MAX)
                block -= take;
            if (!left || !block)
                action = LZMA_FULL_BARRIER;
            else if (in->eof && pos == in->have)
                action = LZMA_FINISH;
        }
        lzma_ret ret = lzma_code(strm, action);
        if (!strm->avail_out || (ret != LZMA_OK && ret != LZMA_UNSUPPORTED_CHECK &&
                                  action != LZMA_FULL_BARRIER)) {
            size_t n = sizeof out - strm->avail_out;
            if (n) {
                if (xz_output(fd, out, n, sparse, ret == LZMA_STREAM_END) < 0)
                    goto write_error;
                hole = sparse && n == sizeof out && ret != LZMA_STREAM_END;
            }
            strm->next_out = out;
            strm->avail_out = sizeof out;
        }
        if (ret == LZMA_OK)
            continue;
        if (ret == LZMA_UNSUPPORTED_CHECK) {
            rc = xz_merge(rc, xz_warn(o, "%s: %s", xz_shown(name), xz_text(ret)));
            continue;
        }
        if (ret == LZMA_STREAM_END && action == LZMA_SYNC_FLUSH) {
            action = LZMA_RUN;
            flush = 0;
            continue;
        }
        if (ret == LZMA_STREAM_END && action == LZMA_FULL_BARRIER) {
            if (!left) {
                unsigned old = o->parts[part].chain;
                if (part + 1 < o->count)
                    part++;
                left = o->parts[part].size;
                unsigned slot = o->parts[part].chain;
                if (old != slot && (ret = lzma_filters_update(strm, xz_chain(j->o, slot))) != LZMA_OK)
                    return xz_fail(o, "Error changing to filter chain %u: %s", slot, xz_text(ret));
            }
            block = limit;
            action = LZMA_RUN;
            continue;
        }
        if (ret == LZMA_STREAM_END) {
            if (hole) {
                off_t end = lseek(fd, 0, SEEK_CUR);
                struct stat st;
                if (end < 0 || fstat(fd, &st) || (end > st.st_size && ftruncate(fd, end)))
                    goto write_error;
            }
            if (encode)
                break;
            if (o->single_stream || format == XF_LZIP) {
                if (strm->avail_in)
                    (void)lseek(in->fd, -(off_t)strm->avail_in, SEEK_CUR);
                break;
            }
            size_t n = strm->avail_in;
            if (!n && !in->eof && xz_read_full(in->fd, in->buf, 1, &n) < 0)
                goto read_error;
            if (!n)
                break;
            ret = LZMA_DATA_ERROR;
        }
        xz_progress(o, in, name, strm->total_in, strm->total_out, 0, 0);
        rc = xz_fail(o, "%s: %s", xz_shown(name), xz_text(ret));
        if (ret == LZMA_MEMLIMIT_ERROR)
            xz_memory_message(o, lzma_memusage(strm), o->mem_decompress);
        break;
    }
    if (bos_stopped())
        return 1;
    xz_progress(o, in, name, strm->total_in, strm->total_out, rc != 1, 0);
    return rc;
read_error:
    return bos_stopped() ? 1 : xz_fail(o, "%s: Read error: %s", xz_shown(name), strerror(errno));
write_error:
    return bos_stopped() ? 1 : xz_fail(o, "%s: Write error: %s",
                                      in->dest ? xz_shown(in->dest) : "(stdout)", strerror(errno));
}

static int xz_ends(const char *name, const char *suffix)
{
    size_t n = strlen(name), m = strlen(suffix);
    /* The suffix alone, as in "dir/.xz", is not a compressed name. */
    return n > m && name[n - m - 1] != '/' && !memcmp(name + n - m, suffix, m);
}

/* The name to write for FILE, or NULL after a message (*RC is set). */
static char *xz_target(const char *file, const struct xz_opt *o, int format, int *rc)
{
    static const struct { const char *from, *to; int format; } known[] = {
        { ".xz", "", XF_XZ }, { ".txz", ".tar", XF_XZ }, { ".lzma", "", XF_LZMA },
        { ".tlz", ".tar", XF_LZMA }, { ".lz", "", XF_LZIP }
    };
    size_t n = strlen(file);
    char *dest = NULL;
    if (o->mode == XM_COMPRESS) {
        int want = format == XF_AUTO ? XF_XZ : format;
        const char *add = o->suffix ? o->suffix : want == XF_LZMA ? ".lzma" : ".xz";
        for (size_t i = 0; i < sizeof known / sizeof *known; i++)
            if (known[i].format == want && xz_ends(file, known[i].from)) {
                *rc = xz_warn(o, "%s: File already has '%s' suffix, skipping", xz_shown(file), known[i].from);
                return NULL;
            }
        if (o->suffix && xz_ends(file, o->suffix)) {
            *rc = xz_warn(o, "%s: File already has '%s' suffix, skipping", xz_shown(file), xz_shown(o->suffix));
            return NULL;
        }
        if ((dest = malloc(n + strlen(add) + 1)))
            sprintf(dest, "%s%s", file, add);
    } else {
        const char *cut = NULL, *add = "";
        if (format != XF_RAW)
            for (size_t i = 0; i < sizeof known / sizeof *known && !cut; i++)
                if (xz_ends(file, known[i].from)) {
                    cut = known[i].from;
                    add = known[i].to;
                }
        if (!cut && o->suffix && xz_ends(file, o->suffix))
            cut = o->suffix;
        if (!cut) {
            *rc = xz_warn(o, "%s: Filename has an unknown suffix, skipping", xz_shown(file));
            return NULL;
        }
        size_t base = n - strlen(cut);
        if ((dest = malloc(base + strlen(add) + 1))) {
            memcpy(dest, file, base);
            strcpy(dest + base, add);
        }
    }
    if (!dest)
        *rc = xz_fail(o, "%s: %s", xz_shown(file), strerror(ENOMEM));
    return dest;
}

/* Open FILE for reading, applying the rules for names that are replaced. */
static int xz_open(const char *file, const struct xz_opt *o, struct stat *st, int *rc)
{
    if (!*file) {
        *rc = xz_fail(o, "Empty filename, skipping");
        return -1;
    }
    int replace = !o->to_stdout && o->mode != XM_TEST && o->mode != XM_LIST;
    int follow = !replace || o->force || o->keep;
    int fd = open(file, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK | (follow ? 0 : O_NOFOLLOW));
    if (fd < 0) {
        if (errno == ELOOP && !follow)
            *rc = xz_warn(o, "%s: Is a symbolic link, skipping", xz_shown(file));
        else
            *rc = xz_fail(o, "%s: %s", xz_shown(file), strerror(errno));
        return -1;
    }
    if (fstat(fd, st) < 0)
        *rc = xz_fail(o, "%s: %s", xz_shown(file), strerror(errno));
    else if (S_ISDIR(st->st_mode))
        *rc = xz_warn(o, "%s: Is a directory, skipping", xz_shown(file));
    else if (replace && !S_ISREG(st->st_mode))
        *rc = xz_warn(o, "%s: Not a regular file, skipping", xz_shown(file));
    else if (replace && !o->force && !o->keep && st->st_mode & (S_ISUID | S_ISGID))
        *rc = xz_warn(o, "%s: File has setuid or setgid bit set, skipping", xz_shown(file));
    else if (replace && !o->force && !o->keep && st->st_mode & S_ISVTX)
        *rc = xz_warn(o, "%s: File has sticky bit set, skipping", xz_shown(file));
    else if (replace && !o->force && !o->keep && st->st_nlink > 1)
        *rc = xz_warn(o, "%s: Input file has more than one hard link, skipping", xz_shown(file));
    else {
        int flags = fcntl(fd, F_GETFL);
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        return fd;
    }
    close(fd);
    return -1;
}

static int xz_one(struct xz_job *j, const char *file)
{
    const struct xz_opt *o = j->o;
    int from_stdin = !file;
    const char *name = from_stdin ? "(stdin)" : file;
    int to_stdout = from_stdin || o->to_stdout;
    int rc = 0, format, out = -1;
    char *dest = NULL, *temp = NULL;

    struct stat st;
    lzma_stream strm = LZMA_STREAM_INIT;
    struct xz_input *in = malloc(sizeof *in);
    if (!in)
        return xz_fail(o, "%s: %s", xz_shown(name), strerror(ENOMEM));
    memset(&st, 0, sizeof st);
    in->fd = from_stdin ? STDIN_FILENO : xz_open(file, o, &st, &rc);
    if (in->fd < 0) {
        free(in);
        return rc;
    }
    if (o->mode == XM_COMPRESS && to_stdout && isatty(STDOUT_FILENO)) {
        rc = xz_fail(o, "Compressed data cannot be written to a terminal");
        goto out;
    }
    if (o->mode != XM_COMPRESS && from_stdin && isatty(STDIN_FILENO)) {
        rc = xz_fail(o, "Compressed data cannot be read from a terminal");
        goto out;
    }
    in->have = 0;
    in->size = st.st_size > 0 ? (uint64_t)st.st_size : 0;
    if (o->mode != XM_COMPRESS && xz_read_full(in->fd, in->buf, 8192, &in->have) < 0) {
        rc = bos_stopped () ? 1 : xz_fail(o, "%s: Read error: %s", xz_shown(name), strerror(errno));
        goto out;
    }
    in->eof = o->mode != XM_COMPRESS && in->have < 8192;
    int start = xz_start(j, &strm, in, name, &format);
    if (start < 0) {
        rc = 1;
        goto out;
    }
    if (o->mode == XM_TEST)
        out = -1;
    else if (to_stdout)
        out = STDOUT_FILENO;
    else {
        struct stat old;
        if (!(dest = xz_target(file, o, o->mode == XM_COMPRESS ? o->format : format, &rc)))
            goto out;
        if (!o->force && lstat(dest, &old) == 0) {
            rc = xz_fail(o, "%s: File exists", xz_shown(dest));
            goto out;
        }
        /* Written beside the target and renamed, so a failed run leaves an
           existing file as it was. */
        if (!(temp = malloc(strlen(dest) + 8))) {
            rc = xz_fail(o, "%s: %s", xz_shown(dest), strerror(ENOMEM));
            goto out;
        }
        sprintf(temp, "%s.XXXXXX", dest);
        if ((out = bos_temp_open(temp)) < 0) {
            rc = xz_fail(o, "%s: %s", xz_shown(dest), strerror(errno));
            goto out;
        }
        fcntl(out, F_SETFD, FD_CLOEXEC);
    }
    in->dest = dest;
    in->started = xz_now();
    rc = xz_run(j, &strm, in, out, name, format, start);
    if (temp) {
        if (!rc || rc == 2) {
            struct timespec times[2] = { st.st_atim, st.st_mtim };
            mode_t mode = st.st_mode & 0777;
            /* Without the owner or group, do not widen who may read it. */
            if (fchown(out, st.st_uid, (gid_t)-1) && geteuid() == 0)
                rc = xz_merge(rc, xz_warn(o, "%s: Cannot set the file owner: %s", xz_shown(dest), strerror(errno)));
            struct stat created;
            if ((!fstat(out, &created) && st.st_gid != created.st_gid) && fchown(out, (uid_t)-1, st.st_gid)) {
                rc = xz_merge(rc, xz_warn(o, "%s: Cannot set the file group: %s", xz_shown(dest), strerror(errno)));
                mode_t common = (mode >> 3) & mode & 7;
                mode = (mode & 0700) | common | (common << 3);
            }
            if (fchmod(out, mode))
                rc = xz_merge(rc, xz_warn(o, "%s: Cannot set the file permissions: %s", xz_shown(dest), strerror(errno)));
            futimens(out, times);
            if (!o->keep && !o->no_sync && fsync(out))
                rc = xz_fail(o, "%s: Synchronizing the file failed: %s", xz_shown(dest), strerror(errno));
        }
        if (close(out) < 0 && rc != 1)
            rc = xz_fail(o, "%s: Closing the file failed: %s", xz_shown(dest), strerror(errno));
        if (rc != 1 && (o->force ? rename(temp, dest) : bos_rename_noreplace(temp, dest)) < 0)
            rc = xz_fail(o, errno == EISDIR ? "%s: Cannot remove: %s" : "%s: %s", xz_shown(dest), strerror(errno));
        if (rc == 1)
            unlink(temp);
        bos_temp_done(temp);
        if (rc != 1 && !o->keep && !o->no_sync) {
            char *slash = strrchr(dest, '/');
            if (slash)
                *slash = 0;
            int dir = open(slash ? (*dest ? dest : "/") : ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
            if (slash)
                *slash = '/';
            if (dir < 0 || fsync(dir))
                rc = xz_fail(o, "%s: Synchronizing the directory of the file failed: %s", xz_shown(dest), strerror(errno));
            if (dir >= 0)
                close(dir);
        }
        if (rc != 1 && !o->keep) {
            struct stat now;
            if ((o->force ? stat(file, &now) : lstat(file, &now)) ||
                now.st_dev != st.st_dev || now.st_ino != st.st_ino)
                rc = xz_merge(rc, xz_warn(o, "%s: File seems to have been moved, not removing", xz_shown(file)));
            else if (unlink(file) < 0)
                rc = xz_merge(rc, xz_warn(o, "%s: Cannot remove: %s", xz_shown(file), strerror(errno)));
        }
    }
out:
    lzma_end(&strm);
    if (!from_stdin)
        close(in->fd);
    free(temp);
    free(dest);
    free(in);
    return rc;
}

/* ---- -l ---- */

struct xz_totals {
    uint64_t files, streams, blocks, packed, plain, padding, memory;
    uint32_t checks, version;
    int all_sizes;
};

static const char *xz_check_name(char *out, size_t room, int check)
{
    static const char *const names[16] = { "None", "CRC32", NULL, NULL, "CRC64", NULL, NULL, NULL, NULL, NULL, "SHA-256" };
    if (check < 16 && names[check])
        snprintf(out, room, "%s", names[check]);
    else
        snprintf(out, room, "Unknown-%d", check);
    return out;
}

static const char *xz_checks(char *out, size_t room, uint32_t mask, int compact)
{
    char one[24];
    size_t used = 0;
    out[0] = 0;
    if (!mask)
        mask = UINT32_C(1) << LZMA_CHECK_NONE;
    for (int i = 0; i < 16; i++)
        if (mask & UINT32_C(1) << i)
            used += (size_t)snprintf(out + used, used < room ? room - used : 0, "%s%s", used ? compact ? "," : ", " : "",
                                     xz_check_name(one, sizeof one, i));
    return out;
}

/* What -lvv reads from a block's header and check field. */
struct xz_block {
    uint64_t memory, packed;
    uint32_t header, version;
    char flags[3], check[2 * LZMA_CHECK_SIZE_MAX + 1], filters[1024];
};

static lzma_ret xz_block_info(int fd, const lzma_index_iter *it, struct xz_block *b)
{
    lzma_filter chain[LZMA_FILTERS_MAX + 1];
    lzma_block block = { .version = 0, .check = it->stream.flags->check, .filters = chain };
    uint64_t at = it->block.compressed_file_offset;
    unsigned char header[LZMA_BLOCK_HEADER_SIZE_MAX], sum[LZMA_CHECK_SIZE_MAX];
    uint32_t bytes = lzma_check_size(block.check);
    if (it->block.total_size <= bytes)
        return LZMA_DATA_ERROR;
    uint64_t available = it->block.total_size - bytes;
    size_t size = available < sizeof header ? (size_t)available : sizeof header;
    if (pread(fd, header, size, (off_t)at) != (ssize_t)size || !header[0])
        return LZMA_DATA_ERROR;
    block.header_size = lzma_block_header_size_decode(header[0]);
    if (block.header_size > size || (bytes && pread(fd, sum, bytes, (off_t)(at + available)) != bytes))
        return LZMA_DATA_ERROR;
    lzma_ret ret = lzma_block_header_decode(&block, NULL, header);
    if (ret != LZMA_OK)
        return ret;
    b->flags[0] = block.compressed_size == LZMA_VLI_UNKNOWN ? '-' : 'c';
    b->flags[1] = block.uncompressed_size == LZMA_VLI_UNKNOWN ? '-' : 'u';
    b->flags[2] = 0;
    b->header = block.header_size;
    ret = lzma_block_compressed_size(&block, it->block.unpadded_size);
    if (ret != LZMA_OK || (block.uncompressed_size != LZMA_VLI_UNKNOWN &&
                           block.uncompressed_size != it->block.uncompressed_size)) {
        lzma_filters_free(chain, NULL);
        return LZMA_DATA_ERROR;
    }
    b->version = it->block.uncompressed_size ? 50000002 : 50000022;
    for (lzma_filter *f = chain; f->id != LZMA_VLI_UNKNOWN; f++) {
        if (f->id == LZMA_FILTER_RISCV)
            b->version = 50060002;
        if (f->id == LZMA_FILTER_ARM64 && b->version < 50040002)
            b->version = 50040002;
    }
    b->packed = block.compressed_size;
    b->memory = lzma_raw_decoder_memusage(chain);
    char *text = NULL;
    ret = lzma_str_from_filters(&text, chain, LZMA_STR_DECODER | LZMA_STR_GETOPT_LONG, NULL);
    lzma_filters_free(chain, NULL);
    if (ret != LZMA_OK)
        return ret;
    snprintf(b->filters, sizeof b->filters, "%s", text);
    free(text);
    b->check[0] = 0;
    /* Display all four- and eight-byte checks as little-endian numbers. */
    int number = bytes == 4 || bytes == 8;
    for (uint32_t i = 0; i < bytes; i++)
        sprintf(b->check + 2 * i, "%02x", sum[number ? bytes - 1 - i : i]);
    if (!bytes)
        strcpy(b->check, "---");
    return LZMA_OK;
}

/* Let liblzma account for the combined index and request just the ranges
   it needs. A short read after a concurrent truncation is recoverable. */
static lzma_ret xz_read_index(int fd, uint64_t size, lzma_index **out, uint64_t *padding, uint64_t *memory)
{
    lzma_stream s = LZMA_STREAM_INIT;
    lzma_ret ret = lzma_file_info_decoder(&s, out, *memory, size);
    unsigned char buf[8192];
    uint64_t pos = 0;
    while (ret == LZMA_OK && !bos_stopped()) {
        if (!s.avail_in) {
            ssize_t n = pread(fd, buf, sizeof buf, (off_t)pos);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0) {
                ret = LZMA_DATA_ERROR;
                break;
            }
            pos += (size_t)n;
            s.next_in = buf;
            s.avail_in = (size_t)n;
        }
        ret = lzma_code(&s, LZMA_RUN);
        if (ret == LZMA_SEEK_NEEDED) {
            pos = s.seek_pos;
            s.avail_in = 0;
            ret = LZMA_OK;
        }
    }
    if (ret == LZMA_MEMLIMIT_ERROR)
        *memory = lzma_memusage(&s);
    lzma_end(&s);
    if (ret != LZMA_STREAM_END)
        return ret == LZMA_OK ? LZMA_BUF_ERROR : ret;
    lzma_index_iter it;
    lzma_index_iter_init(&it, *out);
    while (!lzma_index_iter_next(&it, LZMA_INDEX_ITER_STREAM))
        *padding += it.stream.padding;
    return LZMA_OK;
}

static void xz_summary(const struct xz_totals *t)
{
    char a[96], b[96], c[32], d[224];
    printf("  Streams:           %'llu\n  Blocks:            %'llu\n", (unsigned long long)t->streams,
           (unsigned long long)t->blocks);
    printf("  Compressed size:   %s\n", xz_size(a, sizeof a, t->packed, 1));
    printf("  Uncompressed size: %s\n", xz_size(b, sizeof b, t->plain, 1));
    printf("  Ratio:             %s\n", xz_ratio(c, sizeof c, t->packed, t->plain));
    printf("  Check:             %s\n", xz_checks(d, sizeof d, t->checks, 0));
    printf("  Stream Padding:    %s\n", xz_size(a, sizeof a, t->padding, 1));
}

static void xz_needs(const struct xz_totals *t)
{
    char a[64];
    uint32_t v = t->version;
    printf("  Memory needed:     %s\n  Sizes in headers:  %s\n  Minimum XZ Utils version: %u.%u.%u\n",
           xz_need(a, sizeof a, t->memory), t->all_sizes ? "Yes" : "No", v / 10000000, v / 10000 % 1000, v / 10 % 1000);
}

static int xz_list_one(const char *file, const struct xz_opt *o, struct xz_totals *sum)
{
    char a[96], b[96], c[32], d[224];
    struct stat st;
    int rc = 0;
    if (!file)
        return xz_fail(o, "--list does not support reading from standard input");
    int fd = xz_open(file, o, &st, &rc);
    if (fd < 0)
        return rc;
    if (!S_ISREG(st.st_mode))
        rc = xz_warn(o, "%s: Not a regular file, skipping", xz_shown(file));
    else if (!st.st_size)
        rc = xz_fail(o, "%s: File is empty", xz_shown(file));
    else if (st.st_size < 2 * LZMA_STREAM_HEADER_SIZE)
        rc = xz_fail(o, "%s: Too small to be a valid .xz file", xz_shown(file));
    if (rc || !S_ISREG(st.st_mode)) {
        close(fd);
        return rc;
    }
    struct xz_totals t = { .files = 1, .all_sizes = 1, .version = 50000002 };
    lzma_index *index = NULL;
    uint64_t memory = o->mem_decompress;
    lzma_ret ret = xz_read_index(fd, (uint64_t)st.st_size, &index, &t.padding, &memory);
    if (ret != LZMA_OK) {
        close(fd);
        int rc = xz_fail(o, "%s: %s", xz_shown(file), xz_text(ret));
        if (ret == LZMA_MEMLIMIT_ERROR && o->quiet < 2) {
            char a[64], b[64];
            builtin_error("%s of memory is required. The limit is %s.", xz_need(a, sizeof a, memory),
                          xz_mib(b, sizeof b, o->mem_decompress));
        }
        return rc;
    }
    t.streams = lzma_index_stream_count(index);
    t.blocks = lzma_index_block_count(index);
    t.packed = lzma_index_file_size(index);
    t.plain = lzma_index_uncompressed_size(index);
    t.checks = lzma_index_checks(index);
    lzma_index_iter it;

    if (o->robot) {
        printf("name\t%s\nfile\t%llu\t%llu\t%llu\t%llu\t%s\t%s\t%llu\n", xz_shown(file), (unsigned long long)t.streams,
               (unsigned long long)t.blocks, (unsigned long long)t.packed, (unsigned long long)t.plain,
               xz_ratio(c, sizeof c, t.packed, t.plain), xz_checks(d, sizeof d, t.checks, 1), (unsigned long long)t.padding);
    } else if (!o->verbose) {
        if (!sum->files)
            puts("Strms  Blocks   Compressed Uncompressed  Ratio  Check   Filename");
        printf("%'5llu %'7llu  %11s  %11s  %5s  %-7s %s\n", (unsigned long long)t.streams, (unsigned long long)t.blocks,
               xz_size(a, sizeof a, t.packed, 0), xz_size(b, sizeof b, t.plain, 0),
               xz_ratio(c, sizeof c, t.packed, t.plain), xz_checks(d, sizeof d, t.checks, 1), xz_shown(file));
    } else {
        xz_summary(&t);
        printf("  Streams:\n    %6s %9s %15s %15s %15s %15s  %5s  %-10s %7s\n", "Stream", "Blocks", "CompOffset",
               "UncompOffset", "CompSize", "UncompSize", "Ratio", "Check", "Padding");
    }
    if (o->verbose) {
        lzma_index_iter_init(&it, index);
        while (!lzma_index_iter_next(&it, LZMA_INDEX_ITER_STREAM)) {
            xz_check_name(d, sizeof d, (int)it.stream.flags->check);
            xz_ratio(c, sizeof c, it.stream.compressed_size, it.stream.uncompressed_size);
            printf(o->robot ? "stream\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%s\t%s\t%llu\n"
                            : "    %'6llu %'9llu %'15llu %'15llu %'15llu %'15llu  %5s  %-10s %'7llu\n",
                   (unsigned long long)it.stream.number, (unsigned long long)it.stream.block_count,
                   (unsigned long long)it.stream.compressed_offset, (unsigned long long)it.stream.uncompressed_offset,
                   (unsigned long long)it.stream.compressed_size, (unsigned long long)it.stream.uncompressed_size, c, d,
                   (unsigned long long)it.stream.padding);
        }
        int width = 0;
        if (t.blocks && !o->robot) {
            printf("  Blocks:\n    %6s %9s %15s %15s %15s %15s  %5s  %s", "Stream", "Block", "CompOffset", "UncompOffset",
                   "TotalSize", "UncompSize", "Ratio", "Check");
            if (o->verbose > 1) {
                lzma_index_iter_init(&it, index);
                width = 8;
                while (!lzma_index_iter_next(&it, LZMA_INDEX_ITER_STREAM)) {
                    int w = (int)lzma_check_size(it.stream.flags->check) * 2;
                    if (w > width)
                        width = w;
                }
                printf("      %-*s  %6s  %-5s %15s %11s  %s", width, "CheckVal", "Header", "Flags", "CompSize",
                       "MemUsage", "Filters");
            }
            putchar('\n');
        }
        lzma_index_iter_init(&it, index);
        while (!rc && !bos_stopped() && !lzma_index_iter_next(&it, LZMA_INDEX_ITER_BLOCK)) {
            struct xz_block k;
            xz_check_name(d, sizeof d, (int)it.stream.flags->check);
            xz_ratio(c, sizeof c, it.block.total_size, it.block.uncompressed_size);
            if (o->verbose > 1) {
                if ((ret = xz_block_info(fd, &it, &k)) != LZMA_OK) {
                    rc = xz_fail(o, "%s: %s", xz_shown(file), xz_text(ret));
                    break;
                }
                if (k.memory > t.memory)
                    t.memory = k.memory;
                if (strchr(k.flags, '-'))
                    t.all_sizes = 0;
                if (t.version < k.version)
                    t.version = k.version;
            }
            printf(o->robot ? "block\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%s\t%s"
                            : "    %'6llu %'9llu %.0llu%'15llu %'15llu %'15llu %'15llu  %5s  ",
                   (unsigned long long)it.stream.number, (unsigned long long)it.block.number_in_stream,
                   o->robot ? (unsigned long long)it.block.number_in_file : 0ULL,
                   (unsigned long long)it.block.compressed_file_offset,
                   (unsigned long long)it.block.uncompressed_file_offset, (unsigned long long)it.block.total_size,
                   (unsigned long long)it.block.uncompressed_size, c, d);
            if (!o->robot)
                printf(o->verbose > 1 ? "%-10s " : "%s", d);
            if (o->verbose > 1) {
                if (o->robot)
                    printf("\t%s\t%u\t%s\t%llu\t%llu\t%s", k.check, k.header, k.flags, (unsigned long long)k.packed,
                           (unsigned long long)k.memory, k.filters);
                else
                    printf("%-*s  %'6u  %-5s %'15llu %11s  %s", width, k.check, k.header, k.flags,
                           (unsigned long long)k.packed, xz_need(a, sizeof a, k.memory), k.filters);
            }
            putchar('\n');
        }
        if (!rc && o->verbose > 1) {
            if (o->robot)
                printf("summary\t%llu\t%s\t%u\n", (unsigned long long)t.memory, t.all_sizes ? "yes" : "no", t.version);
            else
                xz_needs(&t);
        }
    }
    lzma_index_end(index, NULL);
    close(fd);
    if (rc)
        return rc;
    sum->files++;
    sum->streams += t.streams;
    sum->blocks += t.blocks;
    sum->packed += t.packed;
    sum->plain += t.plain;
    sum->padding += t.padding;
    sum->checks |= t.checks;
    if (t.memory > sum->memory)
        sum->memory = t.memory;
    if (t.version > sum->version)
        sum->version = t.version;
    sum->all_sizes &= t.all_sizes;
    return rc;
}

static void xz_list_totals(const struct xz_opt *o, const struct xz_totals *t)
{
    char a[96], b[96], c[32], d[224];
    if (o->robot) {
        printf("totals\t%llu\t%llu\t%llu\t%llu\t%s\t%s\t%llu\t%llu", (unsigned long long)t->streams,
               (unsigned long long)t->blocks, (unsigned long long)t->packed, (unsigned long long)t->plain,
               xz_ratio(c, sizeof c, t->packed, t->plain), xz_checks(d, sizeof d, t->checks, 1),
               (unsigned long long)t->padding, (unsigned long long)t->files);
        if (o->verbose > 1)
            printf("\t%llu\t%s\t%u", (unsigned long long)t->memory, t->all_sizes ? "yes" : "no", t->version);
        putchar('\n');
    } else if (t->files > 1 && !o->verbose) {
        puts("-------------------------------------------------------------------------------");
        printf("%'5llu %'7llu  %11s  %11s  %5s  %-7s %'llu files\n", (unsigned long long)t->streams,
               (unsigned long long)t->blocks, xz_size(a, sizeof a, t->packed, 0), xz_size(b, sizeof b, t->plain, 0),
               xz_ratio(c, sizeof c, t->packed, t->plain), xz_checks(d, sizeof d, t->checks, 1),
               (unsigned long long)t->files);
    } else if (t->files > 1) {
        printf("\nTotals:\n  Number of files:   %'llu\n", (unsigned long long)t->files);
        xz_summary(t);
        if (o->verbose > 1)
            xz_needs(t);
    }
}

/* ---- options ---- */

static const char xz_short[] = "cC:defF:hHlkM:qQrS:tT:vVz0123456789";

static const struct bos_longopt xz_long[] = {
    { "compress", BOS_NO_ARG, 'z' }, { "decompress", BOS_NO_ARG, 'd' }, { "uncompress", BOS_NO_ARG, 'd' },
    { "test", BOS_NO_ARG, 't' }, { "list", BOS_NO_ARG, 'l' },
    { "keep", BOS_NO_ARG, 'k' }, { "force", BOS_NO_ARG, 'f' }, { "stdout", BOS_NO_ARG, 'c' },
    { "to-stdout", BOS_NO_ARG, 'c' }, { "no-sync", BOS_NO_ARG, XO_NO_SYNC },
    { "single-stream", BOS_NO_ARG, XO_SINGLE }, { "no-sparse", BOS_NO_ARG, XO_NO_SPARSE }, { "suffix", BOS_REQ_ARG, 'S' },
    { "files", BOS_OPT_ARG, XO_FILES }, { "files0", BOS_OPT_ARG, XO_FILES0 },
    { "format", BOS_REQ_ARG, 'F' }, { "check", BOS_REQ_ARG, 'C' }, { "ignore-check", BOS_NO_ARG, XO_IGNORE_CHECK },
    { "block-size", BOS_REQ_ARG, XO_BLOCK_SIZE }, { "block-list", BOS_REQ_ARG, XO_BLOCK_LIST },
    { "memlimit-compress", BOS_REQ_ARG, XO_MEM_COMPRESS },
    { "memlimit-decompress", BOS_REQ_ARG, XO_MEM_DECOMPRESS }, { "memlimit-mt-decompress", BOS_REQ_ARG, XO_MEM_MT },
    { "memlimit", BOS_REQ_ARG, 'M' }, { "memory", BOS_REQ_ARG, 'M' },
    { "no-adjust", BOS_NO_ARG, XO_NO_ADJUST }, { "threads", BOS_REQ_ARG, 'T' }, { "flush-timeout", BOS_REQ_ARG, XO_FLUSH },
    { "extreme", BOS_NO_ARG, 'e' }, { "fast", BOS_NO_ARG, '0' }, { "best", BOS_NO_ARG, '9' },
    { "filters", BOS_REQ_ARG, XO_FILTERS },
    { "filters1", BOS_REQ_ARG, XO_FILTERS + 1 },
    { "filters2", BOS_REQ_ARG, XO_FILTERS + 2 },
    { "filters3", BOS_REQ_ARG, XO_FILTERS + 3 },
    { "filters4", BOS_REQ_ARG, XO_FILTERS + 4 },
    { "filters5", BOS_REQ_ARG, XO_FILTERS + 5 },
    { "filters6", BOS_REQ_ARG, XO_FILTERS + 6 },
    { "filters7", BOS_REQ_ARG, XO_FILTERS + 7 },
    { "filters8", BOS_REQ_ARG, XO_FILTERS + 8 },
    { "filters9", BOS_REQ_ARG, XO_FILTERS + 9 },
    { "filters-help", BOS_NO_ARG, XO_FILTERS_HELP },
    { "lzma1", BOS_OPT_ARG, XO_LZMA1 }, { "lzma2", BOS_OPT_ARG, XO_LZMA2 },
    { "x86", BOS_OPT_ARG, XO_BCJ }, { "powerpc", BOS_OPT_ARG, XO_BCJ + 1 }, { "ia64", BOS_OPT_ARG, XO_BCJ + 2 },
    { "arm", BOS_OPT_ARG, XO_BCJ + 3 }, { "armthumb", BOS_OPT_ARG, XO_BCJ + 4 }, { "arm64", BOS_OPT_ARG, XO_BCJ + 6 },
    { "sparc", BOS_OPT_ARG, XO_BCJ + 5 },
    { "riscv", BOS_OPT_ARG, XO_BCJ + 7 },
    { "delta", BOS_OPT_ARG, XO_DELTA },
    { "quiet", BOS_NO_ARG, 'q' }, { "verbose", BOS_NO_ARG, 'v' }, { "no-warn", BOS_NO_ARG, 'Q' },
    { "robot", BOS_NO_ARG, XO_ROBOT }, { "info-memory", BOS_NO_ARG, XO_INFO_MEMORY },
    { "help", BOS_NO_ARG, 'h' }, { "long-help", BOS_NO_ARG, 'H' }, { "version", BOS_NO_ARG, 'V' },
    { NULL, 0, 0 }
};

static void xz_help(int advanced)
{
    printf("Usage: %s [OPTION]... [FILE]...\n", this_command_name);
    puts("Compress FILEs to FILE.xz, or standard input to standard output when no FILE\n"
         "is given or FILE is -.\n\n"
         "What to do:\n"
         "  -z, --compress      compress (the default)\n"
         "  -d, --decompress    decompress .xz, .lzma and .lz files\n"
         "  -t, --test          check files without writing anything\n"
         "  -l, --list          show sizes and checks of .xz files; more with -v and -vv\n\n"
         "Files:\n"
         "  -k, --keep          do not remove the input\n"
         "  -f, --force         replace outputs, follow links; with -dc copy other files\n"
         "  -c, --stdout        write to standard output and keep the input\n"
         "  -S, --suffix=.SUF   use .SUF in place of .xz\n"
         "      --files[=FILE]  read names, one a line, from FILE (--files0: NUL-ended)\n"
         "      --single-stream stop after the first stream\n\n"
         "Format:\n"
         "  -F, --format=FMT    auto, xz, lzma, lzip (decompression only) or raw\n"
         "  -C, --check=CHECK   none, crc32, crc64 (the default) or sha256\n"
         "      --ignore-check  do not verify the check\n"
         "  -0 ... -9           level; the default is 6. -e tries harder\n"
         "  -T, --threads=N     compress with N threads; 0, the default, is one per processor\n"
         "      --block-size=N  start a new block after N input bytes\n"
         "  -M, --memlimit=N    limit memory to N bytes or N%\n"
         "      --lzma2[=OPTS], --lzma1[=OPTS], --delta[=OPTS], --x86, --arm, --arm64 ...\n"
         "                      a filter chain instead of a level\n\n"
         "Messages:\n"
         "  -q, --quiet         no warnings; twice, no errors\n"
         "  -v, --verbose       report each file\n"
         "  -Q, --no-warn       warnings do not change the exit status\n"
         "      --robot         output for programs\n"
         "      --info-memory   show memory and the limits\n"
         "  -h, --help          this help\n"
         "  -V, --version       the version\n\n"
         "The exit status is 0, 1 after an error, or 2 after only warnings.\n"
         "XZ_DEFAULTS and XZ_OPT hold options to read before the command line.\n"
         "  -H, --long-help     also show advanced options");
    if (advanced)
        puts("\nAdvanced options:\n"
             "      --filters=CHAIN use a preset or filters separated by spaces or --\n"
             "      --filters1=CHAIN ... --filters9=CHAIN  define numbered chains\n"
             "      --filters-help  list filters and their options\n"
             "      --block-list=[N:]SIZE,...  select chains and block sizes in order\n"
             "      --flush-timeout=MS  flush pending compressed data after MS\n"
             "      --no-sparse     write zeros instead of making holes\n"
             "      --no-sync       skip synchronization before deleting input\n"
             "      --memlimit-compress=N, --memlimit-decompress=N, --memlimit-mt-decompress=N\n"
             "      --no-adjust     refuse changes that affect compressed bytes");

}

static void xz_info_memory(const struct xz_opt *o)
{
    uint64_t ram = xz_physmem(), quarter = ram / 4;
    char a[64];
    if (o->robot) {
        printf("%llu\t%llu\t%llu\t%llu\t%llu\t%u\n", (unsigned long long)ram,
               o->mem_compress == UINT64_MAX ? 0ULL : (unsigned long long)o->mem_compress,
               o->mem_decompress == UINT64_MAX ? 0ULL : (unsigned long long)o->mem_decompress,
               (unsigned long long)xz_thread_limit(o), (unsigned long long)quarter, xz_cpus());
        return;
    }
    printf("Hardware information:\n  Amount of physical memory (RAM):  %s (%'llu B)\n"
           "  Number of processor threads:      %'u\n\nMemory usage limits:\n",
           xz_mib(a, sizeof a, ram), (unsigned long long)ram, xz_cpus());
    for (int i = 0; i < 4; i++) {
        static const char *const what[] = { "Compression:", "Decompression:", "Multi-threaded decompression:",
                                            "Default for -T0:" };
        uint64_t v = i == 0 ? o->mem_compress : i == 1 ? o->mem_decompress : i == 2 ? xz_thread_limit(o) : quarter;
        if (v == UINT64_MAX)
            printf("  %-33s Disabled\n", what[i]);
        else
            printf("  %-33s %s (%'llu B)\n", what[i], xz_need(a, sizeof a, v), (unsigned long long)v);
    }
}

/* -1 to go on, else the exit status. */
static int xz_options(struct xz_opt *o, WORD_LIST *list, bos_getopt *g)
{
    const char *self = this_command_name ? this_command_name : "xz";
    int c;
    uint64_t v;
    bos_getopt_init(g, self, xz_short, xz_long, list);
    g->no_hint = 1;
    while ((c = bos_getopt_next(g)) != -1) {
        const char *arg = g->optarg;
        if (c >= XO_FILTERS && c < XO_FILTERS_HELP) {
            if (xz_filters(o, (unsigned)(c - XO_FILTERS), arg))
                return 1;
            continue;
        }
        switch (c) {
        case 'z': o->mode = XM_COMPRESS; break;
        case 'd': o->mode = XM_DECOMPRESS; break;
        case 't': o->mode = XM_TEST; break;
        case 'l': o->mode = XM_LIST; break;
        case 'k': o->keep = 1; break;
        case 'f': o->force = 1; break;
        case 'c': o->to_stdout = 1; break;
        case 'q': if (o->verbose) o->verbose--; else if (o->quiet < 2) o->quiet++; break;
        case 'v': if (o->quiet) o->quiet--; else if (o->verbose < 2) o->verbose++; break;
        case 'Q': o->no_warn = 1; break;
        case 'e': o->preset |= LZMA_PRESET_EXTREME; xz_drop_filters(o); break;
        case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
            o->preset = (o->preset & ~LZMA_PRESET_LEVEL_MASK) | (uint32_t)(c - '0');
            xz_drop_filters(o);
            break;
        case 'S':
            if (!*arg || strchr(arg, '/')) {
                xz_fail(o, "%s: Invalid filename suffix", xz_shown(arg));
                return 1;
            }
            o->suffix = arg;
            break;
        case 'C': {
            static const struct { const char *name; lzma_check check; } checks[] = {
                { "none", LZMA_CHECK_NONE }, { "crc32", LZMA_CHECK_CRC32 },
                { "crc64", LZMA_CHECK_CRC64 }, { "sha256", LZMA_CHECK_SHA256 }
            };
            size_t i = 0;
            while (i < 4 && strcmp(arg, checks[i].name))
                i++;
            if (i == 4) {
                xz_fail(o, "%s: Unsupported integrity check type", arg);
                return 1;
            }
            o->check = checks[i].check;
            break;
        }
        case 'F': {
            static const char *const names[] = { "auto", "xz", "lzma", "lzip", "raw", "alone" };
            int i = 0;
            while (i < 6 && strcmp(arg, names[i]))
                i++;
            if (i == 6) {
                xz_fail(o, "%s: Unknown file format type", arg);
                return 1;
            }
            o->format = i == 5 ? XF_LZMA : i;
            break;
        }
        case 'T':
            o->threads_mt = *arg == '+';
            if (xz_number(o, arg + (*arg == '+'), "threads", 0, 16384, &v) < 0)
                return 1;
            o->threads = (uint32_t)v;
            o->threads_auto = !v;
            break;
        case 'M':
            if (xz_limit(o, arg, "memlimit", &v) < 0)
                return 1;
            o->mem_compress = o->mem_decompress = o->mem_threads = v;
            break;
        case XO_MEM_COMPRESS: if (xz_limit(o, arg, "memlimit-compress", &o->mem_compress) < 0) return 1; break;
        case XO_MEM_DECOMPRESS: if (xz_limit(o, arg, "memlimit-decompress", &o->mem_decompress) < 0) return 1; break;
        case XO_MEM_MT: if (xz_limit(o, arg, "memlimit-mt-decompress", &o->mem_threads) < 0) return 1; break;
        case XO_BLOCK_SIZE:
            if (xz_number(o, arg, "block-size", 0, LZMA_VLI_MAX, &o->block_size) < 0)
                return 1;
            break;
        case XO_FLUSH: if (xz_number(o, arg, "flush-timeout", 0, UINT64_MAX, &o->flush_ms) < 0) return 1; break;
        case XO_SINGLE: o->keep = o->single_stream = 1; break;
        case XO_IGNORE_CHECK: o->ignore_check = 1; break;
        case XO_NO_ADJUST: o->no_adjust = 1; break;
        case XO_NO_SPARSE: o->no_sparse = 1; break;
        case XO_NO_SYNC: o->no_sync = 1; break;
        case XO_ROBOT: o->robot = 1; break;
        case XO_FILES: case XO_FILES0:
            if (o->files_from)
                return xz_fail(o, "Only one file can be specified with '--files' or '--files0'.");
            o->files_from = arg ? arg : "(stdin)";
            o->names_stdin = !arg;
            o->files_nul = c == XO_FILES0;
            if (arg) {
                o->names = fopen(arg, "re");
            } else {
                int fd = dup(STDIN_FILENO);
                if (fd >= 0 && !(o->names = fdopen(fd, "r")))
                    close(fd);
            }
            if (!o->names)
                return xz_fail(o, "%s: %s", xz_shown(o->files_from), strerror(errno));
            break;
        case XO_BLOCK_LIST:
            if (xz_blocks(o, arg))
                return 1;
            break;
        case XO_FILTERS_HELP: {
            char *text = NULL;
            lzma_ret ret = lzma_str_list_filters(&text, LZMA_VLI_UNKNOWN, LZMA_STR_ENCODER, NULL);
            if (ret != LZMA_OK)
                return xz_fail(o, "%s", xz_text(ret));
            if (!o->robot)
                puts("Filter chains are set using the --filters=FILTERS or --filters1=FILTERS ...\n"
                     "--filters9=FILTERS options. Each filter in the chain can be separated by\n"
                     "spaces or '--'. Alternatively a preset <0-9>[e] can be specified instead of\n"
                     "a filter chain.\n\nThe supported filters and their options are:");
            puts(text);
            free(text);
            return 0;
        }
        case XO_INFO_MEMORY: xz_info_memory(o); return 0;
        case 'h': case 'H': xz_help(c == 'H'); return 0;
        case 'V':
            if (o->robot)
                printf("XZ_VERSION=%u\nLIBLZMA_VERSION=%u\n", (unsigned)LZMA_VERSION, lzma_version_number());
            else
                printf("xz (bash-os) %s\nliblzma %s\n", LZMA_VERSION_STRING, lzma_version_string());
            return 0;
        case 'r': case BOS_OPT_ERROR:
            if (o->quiet < 1)
                xz_fail(o, "Try '%s --help' for more information.", self);
            return 1;
        default:
            if (xz_add_filter(o, c, arg) < 0)
                return 1;
        }
    }
    return -1;
}

/* The words of an environment variable, as options before the command line. */
static int xz_env_options(struct xz_opt *o, const char *name, WORD_LIST **keep)
{
    SHELL_VAR *env = find_variable(name);
    const char *value = env && exported_p(env) ? value_cell(env) : NULL;
    WORD_LIST *words = NULL;
    if (!value)
        return -1;
    for (const char *p = value; *p; ) {
        size_t n = strcspn(p, " \t\n\v\f\r");
        if (n) {
            char *w = strndup(p, n);
            if (!w)
                break;
            words = make_word_list(make_word(w), words);
            free(w);
        }
        p += n;
        p += strspn(p, " \t\n\v\f\r");
    }
    words = REVERSE_LIST(words, WORD_LIST *);
    bos_getopt g;
    int rc = xz_options(o, words, &g);
    bos_getopt_free(&g);
    /* Option arguments still point into the words. */
    WORD_LIST **end = keep;
    while (*end)
        end = &(*end)->next;
    *end = words;
    return rc;
}

static int xz_each(struct xz_job *j, struct xz_opt *o, struct xz_totals *t, const char *file)
{
    o->index++;
    if (o->verbose && !o->robot && (file || o->nfiles != 1) &&
        (o->mode == XM_LIST || isatty(STDERR_FILENO))) {
        FILE *out = o->mode == XM_LIST ? stdout : stderr;
        fprintf(out, "%s%s (%d", o->index > 1 ? "\n" : "", file ? xz_shown(file) : "(stdin)", o->index);
        if (o->nfiles)
            fprintf(out, "/%d", o->nfiles);
        fputs(")\n", out);
    }
    if (o->mode == XM_LIST)
        return xz_list_one(file, o, t);
    return xz_one(j, file);
}

/* A dash from a file list is a literal filename. Only a command-line
   operand can mean standard input. Never allocate an unbounded line. */
static int xz_from_list(struct xz_job *j, struct xz_opt *o, struct xz_totals *t)
{
    char line[PATH_MAX + 1];
    size_t n = 0;
    int rc = 0;
    while (!bos_stopped()) {
        int c = getc(o->names);
        if (c == EOF) {
            if (ferror(o->names)) {
                if (errno == EINTR) {
                    clearerr(o->names);
                    continue;
                }
                return xz_fail(o, "%s: Error reading filenames: %s", xz_shown(o->files_from), strerror(errno));
            }
            if (n)
                return xz_fail(o, "%s: Unexpected end of input when reading filenames", xz_shown(o->files_from));
            break;
        }
        if (c == (o->files_nul ? 0 : '\n')) {
            if (n) {
                line[n] = 0;
                rc = xz_merge(rc, xz_each(j, o, t, line));
                n = 0;
            }
        } else if (!c)
            return xz_fail(o, "%s: Null character found when reading filenames; maybe you meant "
                           "to use '--files0' instead of '--files'?", xz_shown(o->files_from));
        else if (n == PATH_MAX)
            return xz_fail(o, "%s: %s", xz_shown(o->files_from), strerror(ENAMETOOLONG));
        else
            line[n++] = (char)c;
    }
    return rc;
}

int xz_builtin(WORD_LIST *list)
{
    struct xz_opt o = { .preset = LZMA_PRESET_DEFAULT, .check = LZMA_CHECK_CRC64, .threads_auto = 1,
                        .mem_compress = UINT64_MAX, .mem_decompress = UINT64_MAX,
                        .mem_threads = UINT64_MAX };
    const char *self = this_command_name ? this_command_name : "xz";
    WORD_LIST *env = NULL;
    bos_getopt g = { 0 };
    struct xz_job job = {0};
    struct sigaction previous, act = { .sa_handler = xz_request };
    int watching = 0;
    o.chain[0].id = LZMA_VLI_UNKNOWN;
    if (!strcmp(self, "unxz") || !strcmp(self, "xzcat") || !strcmp(self, "unlzma") || !strcmp(self, "lzcat"))
        o.mode = XM_DECOMPRESS;
    if (!strcmp(self, "xzcat") || !strcmp(self, "lzcat"))
        o.to_stdout = 1;
    if (!strcmp(self, "lzma") || !strcmp(self, "unlzma") || !strcmp(self, "lzcat"))
        o.format = XF_LZMA;
    int rc = xz_env_options(&o, "XZ_DEFAULTS", &env);
    if (rc < 0)
        rc = xz_env_options(&o, "XZ_OPT", &env);
    if (rc < 0)
        rc = xz_options(&o, list, &g);
    if (rc >= 0)
        goto out;
    rc = 0;
    if (!lzma_check_is_supported(o.check)) {
        rc = xz_fail(&o, "Unsupported integrity check type");
        goto out;
    }
    if (o.mode == XM_COMPRESS && o.format == XF_LZIP) {
        rc = xz_fail(&o, "Compression of lzip files (.lz) is not supported");
        goto out;
    }
    if (o.mode == XM_LIST && o.format != XF_AUTO && o.format != XF_XZ) {
        rc = xz_fail(&o, "--list works only on .xz files (--format=xz or --format=auto)");
        if (o.format == XF_LZMA) xz_fail(&o, "Try 'lzmainfo' with .lzma files.");
        goto out;
    }
    if (o.mode == XM_COMPRESS && o.format == XF_AUTO)
        o.format = XF_XZ;
    if (o.count && (o.mode != XM_COMPRESS || o.format != XF_XZ)) {
        if (!o.quiet)
            builtin_error("--block-list is ignored unless compressing to the .xz format");
        o.count = 0;
    }
    if (o.format == XF_RAW && !o.suffix && !o.to_stdout && o.mode != XM_TEST) {
        int named = o.names != NULL;
        for (int i = 0; i < g.noperands; i++)
            named |= strcmp(g.operands[i], "-") != 0;
        if (named) {
            rc = xz_fail(&o, "With --format=raw, --suffix=.SUF is required unless writing to stdout");
            goto out;
        }
    }
    o.nfiles = o.names ? 0 : g.noperands ? g.noperands : 1;
    if (xz_prepare(&job, &o)) {
        rc = 1;
        goto out;
    }
    if (o.robot && o.mode != XM_LIST) {
        rc = xz_fail(&o, "Compression and decompression with --robot are not supported yet.");
        goto out;
    }
    if (o.mode == XM_COMPRESS && (o.to_stdout ||
        (!o.names && (!g.noperands || (g.noperands == 1 && !strcmp(g.operands[0], "-"))))) &&
        isatty(STDOUT_FILENO)) {
        rc = xz_fail(&o, "Compressed data cannot be written to a terminal");
        if (!o.quiet)
            builtin_error("Try '%s --help' for more information.", self);
        goto out;
    }
    if (o.mode != XM_LIST) {
        sigemptyset(&act.sa_mask);
        watching = sigaction(SIGUSR1, &act, &previous) == 0;
    }
    struct xz_totals totals = { .all_sizes = 1, .version = 50000002 };
    for (int i = 0; i < g.noperands && !bos_stopped(); i++) {
        const char *name = strcmp(g.operands[i], "-") ? g.operands[i] : NULL;
        if (!name && o.names_stdin)
            rc = xz_fail(&o, "Cannot read data from standard input when reading filenames from standard input");
        else
            rc = xz_merge(rc, xz_each(&job, &o, &totals, name));
    }
    if (o.names)
        rc = xz_merge(rc, xz_from_list(&job, &o, &totals));
    else if (!g.noperands)
        rc = xz_each(&job, &o, &totals, NULL);
    if (o.mode == XM_LIST)
        xz_list_totals(&o, &totals);
out:
    if (watching)
        sigaction(SIGUSR1, &previous, NULL);
    xz_requested = 0;
    if (fflush(stdout) || ferror(stdout)) {
        rc = xz_fail(&o, "Writing to standard output failed: %s", strerror(errno));
        clearerr(stdout);
    }
    xz_drop_filters(&o);
    if (o.names)
        fclose(o.names);
    for (unsigned i = 1; i < 10; i++)
        if (o.defined & (1U << i))
            lzma_filters_free(xz_chain(&o, i), NULL);
    free(o.parts);
    bos_getopt_free(&g);
    dispose_words(env);
    return rc;
}

char *xz_doc[] = {
    "Compress or decompress files with xz.",
    "",
    "With no FILE, or when FILE is -, read standard input and write standard",
    "output. Otherwise FILE becomes FILE.xz, and -d turns FILE.xz back into",
    "FILE and FILE.txz into FILE.tar. -d also reads .lzma and .lz files.",
    "-c writes to standard output and keeps the input; -k only keeps it.",
    "-f replaces an existing output; with -dc it copies files that are not",
    "compressed. -t tests, -l lists sizes, -v reports each file, -q is quiet.",
    "-0 to -9 set the level (6), -e tries harder, -T sets the threads.",
    "xz --help lists all options.",
    "",
    "Exit status: 0, 1 after an error, 2 after only warnings.",
    (char *)NULL
};

struct builtin xz_struct = {
    "xz", xz_builtin, BUILTIN_ENABLED, xz_doc,
    "xz [OPTION]... [FILE]...", 0
};
