/* SPDX-License-Identifier: MIT */
/* xz compresses files or a stream with liblzma, decompresses with -d, and
   lists .xz files with -l. unxz is xz -d and xzcat is xz -dc.
   Written from the xz manual, the .xz file format description and the
   observed behaviour of Debian's xz 5.8. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <lzma.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "temp-files.h"
#include "utility-signal.h"

extern char *this_command_name;
extern volatile sig_atomic_t interrupt_state, terminating_signal;

enum { XF_AUTO, XF_XZ, XF_LZMA, XF_LZIP, XF_RAW };
enum { XM_COMPRESS, XM_DECOMPRESS, XM_TEST, XM_LIST };
enum {
    XO_FAST = BOS_OPT_FIRST, XO_BEST, XO_LZMA1, XO_LZMA2, XO_DELTA, XO_BCJ, XO_FILTERS,
    XO_BLOCK_SIZE = XO_BCJ + 32, XO_SINGLE, XO_NO_SPARSE, XO_IGNORE_CHECK, XO_FILES, XO_FILES0,
    XO_MEM_COMPRESS, XO_MEM_DECOMPRESS, XO_MEM_MT, XO_INFO_MEMORY, XO_ROBOT, XO_NO_ADJUST,
    XO_FLUSH, XO_NO_SYNC, XO_REFUSED
};

struct xz_opt {
    int mode, format, to_stdout, keep, force, quiet, verbose, no_warn, robot;
    int single_stream, ignore_check, no_adjust;
    uint32_t preset;
    lzma_check check;
    int check_set;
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
static const struct { const char *name; lzma_vli id; } xz_bcj[] = {
    { "x86", LZMA_FILTER_X86 }, { "powerpc", LZMA_FILTER_POWERPC }, { "ia64", LZMA_FILTER_IA64 },
    { "arm", LZMA_FILTER_ARM }, { "armthumb", LZMA_FILTER_ARMTHUMB }, { "sparc", LZMA_FILTER_SPARC },
#ifdef LZMA_FILTER_ARM64
    { "arm64", LZMA_FILTER_ARM64 },
#endif
#ifdef LZMA_FILTER_RISCV
    { "riscv", LZMA_FILTER_RISCV },
#endif
};

static const char *xz_out_name;      /* the file being written, for messages */

static int xz_stopped(void)
{
    return interrupt_state || bos_program_is_dead ();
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

/* The memory that something needs is given in whole MiB, at least one. */
static const char *xz_need(char *out, size_t room, uint64_t v)
{
    return xz_mib(out, room, v < (UINT64_C(1) << 20) ? UINT64_C(1) << 20 : v);
}

/* A file name for the terminal: a character that does not print is ?. */
static const char *xz_shown(const char *name)
{
    static char *ring[2];
    static int turn;
    size_t len = strlen(name), used = 0;
    char *out = xrealloc(ring[turn], len + 1);
    mbstate_t state = { 0 };

    ring[turn] = out;
    turn = !turn;
    while (*name) {
        wchar_t c;
        size_t n = mbrtowc(&c, name, len, &state);
        if (n == (size_t)-1 || n == (size_t)-2) {
            memset(&state, 0, sizeof state);
            out[used++] = '?';
            n = 1;
        } else if (iswprint((wint_t)c)) {
            memcpy(out + used, name, n);
            used += n;
        } else
            out[used++] = '?';
        name += n;
        len -= n;
    }
    out[used] = 0;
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
    long pages = sysconf(_SC_PHYS_PAGES), size = sysconf(_SC_PAGESIZE);
    return pages > 0 && size > 0 ? (uint64_t)pages * (uint64_t)size : UINT64_C(128) << 20;
}

static uint32_t xz_cpus(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n < 1 ? 1 : n > 16384 ? 16384 : (uint32_t)n;
}

/* A number with an optional k, M or G (powers of 1024). NAME, when given,
   is the option the range error names. */
static int xz_number(const char *text, const char *name, uint64_t min, uint64_t max, uint64_t *out)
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
        builtin_error("%s: Value is not a non-negative decimal integer", text);
        return -1;
    }
    int over = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (v > (UINT64_MAX - 9) / 10)
            over = 1;
        else
            v = v * 10 + (uint64_t)(*p - '0');
    }
    if (*p) {
        int shift = *p == 'k' || *p == 'K' ? 10 : *p == 'm' || *p == 'M' ? 20 : *p == 'g' || *p == 'G' ? 30 : 0;
        const char *rest = p + 1;
        if (!shift || (*rest && strcmp(rest, "i") && strcmp(rest, "iB") && strcmp(rest, "B"))) {
            builtin_error("%s: Invalid multiplier suffix", p);
            builtin_error("Valid suffixes are 'KiB' (2^10), 'MiB' (2^20), and 'GiB' (2^30).");
            return -1;
        }
        if (v > UINT64_MAX >> shift)
            over = 1;
        else
            v <<= shift;
    }
    if (over || v < min || v > max) {
        builtin_error("Value of the option '%s' must be in the range [%llu, %llu]", name,
                      (unsigned long long)min, (unsigned long long)max);
        return -1;
    }
    *out = v;
    return 0;
}

/* A memory limit: a size, or a percentage of physical memory. 0 is none. */
static int xz_limit(const char *text, const char *name, uint64_t *out)
{
    size_t n = strlen(text);
    uint64_t v;
    if (n && text[n - 1] == '%') {
        char *copy = strndup(text, n - 1);
        int bad = !copy || xz_number(copy, name[0] == 'm' ? "memlimit%" : name, 1, 100, &v) < 0;
        free(copy);
        if (bad)
            return -1;
        v = xz_physmem() / 100 * v;
    } else if (xz_number(text, name, 0, UINT64_MAX, &v) < 0)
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

static int xz_word(const char *value, const char *const *names, const int *vals, uint32_t *out)
{
    for (int i = 0; names[i]; i++)
        if (!strcmp(value, names[i])) {
            *out = (uint32_t)vals[i];
            return 0;
        }
    builtin_error("%s: Invalid option value", value);
    return -1;
}

/* Take the next NAME=VALUE of a comma-separated list. 1 found, 0 end, -1 bad. */
static int xz_pair(char **at, char **name, char **value)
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
        builtin_error("%s: Options must be 'name=value' pairs separated with commas", *name);
        return -1;
    }
    *(*value)++ = 0;
    return 1;
}

static int xz_lzma_options(char *text, lzma_options_lzma *l)
{
    static const char *const modes[] = { "fast", "normal", NULL };
    static const int mode_vals[] = { LZMA_MODE_FAST, LZMA_MODE_NORMAL };
    static const char *const finders[] = { "hc3", "hc4", "bt2", "bt3", "bt4", NULL };
    static const int finder_vals[] = { LZMA_MF_HC3, LZMA_MF_HC4, LZMA_MF_BT2, LZMA_MF_BT3, LZMA_MF_BT4 };
    char *name, *value;
    int got;
    while ((got = xz_pair(&text, &name, &value)) > 0) {
        uint64_t v;
        uint32_t w;
        if (!strcmp(name, "preset")) {
            uint32_t preset = 99;
            const char *p = value;
            if (*p >= '0' && *p <= '9' && (!p[1] || (p[1] == 'e' && !p[2])))
                preset = (uint32_t)(*p - '0') | (p[1] ? LZMA_PRESET_EXTREME : 0);
            if (preset == 99 || lzma_lzma_preset(l, preset)) {
                builtin_error("Unsupported LZMA1/LZMA2 preset: %s", value);
                return -1;
            }
        } else if (!strcmp(name, "dict")) {
            if (xz_number(value, name, LZMA_DICT_SIZE_MIN, (UINT32_C(1) << 30) + (UINT32_C(1) << 29), &v) < 0)
                return -1;
            l->dict_size = (uint32_t)v;
        } else if (!strcmp(name, "lc") || !strcmp(name, "lp") || !strcmp(name, "pb")) {
            if (xz_number(value, name, 0, 4, &v) < 0)
                return -1;
            *(name[1] == 'c' ? &l->lc : name[0] == 'l' ? &l->lp : &l->pb) = (uint32_t)v;
        } else if (!strcmp(name, "nice")) {
            if (xz_number(value, name, 2, 273, &v) < 0)
                return -1;
            l->nice_len = (uint32_t)v;
        } else if (!strcmp(name, "depth")) {
            if (xz_number(value, name, 0, UINT32_MAX, &v) < 0)
                return -1;
            l->depth = (uint32_t)v;
        } else if (!strcmp(name, "mode")) {
            if (xz_word(value, modes, mode_vals, &w) < 0)
                return -1;
            l->mode = (lzma_mode)w;
        } else if (!strcmp(name, "mf")) {
            if (xz_word(value, finders, finder_vals, &w) < 0)
                return -1;
            l->mf = (lzma_match_finder)w;
        } else {
            builtin_error("%s: Invalid option name", name);
            return -1;
        }
    }
    if (got < 0)
        return -1;
    if (l->lc + l->lp > LZMA_LCLP_MAX) {
        builtin_error("The sum of lc and lp must not exceed 4");
        return -1;
    }
    return 0;
}

static void xz_drop_filters(struct xz_opt *o)
{
    for (int i = 0; i < o->filters; i++)
        free(o->chain[i].options);
    o->filters = 0;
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
        builtin_error("Maximum number of filters is four");
        goto bad;
    }
    if (c == XO_LZMA1 || c == XO_LZMA2) {
        lzma_options_lzma *l = calloc(1, sizeof *l);
        if (!l)
            goto memory;
        options = l;
        lzma_lzma_preset(l, LZMA_PRESET_DEFAULT);
        if (xz_lzma_options(text, l) < 0)
            goto bad;
        id = c == XO_LZMA1 ? LZMA_FILTER_LZMA1 : LZMA_FILTER_LZMA2;
    } else if (c == XO_DELTA) {
        lzma_options_delta *d = calloc(1, sizeof *d);
        if (!d)
            goto memory;
        options = d;
        d->type = LZMA_DELTA_TYPE_BYTE;
        d->dist = LZMA_DELTA_DIST_MIN;
        while ((got = xz_pair(&at, &name, &value)) > 0) {
            if (strcmp(name, "dist")) {
                builtin_error("%s: Invalid option name", name);
                goto bad;
            }
            if (xz_number(value, name, LZMA_DELTA_DIST_MIN, LZMA_DELTA_DIST_MAX, &v) < 0)
                goto bad;
            d->dist = (uint32_t)v;
        }
        if (got < 0)
            goto bad;
        id = LZMA_FILTER_DELTA;
    } else {
        lzma_options_bcj *b = NULL;
        while ((got = xz_pair(&at, &name, &value)) > 0) {
            if (strcmp(name, "start")) {
                builtin_error("%s: Invalid option name", name);
                goto bad;
            }
            if (xz_number(value, name, 0, UINT32_MAX, &v) < 0)
                goto bad;
            if (!b && !(options = b = calloc(1, sizeof *b)))
                goto memory;
            b->start_offset = (uint32_t)v;
        }
        if (got < 0)
            goto bad;
        id = xz_bcj[c - XO_BCJ].id;
    }
    o->chain[o->filters].id = id;
    o->chain[o->filters++].options = options;
    o->chain[o->filters].id = LZMA_VLI_UNKNOWN;
    o->chain[o->filters].options = NULL;
    free(text);
    return 0;
memory:
    builtin_error("%s", strerror(ENOMEM));
bad:
    free(options);
    free(text);
    return -1;
}

/* ---- the coder ---- */

/* Settings shared by every file of one run. */
struct xz_job {
    const struct xz_opt *o;
    lzma_filter chain[LZMA_FILTERS_MAX + 1];
    lzma_options_lzma lzma;
    lzma_mt mt;
    int use_mt;
};

static int xz_prepare(struct xz_job *j, const struct xz_opt *o)
{
    char a[64], b[64];
    memset(j, 0, sizeof *j);
    j->o = o;
    if (o->filters) {
        memcpy(j->chain, o->chain, sizeof j->chain);
        /* A copy of its own, since the dictionary may have to shrink. */
        lzma_filter *last = &j->chain[o->filters - 1];
        if (last->options && (last->id == LZMA_FILTER_LZMA1 || last->id == LZMA_FILTER_LZMA2)) {
            j->lzma = *(lzma_options_lzma *)last->options;
            last->options = &j->lzma;
        }
    } else {
        if (lzma_lzma_preset(&j->lzma, o->preset)) {
            builtin_error("Unsupported LZMA1/LZMA2 preset: %u", o->preset & LZMA_PRESET_LEVEL_MASK);
            return -1;
        }
        if (o->format == XF_RAW && o->quiet < 1) {
            builtin_error("Using a preset in raw mode is discouraged.");
            builtin_error("The exact options of the presets may vary between software versions.");
        }
        j->chain[0].id = o->format == XF_LZMA ? LZMA_FILTER_LZMA1 : LZMA_FILTER_LZMA2;
        j->chain[0].options = &j->lzma;
        j->chain[1].id = LZMA_VLI_UNKNOWN;
    }
    if (o->format == XF_LZMA && (j->chain[0].id != LZMA_FILTER_LZMA1 || j->chain[1].id != LZMA_VLI_UNKNOWN)) {
        builtin_error("The .lzma format supports only the LZMA1 filter");
        return -1;
    }
    if (o->format == XF_XZ || o->format == XF_AUTO)
        for (int i = 0; j->chain[i].id != LZMA_VLI_UNKNOWN; i++)
            if (j->chain[i].id == LZMA_FILTER_LZMA1) {
                builtin_error("LZMA1 cannot be used with the .xz format");
                return -1;
            }
    if (o->mode != XM_COMPRESS)
        return 0;

    uint32_t threads = o->threads ? o->threads : xz_cpus();
    int plural = threads > 1 || o->threads_mt;
    j->use_mt = plural && (o->format == XF_XZ || o->format == XF_AUTO);
    j->mt.threads = j->use_mt ? threads : 1;
    j->mt.block_size = o->block_size;
    j->mt.filters = j->chain;
    j->mt.check = o->check;
    uint64_t need = j->use_mt ? lzma_stream_encoder_mt_memusage(&j->mt) : lzma_raw_encoder_memusage(j->chain);
    if (need == UINT64_MAX) {
        builtin_error("Unsupported options in filter chain 0");
        return -1;
    }
    if (o->verbose >= 2 && o->quiet < 1) {
#if LZMA_VERSION >= 50040002
        char *text = NULL;
        if (lzma_str_from_filters(&text, j->chain, LZMA_STR_ENCODER | LZMA_STR_GETOPT_LONG, NULL) == LZMA_OK) {
            builtin_error("Filter chain: %s", text);
            free(text);
        }
#endif
        if (j->use_mt)
            builtin_error("Using up to %'u threads.", j->mt.threads);
        uint64_t back = lzma_raw_decoder_memusage(j->chain);
        if (o->mem_compress == UINT64_MAX)
            builtin_error("%s of memory is required. The limiter is disabled.", xz_need(a, sizeof a, need));
        else
            builtin_error("%s of memory is required. The limit is %s.", xz_need(a, sizeof a, need),
                          xz_mib(b, sizeof b, o->mem_compress));
        if (back != UINT64_MAX)
            builtin_error("Decompression will need %s of memory.", xz_mib(a, sizeof a, back));
    }

    /* The thread count that -T0 picks also stays within a quarter of the
       memory; an explicit limit applies to either. */
    uint64_t limit = o->mem_compress;
    int hard = limit != UINT64_MAX;
    if (!hard && o->threads_auto)
        limit = xz_physmem() / 4;
    if (need <= limit)
        return 0;
    if (j->use_mt) {
        uint32_t before = j->mt.threads;
        while (j->mt.threads > 1 && need > limit) {
            j->mt.threads--;
            need = lzma_stream_encoder_mt_memusage(&j->mt);
        }
        if (need <= limit || !hard) {
            if (hard && j->mt.threads != before && o->verbose > 1)
                builtin_error("Reduced the number of threads from %'u to %'u to not exceed the memory usage limit of %s",
                              before, j->mt.threads, xz_mib(a, sizeof a, limit));
            return 0;
        }
        /* The format for one thread needs less, but its output differs. */
        if (!o->no_adjust) {
            j->use_mt = 0;
            need = lzma_raw_encoder_memusage(j->chain);
            if (o->quiet < 1)
                builtin_error("Switching to single-threaded mode to not exceed the memory usage limit of %s",
                              xz_need(a, sizeof a, limit));
            if (need <= limit)
                return 0;
        }
    }
    if (!o->no_adjust && o->format != XF_RAW) {
        uint32_t before = j->lzma.dict_size;
        j->lzma.dict_size &= ~((UINT32_C(1) << 20) - 1);
        while (j->lzma.dict_size >= (UINT32_C(1) << 20)) {
            uint64_t less = lzma_raw_encoder_memusage(j->chain);
            if (less <= limit) {
                if (o->quiet < 1)
                    builtin_error("Adjusted LZMA%c dictionary size from %s to %s to not exceed the memory usage limit of %s",
                                  o->format == XF_LZMA ? '1' : '2', xz_mib(a, sizeof a, before),
                                  xz_mib(b, sizeof b, j->lzma.dict_size),
                                  xz_mib((char[64]){ 0 }, 64, limit));
                return 0;
            }
            need = less;
            j->lzma.dict_size -= UINT32_C(1) << 20;
        }
    }
    builtin_error("Memory usage limit is too low for the given filter setup.");
    if (hard && o->mem_compress != UINT64_MAX)
        builtin_error("%s of memory is required. The limit is %s.", xz_need(a, sizeof a, need),
                      xz_mib(b, sizeof b, limit));
    return -1;
}

static int xz_write_all(int fd, const unsigned char *buf, size_t n)
{
    while (n) {
        ssize_t w = write(fd, buf, n);
        if (w < 0) {
            if (errno == EINTR && !xz_stopped())
                continue;
            return -1;
        }
        buf += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Fill BUF from FD. *GOT is short only at the end of the input. */
static int xz_read_full(int fd, unsigned char *buf, size_t want, size_t *got)
{
    *got = 0;
    while (*got < want) {
        ssize_t n = read(fd, buf + *got, want - *got);
        if (n < 0) {
            if (errno == EINTR && !xz_stopped())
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
    return size == UINT64_MAX || size < (UINT64_C(1) << 38);
}

/* Set up STRM. Returns 1 to copy the input unchanged, 0 when ready, -1
   after a message. */
static int xz_start(struct xz_job *j, lzma_stream *strm, const struct xz_input *in, const char *name, int *format)
{
    const struct xz_opt *o = j->o;
    lzma_ret ret;
    *format = o->format;
    if (o->mode == XM_COMPRESS) {
        if (*format == XF_LZMA)
            ret = lzma_alone_encoder(strm, j->chain[0].options);
        else if (*format == XF_RAW)
            ret = lzma_raw_encoder(strm, j->chain);
        else if (j->use_mt)
            ret = lzma_stream_encoder_mt(strm, &j->mt);
        else
            ret = lzma_stream_encoder(strm, j->chain, o->check);
    } else {
        if (*format == XF_AUTO)
            *format = xz_is_xz(in->buf, in->have) ? XF_XZ : xz_is_lzip(in->buf, in->have) ? XF_LZIP :
                      xz_is_lzma(in->buf, in->have) ? XF_LZMA : XF_AUTO;
        if (*format != XF_RAW && o->force && o->to_stdout && o->mode == XM_DECOMPRESS &&
            !xz_is_xz(in->buf, in->have) && !xz_is_lzip(in->buf, in->have) && !xz_is_lzma(in->buf, in->have))
            return 1;
        uint32_t flags = o->ignore_check ? LZMA_IGNORE_CHECK : LZMA_TELL_UNSUPPORTED_CHECK;
        if (!o->single_stream)
            flags |= LZMA_CONCATENATED;
        ret = LZMA_FORMAT_ERROR;
        if (*format == XF_XZ && xz_is_xz(in->buf, in->have)) {
#if LZMA_VERSION >= 50040002
            /* Blocks with their sizes in the header are decoded at once, in
               at most a quarter of the memory. */
            lzma_mt mt = { .flags = flags, .threads = o->threads ? o->threads : xz_cpus(),
                           .memlimit_threading = xz_thread_limit(o), .memlimit_stop = o->mem_decompress };
            if (mt.threads > 1)
                ret = lzma_stream_decoder_mt(strm, &mt);
            else
#endif
                ret = lzma_stream_decoder(strm, o->mem_decompress, flags);
        }
        else if (*format == XF_LZMA && xz_is_lzma(in->buf, in->have))
            ret = lzma_alone_decoder(strm, o->mem_decompress);
#if LZMA_VERSION >= 50040002
        else if (*format == XF_LZIP && xz_is_lzip(in->buf, in->have))
            ret = lzma_lzip_decoder(strm, o->mem_decompress, flags);
#endif
        else if (*format == XF_RAW)
            ret = lzma_raw_decoder(strm, j->chain);
    }
    if (ret != LZMA_OK) {
        xz_fail(o, "%s: %s", xz_shown(name), xz_text(ret));
        return -1;
    }
    return 0;
}

/* Code IN to OUT_FD (-1 discards). *PACKED and *PLAIN are byte counts. */
static int xz_run(struct xz_job *j, lzma_stream *strm, struct xz_input *in, int out_fd, const char *name,
                  int format, uint64_t *packed, uint64_t *plain)
{
    const struct xz_opt *o = j->o;
    unsigned char out[XZ_CHUNK];
    /* With one thread, --block-size ends a block after every N input bytes. */
    uint64_t left = o->mode == XM_COMPRESS && !j->use_mt && o->block_size && format != XF_LZMA && format != XF_RAW
                        ? o->block_size : UINT64_MAX;
    size_t held = 0;
    lzma_action action = LZMA_RUN;
    int rc = 0;
    strm->next_in = in->buf;
    strm->avail_in = in->have;
    if (left < strm->avail_in) {
        held = strm->avail_in - (size_t)left;
        strm->avail_in = (size_t)left;
        action = LZMA_FULL_FLUSH;
    }
    if (in->eof && !held)
        action = LZMA_FINISH;
    strm->next_out = out;
    strm->avail_out = sizeof out;
    for (;;) {
        if (xz_stopped()) {
            rc = 1;
            break;
        }
        if (!strm->avail_in && action == LZMA_RUN) {
            strm->next_in = in->buf;
            if (xz_read_full(in->fd, in->buf, sizeof in->buf, &in->have) < 0) {
                rc = xz_stopped() ? 1 : xz_fail(o, "%s: Read error: %s", xz_shown(name), strerror(errno));
                break;
            }
            in->eof = in->have < sizeof in->buf;
            strm->avail_in = in->have;
            if (left != UINT64_MAX) {
                if (left < in->have) {
                    held = in->have - (size_t)left;
                    strm->avail_in = (size_t)left;
                    action = LZMA_FULL_FLUSH;
                } else
                    left -= in->have;
            }
            if (in->eof && !held)
                action = LZMA_FINISH;
        }
        lzma_ret ret = lzma_code(strm, action);
        if (!strm->avail_out || ret != LZMA_OK) {
            size_t n = sizeof out - strm->avail_out;
            if (n && out_fd >= 0 && xz_write_all(out_fd, out, n) < 0) {
                rc = xz_stopped() ? 1 : xz_fail(o, "%s: Write error: %s", out_fd == STDOUT_FILENO ? "(stdout)" : xz_shown(xz_out_name ? xz_out_name : name),
                                                strerror(errno));
                break;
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
        if (ret == LZMA_STREAM_END && action == LZMA_FULL_FLUSH) {
            size_t next = held > o->block_size ? (size_t)o->block_size : held;
            strm->avail_in = next;
            held -= next;
            left = o->block_size - next;
            action = held ? LZMA_FULL_FLUSH : in->eof ? LZMA_FINISH : LZMA_RUN;
            continue;
        }
        if (ret == LZMA_STREAM_END) {
            /* A .lzma or raw stream says nothing about what follows it. */
            if (o->mode != XM_COMPRESS && !o->single_stream && format != XF_LZIP) {
                unsigned char more;
                size_t n = strm->avail_in;
                if (!n && !in->eof && xz_read_full(in->fd, &more, 1, &n) < 0)
                    n = 0;
                if (n)
                    rc = xz_fail(o, "%s: %s", xz_shown(name), xz_text(LZMA_DATA_ERROR));
            }
            break;
        }
        rc = xz_fail(o, "%s: %s", xz_shown(name), xz_text(ret));
        if (ret == LZMA_MEMLIMIT_ERROR && o->quiet < 2) {
            char a[64], b[64];
            builtin_error("%s of memory is required. The limit is %s.", xz_need(a, sizeof a, lzma_memusage(strm)),
                          xz_mib(b, sizeof b, o->mem_decompress));
        }
        break;
    }
    *packed = o->mode == XM_COMPRESS ? strm->total_out : strm->total_in;
    *plain = o->mode == XM_COMPRESS ? strm->total_in : strm->total_out;
    return rc;
}

static int xz_copy(struct xz_input *in, int out_fd, const char *name, const struct xz_opt *o)
{
    for (;;) {
        if (in->have && xz_write_all(out_fd, in->buf, in->have) < 0)
            return xz_stopped() ? 1 : xz_fail(o, "(stdout): Write error: %s", strerror(errno));
        if (in->eof)
            return 0;
        if (xz_read_full(in->fd, in->buf, sizeof in->buf, &in->have) < 0)
            return xz_stopped() ? 1 : xz_fail(o, "%s: Read error: %s", xz_shown(name), strerror(errno));
        in->eof = in->have < sizeof in->buf;
    }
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
    int from_stdin = !file || !strcmp(file, "-");
    const char *name = from_stdin ? "(stdin)" : file;
    int to_stdout = from_stdin || o->to_stdout;
    int rc = 0, format, out = -1;
    char *dest = NULL, *temp = NULL;
    uint64_t packed = 0, plain = 0;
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
    if (xz_read_full(in->fd, in->buf, sizeof in->buf, &in->have) < 0) {
        rc = xz_stopped() ? 1 : xz_fail(o, "%s: Read error: %s", xz_shown(name), strerror(errno));
        goto out;
    }
    in->eof = in->have < sizeof in->buf;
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
    if (o->verbose && o->quiet < 1 && isatty(STDERR_FILENO)) {
        if (o->nfiles > 1)
            fprintf(stderr, "%s (%d/%d)\n", xz_shown(name), o->index, o->nfiles);
        else
            fprintf(stderr, "%s (%d/%d)\n", xz_shown(name), 1, 1);
    }
    xz_out_name = dest;
    rc = start ? xz_copy(in, out, name, o) : xz_run(j, &strm, in, out, name, format, &packed, &plain);
    if (temp) {
        if (!rc || rc == 2) {
            struct timespec times[2] = { st.st_atim, st.st_mtim };
            mode_t mode = st.st_mode & 0777;
            /* Without the owner or group, do not widen who may read it. */
            if (fchown(out, st.st_uid, (gid_t)-1) && geteuid() == 0)
                rc = xz_merge(rc, xz_warn(o, "%s: Cannot set the file owner: %s", xz_shown(dest), strerror(errno)));
            if (st.st_gid != getegid() && fchown(out, (uid_t)-1, st.st_gid))
                mode &= ((mode & 0070) >> 3 & (mode & 0007)) | 0770;
            if (fchmod(out, mode))
                rc = xz_merge(rc, xz_warn(o, "%s: Cannot set the file permissions: %s", xz_shown(dest), strerror(errno)));
            futimens(out, times);
        }
        if (close(out) < 0 && rc != 1)
            rc = xz_fail(o, "%s: Closing the file failed: %s", xz_shown(dest), strerror(errno));
        if (rc != 1 && rename(temp, dest) < 0)
            rc = xz_fail(o, errno == EISDIR ? "%s: Cannot remove: %s" : "%s: %s", xz_shown(dest), strerror(errno));
        if (rc == 1)
            unlink(temp);
        bos_temp_done(temp);
        if (rc != 1 && !o->keep && unlink(file) < 0)
            rc = xz_merge(rc, xz_warn(o, "%s: Cannot remove: %s", xz_shown(file), strerror(errno)));
    }
    if (rc != 1 && !start && o->verbose && o->quiet < 1) {
        char a[64], b[64], c[32];
        int fits = plain && (double)packed / (double)plain <= 9.999, tty = isatty(STDERR_FILENO);
        fprintf(stderr, "%s%s%s / %s %s\n", tty ? "  100 %   " : xz_shown(name), tty ? "" : ": ",
                xz_size(a, sizeof a, packed, 0), xz_size(b, sizeof b, plain, 0),
                fits ? (snprintf(c, sizeof c, "= %.3f", (double)packed / (double)plain), c) : "> 9.999");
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

static const char *xz_check_name(char *out, size_t room, int check, int robot)
{
    static const char *const names[16] = { "None", "CRC32", NULL, NULL, "CRC64", NULL, NULL, NULL, NULL, NULL, "SHA-256" };
    if (check < 16 && names[check])
        snprintf(out, room, "%s", names[check]);
    else
        snprintf(out, room, robot ? "Unknown-%d" : "Unkn-%d", check);
    return out;
}

static const char *xz_checks(char *out, size_t room, uint32_t mask, int robot)
{
    char one[24];
    size_t used = 0;
    out[0] = 0;
    if (!mask)
        mask = UINT32_C(1) << LZMA_CHECK_NONE;
    for (int i = 0; i < 16; i++)
        if (mask & UINT32_C(1) << i)
            used += (size_t)snprintf(out + used, used < room ? room - used : 0, "%s%s", used ? robot ? "," : ", " : "",
                                     xz_check_name(one, sizeof one, i, robot));
    return out;
}

/* What -lvv reads from a block's header and check field. */
struct xz_block {
    uint64_t memory, packed;
    uint32_t header;
    char flags[3], check[2 * LZMA_CHECK_SIZE_MAX + 1], filters[1024];
};

static lzma_ret xz_block_info(const unsigned char *map, size_t size, const lzma_index_iter *it, struct xz_block *b)
{
    lzma_filter chain[LZMA_FILTERS_MAX + 1];
    lzma_block block = { .version = 0, .check = it->stream.flags->check, .filters = chain };
    uint64_t at = it->block.compressed_file_offset;
    if (at >= size || it->block.total_size > size - at || !map[at])
        return LZMA_DATA_ERROR;
    block.header_size = lzma_block_header_size_decode(map[at]);
    if (block.header_size > size - at)
        return LZMA_DATA_ERROR;
    lzma_ret ret = lzma_block_header_decode(&block, NULL, map + at);
    if (ret != LZMA_OK)
        return ret;
    b->flags[0] = block.compressed_size == LZMA_VLI_UNKNOWN ? '-' : 'c';
    b->flags[1] = block.uncompressed_size == LZMA_VLI_UNKNOWN ? '-' : 'u';
    b->flags[2] = 0;
    b->header = block.header_size;
    ret = lzma_block_compressed_size(&block, it->block.unpadded_size);
    b->packed = block.compressed_size;
    b->memory = lzma_raw_decoder_memusage(chain);
    b->filters[0] = 0;
#if LZMA_VERSION >= 50040002
    char *text = NULL;
    if (lzma_str_from_filters(&text, chain, LZMA_STR_DECODER | LZMA_STR_GETOPT_LONG, NULL) == LZMA_OK) {
        snprintf(b->filters, sizeof b->filters, "%s", text);
        free(text);
    }
#endif
    uint32_t bytes = lzma_check_size(it->stream.flags->check);
    const unsigned char *sum = map + at + it->block.total_size - bytes;
    b->check[0] = 0;
    /* The CRCs are stored as little-endian numbers. */
    int number = it->stream.flags->check == LZMA_CHECK_CRC32 || it->stream.flags->check == LZMA_CHECK_CRC64;
    for (uint32_t i = 0; i < bytes; i++)
        sprintf(b->check + 2 * i, "%02x", sum[number ? bytes - 1 - i : i]);
    if (!bytes)
        strcpy(b->check, "---");
    for (int i = 0; chain[i].id != LZMA_VLI_UNKNOWN; i++)
        free(chain[i].options);
    return ret;
}

/* Join the indexes of all streams, reading the file backwards. */
static lzma_ret xz_read_index(const unsigned char *map, size_t size, lzma_index **out, uint64_t *padding, uint64_t *memory)
{
    lzma_index *all = NULL;
    size_t end = size;
    lzma_ret ret = LZMA_OK;
    *padding = 0;
    do {
        lzma_stream_flags head, foot;
        lzma_index *one = NULL;
        uint64_t limit = *memory;
        size_t pad = 0, at = 0;
        while (end >= 4 && !map[end - 1] && !map[end - 2] && !map[end - 3] && !map[end - 4]) {
            end -= 4;
            pad += 4;
        }
        if (end < 2 * LZMA_STREAM_HEADER_SIZE) {
            ret = LZMA_DATA_ERROR;
            break;
        }
        if ((ret = lzma_stream_footer_decode(&foot, map + end - LZMA_STREAM_HEADER_SIZE)) != LZMA_OK)
            break;
        size_t tail = end - LZMA_STREAM_HEADER_SIZE;
        if (foot.backward_size > tail - LZMA_STREAM_HEADER_SIZE) {
            ret = LZMA_DATA_ERROR;
            break;
        }
        ret = lzma_index_buffer_decode(&one, &limit, NULL, map + tail - foot.backward_size, &at,
                                       (size_t)foot.backward_size);
        if (ret == LZMA_MEMLIMIT_ERROR)
            *memory = limit;   /* how much it would need */
        if (ret != LZMA_OK)
            break;
        uint64_t whole = lzma_index_file_size(one);
        if (whole > end)
            ret = LZMA_DATA_ERROR;
        else if ((ret = lzma_stream_header_decode(&head, map + end - whole)) == LZMA_OK &&
                 (ret = lzma_stream_flags_compare(&head, &foot)) == LZMA_OK &&
                 (ret = lzma_index_stream_flags(one, &foot)) == LZMA_OK)
            ret = lzma_index_stream_padding(one, pad);
        if (ret == LZMA_OK && all)
            ret = lzma_index_cat(one, all, NULL);
        if (ret != LZMA_OK) {
            lzma_index_end(one, NULL);
            break;
        }
        all = one;
        *padding += pad;
        end -= (size_t)whole;
    } while (end);
    if (ret != LZMA_OK) {
        lzma_index_end(all, NULL);
        return ret == LZMA_FORMAT_ERROR ? LZMA_DATA_ERROR : ret;
    }
    *out = all;
    return LZMA_OK;
}

static void xz_summary(const struct xz_totals *t, int detail)
{
    char a[96], b[96], c[32], d[160];
    printf("  Streams:           %'llu\n  Blocks:            %'llu\n", (unsigned long long)t->streams,
           (unsigned long long)t->blocks);
    printf("  Compressed size:   %s\n", xz_size(a, sizeof a, t->packed, 1));
    printf("  Uncompressed size: %s\n", xz_size(b, sizeof b, t->plain, 1));
    printf("  Ratio:             %s\n", xz_ratio(c, sizeof c, t->packed, t->plain));
    printf("  Check:             %s\n", xz_checks(d, sizeof d, t->checks, 0));
    printf("  Stream Padding:    %s\n", xz_size(a, sizeof a, t->padding, 1));
    (void)detail;
}

static void xz_needs(const struct xz_totals *t)
{
    char a[64];
    uint32_t v = t->version;
    printf("  Memory needed:     %s\n  Sizes in headers:  %s\n  Minimum XZ Utils version: %u.%u.%u\n",
           xz_mib(a, sizeof a, t->memory), t->all_sizes ? "Yes" : "No", v / 10000000, v / 10000 % 1000, v / 10 % 1000);
}

static int xz_list_one(const char *file, const struct xz_opt *o, struct xz_totals *sum)
{
    char a[96], b[96], c[32], d[160];
    struct stat st;
    int rc = 0;
    if (!strcmp(file, "-"))
        return xz_fail(o, "--list does not support reading from standard input");
    if (o->verbose && !o->robot)
        printf("%s%s (%d/%d)\n", o->index > 1 ? "\n" : "", xz_shown(file), o->index, o->nfiles);
    int fd = xz_open(file, o, &st, &rc);
    if (fd < 0)
        return rc;
    if (!S_ISREG(st.st_mode))
        rc = xz_warn(o, "%s: Not a regular file, skipping", xz_shown(file));
    else if (!st.st_size)
        rc = xz_fail(o, "%s: File is empty", xz_shown(file));
    else if (st.st_size < 2 * LZMA_STREAM_HEADER_SIZE)
        rc = xz_fail(o, "%s: Too small to be a valid .xz file", xz_shown(file));
    if (rc) {
        close(fd);
        return rc;
    }
    size_t size = (size_t)st.st_size;
    unsigned char *map = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        rc = xz_fail(o, "%s: %s", xz_shown(file), strerror(errno));
        close(fd);
        return rc;
    }
    close(fd);
    struct xz_totals t = { .files = 1, .all_sizes = 1, .version = 50000002 };
    lzma_index *index = NULL;
    uint64_t memory = o->mem_decompress;
    lzma_ret ret = xz_is_xz(map, size) ? xz_read_index(map, size, &index, &t.padding, &memory) : LZMA_FORMAT_ERROR;
    if (ret != LZMA_OK) {
        munmap(map, size);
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
               xz_ratio(c, sizeof c, t.packed, t.plain), xz_checks(d, sizeof d, t.checks, 0), xz_shown(file));
    } else {
        xz_summary(&t, 0);
        printf("  Streams:\n    %6s %9s %15s %15s %15s %15s  %5s  %-10s %7s\n", "Stream", "Blocks", "CompOffset",
               "UncompOffset", "CompSize", "UncompSize", "Ratio", "Check", "Padding");
    }
    if (o->verbose) {
        lzma_index_iter_init(&it, index);
        while (!lzma_index_iter_next(&it, LZMA_INDEX_ITER_STREAM)) {
            xz_check_name(d, sizeof d, (int)it.stream.flags->check, o->robot);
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
        while (!rc && !lzma_index_iter_next(&it, LZMA_INDEX_ITER_BLOCK)) {
            struct xz_block k;
            xz_check_name(d, sizeof d, (int)it.stream.flags->check, o->robot);
            xz_ratio(c, sizeof c, it.block.total_size, it.block.uncompressed_size);
            if (o->verbose > 1) {
                if ((ret = xz_block_info(map, size, &it, &k)) != LZMA_OK) {
                    rc = xz_fail(o, "%s: %s", xz_shown(file), xz_text(ret));
                    break;
                }
                if (k.memory > t.memory)
                    t.memory = k.memory;
                if (strchr(k.flags, '-'))
                    t.all_sizes = 0;
                if (!it.block.uncompressed_size && t.version < 50020022)
                    t.version = 50020022;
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
                           (unsigned long long)k.packed, xz_mib(a, sizeof a, k.memory), k.filters);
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
    munmap(map, size);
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
    char a[96], b[96], c[32], d[160];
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
               xz_ratio(c, sizeof c, t->packed, t->plain), xz_checks(d, sizeof d, t->checks, 0),
               (unsigned long long)t->files);
    } else if (t->files > 1) {
        printf("\nTotals:\n  Number of files:   %'llu\n", (unsigned long long)t->files);
        xz_summary(t, 1);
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
    { "to-stdout", BOS_NO_ARG, 'c' }, { "single-stream", BOS_NO_ARG, XO_SINGLE },
    { "no-sparse", BOS_NO_ARG, XO_NO_SPARSE }, { "no-sync", BOS_NO_ARG, XO_NO_SYNC }, { "suffix", BOS_REQ_ARG, 'S' },
    { "files", BOS_OPT_ARG, XO_FILES }, { "files0", BOS_OPT_ARG, XO_FILES0 },
    { "format", BOS_REQ_ARG, 'F' }, { "check", BOS_REQ_ARG, 'C' }, { "ignore-check", BOS_NO_ARG, XO_IGNORE_CHECK },
    { "block-size", BOS_REQ_ARG, XO_BLOCK_SIZE }, { "block-list", BOS_REQ_ARG, XO_REFUSED },
    { "flush-timeout", BOS_REQ_ARG, XO_FLUSH },
    { "memlimit-compress", BOS_REQ_ARG, XO_MEM_COMPRESS }, { "memlimit-decompress", BOS_REQ_ARG, XO_MEM_DECOMPRESS },
    { "memlimit-mt-decompress", BOS_REQ_ARG, XO_MEM_MT }, { "memlimit", BOS_REQ_ARG, 'M' },
    { "memory", BOS_REQ_ARG, 'M' }, { "no-adjust", BOS_NO_ARG, XO_NO_ADJUST }, { "threads", BOS_REQ_ARG, 'T' },
    { "extreme", BOS_NO_ARG, 'e' }, { "fast", BOS_NO_ARG, '0' }, { "best", BOS_NO_ARG, '9' },
    { "filters", BOS_REQ_ARG, XO_FILTERS },
    { "lzma1", BOS_OPT_ARG, XO_LZMA1 }, { "lzma2", BOS_OPT_ARG, XO_LZMA2 },
    { "x86", BOS_OPT_ARG, XO_BCJ }, { "powerpc", BOS_OPT_ARG, XO_BCJ + 1 }, { "ia64", BOS_OPT_ARG, XO_BCJ + 2 },
    { "arm", BOS_OPT_ARG, XO_BCJ + 3 }, { "armthumb", BOS_OPT_ARG, XO_BCJ + 4 }, { "sparc", BOS_OPT_ARG, XO_BCJ + 5 },
#ifdef LZMA_FILTER_ARM64
    { "arm64", BOS_OPT_ARG, XO_BCJ + 6 },
#endif
#ifdef LZMA_FILTER_RISCV
    { "riscv", BOS_OPT_ARG, XO_BCJ + 7 },
#endif
    { "delta", BOS_OPT_ARG, XO_DELTA },
    { "quiet", BOS_NO_ARG, 'q' }, { "verbose", BOS_NO_ARG, 'v' }, { "no-warn", BOS_NO_ARG, 'Q' },
    { "robot", BOS_NO_ARG, XO_ROBOT }, { "info-memory", BOS_NO_ARG, XO_INFO_MEMORY },
    { "help", BOS_NO_ARG, 'h' }, { "long-help", BOS_NO_ARG, 'H' }, { "version", BOS_NO_ARG, 'V' },
    { NULL, 0, 0 }
};

static void xz_help(void)
{
    puts("Usage: xz [OPTION]... [FILE]...\n"
         "Compress FILEs to FILE.xz, or standard input to standard output when no FILE\n"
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
         "XZ_DEFAULTS and XZ_OPT hold options to read before the command line.");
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
static int xz_options(struct xz_opt *o, WORD_LIST *list, bos_getopt *g, int from_env)
{
    const char *self = this_command_name ? this_command_name : "xz";
    int c;
    uint64_t v;
    bos_getopt_init(g, self, xz_short, xz_long, list);
    g->no_hint = 1;
    while ((c = bos_getopt_next(g)) != -1) {
        const char *arg = g->optarg;
        switch (c) {
        case 'z': o->mode = XM_COMPRESS; break;
        case 'd': o->mode = XM_DECOMPRESS; break;
        case 't': o->mode = XM_TEST; break;
        case 'l': o->mode = XM_LIST; break;
        case 'k': o->keep = 1; break;
        case 'f': o->force = 1; break;
        case 'c': o->to_stdout = 1; break;
        case 'q': o->quiet++; if (o->verbose) o->verbose--; break;
        case 'v': if (o->quiet) o->quiet--; else o->verbose++; break;
        case 'Q': o->no_warn = 1; break;
        case 'r': break;
        case 'e': o->preset |= LZMA_PRESET_EXTREME; xz_drop_filters(o); break;
        case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
            o->preset = (o->preset & ~LZMA_PRESET_LEVEL_MASK) | (uint32_t)(c - '0');
            xz_drop_filters(o);
            break;
        case 'S':
            if (!*arg || strchr(arg, '/')) {
                builtin_error("%s: Invalid filename suffix", xz_shown(arg));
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
                builtin_error("%s: Unsupported integrity check type", arg);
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
                builtin_error("%s: Unknown file format type", arg);
                return 1;
            }
            o->format = i == 5 ? XF_LZMA : i;
            break;
        }
        case 'T':
            o->threads_mt = *arg == '+';
            if (xz_number(arg + (*arg == '+'), "threads", 0, 16384, &v) < 0)
                return 1;
            o->threads = (uint32_t)v;
            o->threads_auto = !v;
            break;
        case 'M':
            if (xz_limit(arg, "memlimit", &v) < 0)
                return 1;
            o->mem_compress = o->mem_decompress = o->mem_threads = v;
            break;
        case XO_MEM_COMPRESS: if (xz_limit(arg, "memlimit-compress", &o->mem_compress) < 0) return 1; break;
        case XO_MEM_DECOMPRESS: if (xz_limit(arg, "memlimit-decompress", &o->mem_decompress) < 0) return 1; break;
        case XO_MEM_MT: if (xz_limit(arg, "memlimit-mt-decompress", &o->mem_threads) < 0) return 1; break;
        case XO_BLOCK_SIZE:
            if (xz_number(arg, "block-size", 0, LZMA_VLI_MAX, &o->block_size) < 0)
                return 1;
            break;
        case XO_FLUSH: if (xz_number(arg, "flush-timeout", 0, UINT64_MAX, &v) < 0) return 1; break;
        case XO_SINGLE: o->single_stream = 1; break;
        case XO_IGNORE_CHECK: o->ignore_check = 1; break;
        case XO_NO_ADJUST: o->no_adjust = 1; break;
        case XO_NO_SPARSE: case XO_NO_SYNC: break;
        case XO_ROBOT: o->robot = 1; break;
        case XO_FILES: case XO_FILES0:
            if (from_env)
                break;
            if (o->files_from) {
                builtin_error("Only one file can be specified with '--files' or '--files0'.");
                return 1;
            }
            o->files_from = arg ? arg : "-";
            o->files_nul = c == XO_FILES0;
            break;
        case XO_FILTERS: {
#if LZMA_VERSION >= 50040002
            int at = 0;
            xz_drop_filters(o);
            const char *bad = lzma_str_to_filters(arg, &at, o->chain, 0, NULL);
            if (bad) {
                builtin_error("Error in --filters=FILTERS option:");
                builtin_error("%s", arg);
                builtin_error("%*s^", at, "");
                builtin_error("%s", bad);
                return 1;
            }
            while (o->chain[o->filters].id != LZMA_VLI_UNKNOWN)
                o->filters++;
            break;
#else
            builtin_error("--filters needs liblzma 5.4 or later");
            return 1;
#endif
        }
        case XO_REFUSED:
            builtin_error("--%s is not supported", g->longname);
            return 1;
        case XO_INFO_MEMORY: xz_info_memory(o); return 0;
        case 'h': case 'H': xz_help(); return 0;
        case 'V':
            if (o->robot)
                printf("XZ_VERSION=%u\nLIBLZMA_VERSION=%u\n", (unsigned)LZMA_VERSION, lzma_version_number());
            else
                printf("xz (bash-os) %s\nliblzma %s\n", LZMA_VERSION_STRING, lzma_version_string());
            return 0;
        case BOS_OPT_ERROR:
            if (o->quiet < 1)
                builtin_error("Try '%s --help' for more information.", self);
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
    const char *value = get_string_value(name);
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
    int rc = xz_options(o, words, &g, 1);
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
    if (o->mode == XM_LIST)
        return xz_list_one(file, o, t);
    return xz_one(j, file);
}

static int xz_from_list(struct xz_job *j, struct xz_opt *o, struct xz_totals *t)
{
    int from_stdin = !strcmp(o->files_from, "-"), rc = 0;
    int fd = from_stdin ? dup(STDIN_FILENO) : open(o->files_from, O_RDONLY | O_CLOEXEC);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "r");
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    if (!f) {
        if (fd >= 0)
            close(fd);
        return xz_fail(o, "%s: %s", o->files_from, strerror(errno));
    }
    while (!xz_stopped() && (n = getdelim(&line, &cap, o->files_nul ? 0 : '\n', f)) > 0) {
        if (!o->files_nul && line[n - 1] == '\n')
            line[--n] = 0;
        if (!n || !*line)
            continue;
        if (from_stdin && !strcmp(line, "-")) {
            rc = xz_merge(rc, xz_fail(o, "Cannot read data from standard input when reading filenames from standard input"));
            continue;
        }
        rc = xz_merge(rc, xz_each(j, o, t, line));
    }
    if (ferror(f))
        rc = xz_merge(rc, xz_fail(o, "%s: Error reading filenames: %s", xz_shown(o->files_from), strerror(errno)));
    free(line);
    fclose(f);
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
    struct xz_job *job = NULL;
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
        rc = xz_options(&o, list, &g, 0);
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
    if (o.format == XF_RAW && !o.suffix && !o.to_stdout && o.mode != XM_TEST && g.noperands) {
        rc = xz_fail(&o, "With --format=raw, --suffix=.SUF is required unless writing to stdout");
        goto out;
    }
    o.nfiles = g.noperands ? g.noperands : 1;
    if (!(job = malloc(sizeof *job))) {
        rc = xz_fail(&o, "%s", strerror(ENOMEM));
        goto out;
    }
    if (xz_prepare(job, &o) < 0) {
        rc = 1;
        goto out;
    }
    struct xz_totals totals = { .all_sizes = 1, .version = 50000002 };
    for (int i = 0; i < g.noperands && !xz_stopped(); i++)
        rc = xz_merge(rc, xz_each(job, &o, &totals, g.operands[i]));
    if (o.files_from)
        rc = xz_merge(rc, xz_from_list(job, &o, &totals));
    else if (!g.noperands)
        rc = xz_each(job, &o, &totals, "-");
    if (o.mode == XM_LIST)
        xz_list_totals(&o, &totals);
out:
    if ((fflush(stdout) || ferror(stdout)) && !rc) {
        rc = xz_fail(&o, "Writing to standard output failed: %s", strerror(errno));
        clearerr(stdout);
    }
    xz_drop_filters(&o);
    free(job);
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
