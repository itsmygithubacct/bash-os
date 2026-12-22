/* SPDX-License-Identifier: MIT */
/* lsmem: the ranges of memory and whether they are online. Written for
   bash-os from lsmem(1), the kernel's description of memory hotplug and the
   observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "list-options.h"
#include "human-size.h"

#define LM_DIR "/sys/devices/system/memory"

enum { LM_RANGE, LM_SIZE, LM_STATE, LM_REMOVABLE, LM_BLOCK, LM_NODE, LM_ZONES, LM_COUNT };
enum { LM_ONLINE, LM_OFFLINE, LM_LEAVING, LM_UNKNOWN };
enum { LM_SUM_AUTO, LM_SUM_NEVER, LM_SUM_ALWAYS, LM_SUM_ONLY };

static const struct lo_col lm_cols[LM_COUNT] = {
    { "RANGE", 0, 0, NULL }, { "SIZE", 5, TT_RIGHT, NULL }, { "STATE", 0, TT_RIGHT, NULL },
    { "REMOVABLE", 0, TT_RIGHT | TT_NUMBER, NULL }, { "BLOCK", 0, TT_RIGHT, NULL }, { "NODE", 0, TT_RIGHT | TT_NUMBER, NULL },
    { "ZONES", 0, TT_RIGHT, NULL }
};

typedef struct { uint64_t first, count; int state, removable, node; char zones[256]; int has_zones; } lm_block;

static WORD_LIST *lm_words;
static const char *lm_prog;
static char *lm_dir;
static int lm_nodes;                    /* there are any */

/* The first line of FILE of the block NAME into TEXT; -1 when there is none. */
static int
lm_read (const char *name, const char *file, char *text, size_t size)
{
    char *path = NULL;
    if (asprintf (&path, "%s/%s%s%s", lm_dir, name, *name ? "/" : "", file) < 0)
        return -1;
    FILE *f = fopen (path, "re");
    free (path);
    if (!f)
        return -1;
    int bad = !fgets (text, (int) size, f);
    fclose (f);
    if (!bad)
        text[strcspn (text, "\n")] = '\0';
    return bad ? -1 : 0;
}

static int
lm_number (const struct dirent *e, const char *prefix, uint64_t *number)
{
    size_t n = strlen (prefix);
    char *end;
    if (strncmp (e->d_name, prefix, n) || e->d_name[n] < '0' || e->d_name[n] > '9')
        return 0;
    *number = strtoull (e->d_name + n, &end, 10);
    return !*end;
}

static int
lm_node (const char *name)
{
    char *path = NULL;
    int node = -1;
    uint64_t n;
    if (asprintf (&path, "%s/%s", lm_dir, name) < 0)
        return -1;
    DIR *d = opendir (path);
    free (path);
    if (!d)
        return -1;
    for (struct dirent *e; node < 0 && (e = readdir (d));)
        if (lm_number (e, "node", &n))
            node = (int) n;
    closedir (d);
    return node;
}

/* The zones a block may be in, the present one first, joined with "/". */
static void
lm_zones (lm_block *b, char *text)
{
    static const char *const known[] = { "DMA", "DMA32", "Normal", "Highmem", "Movable", "Device" };
    size_t n = 0;
    b->has_zones = 1;
    for (char *save, *w = strtok_r (text, " ", &save); w; w = strtok_r (NULL, " ", &save)) {
        const char *shown = !strcasecmp (w, "none") ? "None" : "Unknown";
        for (size_t i = 0; i < sizeof known / sizeof *known; i++)
            if (!strcasecmp (w, known[i]))
                shown = known[i];
        if (n + strlen (shown) + 2 < sizeof b->zones)
            n += (size_t) sprintf (b->zones + n, "%s%s", n ? "/" : "", shown);
    }
}

static int
lm_order (const void *p, const void *q)
{
    const lm_block *a = p, *b = q;
    return a->first < b->first ? -1 : a->first > b->first;
}

static lm_block *
lm_scan (size_t *count)
{
    DIR *d = opendir (lm_dir);
    lm_block *all = NULL;
    size_t n = 0;
    if (!d) {
        builtin_error ("cannot open %s: %s", LM_DIR, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    for (struct dirent *e; (e = readdir (d));) {
        uint64_t number;
        char text[256];
        if (!lm_number (e, "memory", &number))
            continue;
        all = xrealloc (all, (n + 1) * sizeof *all);
        lm_block *b = &all[n++];
        memset (b, 0, sizeof *b);
        b->first = number;
        b->count = 1;
        b->state = LM_UNKNOWN;
        if (!lm_read (e->d_name, "state", text, sizeof text))
            b->state = !strcmp (text, "online") ? LM_ONLINE : !strcmp (text, "offline") ? LM_OFFLINE
                       : !strcmp (text, "going-offline") ? LM_LEAVING : LM_UNKNOWN;
        if (!lm_read (e->d_name, "removable", text, sizeof text))
            b->removable = atoi (text) != 0;
        b->node = lm_node (e->d_name);
        lm_nodes |= b->node >= 0;
        if (!lm_read (e->d_name, "valid_zones", text, sizeof text))
            lm_zones (b, text);
    }
    closedir (d);
    if (n)
        qsort (all, n, sizeof *all, lm_order);
    *count = n;
    return all;
}

static char *
lm_size (uint64_t n, int bytes)
{
    char *text = NULL;
    if (bytes) {
        if (asprintf (&text, "%ju", (uintmax_t) n) < 0)
            return NULL;
        return text;
    }
    text = xmalloc (64);
    bos_human_size (n, 0, text, 64);
    return text;
}

static void
lm_cells (struct tt *t, const struct bos_columns *cols, const lm_block *b, uint64_t size, int bytes)
{
    static const char *const states[] = { "online", "offline", "on->off", "?" };
    int row = tt_add (t, -1);
    for (int c = 0; row >= 0 && c < cols->count; c++) {
        char *s = NULL;
        int n = 0;
        switch (cols->index[c]) {
        case LM_RANGE:
            n = asprintf (&s, "0x%016jx-0x%016jx", (uintmax_t) (b->first * size),
                          (uintmax_t) ((b->first + b->count) * size - 1));
            break;
        case LM_SIZE: s = lm_size (b->count * size, bytes); break;
        case LM_STATE: s = strdup (states[b->state]); break;
        case LM_REMOVABLE:
            if (t->mode == TT_JSON)
                s = strdup (b->state == LM_ONLINE && b->removable ? "true" : "false");
            else if (b->state == LM_ONLINE)
                s = strdup (b->removable ? "yes" : "no");
            break;
        case LM_BLOCK:
            n = b->count == 1 ? asprintf (&s, "%ju", (uintmax_t) b->first)
                              : asprintf (&s, "%ju-%ju", (uintmax_t) b->first, (uintmax_t) (b->first + b->count - 1));
            break;
        case LM_NODE: n = lm_nodes ? asprintf (&s, "%d", b->node) : 0; break;
        case LM_ZONES: s = b->has_zones ? strdup (b->zones) : NULL; break;
        }
        t->row[row].cell[c] = n < 0 ? NULL : s;
    }
}

static void
lm_main (int argc, char **argv)
{
    enum { ALL_COLUMNS = BOS_OPT_FIRST, SUMMARY };
    static const struct bos_longopt longs[] = {
        { "all", BOS_NO_ARG, 'a' }, { "bytes", BOS_NO_ARG, 'b' }, { "json", BOS_NO_ARG, 'J' },
        { "noheadings", BOS_NO_ARG, 'n' }, { "output", BOS_REQ_ARG, 'o' }, { "output-all", BOS_NO_ARG, ALL_COLUMNS },
        { "pairs", BOS_NO_ARG, 'P' }, { "raw", BOS_NO_ARG, 'r' }, { "sysroot", BOS_REQ_ARG, 's' },
        { "split", BOS_REQ_ARG, 'S' }, { "summary", BOS_OPT_ARG, SUMMARY }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    struct bos_columns cols, by;
    struct tt t = { .title = "memory" };
    const char *list = NULL, *split = NULL, *root = "";
    int option, form = 0, ranges = 0, all = 0, bytes = 0, every = 0, summary = LM_SUM_AUTO, use[LM_COUNT] = { 0 };
    char text[256];
    bos_getopt g;
    (void) argc;
    (void) argv;
    lo_all (&cols, LM_BLOCK + 1);
    bos_getopt_init (&g, lm_prog, "abJno:PrS:s:Vh", longs, lm_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option > 0 && option < 256
            && (lo_exclusive (&form, option, "JPr", longs) || lo_exclusive (&ranges, option, "Sa", longs)))
            _exit (EXECUTION_FAILURE);
        switch (option) {
        case 'a': all = 1; break;
        case 'b': bytes = 1; break;
        case 'J': t.mode = TT_JSON; break;
        case 'P': t.mode = TT_PAIRS; break;
        case 'r': t.mode = TT_RAW; break;
        case 'n': t.no_heads = 1; break;
        case 'o': list = g.optarg; break;
        case ALL_COLUMNS: every = 1; break;
        case 's': root = g.optarg; break;
        case 'S': split = g.optarg; break;
        case SUMMARY:
            if (!g.optarg || !strcmp (g.optarg, "only"))
                summary = LM_SUM_ONLY;
            else if (!strcmp (g.optarg, "never"))
                summary = LM_SUM_NEVER;
            else if (!strcmp (g.optarg, "always"))
                summary = LM_SUM_ALWAYS;
            else {
                builtin_error ("unsupported --summary argument");
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'V':
            puts ("lsmem from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("lsmem"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (g.noperands) {
        builtin_error ("bad usage");
        bos_try_help (lm_prog);
        _exit (EXECUTION_FAILURE);
    }
    if (summary == LM_SUM_ONLY && t.mode != TT_TABLE) {
        builtin_error ("options --{raw,json,pairs} and --summary=only are mutually exclusive");
        _exit (EXECUTION_FAILURE);
    }
    if (every)
        lo_all (&cols, LM_COUNT);
    if (list && lo_select (&cols, list, lm_cols, LM_COUNT))
        _exit (EXECUTION_FAILURE);
    by = cols;
    if (split) {
        by.count = 0;
        if (strcasecmp (split, "none") && lo_select (&by, *split == '+' ? split + 1 : split, lm_cols, LM_COUNT))
            _exit (EXECUTION_FAILURE);
    }
    for (int i = 0; i < by.count; i++)
        use[by.index[i]] = 1;

    size_t n, kept = 0;
    uint64_t size, online = 0, offline = 0;
    lm_dir = NULL;
    lm_nodes = 0;
    if (asprintf (&lm_dir, "%s%s", root, LM_DIR) < 0)
        _exit (EXECUTION_FAILURE);
    lm_block *b = lm_scan (&n);
    if (lm_read ("", "block_size_bytes", text, sizeof text)) {
        builtin_error ("This system does not support memory blocks");
        _exit (EXECUTION_FAILURE);
    }
    size = strtoull (text, NULL, 16);
    if (!n) {
        builtin_error ("Failed to read %s: %s", lm_dir, strerror (ENOTTY));
        _exit (EXECUTION_FAILURE);
    }
    for (size_t i = 0; i < n; i++) {
        *(b[i].state == LM_ONLINE ? &online : &offline) += size;
        lm_block *last = kept ? &b[kept - 1] : NULL;
        if (!all && last && last->first + last->count == b[i].first && (!use[LM_STATE] || last->state == b[i].state)
            && (!use[LM_REMOVABLE] || last->removable == b[i].removable) && (!use[LM_NODE] || last->node == b[i].node)
            && (!use[LM_ZONES] || (last->has_zones == b[i].has_zones && !strcmp (last->zones, b[i].zones))))
            last->count++;
        else
            b[kept++] = b[i];
    }
    if (summary != LM_SUM_ONLY) {
        lo_table (&t, &cols, lm_cols);
        for (int i = 0; bytes && i < t.ncols; i++)
            if (cols.index[i] == LM_SIZE)
                t.col[i].flags |= TT_NUMBER;
        t.ascii = tt_locale_ascii ();
        t.screen = tt_screen ();
        for (size_t i = 0; i < kept; i++)
            lm_cells (&t, &cols, &b[i], size, bytes);
        tt_print (&t);
    }
    if (summary > LM_SUM_NEVER || (summary == LM_SUM_AUTO && t.mode == TT_TABLE)) {
        const struct { const char *name; uint64_t value; } line[] = {
            { "Memory block size:", size }, { "Total online memory:", online }, { "Total offline memory:", offline }
        };
        if (summary != LM_SUM_ONLY)
            putchar ('\n');
        for (int i = 0; i < 3; i++) {
            char *s = lm_size (line[i].value, bytes);
            printf ("%-23s %*s\n", line[i].name, bytes ? 24 : 14, s ? s : "");
            free (s);
        }
    }
}

int
lsmem_builtin (WORD_LIST *list)
{
    lm_prog = bos_shim_prog_name ("lsmem");
    lm_words = list;
    return bos_run_apart_output (list, lm_main);
}

char *lsmem_doc[] = {
    "Show the ranges of memory, their size and whether they are online.",
    "",
    "Blocks of memory that follow each other are joined when the columns that",
    "are shown are the same.",
    "",
    "Options:",
    "  -a, --all             show each block",
    "  -S, --split LIST      join blocks unless STATE, REMOVABLE, NODE or ZONES",
    "                        of LIST differ; none for all that can be joined",
    "  -o, --output LIST     these columns of RANGE, SIZE, STATE, REMOVABLE,",
    "                        BLOCK, NODE and ZONES; with + in front, besides",
    "                        the usual ones",
    "      --output-all      all columns",
    "      --summary[=WHEN]  the sums at the end: never, always or only, which is",
    "                        used without WHEN",
    "  -b, --bytes           sizes in bytes",
    "  -s, --sysroot DIR     read below DIR instead of /",
    "  -J, --json            print JSON",
    "  -P, --pairs           print NAME=\"value\" pairs",
    "  -r, --raw             print words without a table",
    "  -n, --noheadings      print no line with the names of the columns",
    "  -h, --help            show this help",
    "  -V, --version         show the version",
    "",
    "Exit Status:",
    "0, or 1 for an error.",
    (char *) NULL
};

struct builtin lsmem_struct = {
    "lsmem", lsmem_builtin, BUILTIN_ENABLED, lsmem_doc, "lsmem [-abnJPr] [-S LIST] [-o LIST] [-s DIR]", 0
};
