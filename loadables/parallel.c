/* SPDX-License-Identifier: MIT
 * Local parallel job runner. All scheduler state belongs to the isolated
 * process created by bos_run_apart. No job runs in the invoking shell. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <limits.h>
#include <regex.h>
#include <stdarg.h>
#include <stdint.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <fcntl.h>
#include "loadables.h"
#include "finish-output.h"
#include "run-apart.h"

static void stop_jobs (void);
static pid_t scheduler_pid;

#define PAR_EQ(a, b) (strcmp ((a), (b)) == 0)
#define PAR_VERSION_NUM "20240222"
#define PAR_MAX_JOBS 256
#define PAR_MAX_TEXT (64u * 1024 * 1024)

static void __attribute__((noreturn, format(printf, 1, 2)))
error_out (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    fputs ("parallel: Error: ", stderr);
    vfprintf (stderr, fmt, ap);
    va_end (ap);
    fputc ('\n', stderr);
    if (scheduler_pid == getpid ()) stop_jobs ();
    _exit (255);
}

static void *
par_resize (void *p, size_t n, size_t size)
{
    if (n > PAR_MAX_TEXT / size || !(p = realloc (p, n * size)))
        error_out ("Out of memory.");
    return p;
}

typedef struct { char *s; size_t n, cap; } Buffer;
typedef struct { char **v; size_t n, cap; } Strings;

static void
append (Buffer *b, const char *s, size_t n)
{
    if (n > PAR_MAX_TEXT || b->n + n >= PAR_MAX_TEXT)
        error_out ("Input too large.");
    if (b->n + n >= b->cap) {
        b->cap = (b->n + n + 1) * 2;
        if (b->cap > PAR_MAX_TEXT) b->cap = PAR_MAX_TEXT;
        b->s = par_resize (b->s, b->cap, 1);
    }
    memcpy (b->s + b->n, s, n);
    b->n += n;
    b->s[b->n] = 0;
}

static void
add (Buffer *b, const char *s)
{
    append (b, s, strlen (s));
}

static void
push (Strings *a, char *s)
{
    if (a->n == a->cap) {
        a->cap = a->cap ? a->cap * 2 : 8;
        a->v = par_resize (a->v, a->cap, sizeof *a->v);
    }
    a->v[a->n++] = s;
}

static char *
copy_n (const char *s, size_t n)
{
    char *p = par_resize (NULL, n + 1, 1);
    memcpy (p, s, n);
    p[n] = 0;
    return p;
}

static void
par_quoted (Buffer *b, const char *s)
{
    if (*s && !s[strspn (s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./+-")]) {
        add (b, s);
        return;
    }
    if (!*s) add (b, "''");
    while (*s) {
        int apostrophe = *s == '\'';
        size_t n = apostrophe ? strspn (s, "'") : strcspn (s, "'");
        const char *wrapper = apostrophe ? "\"" : "'";
        add (b, wrapper);
        append (b, s, n);
        add (b, wrapper);
        s += n;
    }
}

static int
integer (const char *s)
{
    long x = strtol (s, NULL, 10);
    return x > INT_MAX ? INT_MAX : x < -INT_MAX ? -INT_MAX : (int)x;
}

static double
duration (const char *s)
{
    char *end;
    double t = strtod (s, &end);
    if (*end == 'm') t *= 60;
    if (*end == 'h') t *= 3600;
    if (*end == 'd') t *= 86400;
    if (!(t >= 0 && t <= INT_MAX)) error_out ("Invalid duration: %s", s);
    return t;
}

static void __attribute__((noreturn))
par_usage (int rc)
{
    FILE *f = stdout;
    fputs ("Usage:\n\nparallel [options] [command [arguments]] < list_of_arguments\n"
           "parallel [options] command ::: value ... [:::: file ...]\n"
           "parallel --pipe [options] command\n\n"
           "  -j N, --jobs N       Limit simultaneous local jobs\n"
           "  -k, --keep-order     Write results in input order\n"
           "  -n N, -N N           Batch records, with -N repeating each template word\n"
           "  -0, -d CHAR          Read NUL or CHAR separated records\n"
           "  -a FILE, --link      Read arguments from FILE or pair lists cyclically\n"
           "  --colsep REGEXP      Split records into numbered fields\n"
           "  --tag, --tagstring S Prefix output lines with job information\n"
           "  --dry-run            Show expanded shell commands\n"
           "  --pipe               Feed record blocks to job standard input\n"
           "  {} {1} {/} {//} {.} {/.} {#} {%} select input, fields, paths or job numbers.\n", f);
    _exit (bos_finish_perl (rc));
}

enum { PAR_FULL, PAR_BASE, PAR_DIR, PAR_STEM, PAR_BASESTEM, PAR_SEQ, PAR_SLOT, PAR_NTOKENS };
static char *tokens[PAR_NTOKENS] = { "{}", "{/}", "{//}", "{.}", "{/.}", "{#}", "{%}" };
static struct {
    int jobs, output_files, line_buffer, lines, round, resume, all, batch;
    int context, multi, dry, quote, shellquote, keep, raw, trace, verbose;
    int skip, nonempty, link, header, plus, shuffle, pipe, remove_sep, retries;
    int halt, now, percent, success, done, niceval, maxchars, delim, block;
    double delay, timeout;
    char *tmpdir, *recstart, *recend, *sep, *fsep, *trim, *colsep, *tag, *eof, *slotvar, *workdir, *log, *results;
    Strings files, words, headers, patterns;
    regex_t re;
} opt;

static void
parse_halt (char *s)
{
    if (PAR_EQ (s, "never") || PAR_EQ (s, "0")) return;
    if (PAR_EQ (s, "1") || PAR_EQ (s, "2") || PAR_EQ (s, "-1") || PAR_EQ (s, "-2")) {
        opt.now = strchr (s, '2') != NULL;
        opt.success = *s == '-';
        opt.halt = 1;
        return;
    }
    char *p = strchr (s, ',');
    opt.now = !strncmp (s, "now", 3);
    if (!opt.now && strncmp (s, "soon", 4))
        error_out ("--halt must have 'never', 'soon', or 'now'.");
    if (!p || !strchr (p, '='))
        error_out ("--halt %s must be followed by ,success or ,fail.", s);
    opt.success = !strncmp (p, ",success=", 9);
    opt.done = !strncmp (p, ",done=", 6);
    opt.halt = integer (strchr (p, '=') + 1);
    opt.percent = strchr (p, '%') != NULL;
    if (opt.halt < 1 || (!opt.done && !opt.success && strncmp (p, ",fail=", 6)))
        error_out ("Invalid --halt value: %s", s);
}

static int
delimiter (const char *s)
{
    if (*s != '\\') return (unsigned char)*s;
    if (s[1] == 'n') return '\n';
    if (s[1] == 'r') return '\r';
    if (s[1] == 't') return '\t';
    if (s[1] == 'x') return strtol (s + 2, NULL, 16) & 255;
    if (isdigit ((unsigned char)s[1])) return strtol (s + 1, NULL, 8) & 255;
    return (unsigned char)s[1];
}

/* GNU parallel stops scanning at the first command word. Long options
 * also accept spellings without internal hyphens. */
enum {
    PAR_DRY = 256, PAR_FILES, PAR_FILES0, PAR_TMPDIR, PAR_RPL, PAR_LB, PAR_PIPEPART,
    PAR_ROUND, PAR_RECSTART, PAR_TAG, PAR_TAGSTR, PAR_TRIM, PAR_HEADER, PAR_LINK,
    PAR_PIPE, PAR_BLOCK, PAR_SKIP, PAR_PLUS, PAR_CSV,
    PAR_HALT, PAR_DELAY, PAR_TIMEOUT_OPT, PAR_RETRIES, PAR_ARGSEP, PAR_FILESEP, PAR_SLOT_VAR, PAR_WORKDIR,
    PAR_LOGFILE, PAR_NICE_OPT, PAR_SHELLQUOTE, PAR_SHUF, PAR_NOORDER, PAR_GROUP, PAR_IGNORE, PAR_XARGS,
    PAR_RESULTS, PAR_RESUME_OPT, PAR_RESUME_FAILED, PAR_RETRY_FAILED, PAR_ONALL, PAR_NONALL, PAR_MINVER,
    PAR_THREADS, PAR_CORES, PAR_SOCKETS, PAR_RECEND, PAR_REMOVE, PAR_SILENT, PAR_ENV_OPT,
    PAR_REPLACE_OPT, PAR_MAXLINES, PAR_EOF_OPT, PAR_TOKEN = 400
};
static const struct parallel_option {
    const char *name;
    int code, arg;
} options[] = {
    {"files", PAR_FILES, 0}, {"files0", PAR_FILES0, 0}, {"output-as-files", PAR_FILES, 0}, {"tmpdir", PAR_TMPDIR, 1},
    {"rpl", PAR_RPL, 1}, {"sshlogin", 'S', 1}, {"onall", PAR_ONALL, 0}, {"nonall", PAR_NONALL, 0},
    {"help", 'h', 0}, {"version", 'V', 0}, {"jobs", 'j', 1}, {"max-procs", 'P', 1},
    {"keep-order", 'k', 0}, {"no-keep-order", PAR_NOORDER, 0}, {"dry-run", PAR_DRY, 0},
    {"null", '0', 0}, {"delimiter", 'd', 1}, {"arg-file", 'a', 1}, {"arg-sep", PAR_ARGSEP, 1},
    {"arg-file-sep", PAR_FILESEP, 1}, {"link", PAR_LINK, 0}, {"xapply", PAR_LINK, 0},
    {"max-args", 'n', 1}, {"max-replace-args", 'N', 1}, {"max-lines", PAR_MAXLINES, 2},
    {"max-chars", 's', 1}, {"exit", 'x', 0}, {"xargs", PAR_XARGS, 0}, {"replace", PAR_REPLACE_OPT, 2},
    {"basenamereplace", PAR_TOKEN+PAR_BASE, 1}, {"bnr", PAR_TOKEN+PAR_BASE, 1},
    {"dirnamereplace", PAR_TOKEN+PAR_DIR, 1}, {"dnr", PAR_TOKEN+PAR_DIR, 1},
    {"extensionreplace", PAR_TOKEN+PAR_STEM, 1}, {"er", PAR_TOKEN+PAR_STEM, 1},
    {"basenameextensionreplace", PAR_TOKEN+PAR_BASESTEM, 1}, {"bner", PAR_TOKEN+PAR_BASESTEM, 1},
    {"seqreplace", PAR_TOKEN+PAR_SEQ, 1}, {"slotreplace", PAR_TOKEN+PAR_SLOT, 1},
    {"quote", 'q', 0}, {"shell-quote", PAR_SHELLQUOTE, 0}, {"plus", PAR_PLUS, 0}, {"tag", PAR_TAG, 0},
    {"tagstring", PAR_TAGSTR, 1}, {"verbose", 't', 0}, {"silent", PAR_SILENT, 0},
    {"ungroup", 'u', 0}, {"group", PAR_GROUP, 0}, {"line-buffer", PAR_LB, 0}, {"lb", PAR_LB, 0},
    {"process-slot-var", PAR_SLOT_VAR, 1}, {"no-run-if-empty", 'r', 0}, {"eof", PAR_EOF_OPT, 2},
    {"skip-first-line", PAR_SKIP, 0}, {"colsep", 'C', 1}, {"trim", PAR_TRIM, 1},
    {"csv", PAR_CSV, 0}, {"header", PAR_HEADER, 1}, {"shuf", PAR_SHUF, 0}, {"plain", PAR_IGNORE, 0},
    {"gnu", PAR_IGNORE, 0}, {"will-cite", PAR_IGNORE, 0}, {"env", PAR_ENV_OPT, 1},
    {"pipe-part", PAR_PIPEPART, 0}, {"round-robin", PAR_ROUND, 0}, {"round", PAR_ROUND, 0},
    {"recstart", PAR_RECSTART, 1}, {"pipe", PAR_PIPE, 0}, {"spreadstdin", PAR_PIPE, 0}, {"block", PAR_BLOCK, 1}, {"block-size", PAR_BLOCK, 1},
    {"recend", PAR_RECEND, 1}, {"remove-rec-sep", PAR_REMOVE, 0}, {"rrs", PAR_REMOVE, 0},
    {"halt", PAR_HALT, 1}, {"halt-on-error", PAR_HALT, 1}, {"delay", PAR_DELAY, 1},
    {"timeout", PAR_TIMEOUT_OPT, 1}, {"retries", PAR_RETRIES, 1}, {"nice", PAR_NICE_OPT, 1},
    {"workdir", PAR_WORKDIR, 1}, {"wd", PAR_WORKDIR, 1}, {"results", PAR_RESULTS, 1}, {"res", PAR_RESULTS, 1},
    {"resume", PAR_RESUME_OPT, 0}, {"resume-failed", PAR_RESUME_FAILED, 0}, {"retry-failed", PAR_RETRY_FAILED, 0},
    {"joblog", PAR_LOGFILE, 1}, {"jl", PAR_LOGFILE, 1},
    {"minversion", PAR_MINVER, 1}, {"number-of-threads", PAR_THREADS, 0}, {"number-of-cores", PAR_CORES, 0},
    {"number-of-cpus", PAR_CORES, 0}, {"number-of-sockets", PAR_SOCKETS, 0}, {NULL, 0, 0}
};

static int
long_option (char *name, int *arg)
{
    int code = 0;
    for (const struct parallel_option *o = options; o->name; o++) {
        const char *s = name, *p = o->name;
        while (*p && *s) {
            if (*p == '-') { p++; if (*s == '-') s++; }
            else if (*p == *s) { p++; s++; }
            else break;
        }
        if (*s) continue;
        *arg = o->arg;
        if (!*p) return o->code;
        code = code && code != o->code ? -1 : o->code;
    }
    if (code <= 0) {
        fprintf (stderr, "Unknown option: %s\n", name);
        par_usage (255);
    }
    return code;
}

static int
cpu_count (int mode)
{
    int count = 0, chip = 0, ids[4096][2];
    char line[256];
    FILE *f = fopen ("/proc/cpuinfo", "r");
    while (f && fgets (line, sizeof line, f)) {
        int core;
        if (sscanf (line, "physical id : %d", &chip) == 1) continue;
        if (sscanf (line, "core id : %d", &core) != 1) continue;
        if (mode == PAR_SOCKETS) core = 0;
        int i = 0;
        while (i < count && (ids[i][0] != chip || ids[i][1] != core)) i++;
        if (i == count && count < 4096) {
            ids[count][0] = chip;
            ids[count++][1] = core;
        }
    }
    if (f) fclose (f);
    return count ? count : 1;
}

/* Read default options without evaluating command or variable substitutions. */
static void
defaults (int *argc, char ***argv)
{
    const char *p = getenv ("PARALLEL");
    if (!p || !*p) return;
    for (int i = 1; i < *argc; i++) {
        char *s = (*argv)[i];
        if (*s != '-' || PAR_EQ (s, "--")) break;
        if (PAR_EQ (s, "--plain")) return;
    }
    Strings args = {0};
    push (&args, (*argv)[0]);
    while (*p) {
        p += strspn (p, " \t\r\n");
        if (!*p) break;
        Buffer word = {0};
        char q = 0;
        while (*p && (q || !isspace ((unsigned char)*p))) {
            if (q && *p == q) q = 0;
            else if (!q && (*p == '\'' || *p == '"')) q = *p;
            else {
                if (*p == '\\' && q != '\'' && p[1]) p++;
                append (&word, p, 1);
            }
            p++;
        }
        push (&args, word.s ? word.s : "");
    }
    for (int i = 1; i < *argc; i++) push (&args, (*argv)[i]);
    *argc = args.n;
    push (&args, NULL);
    *argv = args.v;
}

static int
parse_options (int argc, char **argv)
{
    int cpus = sysconf (_SC_NPROCESSORS_ONLN);
    if (cpus < 1) cpus = 1;
    opt.jobs = cpus;
    opt.sep = ":::";
    opt.fsep = "::::";
    opt.delim = '\n';
    opt.block = 1048576;
    int i = 1;
    while (i < argc && argv[i][0] == '-' && argv[i][1]) {
        char *p = argv[i++] + 1;
        if (PAR_EQ (p, "-")) break;
        while (*p) {
            int code, arg = 0;
            char shortname[2] = { *p, 0 }, *name = shortname, *v = NULL;
            if (*p == '-') {
                name = ++p;
                p += strlen (p);
                v = strchr (name, '=');
                if (v) *v++ = 0;
                code = long_option (name, &arg);
                if (v && !arg) {
                    fprintf (stderr, "Option %s does not take an argument\n", name);
                    par_usage (255);
                }
            } else {
                code = *p++;
                if (strchr ("jPadnNLCsEIS", code)) arg = 1;
                if (strchr ("iel", code)) arg = 2;
                if (arg && *p) { v = p; p += strlen (p); }
            }
            if (arg && !v && i < argc && (arg == 1 ||
                (argv[i][0] != '-' && (code != 'l' && code != PAR_MAXLINES ? 1 :
                                       isdigit ((unsigned char)argv[i][0])))))
                v = argv[i++];
            if (arg == 1 && !v) {
                fprintf (stderr, "Option %s requires an argument\n", name);
                par_usage (255);
            }
            int n = v ? integer (v) : 0;
            switch (code) {
            case 'h': par_usage (0); break;
            case 'V': puts ("GNU parallel " PAR_VERSION_NUM); return -1;
            case PAR_MINVER: puts (PAR_VERSION_NUM); _exit (bos_finish_perl (n > 20240222 ? 255 : 0));
            case PAR_THREADS: case PAR_CORES: case PAR_SOCKETS:
                printf ("%d\n", code == PAR_THREADS ? cpus : cpu_count (code)); return -1;
            case 'j': case 'P': {
                long long j = n;
                if (*v == '+' || *v == '-') j += cpus;
                else if (strchr (v, '%')) j = (j * cpus + 99) / 100;
                else if (!j) j = PAR_MAX_JOBS;
                opt.jobs = j < 1 ? 1 : j > PAR_MAX_JOBS ? PAR_MAX_JOBS : j;
                break;
            }
            case 'S':
                if (!PAR_EQ (v, ":") && !(isdigit ((unsigned char)*v) && PAR_EQ (v+strspn (v, "0123456789"), "/:")))
                    error_out ("Remote jobs are not supported.");
                if (n > 0 && n < opt.jobs) opt.jobs = n;
                break;
            case PAR_ONALL: opt.all = 1; break;
            case PAR_NONALL: opt.all = 2; break;
            case '0': opt.delim = 0; break;
            case PAR_RECEND: opt.recend = v; break;
            case PAR_RECSTART: opt.recstart = v; break;
            case PAR_PIPEPART: opt.pipe = 2; break;
            case PAR_ROUND: opt.round = 1; break;
            case 'd': opt.delim = delimiter (v); break;
            case 'a': push (&opt.files, v); break;
            case PAR_ARGSEP: opt.sep = v; break;
            case PAR_FILESEP: opt.fsep = v; break;
            case 'k': opt.keep = 1; break;
            case PAR_NOORDER: opt.keep = 0; break;
            case 'u': opt.raw = 1; break;
            case PAR_LB: opt.line_buffer = 1; opt.raw = 0; break;
            case PAR_GROUP: opt.raw = opt.line_buffer = 0; break;
            case 'v': opt.verbose++; break;
            case 't': opt.trace = 1; break;
            case PAR_SILENT: opt.verbose = opt.trace = 0; break;
            case 'q': opt.quote = 1; break;
            case PAR_SHELLQUOTE: opt.shellquote++; break;
            case PAR_DRY: opt.dry = 1; break;
            case PAR_TAG: opt.tag = tokens[PAR_FULL]; break;
            case PAR_TAGSTR: opt.tag = v; break;
            case PAR_LINK: opt.link = 1; break;
            case PAR_RPL: {
                char *space = strpbrk (v, " \t");
                if (!space || space == v || strlen (space) >= 255)
                    error_out ("Invalid replacement specification.");
                *space++ = 0;
                push (&opt.patterns, v);
                push (&opt.patterns, space);
                break;
            }
            case PAR_PLUS: opt.plus = 1; break;
            case PAR_SKIP: opt.skip = 1; break;
            case PAR_SHUF: opt.shuffle = 1; break;
            case 'r': opt.nonempty = 1; break;
            case 'E': case 'e': case PAR_EOF_OPT: opt.eof = v; break;
            case 'C': opt.colsep = v; break;
            case PAR_CSV:
                error_out ("The perl module Text::CSV is not installed.\n"
                           "parallel: Error: Try installing libtext-csv-perl or perl-Text-CSV.");
            case PAR_HEADER: opt.header = 1; break;
            case PAR_TRIM:
                if (!PAR_EQ (v, "n") && !PAR_EQ (v, "l") && !PAR_EQ (v, "r") && !PAR_EQ (v, "lr") && !PAR_EQ (v, "rl"))
                    error_out ("--trim must be one of: r l rl lr.");
                opt.trim = v;
                break;
            case 'i': case 'I': case PAR_REPLACE_OPT: tokens[PAR_FULL] = v ? v : "{}"; break;
            case 'N': case 'L': case 'l': case PAR_MAXLINES:
                opt.context = 1;
                opt.lines = code != 'N';
                if (!v) n = 1;
                /* fall through */
            case 'n': opt.batch = n > 0 ? n : -1; break;
            case 'X': opt.context = 1; /* fall through */
            case 'm': opt.multi = 1; break;
            case PAR_XARGS: opt.multi = 2; break;
            case 's': opt.maxchars = n; break;
            case PAR_PIPE: opt.pipe = 1; break;
            case PAR_REMOVE: opt.remove_sep = 1; break;
            case PAR_BLOCK: {
                long long size = n;
                if (strpbrk (v, "Kk")) size *= 1024;
                else if (strpbrk (v, "Mm")) size *= 1048576;
                else if (strpbrk (v, "Gg")) size *= 1073741824;
                opt.block = size < 1 ? 1 : size > PAR_MAX_TEXT ? PAR_MAX_TEXT : size;
                break;
            }
            case PAR_SLOT_VAR: opt.slotvar = v; break;
            case PAR_HALT: parse_halt (v); break;
            case PAR_DELAY: opt.delay = duration (v); break;
            case PAR_TIMEOUT_OPT: opt.timeout = duration (v); break;
            case PAR_RETRIES: opt.retries = n ? n : INT_MAX; break;
            case PAR_NICE_OPT: opt.niceval = n; break;
            case PAR_RESULTS: opt.results = v; opt.raw = 0; break;
            case PAR_RESUME_OPT: opt.resume = 1; break;
            case PAR_RESUME_FAILED: opt.resume = 2; break;
            case PAR_RETRY_FAILED: opt.resume = 3; break;
            case PAR_LOGFILE: opt.log = v; break;
            case PAR_WORKDIR: opt.workdir = v; break;
            case PAR_FILES: case PAR_FILES0:
                opt.output_files = code == PAR_FILES ? 1 : 2;
                opt.raw = opt.line_buffer = 0;
                break;
            case PAR_TMPDIR: opt.tmpdir = v; break;
            case PAR_ENV_OPT:
                if (PAR_EQ (v, "_")) error_out ("Run 'parallel --record-env' in a clean environment first.");
                break;
            case PAR_IGNORE: case 'x': break;
            default:
                if (code >= PAR_TOKEN) tokens[code - PAR_TOKEN] = v;
                else { fprintf (stderr, "Unknown option: %s\n", name); par_usage (255); }
            }
        }
    }
    if (opt.jobs > PAR_MAX_JOBS) opt.jobs = PAR_MAX_JOBS;
    if (opt.output_files) opt.raw = opt.line_buffer = 0;
    if (opt.raw) {
        opt.tag = NULL;
        opt.line_buffer = 0;
    }
    if (opt.dry) opt.shellquote = 0;
    if (opt.shellquote) opt.dry = 1;
    if (opt.all == 2) opt.batch = -1;
    if (opt.tag && PAR_EQ (opt.tag, "{}")) opt.tag = tokens[PAR_FULL];
    return i;
}

/* Each dimension of the Cartesian product can have several linked
 * sources. Only store the inputs, never materialize the product. */
typedef struct {
    Strings rows;
    size_t dim;
    int ended;
} Source;
static volatile sig_atomic_t interrupted, drain;
static Source *sources;
static size_t nsources, dimensions, *lengths, total, njobs, batch_size;



static char *
trim_field (char *s)
{
    if (strchr (opt.trim, 'l'))
        while (isspace ((unsigned char)*s)) s++;
    if (strchr (opt.trim, 'r')) {
        size_t n = strlen (s);
        while (n && isspace ((unsigned char)s[n-1])) s[--n] = 0;
    }
    return s;
}

static void
split (Strings *out, char *s)
{
    regmatch_t m;
    while (opt.colsep && !regexec (&opt.re, s, 1, &m, 0) && m.rm_eo > 0) {
        s[m.rm_so] = 0;
        push (out, trim_field (s));
        s += m.rm_eo;
    }
    push (out, trim_field (s));
}

static Source *
new_source (int linked)
{
    if (nsources >= 4096) error_out ("Too many input sources.");
    sources = par_resize (sources, nsources + 1, sizeof *sources);
    if (!dimensions || (!linked && !opt.link)) dimensions++;
    Source *src = &sources[nsources++];
    *src = (Source){ .dim = dimensions - 1 };
    return src;
}

static void
record (Source *src, const char *s, size_t n)
{
    if (opt.skip) { opt.skip = 0; return; }
    if (opt.eof && strlen (opt.eof) == n && !memcmp (opt.eof, s, n)) {
        src->ended = 1;
        return;
    }
    if (opt.nonempty && n == strspn (s, " \t\r\n")) return;
    if (opt.lines && src->rows.n) {
        char **prev = &src->rows.v[src->rows.n-1];
        size_t len = strlen (*prev);
        if (len && ((*prev)[len-1] == ' ' || (*prev)[len-1] == '\t')) {
            *prev = par_resize (*prev, len+n+1, 1);
            memcpy (*prev+len, s, n+1);
            return;
        }
    }
    push (&src->rows, copy_n (s, n));
}

static void
par_read_file (const char *path, int linked)
{
    FILE *f = PAR_EQ (path, "-") ? stdin : fopen (path, "r");
    if (!f) error_out ("Cannot open `%s': %s", path, strerror (errno));
    Source *src = new_source (linked);
    Buffer line = {0};
    int c;
    while (!src->ended && (c = getc_unlocked (f)) != EOF) {
        if (c == opt.delim) {
            record (src, line.s ? line.s : "", line.n);
            line.n = 0;
            if (line.s) line.s[0] = 0;
        } else {
            char ch = c;
            append (&line, &ch, 1);
        }
    }
    if (line.n) record (src, line.s, line.n);
    if (interrupted) _exit (128 + interrupted);
    if (ferror (f)) error_out ("Cannot read `%s': %s", path, strerror (errno));
    free (line.s);
    if (f != stdin) fclose (f);
}

/* Standard input can stay open while jobs run. Use a private read buffer
 * so poll sees exactly when the next read would block. Never change the
 * flags on an open file description shared with the parent shell. */
static struct {
    int active, eof, records, header, fd, pending, first;
    size_t at, end, file, sep_len;
    char data[32768], separator[256];
    Buffer line, prefix, record;
} stream;

static void
pipe_separator (void)
{
    const char *s = opt.recstart ? opt.recstart : opt.recend;
    if (!s || !*s) {
        stream.separator[0] = opt.delim;
        stream.sep_len = 1;
        return;
    }
    while (*s) {
        if (stream.sep_len == sizeof stream.separator) error_out ("Record separator too long.");
        stream.separator[stream.sep_len++] = delimiter (s);
        if (*s == '\\' && s[1]) s++;
        s++;
    }
}

static int
next_file (void)
{
    if (stream.fd >= 0) close (stream.fd);
    if (stream.file == opt.files.n) return 0;
    char *name = opt.files.v[stream.file++];
    stream.fd = open (name, O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (stream.fd < 0) error_out ("File not found: %s", name);
    struct stat st;
    if (fstat (stream.fd, &st) < 0 || !S_ISREG (st.st_mode))
        error_out ("--pipepart requires a regular file.");
    stream.eof = 0;
    stream.header = opt.header;
    stream.prefix.n = 0;
    return 1;
}

/* Return 1 for a complete record, 0 at EOF, and -1 when a running job
 * could finish before the next byte arrives. Keep partial records intact. */
static int
next_record (int running)
{
    Buffer *r = &stream.record;
    while (!stream.eof && !interrupted && !drain) {
        if (stream.at == stream.end) {
            struct pollfd pollin = { .fd = stream.fd, .events = POLLIN };
            if (running && poll (&pollin, 1, 0) == 0) return -1;
            ssize_t n = read (stream.fd, stream.data, sizeof stream.data);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) error_out ("Cannot read input: %s", strerror (errno));
            if (!n) { stream.eof = 1; break; }
            stream.at = 0;
            stream.end = n;
        }
        char *p = stream.data + stream.at;
        size_t left = stream.end - stream.at;
        size_t sep = stream.sep_len;
        char *end = memchr (p, stream.separator[sep-1], left);
        size_t len = end ? (size_t)(end+1-p) : left;
        stream.at += len;
        append (r, p, len);
        if (!end || r->n < sep || memcmp (r->s+r->n-sep, stream.separator, sep)) continue;
        if (opt.recstart) {
            if (!stream.first && !opt.remove_sep) {
                stream.first = 1;
                if (r->n == sep) continue;
            }
            r->n -= sep;
            if (!r->n) continue;
        } else if (!opt.pipe || opt.remove_sep) r->n -= sep;
        r->s[r->n] = 0;
        if (!opt.pipe && opt.lines && r->n &&
            (r->s[r->n-1] == ' ' || r->s[r->n-1] == '\t')) continue;
        return 1;
    }
    return r->n != 0;
}

static int
next_batch (int running)
{
    Source *src = sources;
    size_t want = opt.batch > 0 ? (size_t)opt.batch : 1;
    Buffer *r = &stream.record, *line = &stream.line;
    while (!src->ended && !interrupted && !drain) {
        int ready = stream.pending ? 1 : next_record (running);
        if (ready < 0) return -1;
        if (!ready) {
            if (opt.pipe == 2 && !stream.records && next_file ()) continue;
            break;
        }
        stream.pending = 0;
        if (stream.header && !opt.skip) {
            if (opt.pipe) append (&stream.prefix, r->s, r->n);
            else {
                split (&opt.headers, r->s);
                *r = (Buffer){0};
            }
            stream.header = 0;
            r->n = 0;
            continue;
        }
        if (!opt.pipe) {
            record (src, r->s, r->n);
            r->n = 0;
            if (src->rows.n >= want) break;
            continue;
        }
        if (opt.pipe == 1 && opt.batch <= 0) {
            if (stream.records && line->n + r->n > (size_t)opt.block) {
                stream.pending = 1;
                break;
            }
            while (r->n > (size_t)opt.block) {
                int previous = opt.block;
                opt.block = previous * 13 / 10 + 2;
                fprintf (stderr, "parallel: Warning: A record was longer than %d. "
                         "Increasing to --blocksize %d.\n", previous, opt.block);
            }
        }
        if (!stream.records && stream.prefix.n) append (line, stream.prefix.s, stream.prefix.n);
        append (line, r->s, r->n);
        r->n = 0;
        if (opt.recstart && !opt.remove_sep && !stream.eof)
            append (r, stream.separator, stream.sep_len);
        stream.records++;
        if (opt.pipe == 2 ? line->n > (size_t)opt.block :
            opt.batch > 0 ? (size_t)stream.records >= want : line->n >= (size_t)opt.block)
            break;
    }
    return opt.pipe ? stream.records != 0 : src->rows.n != 0;
}

static Buffer round_input[PAR_MAX_JOBS];

static void
distribute (void)
{
    size_t index = 0;
    while (!interrupted && next_batch (0) > 0) {
        Buffer *dest = round_input + (index++ % opt.jobs);
        append (dest, stream.line.s, stream.line.n);
        stream.line.n = 0;
        stream.records = 0;
    }
    njobs = index < (size_t)opt.jobs ? index : (size_t)opt.jobs;
    stream.active = 0;
}

static int
separator (const char *s)
{
    if (PAR_EQ (s, opt.sep)) return 1;
    if (PAR_EQ (s, opt.fsep)) return 2;
    size_t n = strlen (s);
    if (n && s[n-1] == '+') {
        if (strlen (opt.sep) == n-1 && !strncmp (s, opt.sep, n-1)) return 3;
        if (strlen (opt.fsep) == n-1 && !strncmp (s, opt.fsep, n-1)) return 4;
    }
    return 0;
}

static void
inputs (int i, int argc, char **argv)
{
    while (i < argc && !separator (argv[i])) push (&opt.words, argv[i++]);
    if (opt.pipe && nsources)
        error_out ("Cannot combine --pipe and --retry-failed.");
    if (opt.pipe == 2) {
        if (opt.batch)
            error_out ("--pipepart is incompatible with --max-replace-args, --max-lines, and -L.");
        while (i < argc) {
            if (!separator (argv[i])) push (&opt.files, argv[i]);
            i++;
        }
        stream.fd = -1;
        if (!next_file ()) return;
    }
    if (opt.pipe && opt.lines) opt.batch = 0;
    if (opt.pipe == 1 && (i < argc || opt.files.n))
        error_out ("Cannot combine --pipe with argument sources.");
    if (nsources) {
        /* --retry-failed supplies complete commands from the log. */
        opt.words.n = 0;
    } else if (opt.all == 2) {
        Source *src = new_source (0);
        push (&src->rows, "");
    } else if (opt.pipe || (i == argc && !opt.files.n && !opt.multi && !opt.shuffle &&
                     !opt.plus && !opt.percent && !opt.maxchars)) {
        new_source (0);
        stream.active = 1;
        stream.header = opt.header;
    } else {
        for (size_t k = 0; k < opt.files.n; k++) par_read_file (opt.files.v[k], 0);
        while (i < argc) {
            int kind = separator (argv[i++]);
            Source *src = (kind & 1) ? new_source (kind > 2) : NULL;
            while (i < argc && !separator (argv[i])) {
                char *s = argv[i++];
                if (!src) { par_read_file (s, kind > 2); continue; }
                while (!src->ended) {
                    char *end = opt.delim ? strchr (s, opt.delim) : NULL;
                    if (end) *end = 0;
                    record (src, s, strlen (s));
                    if (!end) break;
                    s = end + 1;
                }
            }
        }
        if (!nsources) par_read_file ("-", 0);
    }
    if (opt.header && !opt.colsep) opt.colsep = "\t";
    if (!opt.trim) opt.trim = opt.colsep ? "lr" : "n";
    if (opt.colsep) {
        if (PAR_EQ (opt.colsep, "\\t")) opt.colsep = "\t";
        if (PAR_EQ (opt.colsep, "\\s+")) opt.colsep = "[[:space:]]+";
        if (regcomp (&opt.re, opt.colsep, REG_EXTENDED))
            error_out ("Invalid column separator: %s", opt.colsep);
    }
    if (stream.active) {
        pipe_separator ();
        if (opt.pipe && opt.round) distribute ();
        return;
    }
    lengths = par_resize (NULL, dimensions, sizeof *lengths);
    total = 1;
    for (size_t k = 0; k < nsources; k++) {
        Source *src = sources + k;
        Strings *a = &src->rows;
        if (opt.header && !opt.pipe && a->n) {
            split (&opt.headers, *a->v++);
            a->n--;
        }
        if (!a->n) {
            if (!k || opt.link || sources[k-1].dim == src->dim) total = 0;
            a->v = par_resize (NULL, 1, sizeof *a->v);
            a->v[0] = "";
            a->n = 1;
        }
        size_t *len = lengths + src->dim;
        if (!k || sources[k-1].dim != src->dim ||
            (opt.link ? *len < a->n : *len > a->n)) *len = a->n;
        if (opt.shuffle && !opt.pipe) {
            for (size_t j = a->n; j > 1; j--) {
                size_t r = rand () % j;
                char *tmp = a->v[r]; a->v[r] = a->v[j-1]; a->v[j-1] = tmp;
            }
        }
    }
    for (size_t k = 0; k < dimensions; k++) {
        if (total > INT_MAX / lengths[k]) error_out ("Too many input combinations.");
        total *= lengths[k];
    }
    batch_size = opt.batch > 0 ? opt.batch : 1;
    if (opt.multi && !opt.batch && total)
        batch_size = opt.multi == 2 ? total : (total + opt.jobs - 1) / opt.jobs;
    njobs = (total + batch_size - 1) / batch_size;
}

typedef struct parallel_job {
    size_t seq, slot;
    Strings args, storage;
    char *cmd, *tag, *dir, *result;
    Buffer block;
    pid_t pid;
    int out, err, status, attempt, timedout;
    double start, wall, elapsed;
    int sig;
    off_t sent[2], scan[2];
    struct parallel_job *next;
} Job;

static void
job_args (Job *job, size_t start, size_t count)
{
    if (opt.pipe) {
        if (opt.round) job->block = round_input[job->seq-1];
        else {
            job->block = stream.line;
            stream.line = (Buffer){0};
        }
        stream.records = 0;
        push (&job->args, "");
        return;
    }
    if (stream.active) {
        job->storage = sources->rows;
        sources->rows = (Strings){0};
        if (opt.batch >= 0)
            for (size_t i = 0; i < job->storage.n; i++)
                split (&job->args, job->storage.v[i]);
        return;
    }
    if (opt.batch < 0) return;
    for (size_t i = start; i < start + count && i < total; i++) {
        size_t stride = total, pos = 0;
        for (size_t k = 0; k < nsources; k++) {
            Source *src = sources + k;
            if (!k || sources[k-1].dim != src->dim) {
                stride /= lengths[src->dim];
                pos = i / stride % lengths[src->dim];
            }
            char *s = src->rows.v[pos % src->rows.n];
            char *tmp = copy_n (s, strlen (s));
            push (&job->storage, tmp);
            split (&job->args, tmp);
        }
    }
}

enum { PAR_STEM2 = PAR_NTOKENS, PAR_STEM3, PAR_BASE2, PAR_BASE3, PAR_EXT, PAR_EXT2, PAR_EXT3, PAR_PREFIX,
       PAR_COUNT, PAR_PADSEQ, PAR_PADSLOT, PAR_ZEROSEQ, PAR_ZEROSLOT, PAR_EXPRESSION, PAR_VARIABLE };
typedef struct {
    int kind, pos;
    size_t len;
    char expr[256];
} Token;

static int
match_token (const char *s, Token *t)
{
    t->pos = 0;
    for (size_t i = 0; i < opt.patterns.n; i += 2) {
        size_t n = strlen (opt.patterns.v[i]);
        if (!strncmp (s, opt.patterns.v[i], n)) {
            t->kind = PAR_EXPRESSION;
            t->len = n;
            snprintf (t->expr, sizeof t->expr, "=%s", opt.patterns.v[i+1]);
            return 1;
        }
    }
    for (int i = 0; i < PAR_NTOKENS; i++) {
        size_t n = strlen (tokens[i]);
        if (n && !strncmp (s, tokens[i], n)) {
            t->kind = i;
            t->len = n;
            return 1;
        }
    }
    if (*s != '{') return 0;
    const char *end = s+1;
    while (*end && *end != '}' && end-s < 256) end++;
    if (*end != '}' || (size_t)(end-s) >= sizeof t->expr) return 0;
    t->len = end - s + 1;
    memcpy (t->expr, s+1, t->len-2);
    t->expr[t->len-2] = 0;
    char *p = t->expr;
    if (opt.plus) {
        if (PAR_EQ (p, "host") || PAR_EQ (p, "sshlogin") || PAR_EQ (p, "agrp") || PAR_EQ (p, "hgrp")) {
            t->kind = PAR_VARIABLE;
            return 1;
        }
        if (PAR_EQ (p, "seq") || PAR_EQ (p, "slot")) {
            t->kind = PAR_EQ (p, "seq") ? PAR_SEQ : PAR_SLOT;
            return 1;
        }
        if ((*p == '^' || *p == ',') && p[1]) {
            t->kind = PAR_EXPRESSION;
            return 1;
        }
        int prefix = !strncmp (p, "seq", 3) ? 3 : !strncmp (p, "slot", 4) ? 4 : 0;
        if (prefix && p[prefix] && strchr ("+-*", p[prefix]) &&
            isdigit ((unsigned char)p[prefix+1]) && !p[prefix+1+strspn (p+prefix+1, "0123456789")]) {
            t->kind = prefix == 3 ? PAR_ZEROSEQ : PAR_ZEROSLOT;
            return 1;
        }
        static const char *extra[] = {"..", "...", "/..", "/...", "+.", "+..", "+...", "+/",
                                      "##", "0#", "0%", "seq-1", "slot-1", NULL};
        for (int i = 0; extra[i]; i++)
            if (PAR_EQ (p, extra[i])) { t->kind = PAR_STEM2 + i; return 1; }
    }
    if (*p == '=' && end[-1] == '=' && t->len > 3) {
        t->kind = PAR_EXPRESSION;
        p[t->len-3] = 0;
        if (isdigit ((unsigned char)p[1])) {
            t->pos = integer (p+1);
            char *expr = p+1+strspn (p+1, "0123456789");
            memmove (p+1, expr, strlen (expr)+1);
        }
        return 1;
    }
    if (isdigit ((unsigned char)*p) || (*p == '-' && isdigit ((unsigned char)p[1]))) {
        t->pos = integer (p);
        p += (*p == '-');
        p += strspn (p, "0123456789");
    } else {
        size_t best = 0;
        for (size_t i = 0; i < opt.headers.n; i++) {
            size_t n = strlen (opt.headers.v[i]);
            if (n > best && !strncmp (p, opt.headers.v[i], n)) {
                best = n;
                t->pos = i+1;
            }
        }
        if (!best) {
            if (opt.plus && ((*p == ':' && (isdigit ((unsigned char)p[1]) || p[1] == '-')) ||
                (*p == '/' && strchr (p+1+(p[1]=='/'), '/')) || (*p == '#' && p[1]) || (*p == '%' && p[1]))) {
                t->kind = PAR_EXPRESSION;
                return 1;
            }
            return 0;
        }
        p += best;
    }
    if (opt.plus) {
        static const char *ext[] = {"..", "...", "/..", "/...", "+.", "+..", "+...", "+/", NULL};
        for (int i = 0; ext[i]; i++)
            if (PAR_EQ (p, ext[i])) { t->kind = PAR_STEM2+i; return 1; }
    }
    static const char *suffix[] = {"", "/", "//", ".", "/."};
    for (int i = 0; i <= PAR_BASESTEM; i++)
        if (PAR_EQ (p, suffix[i])) { t->kind = i; return 1; }
    return 0;
}

static char *
path_part (char *s, int kind)
{
    char *last = strrchr (s, '/');
    char *base = last ? last+1 : s;
    if (kind == PAR_FULL) return s;
    if (kind == PAR_BASE) return base;
    if (kind == PAR_DIR || kind == PAR_PREFIX) {
        size_t n = strlen (s);
        if (kind == PAR_DIR) while (n && s[n-1] == '/') n--;
        while (n && s[n-1] != '/') n--;
        while (n && s[n-1] == '/') n--;
        if (!n && kind == PAR_DIR) return *s == '/' ? "/" : ".";
        s[n] = 0;
        return s;
    }
    int dots = kind == PAR_STEM2 || kind == PAR_BASE2 || kind == PAR_EXT2 ? 2 :
               kind == PAR_STEM3 || kind == PAR_BASE3 || kind == PAR_EXT3 ? 3 : 1;
    char *p = base + strlen (base);
    while (p > base && dots) if (*--p == '.') dots--;
    if (kind >= PAR_EXT && kind <= PAR_EXT3) return dots ? "" : p+1;
    if (!dots) *p = 0;
    return kind == PAR_BASESTEM || kind == PAR_BASE2 || kind == PAR_BASE3 ? base : s;
}

static char *
substitute (char *s, const char *pattern, const char *repl, int global, int fold, Buffer *tmp)
{
    regex_t re;
    regmatch_t matches[10];
    if (regcomp (&re, pattern, REG_EXTENDED | (fold ? REG_ICASE : 0)))
        error_out ("Invalid regular expression: %s", pattern);
    int flags = 0;
    while (!regexec (&re, s, 10, matches, flags)) {
        append (tmp, s, matches[0].rm_so);
        for (const char *p = repl; *p; p++) {
            if (*p == '$' && isdigit ((unsigned char)p[1])) {
                regmatch_t m = matches[*++p-'0'];
                if (m.rm_so >= 0) append (tmp, s+m.rm_so, m.rm_eo-m.rm_so);
            } else append (tmp, p, 1);
        }
        s += matches[0].rm_eo;
        if (!global) break;
        if (matches[0].rm_so == matches[0].rm_eo) {
            if (!*s) break;
            append (tmp, s++, 1);
        }
        flags = REG_NOTBOL;
    }
    regfree (&re);
    add (tmp, s);
    return tmp->s;
}

/* A small set of common deterministic transformations. No interpreter
 * is invoked for replacement expressions. */
static char *
transform (char *s, const char *expr, Buffer *tmp)
{
    size_t n = strlen (s);
    if (*expr == '^' || *expr == ',') {
        int all = expr[1] == *expr;
        const char *chars = expr + 1 + all;
        for (size_t i = 0; i < n && (all || !i); i++)
            if (strchr (chars, s[i]))
                s[i] = *expr == '^' ? toupper ((unsigned char)s[i]) : tolower ((unsigned char)s[i]);
        return s;
    }
    if (*expr == '/') {
        int global = expr[1] == '/';
        const char *start = expr+1+global, *sep = strchr (start, '/');
        if (!sep) return s;
        char *pattern = copy_n (start, sep-start);
        char *result = substitute (s, pattern, sep+1, global, 0, tmp);
        free (pattern);
        return result;
    }
    if (*expr == ':') {
        if (expr[1] == '-') return *s ? s : (char *)expr+2;
        int start = integer (expr + 1);
        if (start < 0) start += (int)n;
        if (start < 0 || (size_t)start > n) return "";
        const char *len = strchr (expr+1, ':');
        if (len) {
            int k = integer (len+1);
            if (k < 0) k += (int)n - start;
            if (k < 0) k = 0;
            if ((size_t)k < n - start) s[start+k] = 0;
        }
        return s+start;
    }
    if (*expr == '#' || *expr == '%') {
        char pattern[270];
        const char *part = expr + 1 + (expr[1] == *expr);
        snprintf (pattern, sizeof pattern, *expr == '#' ? "^(%s)" : "(%s)$", part);
        return substitute (s, pattern, "", 0, 0, tmp);
    }
    char code[256];
    size_t k = 0;
    for (const char *p = expr+1; *p; p++)
        if (!isspace ((unsigned char)*p) && *p != ';') code[k++] = *p;
    code[k] = 0;
    if (PAR_EQ (code, "$_=uc") || PAR_EQ (code, "$_=uc($_)") ||
        PAR_EQ (code, "$_=lc") || PAR_EQ (code, "$_=lc($_)")) {
        for (char *p = s; *p; p++)
            *p = code[3] == 'u' ? toupper ((unsigned char)*p) : tolower ((unsigned char)*p);
    } else if (PAR_EQ (code, "$_=reverse$_") || PAR_EQ (code, "$_=reverse($_)")) {
        for (size_t i = 0; i < n/2; i++) {
            char c = s[i]; s[i] = s[n-i-1]; s[n-i-1] = c;
        }
    } else if (k >= 5 && !strncmp (code, "$_", 2) && code[3] == '=' && strchr ("*+-", code[2])) {
        long long x = integer (s), y = integer (code+4);
        char number[64];
        snprintf (number, sizeof number, "%lld", code[2] == '*' ? x*y : code[2] == '+' ? x+y : x-y);
        add (tmp, number);
        return tmp->s;
    } else if (k > 3 && code[0] == 's' && strchr ("/|#", code[1])) {
        char *a = code+2, *b = strchr (a, code[1]);
        if (!b || b == a) error_out ("Unsupported replacement expression.");
        *b++ = 0;
        char *flags = strchr (b, code[1]);
        if (!flags) error_out ("Unsupported replacement expression.");
        *flags++ = 0;
        return substitute (s, a, b, strchr (flags, 'g') != NULL, strchr (flags, 'i') != NULL, tmp);
    } else if (!PAR_EQ (code, "uc") && !PAR_EQ (code, "lc") && !PAR_EQ (code, "$_"))
        error_out ("Unsupported replacement expression.");
    return s;
}

static int
number_token (int kind)
{
    return kind == PAR_SEQ || kind == PAR_SLOT || (kind >= PAR_COUNT && kind <= PAR_ZEROSLOT);
}

static void
expand_token (Buffer *b, Job *j, Token *t, int quote, int index)
{
    int k = t->kind;
    if (k == PAR_VARIABLE) {
        add (b, PAR_EQ (t->expr, "host") ? "${PARALLEL_SSHHOST}" :
               PAR_EQ (t->expr, "sshlogin") ? "${PARALLEL_SSHLOGIN}" :
               PAR_EQ (t->expr, "agrp") ? "${PARALLEL_ARGHOSTGROUPS}" : "${PARALLEL_HOSTGROUPS}");
        return;
    }
    if (number_token (k)) {
        size_t val = k == PAR_COUNT ? njobs :
            (k == PAR_SEQ || k == PAR_PADSEQ || k == PAR_ZEROSEQ) ? j->seq : j->slot;
        if (k == PAR_ZEROSEQ || k == PAR_ZEROSLOT) {
            char *op = t->expr + (k == PAR_ZEROSEQ ? 3 : 4);
            long long x = integer (op+1);
            long long answer = *op == '*' ? (long long)val*x :
                               *op == '+' ? (long long)val+x : (long long)val-x;
            char digits[64];
            snprintf (digits, sizeof digits, "%lld", answer);
            add (b, digits);
            return;
        }
        char number[64];
        int width = 0;
        if (k == PAR_PADSEQ || k == PAR_PADSLOT)
            width = snprintf (number, sizeof number, "%zu", k == PAR_PADSEQ ? njobs : (size_t)opt.jobs);
        snprintf (number, sizeof number, "%0*zu", width, val);
        add (b, number);
        return;
    }
    int count = j->args.n;
    if (!count) return;
    if (t->pos > 0) index = t->pos-1;
    if (t->pos < 0) index = ((t->pos % count) + count) % count;
    int start = index < 0 ? 0 : index;
    for (int i = start; i < count; i++) {
        if (i != start) add (b, " ");
        char *s = j->args.v[i];
        char *copy = copy_n (s, strlen (s));
        Buffer tmp = {0};
        char *val = k == PAR_EXPRESSION ? transform (copy, t->expr, &tmp) : path_part (copy, k);
        if (quote) par_quoted (b, val);
        else add (b, val);
        free (tmp.s);
        free (copy);
        if (index >= 0) break;
    }
}

static void
par_expand_word (Buffer *out, Job *j, const char *p, size_t n, int quote, int whole, int *found)
{
    int repeat = 0;
    for (int index = 0; ; index++) {
        Buffer word = {0};
        Token t;
        int fixed = whole && !(match_token (p, &t) && t.len == n);
        for (size_t i = 0; i < n;) {
            if (match_token (p+i, &t) && t.len <= n-i) {
                *found = 1;
                if (opt.context && !t.pos && !number_token (t.kind)) repeat = 1;
                expand_token (&word, j, &t, quote && !fixed, opt.context ? index : -1);
                i += t.len;
            } else append (&word, p+i++, 1);
        }
        if (index) add (out, " ");
        if (fixed) par_quoted (out, word.s ? word.s : "");
        else add (out, word.s ? word.s : "");
        free (word.s);
        if (!repeat || (size_t)index+1 >= j->args.n) break;
    }
}

static char *
par_expand (Job *j, char *text)
{
    Buffer b = {0};
    int found = 0;
    if (text) {
        par_expand_word (&b, j, text, strlen (text), 0, 0, &found);
        return b.s;
    }
    Token t;
    int quote = opt.words.n && !match_token (opt.words.v[0], &t);
    for (size_t i = 0; i < opt.words.n; i++) {
        const char *p = opt.words.v[i];
        if (i) add (&b, " ");
        while (*p && opt.context && !opt.quote) {
            size_t n = 0;
            while (p[n] && p[n] != ' ' && p[n] != '\t')
                n += match_token (p+n, &t) ? t.len : 1;
            if (n) par_expand_word (&b, j, p, n, quote, 0, &found);
            p += n;
            n = strspn (p, " \t");
            append (&b, p, n);
            p += n;
        }
        if (*p || opt.quote || !opt.context)
            par_expand_word (&b, j, p, strlen (p), quote, opt.quote, &found);
    }
    if (!found && !opt.pipe && opt.all != 2) {
        if (opt.words.n) add (&b, " ");
        Token full = {.kind = PAR_FULL};
        expand_token (&b, j, &full, quote, -1);
    }
    if (!b.s) add (&b, "");
    for (int i = 0; i < opt.shellquote; i++) {
        Buffer shell = {0};
        par_quoted (&shell, b.s);
        free (b.s);
        b = shell;
    }
    return b.s;
}


static void
clear_args (Job *j)
{
    for (size_t i = 0; i < j->storage.n; i++) free (j->storage.v[i]);
    free (j->block.s);
    free (j->storage.v);
    free (j->args.v);
    free (j->cmd);
    j->storage = j->args = (Strings){0};
    j->cmd = NULL;
}

/* Use exponential growth, then bisect the last interval. This avoids
 * expanding an entire large argument source just to fit one command. */
static void
prepare_command (Job *j, size_t *offset)
{
    if (stream.active || opt.pipe) {
        job_args (j, 0, 0);
        j->cmd = par_expand (j, NULL);
        return;
    }
    size_t high = total - *offset, low = 0;
    if (high > batch_size) high = batch_size;
    size_t limit = opt.maxchars > 0 ? (size_t)opt.maxchars : 131072;
    size_t n = high < 16 ? high : 16;
    for (;;) {
        job_args (j, *offset, n);
        j->cmd = par_expand (j, NULL);
        if (strlen (j->cmd) < limit) {
            low = n;
            if (low == high) break;
            n = n*2 < high ? n*2 : high;
        } else {
            if (n == 1)
                error_out ("Command line too long (%zu >= %zu) at input %zu: %s",
                           strlen (j->cmd), limit, *offset, j->args.n ? j->args.v[0] : "");
            high = n-1;
            n = (low+high+1)/2;
        }
        clear_args (j);
    }
    *offset += low;
    njobs = j->seq + (total - *offset + batch_size - 1) / batch_size;
}

static FILE *logfile;
static Job *slots[PAR_MAX_JOBS];

static void
on_signal (int sig)
{
    if (sig == SIGHUP) drain = 1;
    else interrupted = sig;
}

static double
seconds_now (clockid_t clock_id)
{
    struct timespec t;
    clock_gettime (clock_id, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static int
spool (void)
{
    int fd = memfd_create ("parallel", MFD_CLOEXEC);
    if (fd < 0) error_out ("Cannot buffer job output: %s", strerror (errno));
    return fd;
}

static void
write_block (int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t r = write (fd, p, n);
        if (r < 0 && errno == EINTR && !interrupted) continue;
        if (r <= 0) error_out ("Cannot write input: %s", strerror (errno));
        p += r;
        n -= r;
    }
}

/* Construct the exec environment explicitly. Bash owns its exported
 * variables, and changing libc's environment need not update them. */
static void
job_variable (Strings *env, const char *name, const char *value)
{
    Buffer entry = {0};
    add (&entry, name);
    add (&entry, "=");
    size_t prefix = entry.n;
    add (&entry, value);
    for (size_t i = 0; i < env->n; i++)
        if (!strncmp (env->v[i], entry.s, prefix)) {
            env->v[i] = entry.s;
            return;
        }
    push (env, entry.s);
}

static void
run_child (Job *j, pid_t parent)
{
    setpgid (0, 0);
    signal (SIGINT, SIG_DFL);
    signal (SIGTERM, SIG_DFL);
    signal (SIGHUP, SIG_DFL);
    bos_pipe_as_given ();
    if (prctl (PR_SET_PDEATHSIG, SIGTERM) < 0 || getppid () != parent) _exit (125);
    int fd = opt.pipe ? spool () : open ("/dev/null", O_RDONLY);
    if (opt.pipe) {
        write_block (fd, j->block.s, j->block.n);
        lseek (fd, 0, SEEK_SET);
    }
    if (fd < 0 || dup2 (fd, 0) < 0) _exit (125);
    if (fd != 0) close (fd);
    if (j->out >= 0 && (dup2 (j->out, 1) < 0 || dup2 (j->err, 2) < 0)) _exit (125);
    if (j->dir && chdir (j->dir)) {
        for (char *p = j->dir; *p; p++) {
            if (*p != '/' || p == j->dir) continue;
            *p = 0;
            mkdir (j->dir, 0777);
            *p = '/';
        }
        mkdir (j->dir, 0777);
        if (chdir (j->dir)) error_out ("Cannot change directory to %s: %s", j->dir, strerror (errno));
    }
    if (opt.niceval) {
        errno = 0;
        if (nice (opt.niceval) < 0 && errno) perror ("parallel: nice");
    }
    Strings env = {0};
    for (size_t i = 0; export_env && export_env[i]; i++) push (&env, export_env[i]);
    char num[64];
    snprintf (num, sizeof num, "%zu", j->seq);
    job_variable (&env, "PARALLEL_SEQ", num);
    job_variable (&env, "PARALLEL_SSHHOST", ":");
    job_variable (&env, "PARALLEL_SSHLOGIN", ":");
    job_variable (&env, "PARALLEL_HOSTGROUPS", "");
    job_variable (&env, "PARALLEL_ARGHOSTGROUPS", "");
    snprintf (num, sizeof num, "%zu", j->slot);
    job_variable (&env, "PARALLEL_JOBSLOT", num);
    snprintf (num, sizeof num, "%ld", (long)parent);
    job_variable (&env, "PARALLEL_PID", num);
    if (opt.slotvar) {
        snprintf (num, sizeof num, "%zu", j->slot-1);
        job_variable (&env, opt.slotvar, num);
    }
    push (&env, NULL);
    char *shell = getenv ("PARALLEL_SHELL");
    int custom = shell && *shell;
    char *args[] = {custom ? shell : "bash", "-c", j->cmd, NULL};
    if (custom) bos_exec_program (shell, args, env.v, 0);
    else execve ("/proc/self/exe", args, env.v);
    perror ("parallel: cannot start shell");
    _exit (127);
}

static void
launch (Job *j)
{
    if (opt.trace) fprintf (stderr, "%s\n", j->cmd);
    j->attempt++;
    j->timedout = 0;
    j->start = seconds_now (CLOCK_MONOTONIC);
    j->wall = seconds_now (CLOCK_REALTIME);
    j->out = j->err = -1;
    if (opt.dry) return;
    if (!opt.raw || j->tag || j->result) {
        j->out = spool ();
        j->err = spool ();
    }
    pid_t parent = getpid ();
    j->pid = fork ();
    if (!j->pid) run_child (j, parent);
    if (j->pid < 0) error_out ("Cannot fork: %s", strerror (errno));
    setpgid (j->pid, j->pid);
    slots[j->slot-1] = j;
}

/* pread leaves the child's file position untouched. The scan cursor
 * can advance past a partial line, while sent stays at its start. */
static void
send_output (Job *j, int which, int complete)
{
    int fd = which ? j->err : j->out;
    FILE *out = which ? stderr : stdout;
    if (fd < 0 || j->result) return;
    off_t *sent = j->sent + which, *scan = j->scan + which;
    off_t stop = *sent;
    char buf[16384];
    ssize_t n;
    if (!complete) {
        while (!interrupted && (n = pread (fd, buf, sizeof buf, *scan)) > 0) {
            for (ssize_t i = n; i; i--)
                if (buf[i-1] == '\n') { stop = *scan + i; break; }
            *scan += n;
        }
    }
    int first = 1;
    while (!interrupted && (complete || *sent < stop)) {
        size_t size = sizeof buf;
        if (!complete && stop-*sent < (off_t)size) size = stop-*sent;
        n = pread (fd, buf, size, *sent);
        if (n <= 0) break;
        char *p = buf, *end = buf+n;
        while (p < end) {
            if (j->tag && first) fprintf (out, "%s\t", j->tag);
            char *nl = j->tag ? memchr (p, '\n', end-p) : NULL;
            size_t len = nl ? nl+1-p : end-p;
            if (fwrite (p, 1, len, out) != len) return;
            first = nl != NULL;
            p += len;
        }
        *sent += n;
    }
    fflush (out);
}

/* Default result paths encode each input as one directory component.
 * A user template with a replacement instead names the output directly. */
static void
component (Buffer *path, const char *value)
{
    if (PAR_EQ (value, ".") || PAR_EQ (value, "..")) add (path, "+");
    for (; *value; value++) {
        if (*value == '/') add (path, "+z");
        else if (*value == '+') add (path, "++");
        else if (*value == '\n') add (path, "+n");
        else append (path, value, 1);
    }
}

static char *
result_path (Job *j)
{
    Buffer path = {0};
    Token t;
    const char *s = opt.results;
    while (*s && !match_token (s, &t)) s++;
    if (*s) {
        char *expanded = par_expand (j, opt.results);
        add (&path, expanded);
        free (expanded);
    } else {
        add (&path, opt.results);
        if (path.n && path.s[path.n-1] != '/') add (&path, "/");
        for (size_t i = 0; !opt.pipe && i < j->args.n; i++) {
            size_t col = opt.colsep ? i : i % nsources;
            if (col < opt.headers.n) component (&path, opt.headers.v[col]);
            else {
                char number[32];
                snprintf (number, sizeof number, "%zu", col+1);
                add (&path, number);
            }
            add (&path, "/");
            component (&path, j->args.v[i]);
            add (&path, "/");
        }
    }
    if (!path.n) error_out ("Empty result path.");
    return path.s;
}

static int
result_file (Job *j, const char *suffix, int create)
{
    Buffer name = {0};
    add (&name, j->result);
    int directory = name.s[name.n-1] == '/';
    if (directory) add (&name, suffix);
    else if (!PAR_EQ (suffix, "stdout")) add (&name, PAR_EQ (suffix, "seq") ? ".seq" : ".err");
    if (!create) {
        int exists = !access (name.s, F_OK);
        free (name.s);
        return exists;
    }
    for (char *p = name.s+1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir (name.s, 0777) < 0 && errno != EEXIST)
            error_out ("Cannot create directory %s: %s", name.s, strerror (errno));
        *p = '/';
    }
    int fd = open (name.s, O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW, 0666);
    if (fd < 0) error_out ("Cannot open `%s': %s", name.s, strerror (errno));
    free (name.s);
    return fd;
}

static void
save_results (Job *j)
{
    int seqfd = result_file (j, "seq", 1);
    dprintf (seqfd, "%zu", j->seq);
    close (seqfd);
    for (int i = 0; i < 2; i++) {
        if (opt.dry && !i) continue;
        int src = i ? j->err : j->out;
        int dest = result_file (j, i ? "stderr" : "stdout", 1);
        if (src >= 0) {
            char buf[16384];
            ssize_t n;
            lseek (src, 0, SEEK_SET);
            while ((n = read (src, buf, sizeof buf)) > 0) write_block (dest, buf, n);
            if (n < 0) error_out ("Cannot read job output: %s", strerror (errno));
        }
        close (dest);
    }
}

/* For repeated sequence numbers the last entry describes the last try. */
static Strings previous;
static void
read_log (void)
{
    if (!opt.resume) return;
    if (!opt.log) {
        if (!opt.results && opt.resume != 3)
            error_out ("--resume and --resume-failed require --joblog or --results.");
        return;
    }
    FILE *f = fopen (opt.log + (*opt.log == '+'), "r");
    if (!f) return;
    char line[131072];
    while (fgets (line, sizeof line, f)) {
        if (!isdigit ((unsigned char)*line)) continue;
        int seq = integer (line);
        if (seq < 1 || seq > 1000000) error_out ("Invalid sequence number in job log.");
        char *p = line;
        int failed = 0;
        for (int i = 0; i < 8; i++) {
            if (i == 6 || i == 7) failed |= integer (p) != 0;
            p = strchr (p, '\t');
            if (!p) break;
            p++;
        }
        if (!p) continue;
        p[strcspn (p, "\n")] = 0;
        while (previous.n <= (size_t)seq) push (&previous, NULL);
        free (previous.v[seq]);
        previous.v[seq] = copy_n (p, failed ? strlen (p) : 0);
    }
    fclose (f);
    if (opt.resume == 3 && previous.n) {
        Source *src = new_source (0);
        for (size_t i = 1; i < previous.n; i++)
            push (&src->rows, previous.v[i] ? previous.v[i] : "");
    }
}

static void
save_output (Job *j)
{
    const char *dir = opt.tmpdir ? opt.tmpdir : getenv ("TMPDIR");
    Buffer path = {0};
    add (&path, dir && *dir ? dir : "/tmp");
    add (&path, "/parXXXXXX.par");
    int fd = mkstemps (path.s, 4);
    if (fd < 0) error_out ("Cannot create output file: %s", strerror (errno));
    if (opt.dry || opt.verbose) dprintf (fd, "%s\n", j->cmd);
    if (j->out >= 0) {
        char buf[16384];
        ssize_t n;
        lseek (j->out, 0, SEEK_SET);
        while ((n = read (j->out, buf, sizeof buf)) > 0) write_block (fd, buf, n);
    }
    if (close (fd)) error_out ("Cannot save job output: %s", strerror (errno));
    printf ("%s%c", path.s, opt.output_files == 1 ? '\n' : 0);
    fflush (stdout);
    free (path.s);
}

static void log_job (Job *);

static void
finish (Job *j)
{
    if (j->result) save_results (j);
    else if (opt.output_files) save_output (j);
    else {
        if (opt.dry || opt.verbose) {
            if (j->tag) printf ("%s\t", j->tag);
            puts (j->cmd);
        }
        send_output (j, 0, 1);
        fflush (stdout);
        send_output (j, 1, 1);
        fflush (stderr);
    }
    log_job (j);
    if (j->out >= 0) { close (j->out); close (j->err); }
    clear_args (j);
    free (j->tag);
    free (j->dir);
    free (j->result);
    free (j);
}

static void
open_log (void)
{
    if (!opt.log || opt.dry) return;
    int append_log = *opt.log == '+' || opt.resume;
    char *name = opt.log + (*opt.log == '+');
    logfile = PAR_EQ (name, "-") ? stdout : fopen (name, append_log ? "a" : "w");
    if (!logfile) error_out ("Cannot open `%s': %s", name, strerror (errno));
    if (logfile != stdout) fcntl (fileno (logfile), F_SETFD, FD_CLOEXEC);
    if (append_log && logfile != stdout) fseek (logfile, 0, SEEK_END);
    if (!append_log || ftell (logfile) == 0)
        fputs ("Seq\tHost\tStarttime\tJobRuntime\tSend\tReceive\tExitval\tSignal\tCommand\n", logfile);
    fflush (logfile);
}

static void
log_job (Job *j)
{
    if (!logfile) return;
    struct stat st;
    long long received = j->out >= 0 && !fstat (j->out, &st) ? st.st_size : 0;
    if (opt.verbose) received += strlen (j->cmd)+1;
    fprintf (logfile, "%zu\t:\t%.3f\t%10.3f\t%zu\t%lld\t%d\t%d\t%s\n",
             j->seq, j->wall, j->elapsed,
             j->block.n, received,
             j->timedout ? -1 : j->sig ? 0 : j->status, j->sig, j->cmd);
    fflush (logfile);
}

static Job *
collect (int *sig, int check_input, Job *head)
{
    int status;
    while (!interrupted) {
        pid_t pid = waitpid (-1, &status, (opt.timeout || check_input || opt.line_buffer) ? WNOHANG : 0);
        if (pid < 0) {
            if (errno == EINTR) continue;
            error_out ("Cannot wait for job: %s", strerror (errno));
        }
        for (int i = 0; i < opt.jobs; i++) {
            Job *j = slots[i];
            if (!j) continue;
            if (opt.line_buffer && !opt.retries && !opt.verbose && (!opt.keep || j == head)) {
                send_output (j, 0, 0);
                send_output (j, 1, 0);
            }
            if (j->pid == pid) {
                slots[i] = NULL;
                j->pid = 0;
                *sig = WIFSIGNALED (status) ? WTERMSIG (status) : 0;
                j->status = *sig ? 128 + *sig : WEXITSTATUS (status);
                return j;
            }
            if (!pid && opt.timeout && !j->timedout && seconds_now (CLOCK_MONOTONIC)-j->start >= opt.timeout) {
                fprintf (stderr, "parallel: Warning: This job was killed because it timed out:\n"
                         "parallel: Warning: %s\n", j->cmd);
                kill (-j->pid, SIGKILL);
                j->timedout = 1;
            }
        }
        if (!pid && check_input) {
            struct pollfd pollin = { .fd = stream.fd, .events = POLLIN };
            if (poll (&pollin, 1, 5) > 0) return NULL;
        } else if (!pid) usleep (5000);
    }
    return NULL;
}

static void
stop_jobs (void)
{
    for (int i = 0; i < opt.jobs; i++)
        if (slots[i]) kill (-slots[i]->pid, SIGKILL);
    for (int i = 0; i < opt.jobs; i++)
        if (slots[i]) while (waitpid (slots[i]->pid, NULL, 0) < 0 && errno == EINTR) {}
}

static int
schedule (void)
{
    /* Bound the reorder queue even if the first job stalls and all
     * subsequent jobs finish immediately. */
    struct rlimit lim;
    if (!getrlimit (RLIMIT_NOFILE, &lim) && lim.rlim_cur < PAR_MAX_JOBS*4+24) {
        int room = lim.rlim_cur > 28 ? (lim.rlim_cur-24)/4 : 1;
        if (opt.jobs > room) opt.jobs = room;
    }
    size_t offset = 0, seq = 0, queued = 0, completed = 0, failed = 0;
    int running = 0, halt = 0, result = 0, cursor = 0;
    Job *head = NULL, *tail = NULL;
    open_log ();
    while ((!halt && (stream.active || seq < njobs)) || running) {
        Job *j;
        int sig = 0;
        if (interrupted) break;
        if (drain) {
            halt = 1;
            if (!running) break;
        }
        int space = !halt && running < opt.jobs && queued < (size_t)opt.jobs * 2;
        int ready = space && seq < njobs;
        if (space && stream.active) {
            ready = next_batch (running);
            if (interrupted) break;
            if (ready == 0) { stream.active = 0; continue; }
            if (ready > 0) njobs++;
        }
        if (ready > 0) {
            if (seq && opt.delay && !opt.dry) {
                struct timespec pause = {(time_t)opt.delay, (long)((opt.delay-(time_t)opt.delay)*1e9)};
                nanosleep (&pause, NULL);
                if (interrupted) break;
            }
            while (slots[cursor]) cursor = (cursor+1) % opt.jobs;
            j = par_resize (NULL, 1, sizeof *j);
            *j = (Job){.seq = ++seq, .slot = cursor+1};
            cursor = (cursor+1) % opt.jobs;
            prepare_command (j, &offset);
            if (opt.results) j->result = result_path (j);
            if ((seq < previous.n && previous.v[seq] &&
                 (opt.resume == 1 || !*previous.v[seq])) ||
                (j->result && opt.resume == 1 && result_file (j, "stdout", 0))) {
                clear_args (j);
                free (j->block.s);
                free (j->result);
                free (j);
                continue;
            }
            if (opt.tag) j->tag = par_expand (j, opt.tag);
            if (opt.workdir) j->dir = par_expand (j, opt.workdir);
            launch (j);
            if (!opt.dry) {
                running++;
                if (opt.keep) {
                    if (tail) tail->next = j;
                    else head = j;
                    tail = j;
                    queued++;
                }
                continue;
            }
        } else {
            j = collect (&sig, ready < 0, head);
            if (!j) continue;
            if (!halt && j->status && j->attempt < opt.retries) {
                if (j->out >= 0) { close (j->out); close (j->err); }
                launch (j);
                continue;
            }
            running--;
        }
        completed++;
        failed += !!j->status;
        j->elapsed = seconds_now (CLOCK_MONOTONIC)-j->start;
        j->sig = sig;
        int stop = 0;
        if (opt.halt && (opt.done || !!j->status != opt.success)) {
            size_t value = opt.done ? completed : opt.success ? completed-failed : failed;
            stop = !halt && (opt.percent ? value * 100 >= (size_t)opt.halt * njobs : value >= (size_t)opt.halt);
            if (!halt && opt.halt == 1 && !opt.percent && !opt.success && !opt.done) result = j->status;
            if (j->out >= 0 && !j->result) {
                send_output (j, 0, 1);
                fflush (stdout);
                send_output (j, 1, 1);
            }
            fprintf (stderr, "parallel: This job %s:\n%s\n",
                     opt.done ? "finished" : opt.success ? "succeeded" : "failed", j->cmd);
        }
        if (!opt.keep || opt.dry) finish (j);
        else while (head && !head->pid) {
            Job *next = head->next;
            finish (head);
            head = next;
            if (!head) tail = NULL;
            queued--;
        }
        if (stop) {
            halt = 1;
            if (opt.now) break;
            if (running) fprintf (stderr, "parallel: Starting no more jobs. Waiting for %d jobs to finish.\n", running);
        }
    }
    if (running) stop_jobs ();
    if (interrupted) return 128 + interrupted;
    if (result) return result;
    if (opt.success && halt) return 0;
    if (opt.percent && njobs) return (failed*100+njobs-1)/njobs;
    return failed > 100 ? 101 : failed;
}

static void
parallel_main (int argc, char **argv)
{
    defaults (&argc, &argv);
    int first = parse_options (argc, argv);
    if (first < 0) _exit (bos_finish_perl (0));
    /* Keep capture descriptors distinct from standard streams even
     * when the caller closed a descriptor before invoking parallel. */
    for (int fd = 0; fd < 3; fd++)
        if (fcntl (fd, F_GETFD) < 0 && errno == EBADF && open ("/dev/null", O_RDWR) != fd)
            _exit (255);
    bos_pipe_as_given ();
    srand ((unsigned)getpid ());
    if (opt.pipe && (first == argc || separator (argv[first])))
        error_out ("--pipe/--pipepart must have a command to pipe into (e.g. 'cat').");
    struct sigaction sa = { .sa_handler = on_signal };
    sigemptyset (&sa.sa_mask);
    sigaction (SIGINT, &sa, NULL);
    sigaction (SIGTERM, &sa, NULL);
    sigaction (SIGHUP, &sa, NULL);
    if (!bos_pipe_ignored) sigaction (SIGPIPE, &sa, NULL);
    read_log ();
    inputs (first, argc, argv);
    scheduler_pid = getpid ();
    int rc = schedule ();
    fflush (stdout);        /* what is lost of the jobs' output does not count */
    fflush (stderr);
    _exit (rc);
}

int
parallel_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, parallel_main);
}

char *parallel_doc[] = {
    "Execute shell jobs concurrently from argument lists or input records.",
    "Use ::: for values or :::: for file names. Set concurrency with -j and",
    "preserve input order with -k. Use --dry-run to preview expanded jobs.",
    NULL
};

struct builtin parallel_struct = {
    "parallel", parallel_builtin, BUILTIN_ENABLED, parallel_doc,
    "parallel [options] [command [arguments]] [::: arguments ...]", 0
};
