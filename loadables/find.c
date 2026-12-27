/* bashfind.c — POSIX-shape find(1) as a bash builtin.
 *
 * Phase A of bash-os shell-ergonomics. Recursive walker + predicate
 * expression tree + cycle detection (via dev/inode tuple set).
 *
 * Supported predicates: -name, -iname, -path/-wholename, -ipath/-iwholename,
 * -type, -size, -mtime, -mmin, -amin, -cmin, -atime, -ctime, -daystart,
 * -perm, -user, -group, -uid, -gid, -nouser, -nogroup, -regex, -iregex,
 * -regextype, -maxdepth, -mindepth, -depth, -xdev/-mount, -prune, -empty,
 * -newer, -anewer, -cnewer, -newerXY (X: a/m/c, Y: a/m/c/t), -samefile,
 * -inum, -links, -executable, -readable, -writable, -true, -false,
 * -xtype, -fstype, -used, -noleaf, -ignore_readdir_race,
 * -noignore_readdir_race.
 * Operators: `-a` (implicit AND between predicates), `-o`, `!`,
 *           `(` `)`.
 * Actions: -print (default), -print0, -printf FORMAT, -fprint FILE,
 *          -fprint0 FILE, -fprintf FILE FORMAT, -ls, -fls FILE, -delete,
 *          -exec ... \;, -exec ... {} +, -execdir, -ok, -okdir.
 * Also -version/--version and -help/--help.
 *
 * Out of scope: birth times (-newer with X or Y of B).
 *
 * No static globals — per-call options live on the stack. Walker uses
 * a small (dev,ino) set to avoid symlink-loop infinite recursion.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <fnmatch.h>
#include <locale.h>
#include <wchar.h>
#ifdef __GLIBC__
# include <regex.h>
#else
# include "sed-regex.h"
#endif
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>
#include <limits.h>
#include <sys/sysmacros.h>
#include <fcntl.h>

#include "loadables.h"
#include "zone-display.h"
#include "date-parse.h"
#include "gnu-quote.h"

/* Set when the expression parser has already reported its error, so the
   generic "parse error" line is not added (GNU prints one diagnostic and
   exits 1). */
static int bf_reported;
#define builtin_error(...) (bf_reported = 1, builtin_error (__VA_ARGS__))
#include "command-run.h"
#include "utility-signal.h"
#include "yes-answer.h"

/* Predicate kinds. */
typedef enum {
    BF_AND, BF_OR, BF_NOT, BF_COMMA,
    BF_NAME, BF_INAME, BF_LNAME, BF_ILNAME, BF_PATH,
    BF_TYPE, BF_SIZE, BF_MTIME, BF_MAXDEPTH, BF_MINDEPTH, BF_XDEV,
    BF_PRUNE, BF_QUIT, BF_EMPTY, BF_NEWER,
    BF_PRINT, BF_PRINT0, BF_PRINTF, BF_EXEC, BF_EXECDIR, BF_DELETE,
    BF_MMIN, BF_AMIN, BF_CMIN, BF_ATIME, BF_CTIME,
    BF_REGEX, BF_IREGEX,
    BF_PERM, BF_USER, BF_GROUP, BF_UID, BF_GID, BF_NOUSER, BF_NOGROUP,
    BF_SAMEFILE, BF_INUM, BF_LINKS,
    BF_TRUE, BF_FALSE,
    BF_IPATH, BF_ACCESS,
    BF_XTYPE, BF_LS, BF_FSTYPE, BF_USED
} bf_kind;

typedef struct bf_expr {
    bf_kind        kind;
    struct bf_expr *a, *b;     /* AND/OR/NOT operands */
    char          *sval;       /* glob pattern, type char, etc. */
    long long      nval;       /* size/mtime/depth */
    int            ncmp;       /* -1: <N, 0: =N, +1: >N (for size/mtime) */
    long long      unit;       /* -size: bytes per unit (rounded up) */
    double         dval;       /* -used: days */
    time_t         tval;       /* -newer reference mtime (seconds) */
    long           tnsec;      /* -newer reference mtime (nanoseconds) */
    /* For BF_EXEC / BF_EXECDIR: argv template terminated by NULL.
       exec_batch: 0 = `\;` (per-file), 1 = `+` (batched until ARG_MAX). */
    char         **exec_argv;
    int            exec_argc;
    int            exec_batch;
    int            exec_ok;    /* -ok / -okdir: ask first */
    /* For BF_EXEC and BF_EXECDIR `+` forms: per-node pending batch. */
    char         **pending_paths;
    size_t         pending_count;
    size_t         pending_cap;
    size_t         pending_bytes;
    /* For BF_REGEX / BF_IREGEX: compiled regex. */
    regex_t        re;
    int            re_ok;
    /* -fprint/-fprint0/-fprintf: the output file (NULL = stdout). */
    FILE          *out;
} bf_expr;

/* Symlink-traversal mode. POSIX find takes the first non-option arg as
   one of -H, -L, -P:
     BF_FOLLOW_NONE (-P, default): never follow symlinks (lstat throughout).
     BF_FOLLOW_ARGS (-H): follow symlinks named on the command line, but
                         lstat() everything found via recursion.
     BF_FOLLOW_ALL  (-L): always follow symlinks (stat() throughout). When
                         a symlink would create a directory loop, the
                         existing (dev,ino) seen-set breaks it. */
typedef enum {
    BF_FOLLOW_NONE = 0,
    BF_FOLLOW_ARGS = 1,
    BF_FOLLOW_ALL  = 2
} bf_follow;

typedef struct {
    bf_expr *root;
    int      maxdepth;         /* -1 = unbounded */
    int      mindepth;         /* 0 = no min */
    int      quit;             /* stop the expression and all remaining traversal */
    int      pruned;           /* set by -prune for current dir */
    int      had_action;       /* if no -print/-print0 specified, default to -print */
    int      print0;           /* default action: 0 = newline, 1 = NUL */
    bf_follow follow;          /* -H/-L/-P semantics */
    int      xdev;             /* -xdev/-mount: do not descend across devices */
    int      root_dev_valid;   /* root_dev is set once per starting path */
    dev_t    root_dev;
    int      postorder;        /* set by -depth or -delete */
    int      explicit_depth, saw_prune, saw_delete;   /* -prune with -delete check */
    int      exit_status;      /* 1 if any search operation failed */
    const char *start_path;    /* current command-line starting point (depth 0); for -printf %P */
    reg_syntax_t regex_syntax; /* zero selects Emacs syntax */
    const char *files0_from;
    int      has_ok;
    int      dir_fd;           /* borrowed from readdir, or owned for a starting point */
    int      dir_batch_pending;
    int      daystart;         /* -daystart: ages count from the end of today */
    int      ignore_race;      /* -ignore_readdir_race */
    int      warn;             /* -warn: a late global option is reported */
    const char *expr_arg;      /* first expression argument that is not global */
    int      early_exit;       /* -version / -help already answered */
    time_t   now;              /* start of the search (-ls dates) */
    int      ls_w[6];          /* -ls column widths: inode, blocks, links,
                                  user, group, size; they only grow */
    int      fs_valid;         /* -fstype cache */
    dev_t    fs_dev;
    char     fs_type[64];
    size_t   ok_len, ok_pos;   /* -ok answers: standard input read ahead */
    char     ok_buf[4096];
} bf_ctx;

typedef struct {
    const char    *path;
    const char    *base;        /* basename within path */
    const char    *root;        /* command-line starting point (for -printf %P) */
    int            depth;
    int            followed;    /* st came from stat(), not lstat() */
    int            stat_err;    /* errno when the entry could not be examined;
                                   st then holds only the type and inode from
                                   readdir, or zeros when the type is unknown */
    struct stat    st;
    int            parent_fd;     /* directory holding ENT, or AT_FDCWD */
    const char    *ent;           /* the name to use with PARENT_FD */
} bf_pinfo;

/* ---- expression parser ---- */

typedef struct {
    int          argc;
    char       **argv;
    int          pos;
    const char  *pred;          /* the last predicate or operator read */
} bf_parse;

static const char *bf_peek (bf_parse *p) { return (p->pos < p->argc) ? p->argv[p->pos] : NULL; }
static void        bf_advance (bf_parse *p) { p->pos++; }
static void        bf_operator (bf_parse *p) { p->pred = p->argv[p->pos]; p->pos++; }

static bf_expr *
bf_alloc (bf_kind k)
{
    bf_expr *e = calloc (1, sizeof *e);
    if (e) e->kind = k;
    return e;
}

static void
bf_free (bf_expr *e)
{
    if (!e) return;
    bf_free (e->a);
    bf_free (e->b);
    free (e->sval);
    if (e->exec_argv) {
        for (int i = 0; i < e->exec_argc; i++) free (e->exec_argv[i]);
        free (e->exec_argv);
    }
    if (e->pending_paths) {
        for (size_t i = 0; i < e->pending_count; i++) free (e->pending_paths[i]);
        free (e->pending_paths);
    }
    if (e->re_ok) regfree (&e->re);
    if (e->out) fclose (e->out);
    free (e);
}

/* The date operand of -newerXt. GNU accepts any date(1) -d string; this
   takes the common absolute forms: @EPOCH, YYYY-MM-DD[ T]HH:MM[:SS] with an
   optional Z or numeric zone, YYYY-MM-DD, YYYY/MM/DD, and HH:MM[:SS]
   (today). Local time unless a zone is given. */
static int
bf_parse_when (const char *s, time_t *out)
{
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '@') {
        char *end;
        errno = 0;
        long long v = strtoll (s + 1, &end, 10);
        if (errno || end == s + 1 || *end) return -1;
        *out = (time_t) v;
        return 0;
    }
    static const char *const fmts[] = {
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M",
        "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M", "%Y-%m-%d", "%Y/%m/%d", "%Y%m%d",
        "%H:%M:%S", "%H:%M", NULL
    };
    /* strptime's %Y takes "03/01/25" as the year 3. Dates that do not start
       with a four-digit year are left to the shared date parser. */
    size_t first = strspn (s, "0123456789");
    int full_year = first >= 4;
    for (int i = 0; fmts[i]; i++) {
        if (fmts[i][1] == 'Y' && !full_year) continue;
        /* A day without separators has all its eight digits: "991231" is of
           1999, and "123456" is no day. */
        if (!strcmp (fmts[i], "%Y%m%d") && first != 8) continue;
        struct tm tm;
        memset (&tm, 0, sizeof tm);
        int time_only = fmts[i][1] == 'H';
        if (time_only) {
            time_t now = time (NULL);
            localtime_r (&now, &tm);
        }
        char *e = strptime (s, fmts[i], &tm);
        if (!e) continue;
        while (*e == ' ') e++;
        long off = 0;
        int zoned = 0;
        if (*e == 'Z' && !e[1]) zoned = 1;
        else if ((*e == '+' || *e == '-') && isdigit ((unsigned char) e[1])) {
            int sign = *e == '-' ? -1 : 1, hh = 0, mm = 0, n = 0;
            const char *z = e + 1;
            while (isdigit ((unsigned char) z[n]) && n < 4) n++;
            if (n == 4 && !z[4]) { hh = (z[0]-'0')*10 + (z[1]-'0'); mm = (z[2]-'0')*10 + (z[3]-'0'); }
            else if (n == 2 && z[2] == ':' && isdigit ((unsigned char) z[3]) && isdigit ((unsigned char) z[4]) && !z[5])
                { hh = (z[0]-'0')*10 + (z[1]-'0'); mm = (z[3]-'0')*10 + (z[4]-'0'); }
            else if ((n == 1 || n == 2) && !z[n]) { hh = atoi (z); }
            else continue;
            off = sign * (hh * 3600L + mm * 60L);
            zoned = 1;
        }
        else if (*e) continue;
        tm.tm_isdst = -1;
        /* Rejects fields that do not exist (Feb 29 of a common year, second
           60) instead of carrying them into the next day or minute. */
        time_t t;
        if (bd_convert_tm (&tm, zoned, &t) < 0) continue;
        *out = t - off;
        return 0;
    }
    return -1;
}

/* A count operand (-links, -inum, -uid, -gid) after its optional sign:
   decimal digits only, and within range. */
static int
bf_valid_count (const char *digits)
{
    char *end;
    if (*digits < '0' || *digits > '9') return 0;
    errno = 0;
    (void) strtoull (digits, &end, 10);
    return !*end && !errno;
}

/* An age operand (-mtime, -mmin and the rest) after its comparison sign:
   GNU reads it with strtod, so a fraction, an exponent or a further sign
   (`-mtime +-1') is a number, while an empty, trailing-junk or
   non-finite operand is an error. The whole part is stored in *out and
   the exact value in *exact. */
static int
bf_valid_age (const char *digits, long long *out, double *exact)
{
    char *end;
    errno = 0;
    double v = strtod (digits, &end);
    if (end == digits || *end || errno || v != v
        || v >= 9.2e18 || v <= -9.2e18)
        return 0;
    *out = (long long) v;
    *exact = v;
    return 1;
}

/* GNU's wording for a bad count operand. */
static void
bf_non_numeric (const char *pred, const char *arg)
{
    char *q = bos_quote (arg);
    builtin_error ("non-numeric argument to %s: %s", pred, q ? q : arg);
    free (q);
}

/* Parse N / +N / -N for size and mtime style predicates.
   Returns the absolute number; sets *cmp_out to -1/0/+1. */
static long long
bf_parse_signed (const char *s, int *cmp_out)
{
    if (s[0] == '+') { *cmp_out =  1; s++; }
    else if (s[0] == '-') { *cmp_out = -1; s++; }
    else                  { *cmp_out = 0; }
    return atoll (s);
}

/* Parse the MODE operand for -perm. Octal modes are accepted directly.
   Symbolic modes intentionally implement the mask subset find needs:
   [ugoa]*[+-=][rwxst]+ clauses, comma-separated. The operator does not
   matter for find's mask comparison; it only separates "who" from bits. */
static int
bf_parse_perm_mode (const char *s, mode_t *out)
{
    if (!s || !*s) return -1;
    int all_octal = 1;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '7') { all_octal = 0; break; }
    }
    if (all_octal) {
        char *end;
        long mode = strtol (s, &end, 8);
        if (*end || mode < 0 || mode > 07777) return -1;
        *out = (mode_t) mode;
        return 0;
    }

    mode_t mode = 0;
    const char *p = s;
    while (*p) {
        int who = 0;
        while (*p == 'u' || *p == 'g' || *p == 'o' || *p == 'a') {
            if (*p == 'u') who |= 1;
            else if (*p == 'g') who |= 2;
            else if (*p == 'o') who |= 4;
            else who |= 7;
            p++;
        }
        if (who == 0) who = 7;
        if (*p != '+' && *p != '-' && *p != '=') return -1;
        p++;
        if (!*p || *p == ',') return -1;
        while (*p && *p != ',') {
            switch (*p) {
                case 'r':
                    if (who & 1) mode |= S_IRUSR;
                    if (who & 2) mode |= S_IRGRP;
                    if (who & 4) mode |= S_IROTH;
                    break;
                case 'w':
                    if (who & 1) mode |= S_IWUSR;
                    if (who & 2) mode |= S_IWGRP;
                    if (who & 4) mode |= S_IWOTH;
                    break;
                case 'x':
                    if (who & 1) mode |= S_IXUSR;
                    if (who & 2) mode |= S_IXGRP;
                    if (who & 4) mode |= S_IXOTH;
                    break;
                case 's':
                    if (who & 1) mode |= S_ISUID;
                    if (who & 2) mode |= S_ISGID;
                    break;
                case 't':
                    mode |= S_ISVTX;
                    break;
                default:
                    return -1;
            }
            p++;
        }
        if (*p == ',') {
            p++;
            if (!*p) return -1;
        }
    }
    *out = mode;
    return 0;
}

static bf_expr *bf_parse_list (bf_parse *p, bf_ctx *ctx);

/* Options whose position does not matter. With -warn, one of these after
   another argument draws GNU find's warning. */
static int
bf_global_opt (const char *t)
{
    return !strcmp (t, "-maxdepth") || !strcmp (t, "-mindepth")
        || !strcmp (t, "-depth") || !strcmp (t, "-d")
        || !strcmp (t, "-xdev") || !strcmp (t, "-mount")
        || !strcmp (t, "-noleaf") || !strcmp (t, "-ignore_readdir_race")
        || !strcmp (t, "-noignore_readdir_race");
}

static void
bf_note_expr (bf_ctx *ctx, const char *t)
{
    if (!ctx->expr_arg && !bf_global_opt (t)
        && strcmp (t, "-warn") && strcmp (t, "-nowarn"))
        ctx->expr_arg = t;
}

static void
bf_warn_global (bf_ctx *ctx, const char *opt)
{
    if (!ctx->warn || !ctx->expr_arg) return;
    fflush (stdout);
    fprintf (stderr,
             "find: warning: you have specified the global option %s "
             "after the argument %s, but global options are not positional, "
             "i.e., %s affects tests specified before it as well as those "
             "specified after it.  Please specify global options before "
             "other arguments.\n",
             opt, ctx->expr_arg, opt);
}

/* GNU -printf: the directive letters, and the strftime-style letters
   that may follow %A, %C and %T (plus GNU's @, +, S, T and X with
   fractional seconds). */
#define BF_PRINTF_DIRECTIVES "%aAbBcCdDfFgGhHiklmMnpPsStTuUyY"
#define BF_PRINTF_TIMECHARS "@+aAbBcCdDeFgGhHIjklmMnpPrRsStTuUVwWxXyYzZ"

/* Check FMT as GNU find does when it parses -printf: a lone trailing '%'
   and %( %[ %{ are errors (returns -1); an unknown directive or escape is only
   warned about, and printed literally later. */
static int
bf_printf_validate (const char *fmt)
{
    for (const char *s = fmt; *s; s++)
    {
        if (*s == '\\')
        {
            if (!s[1]) {
                builtin_warning ("escape `\\' followed by nothing at all");
                break;
            }
            s++;
            if (!strchr ("abcfnrtv\\", *s) && !(*s >= '0' && *s <= '7'))
                builtin_warning ("unrecognized escape `\\%c'", *s);
            continue;
        }
        if (*s != '%') continue;
        const char *d = s + 1;
        while (*d && strchr ("-+ #0", *d)) d++;
        while (isdigit ((unsigned char) *d)) d++;
        if (*d == '.') { d++; while (isdigit ((unsigned char) *d)) d++; }
        if (!*d)
        {
            builtin_error ("error: %% at end of format string");
            return -1;
        }
        if (strchr ("{[(", *d))
        {
            builtin_error ("error: the format directive `%%%c' is reserved for future use", *d);
            return -1;
        }
        if (!strchr (BF_PRINTF_DIRECTIVES, *d))
            builtin_warning ("unrecognized format directive `%%%c'", *d);
        else if (*d == 'A' || *d == 'B' || *d == 'C' || *d == 'T')
        {
            if (!d[1])
                builtin_warning ("format directive `%%%c' should be followed by another character", *d);
            else d++;
        }
        s = d;
    }
    return 0;
}

/* -execdir and -okdir run in directories others may write to, so GNU find
   refuses them when PATH would look for the command there. */
static int
bf_path_is_safe (const char *action)
{
    const char *at = getenv ("PATH");

    while (at)
    {
        size_t len = strcspn (at, ":");
        if (!len || (len == 1 && *at == '.'))
        {
            builtin_error ("The current directory is included in the PATH environment variable,"
                           " which is insecure in combination with the %s action of find.  Please"
                           " remove the current directory from your $PATH (that is, remove \".\","
                           " doubled colons, or leading or trailing colons)", action);
            return 0;
        }
        if (*at != '/')
        {
            builtin_error ("The relative path '%.*s' is included in the PATH environment variable,"
                           " which is insecure in combination with the %s action of find.  Please"
                           " remove that entry from $PATH", (int) len, at, action);
            return 0;
        }
        at = at[len] ? at + len + 1 : NULL;
    }
    return 1;
}

/* File-type letters for -type and -xtype, as bits of a mask. */
#define BF_TYPE_LETTERS "bcdpfls"

static int
bf_type_bit (char c)
{
    const char *at = c ? strchr (BF_TYPE_LETTERS, c) : NULL;
    return at ? 1 << (int) (at - BF_TYPE_LETTERS) : 0;
}

/* The TYPE operand of -type/-xtype: one letter or a comma-separated list
   ("f,d"). GNU's diagnostics; returns 0 and the mask, or -1. */
static int
bf_parse_types (const char *opt, const char *arg, long long *mask)
{
    *mask = 0;
    if (!*arg)
    {
        builtin_error ("Arguments to %s should contain at least one letter", opt);
        return -1;
    }
    for (const char *s = arg; *s; s += 2)
    {
        int bit = bf_type_bit (*s);
        if (!bit)
        {
            if (*s == 'D')
                builtin_error ("%s D is not supported because Solaris doors are not supported on the platform find was compiled on.", opt);
            else
                builtin_error ("Unknown argument to %s: %c", opt, *s);
            return -1;
        }
        if (*mask & bit)
        {
            builtin_error ("Duplicate file type '%c' in the argument list to %s.", *s, opt);
            return -1;
        }
        *mask |= bit;
        if (!s[1]) break;
        if (s[1] != ',')
        {
            builtin_error ("Must separate multiple arguments to %s using: ','", opt);
            return -1;
        }
        if (!s[2])
        {
            builtin_error ("Last file type in list argument to %s is missing, i.e., list is ending on: ','", opt);
            return -1;
        }
    }
    return 0;
}

/* The operand of -size: [+-]N[bcwkMG], N decimal; no suffix means b
   (512-byte blocks). A file's size is rounded up to whole units before
   the comparison, so -size -1k matches only empty files. */
static int
bf_parse_size (const char *arg, bf_expr *e)
{
    size_t l = strlen (arg);
    if (!l)
    {
        builtin_error ("invalid null argument to -size");
        return -1;
    }
    char suf = arg[l - 1];
    e->unit = 512;
    if (!isdigit ((unsigned char) suf))
    {
        switch (suf)
        {
            case 'b': e->unit = 512; break;
            case 'c': e->unit = 1; break;
            case 'w': e->unit = 2; break;
            case 'k': e->unit = 1024; break;
            case 'M': e->unit = 1024LL * 1024; break;
            case 'G': e->unit = 1024LL * 1024 * 1024; break;
            default:
                builtin_error ("invalid -size type `%c'", suf);
                return -1;
        }
        l--;
    }
    const char *s = arg;
    e->ncmp = 0;
    if (*s == '+') { e->ncmp = 1; s++; }
    else if (*s == '-') { e->ncmp = -1; s++; }
    while (s < arg + l && isspace ((unsigned char) *s)) s++;
    const char *digits = s;
    unsigned long long v = 0;
    int bad = s == arg + l;
    for (; !bad && s < arg + l; s++)
    {
        if (!isdigit ((unsigned char) *s)) { bad = 1; break; }
        unsigned d = (unsigned) (*s - '0');
        if (v > (ULLONG_MAX - d) / 10) { bad = 1; break; }
        v = v * 10 + d;
    }
    if (bad || s == digits || v > (unsigned long long) LLONG_MAX)
    {
        builtin_error ("Invalid argument `%s' to -size", arg);
        return -1;
    }
    e->nval = (long long) v;
    return 0;
}

static void
bf_print_version (void)
{
    printf ("find (bash-os) 4.10.0-compatible\n"
            "Shell builtin; option-compatible with GNU findutils 4.10 find.\n"
            "License MIT (bash-os); not GNU findutils code.\n");
    fflush (stdout);
}

/* These contribute no operand to the expression. Consume them
   only between tokens, never inside a predicate argument or -exec command. */
static int
bf_files_options (bf_parse *p, bf_ctx *ctx)
{
    const char *t;
    while ((t = bf_peek (p)) && (!strcmp (t, "-files0-from") || !strcmp (t, "-daystart"))) {
        bf_advance (p);
        if (t[1] == 'd') {
            ctx->daystart = 1;
            continue;
        }
        ctx->files0_from = bf_peek (p);
        if (!ctx->files0_from) {
            builtin_error ("missing argument to `-files0-from'");
            return 0;
        }
        bf_advance (p);
    }
    return 1;
}

/* OP, an operator or "(", wants an expression next. Says so and returns 1
   when the command line ends there, or has ")" or a binary operator. */
static int
bf_no_operand (bf_parse *p, bf_ctx *ctx, const char *op)
{
    const char *t = bf_peek (p);
    if (!t) {
        if (op[0] == '(')
            builtin_error ("invalid expression; expected to find a ')' but didn't see one. "
                           "Perhaps you need an extra predicate after '('");
        else if (ctx->had_action) builtin_error ("invalid expression");
        else builtin_error ("expected an expression after '%s'", op);
        return 1;
    }
    if (!strcmp (t, ")")) {
        if (op[0] == '(') builtin_error ("invalid expression; empty parentheses are not allowed.");
        else builtin_error ("expected an expression between '%s' and ')'", op);
        return 1;
    }
    if (!strcmp (t, ",") || !strcmp (t, "-o") || !strcmp (t, "-or")
        || !strcmp (t, "-a") || !strcmp (t, "-and")) {
        builtin_error ("invalid expression; you have used a binary operator '%s' with nothing before it.", t);
        return 1;
    }
    return 0;
}

static bf_expr *
bf_parse_primary (bf_parse *p, bf_ctx *ctx)
{
    if (!bf_files_options (p, ctx)) return NULL;
    const char *t = bf_peek (p);
    if (!t) return NULL;

    bf_note_expr (ctx, t);
    if (!strcmp (t, "(")) {
        bf_operator (p);
        if (!bf_files_options (p, ctx) || bf_no_operand (p, ctx, "(")) return NULL;
        bf_expr *inner = bf_parse_list (p, ctx);
        if (!inner) return NULL;
        if (!bf_peek (p) || strcmp (bf_peek (p), ")") != 0) {
            bf_free (inner);
            builtin_error ("invalid expression; I was expecting to find a ')' somewhere but did not see one.");
            return NULL;
        }
        bf_operator (p);
        return inner;
    }
    if (!strcmp (t, "!") || !strcmp (t, "-not")) {
        bf_operator (p);
        if (!bf_files_options (p, ctx) || bf_no_operand (p, ctx, t)) return NULL;
        bf_expr *inner = bf_parse_primary (p, ctx);
        if (!inner) return NULL;
        bf_expr *e = bf_alloc (BF_NOT);
        if (!e) { bf_free (inner); return NULL; }
        e->a = inner;
        return e;
    }

    if (t[0] == '-') p->pred = t;
    if (bf_global_opt (t)) bf_warn_global (ctx, t);
    bf_kind k = BF_TRUE;
    int needs_arg = 0;
    int is_action = 0;

    if      (!strcmp (t, "-name"))     { k = BF_NAME;     needs_arg = 1; }
    else if (!strcmp (t, "-lname"))    { k = BF_LNAME;    needs_arg = 1; }
    else if (!strcmp (t, "-ilname"))   { k = BF_ILNAME;   needs_arg = 1; }
    else if (!strcmp (t, "-iname"))    { k = BF_INAME;    needs_arg = 1; }
    else if (!strcmp (t, "-path") || !strcmp (t, "-wholename"))
                                       { k = BF_PATH;     needs_arg = 1; }
    else if (!strcmp (t, "-ipath") || !strcmp (t, "-iwholename"))
                                       { k = BF_IPATH;    needs_arg = 1; }
    else if (!strcmp (t, "-context")) {
        if (p->pos + 1 >= p->argc) builtin_error ("missing argument to `%s'", t);
        else builtin_error ("invalid predicate -context: SELinux is not enabled.");
        return NULL;
    }
    else if (!strcmp (t, "-executable")) { k = BF_ACCESS; }
    else if (!strcmp (t, "-readable")) { k = BF_ACCESS; }
    else if (!strcmp (t, "-writable")) { k = BF_ACCESS; }
    else if (!strcmp (t, "-true"))     { k = BF_TRUE; }
    else if (!strcmp (t, "-false"))    { k = BF_FALSE; }
    else if (!strcmp (t, "-regextype")) { k = BF_TRUE;    needs_arg = 1; }
    else if (!strcmp (t, "-type"))     { k = BF_TYPE;     needs_arg = 1; }
    else if (!strcmp (t, "-xtype"))    { k = BF_XTYPE;    needs_arg = 1; }
    else if (!strcmp (t, "-fstype"))   { k = BF_FSTYPE;   needs_arg = 1; }
    else if (!strcmp (t, "-used"))     { k = BF_USED;     needs_arg = 1; }
    else if (!strcmp (t, "-noleaf"))   { k = BF_TRUE; }
    else if (!strcmp (t, "-ignore_readdir_race"))   { k = BF_TRUE; ctx->ignore_race = 1; }
    else if (!strcmp (t, "-noignore_readdir_race")) { k = BF_TRUE; ctx->ignore_race = 0; }
    else if (!strcmp (t, "-ls"))       { k = BF_LS;       is_action = 1; ctx->had_action = 1; }
    else if (!strcmp (t, "-version") || !strcmp (t, "--version"))
    {
        /* GNU answers these where they stand and exits 0. */
        bf_print_version ();
        ctx->early_exit = 1;
        bf_reported = 1;
        return NULL;
    }
    else if (!strcmp (t, "-help") || !strcmp (t, "--help"))
    {
        builtin_help ();
        ctx->early_exit = 1;
        bf_reported = 1;
        return NULL;
    }
    else if (!strcmp (t, "-size"))     { k = BF_SIZE;     needs_arg = 1; }
    else if (!strcmp (t, "-mtime"))    { k = BF_MTIME;    needs_arg = 1; }
    else if (!strcmp (t, "-maxdepth")) { k = BF_MAXDEPTH; needs_arg = 1; is_action = 1; }
    else if (!strcmp (t, "-mindepth")) { k = BF_MINDEPTH; needs_arg = 1; is_action = 1; }
    else if (!strcmp (t, "-depth") || !strcmp (t, "-d"))
                                       { k = BF_TRUE;    ctx->postorder = 1; ctx->explicit_depth = 1; }
    else if (!strcmp (t, "-follow"))   { k = BF_TRUE;    ctx->follow = BF_FOLLOW_ALL; }
    else if (!strcmp (t, "-warn")) { k = BF_TRUE; ctx->warn = 1; }
    else if (!strcmp (t, "-nowarn")) { k = BF_TRUE; ctx->warn = 0; }
    else if (!strcmp (t, "-xdev") || !strcmp (t, "-mount")) { k = BF_XDEV; ctx->xdev = 1; }
    else if (!strcmp (t, "-quit"))     { k = BF_QUIT; }
    else if (!strcmp (t, "-prune"))    { k = BF_PRUNE; ctx->saw_prune = 1; }
    else if (!strcmp (t, "-empty"))    { k = BF_EMPTY; }
    else if (!strcmp (t, "-newer") || !strcmp (t, "-anewer") || !strcmp (t, "-cnewer") ||
             (!strncmp (t, "-newer", 6) && strlen (t) == 8))
                                       { k = BF_NEWER;    needs_arg = 1; }
    else if (!strcmp (t, "-samefile")) { k = BF_SAMEFILE; needs_arg = 1; }
    else if (!strcmp (t, "-inum"))     { k = BF_INUM;     needs_arg = 1; }
    else if (!strcmp (t, "-links"))    { k = BF_LINKS;    needs_arg = 1; }
    else if (!strcmp (t, "-mmin"))     { k = BF_MMIN;     needs_arg = 1; }
    else if (!strcmp (t, "-amin"))     { k = BF_AMIN;     needs_arg = 1; }
    else if (!strcmp (t, "-cmin"))     { k = BF_CMIN;     needs_arg = 1; }
    else if (!strcmp (t, "-atime"))    { k = BF_ATIME;    needs_arg = 1; }
    else if (!strcmp (t, "-ctime"))    { k = BF_CTIME;    needs_arg = 1; }
    else if (!strcmp (t, "-regex"))    { k = BF_REGEX;    needs_arg = 1; }
    else if (!strcmp (t, "-iregex"))   { k = BF_IREGEX;   needs_arg = 1; }
    else if (!strcmp (t, "-perm"))     { k = BF_PERM;     needs_arg = 1; }
    else if (!strcmp (t, "-user"))     { k = BF_USER;     needs_arg = 1; }
    else if (!strcmp (t, "-group"))    { k = BF_GROUP;    needs_arg = 1; }
    else if (!strcmp (t, "-uid"))      { k = BF_UID;      needs_arg = 1; }
    else if (!strcmp (t, "-gid"))      { k = BF_GID;      needs_arg = 1; }
    else if (!strcmp (t, "-nouser"))   { k = BF_NOUSER; }
    else if (!strcmp (t, "-nogroup"))  { k = BF_NOGROUP; }
    else if (!strcmp (t, "-delete"))   { k = BF_DELETE;   is_action = 1; ctx->had_action = 1; ctx->postorder = 1; ctx->saw_delete = 1; }
    else if (!strcmp (t, "-print"))    { k = BF_PRINT;    is_action = 1; ctx->had_action = 1; }
    else if (!strcmp (t, "-print0"))   { k = BF_PRINT0;   is_action = 1; ctx->had_action = 1; ctx->print0 = 1; }
    else if (!strcmp (t, "-printf"))   { k = BF_PRINTF;   needs_arg = 1; is_action = 1; ctx->had_action = 1; }
    else if (!strcmp (t, "-fprint") || !strcmp (t, "-fprint0") || !strcmp (t, "-fprintf")
             || !strcmp (t, "-fls"))
    {
        /* -fprint FILE, -fprint0 FILE, -fprintf FILE FORMAT, -fls FILE:
           like -print, -print0, -printf and -ls, into FILE (created, or
           truncated, even when nothing matches). */
        int fmt_arg = !strcmp (t, "-fprintf");
        bf_advance (p);
        const char *file = bf_peek (p);
        const char *fmt = file ? (bf_advance (p), bf_peek (p)) : NULL;
        if (!file || (fmt_arg && !fmt))
            { builtin_error ("missing argument to `%s'", t); return NULL; }
        if (fmt_arg) {
            if (bf_printf_validate (fmt) != 0)
                return NULL;
            bf_advance (p);
        }
        bf_expr *e = bf_alloc (fmt_arg ? BF_PRINTF : !strcmp (t, "-fprint0") ? BF_PRINT0
                               : !strcmp (t, "-fls") ? BF_LS : BF_PRINT);
        if (!e) return NULL;
        if (fmt_arg && !(e->sval = strdup (fmt))) { bf_free (e); return NULL; }
        e->out = fopen (file, "w");
        if (!e->out) {
            int err = errno;
            char *q = bos_quote (file);
            builtin_error ("%s: %s", q ? q : file, strerror (err));
            free (q);
            bf_free (e);
            return NULL;
        }
        ctx->had_action = 1;
        return e;
    }
    else if (!strcmp (t, "-exec") || !strcmp (t, "-execdir")
             || !strcmp (t, "-ok") || !strcmp (t, "-okdir"))
    {
        /* Consume tokens until `\;` (per-file) or `+` (batched). -ok and
           -okdir end only at `;` (GNU: no `+` form). */
        int is_execdir = !strcmp (t, "-execdir") || !strcmp (t, "-okdir");
        int is_ok = t[1] == 'o';
        if (is_execdir && !bf_path_is_safe (t))
            return NULL;
        bf_advance (p);
        bf_expr *e = bf_alloc (is_execdir ? BF_EXECDIR : BF_EXEC);
        if (!e) return NULL;
        e->exec_argv = NULL;
        e->exec_argc = 0;
        e->exec_ok = is_ok;
        if (is_ok) ctx->has_ok = 1;
        int cap = 0;
        const char *tok;
        while ((tok = bf_peek (p)) != NULL) {
            if (!strcmp (tok, ";")) { e->exec_batch = 0; bf_advance (p); break; }
            if (!is_ok && !strcmp (tok, "+") && e->exec_argc
                && strstr (e->exec_argv[e->exec_argc - 1], "{}")) {
                const char *name = e->exec_argv[e->exec_argc - 1];
                int braces = 0;
                for (int i = 0; i < e->exec_argc; i++)
                    braces += strstr (e->exec_argv[i], "{}") != NULL;
                if (braces > 1)
                    builtin_error ("Only one instance of {} is supported with %s ... +", t);
                else if (strcmp (name, "{}")) {
                    char form[32];
                    snprintf (form, sizeof form, "%s ... {} +", t);
                    builtin_error ("In %s the %s must appear by itself, but you specified %s",
                                   bos_q (form), bos_q ("{}"), bos_q (name));
                }
                if (braces > 1 || strcmp (name, "{}")) { bf_free (e); return NULL; }
                e->exec_batch = 1;
                bf_advance (p);
                break;
            }
            if (e->exec_argc >= cap) {
                cap = cap ? cap * 2 : 8;
                char **n = realloc (e->exec_argv, (size_t) cap * sizeof *n);
                if (!n) { bf_free (e); builtin_error ("oom"); return NULL; }
                e->exec_argv = n;
            }
            e->exec_argv[e->exec_argc] = strdup (tok);
            if (!e->exec_argv[e->exec_argc]) { bf_free (e); return NULL; }
            e->exec_argc++;
            bf_advance (p);
        }
        if (e->exec_argc == 0 || (tok == NULL)) {
            bf_free (e);
            if (tok)
                builtin_error ("invalid argument `%s' to `%s'", tok, t);
            else
            builtin_error ("missing argument to `%s'", t);
            return NULL;
        }
        is_action = 1;
        ctx->had_action = 1;
        return e;
    }
    else if (t[0] != '-')
    {
        /* GNU's wording for a starting point after the expression, with a
           hint when the word is an existing file: perhaps a pattern that
           the shell expanded. */
        builtin_error ("paths must precede expression: `%s'", t);
        struct stat st;
        if (p->pred && lstat (t, &st) == 0)
            builtin_error ("possible unquoted pattern after predicate `%s'?", p->pred);
        return NULL;
    }
    else
    {
        builtin_error ("unknown predicate `%s'", t);
        return NULL;
    }
    bf_advance (p);

    bf_expr *e = bf_alloc (k);
    if (!e) return NULL;
    if (k == BF_ACCESS)
        e->nval = t[1] == 'e' ? X_OK : t[1] == 'r' ? R_OK : W_OK;
    if (k == BF_MTIME || k == BF_MMIN || k == BF_AMIN || k == BF_CMIN ||
        k == BF_ATIME || k == BF_CTIME)
    {
        /* Ages count from the start of the search, or under -daystart
           from the end of today (GNU: "from the beginning of today rather
           than from 24 hours ago"). */
        struct timespec start;
        if (clock_gettime (CLOCK_REALTIME, &start) != 0) {
            start.tv_sec = time (NULL);
            start.tv_nsec = 0;
        }
        time_t now = start.tv_sec;
        e->tval = now;
        e->tnsec = start.tv_nsec;   /* -mtime/-atime/-ctime compare exactly */
        if (ctx->daystart) {
            struct tm tm;
            if (localtime_r (&now, &tm)) {
                tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
                tm.tm_mday += 1;
                tm.tm_isdst = -1;
                time_t end = mktime (&tm);
                if (end != (time_t) -1) { e->tval = end; e->tnsec = 0; }
            }
        }
    }

    if (needs_arg)
    {
        const char *arg = bf_peek (p);
        if (!arg) { bf_free (e); builtin_error ("missing argument to `%s'", t); return NULL; }
        bf_advance (p);
        if (k == BF_SIZE)
        {
            if (bf_parse_size (arg, e) != 0) { bf_free (e); return NULL; }
        }
        else if (k == BF_TYPE || k == BF_XTYPE)
        {
            if (bf_parse_types (t, arg, &e->nval) != 0) { bf_free (e); return NULL; }
        }
        else if (k == BF_USED)
        {
            /* -used [+-]N: N days, a decimal fraction allowed (GNU). */
            const char *n = arg;
            e->ncmp = *n == '+' ? 1 : *n == '-' ? -1 : 0;
            if (e->ncmp) n++;
            char *end;
            errno = 0;
            double v = (*n == '+' || *n == '-') ? 0 : strtod (n, &end);
            if (*n == '+' || *n == '-' || end == n || *end || errno || v != v)
                { bf_free (e); builtin_error ("Invalid argument %s to -used", arg); return NULL; }
            e->dval = v;
        }
        else if (k == BF_MTIME || k == BF_INUM || k == BF_LINKS ||
            k == BF_MMIN || k == BF_AMIN || k == BF_CMIN ||
            k == BF_ATIME || k == BF_CTIME)
        {
            /* GNU: an optional comparison sign, then a number; an empty
               operand, a bare sign or letters are an error rather than a
               silent 0 that matches everything or nothing. */
            const char *digits = arg + (arg[0] == '+' || arg[0] == '-');
            long long age = 0;
            double days = 0;
            int ok;
            if (k == BF_INUM || k == BF_LINKS)
                ok = bf_valid_count (digits);
            else
                ok = bf_valid_age (digits, &age, &days);
            if (!ok) {
                if (k == BF_INUM || k == BF_LINKS)
                    bf_non_numeric (t, arg);
                else
                    builtin_error ("invalid argument `%s' to `%s'", arg, t);
                bf_free (e);
                return NULL;
            }
            e->nval = bf_parse_signed (arg, &e->ncmp);
            if (k != BF_INUM && k != BF_LINKS)
                e->nval = age;
            e->dval = days;
            /* Time predicates keep nval in user units here; evaluation
               applies the minute/day bucket once so +N/-N match find-style
               truncated age semantics. */
        }
        else if (k == BF_REGEX || k == BF_IREGEX)
        {
            /* No REG_NOSUB: GNU -regex must match the whole path, which
               the evaluator checks from the match offsets. */
            reg_syntax_t syntax = ctx->regex_syntax;
            if (k == BF_IREGEX) syntax |= RE_ICASE;
            reg_syntax_t saved = re_set_syntax (syntax);
            const char *error = re_compile_pattern (arg, strlen (arg), &e->re);
            re_set_syntax (saved);
            if (error) {
                builtin_error ("failed to compile regular expression '%s': %s", arg,
                               strstr (error, "nmatched [") ? "Invalid regular expression" : error);
                regfree (&e->re);
                bf_free (e);
                return NULL;
            }
            e->re.newline_anchor = 0;
            e->re_ok = 1;
        }
        else if (k == BF_PERM)
        {
            /* MODE = exact; -MODE = all-bits-set; /MODE = any-bit-set. */
            const char *m = arg;
            char op = 'e';   /* exact */
            if (*m == '-') { op = 'a'; m++; }
            else if (*m == '/') { op = 'n'; m++; }
            mode_t mode = 0;
            if (bf_parse_perm_mode (m, &mode) != 0)
                { bf_free (e); char *q = bos_quote (arg); builtin_error ("invalid mode %s", q ? q : arg); free (q); return NULL; }
            if (op == 'n' && !mode)
                builtin_warning ("mode pattern %s is equivalent to /000 and matches all files", arg);
            e->nval = mode;
            e->ncmp = (op == 'a') ? -1 : (op == 'n') ? 1 : 0;
        }
        else if (k == BF_USER)
        {
            struct passwd *pw = getpwnam (arg);
            /* No such name: a decimal number is taken as the UID. */
            if (!pw && *arg && arg[strspn (arg, "0123456789")] == '\0')
                e->nval = strtoull (arg, NULL, 10);
            else if (!pw) {
                char *q = bos_quote (arg);
                builtin_error ("invalid user name or UID argument to -user: %s", q ? q : arg);
                free (q); bf_free (e); return NULL;
            }
            else
                e->nval = pw->pw_uid;
        }
        else if (k == BF_GROUP)
        {
            struct group *gr = getgrnam (arg);
            if (!gr && *arg && arg[strspn (arg, "0123456789")] == '\0')
                e->nval = strtoull (arg, NULL, 10);
            else if (!gr) {
                char *q = bos_quote (arg);
                builtin_error ("invalid group name or GID argument to -group: %s", q ? q : arg);
                free (q); bf_free (e); return NULL;
            }
            else
                e->nval = gr->gr_gid;
        }
        else if (k == BF_UID || k == BF_GID)
        {
            if (!bf_valid_count (arg + (arg[0] == '+' || arg[0] == '-')))
                { bf_non_numeric (t, arg); bf_free (e); return NULL; }
            /* +N / -N compare like -links: above or below N. */
            e->nval = bf_parse_signed (arg, &e->ncmp);
        }
        else if (!strcmp (t, "-regextype"))
        {
            static const char *const bre[] = {
                "posix-basic", "posix-minimal-basic", "ed", "grep", "sed", NULL
            };
            static const char *const ere[] = {
                "posix-extended", "posix-egrep",
                "egrep", "posix-awk", "awk", "gnu-awk", NULL
            };
            int found = !strcmp (arg, "emacs") || !strcmp (arg, "findutils-default");
            if (found) {
                ctx->regex_syntax = RE_SYNTAX_EMACS;
                if (!strcmp (arg, "findutils-default")) ctx->regex_syntax |= RE_DOT_NEWLINE;
            }
            for (int i = 0; bre[i]; i++) if (!strcmp (arg, bre[i])) { ctx->regex_syntax = RE_SYNTAX_POSIX_BASIC; found = 1; }
            for (int i = 0; ere[i]; i++) if (!strcmp (arg, ere[i])) { ctx->regex_syntax = RE_SYNTAX_POSIX_EXTENDED; found = 1; }
            if (!found)
            {
                static const char *const types[] = { "findutils-default", "ed", "emacs", "gnu-awk", "grep",
                    "posix-awk", "awk", "posix-basic", "posix-egrep", "egrep", "posix-extended",
                    "posix-minimal-basic", "sed", NULL };
                char list[512];
                size_t at = 0;
                for (int i = 0; types[i]; i++)
                    at += (size_t) snprintf (list + at, sizeof list - at, i ? ", %s" : "%s", bos_q (types[i]));
                bf_free (e);
                builtin_error ("Unknown regular expression type %s; valid types are %s.", bos_q (arg), list);
                return NULL;
            }
        }
        else if (k == BF_MAXDEPTH || k == BF_MINDEPTH)
        {
            /* GNU: decimal digits only, no sign or blanks. */
            const char *q = arg;
            long long v = 0;
            while (*q >= '0' && *q <= '9') {
                if (v <= INT_MAX) v = v * 10 + (*q - '0');
                q++;
            }
            if (q == arg || *q) {
                bf_free (e);
                builtin_error ("Expected a positive decimal integer argument to %s, but got %s", t, bos_q (arg));
                return NULL;
            }
            if (v > INT_MAX) {
                bf_free (e);
                builtin_error ("%s: %s", arg, strerror (ERANGE));
                return NULL;
            }
            int d = (int) v;
            if (k == BF_MAXDEPTH) ctx->maxdepth = d;
            else                  ctx->mindepth = d;
        }
        else if (k == BF_NEWER)
        {
            /* -newer = -newermm, -anewer = -neweram, -cnewer = -newercm.
               ncmp holds X, the candidate's time; Y picks the reference. */
            char x = 'm', y = 'm';
            if (!strcmp (t, "-anewer")) x = 'a';
            else if (!strcmp (t, "-cnewer")) x = 'c';
            else if (t[6]) { x = t[6]; y = t[7]; }
            if (x == 'B' || y == 'B')
                {
                    bf_free (e);
                    builtin_error ("This system does not provide a way to find the birth time of a file.");
                    builtin_error ("invalid predicate `%s'", t);
                    return NULL;
                }
            if (!strchr ("amc", x) || !strchr ("amct", y))
                { bf_free (e); builtin_error ("invalid predicate `%s'", t); return NULL; }
            e->ncmp = x;
            if (y == 't')
            {
                e->tnsec = 0;
                if (bf_parse_when (arg, &e->tval) != 0)
                {
                    /* Anything else date -d reads ("Mar 5 2024", "1 hour ago"). */
                    struct timespec now;
                    time_t t;
                    long ns;
                    clock_gettime (CLOCK_REALTIME, &now);
                    if (bd_parse_date (arg, &now, &t, &ns, 0) != 0)
                        { bf_free (e); builtin_error ("I cannot figure out how to interpret %s as a date or time", bos_q (arg)); return NULL; }
                    e->tval = t;
                    e->tnsec = ns;
                }
            }
            else
            {
                struct stat st;
                int r = ctx->follow == BF_FOLLOW_NONE ? lstat (arg, &st) : stat (arg, &st);
                if (r != 0)
                    { bf_free (e); builtin_error ("%s: %s", bos_q (arg), strerror (errno)); return NULL; }
                struct timespec ts = y == 'a' ? st.st_atim : y == 'c' ? st.st_ctim : st.st_mtim;
                e->tval = ts.tv_sec;
                e->tnsec = ts.tv_nsec;
            }
        }
        else if (k == BF_SAMEFILE)
        {
            struct stat st;
            int r = ctx->follow == BF_FOLLOW_NONE ? lstat (arg, &st) : stat (arg, &st);
            if (r != 0)
                { bf_free (e); builtin_error ("%s: %s", bos_q (arg), strerror (errno)); return NULL; }
            e->nval = (long long) st.st_ino;
            e->tval = (time_t) st.st_dev;
        }
        else if (k == BF_PRINTF)
        {
            if (bf_printf_validate (arg) != 0)
                { bf_free (e); return NULL; }
            e->sval = strdup (arg);
        }
        else
        {
            size_t n = strlen (arg);
            if ((k == BF_PATH || k == BF_IPATH) && n > 1 && arg[n - 1] == '/')
                builtin_warning ("%s %s will not match anything because it ends with /.", t, arg);
            e->sval = strdup (arg);
        }
    }
    (void) is_action;
    return e;
}

static bf_expr *
bf_parse_and (bf_parse *p, bf_ctx *ctx)
{
    bf_expr *lhs = bf_parse_primary (p, ctx);
    if (!lhs) return NULL;
    for (;;) {
        if (!bf_files_options (p, ctx)) { bf_free (lhs); return NULL; }
        const char *op = bf_peek (p);
        if (!op || !strcmp (op, ")") || !strcmp (op, ",") ||
            !strcmp (op, "-o") || !strcmp (op, "-or")) break;
        if (!strcmp (op, "-a") || !strcmp (op, "-and")) {
            bf_advance (p);
            if (!bf_files_options (p, ctx) || bf_no_operand (p, ctx, op)) { bf_free (lhs); return NULL; }
        }
        bf_expr *rhs = bf_parse_primary (p, ctx);
        if (!rhs) { bf_free (lhs); return NULL; }
        bf_expr *and_node = bf_alloc (BF_AND);
        if (!and_node) { bf_free (lhs); bf_free (rhs); return NULL; }
        and_node->a = lhs; and_node->b = rhs;
        lhs = and_node;
    }
    return lhs;
}

static bf_expr *
bf_parse_or (bf_parse *p, bf_ctx *ctx)
{
    bf_expr *lhs = bf_parse_and (p, ctx);
    if (!lhs) return NULL;
    while (bf_peek (p) && (!strcmp (bf_peek (p), "-o") || !strcmp (bf_peek (p), "-or")))
    {
        const char *op = bf_peek (p);
        bf_advance (p);
        if (!bf_files_options (p, ctx) || bf_no_operand (p, ctx, op)) { bf_free (lhs); return NULL; }
        bf_expr *rhs = bf_parse_and (p, ctx);
        if (!rhs) { bf_free (lhs); return NULL; }
        bf_expr *or_node = bf_alloc (BF_OR);
        if (!or_node) { bf_free (lhs); bf_free (rhs); return NULL; }
        or_node->a = lhs; or_node->b = rhs;
        lhs = or_node;
    }
    return lhs;
}

static bf_expr *
bf_parse_list (bf_parse *p, bf_ctx *ctx)
{
    bf_expr *lhs = bf_parse_or (p, ctx);
    while (lhs && bf_peek (p) && !strcmp (bf_peek (p), ",")) {
        bf_advance (p);
        if (!bf_files_options (p, ctx) || bf_no_operand (p, ctx, ",")) { bf_free (lhs); return NULL; }
        bf_expr *rhs = bf_parse_or (p, ctx);
        if (!rhs) { bf_free (lhs); return NULL; }
        bf_expr *node = bf_alloc (BF_COMMA);
        if (!node) { bf_free (lhs); bf_free (rhs); return NULL; }
        node->a = lhs;
        node->b = rhs;
        lhs = node;
    }
    return lhs;
}

/* ---- evaluator ---- */

/* -iname folds case as -ipath does: fnmatch's FNM_CASEFOLD compares
   characters of the locale (À matches à in a UTF-8 locale), where
   lowering single bytes would fold ASCII letters only. */
static int
bf_match_glob (const char *pat, const char *s, int icase)
{
    int flags = icase ? FNM_CASEFOLD : 0;
    if (fnmatch (pat, s, flags) == 0) return 1;
    /* Use byte matching when either operand cannot be decoded. */
    const char *name = s, *pattern = pat;
    mbstate_t state = {0};
    if (MB_CUR_MAX == 1 ||
        (mbsrtowcs (NULL, &name, 0, &state) != (size_t) -1
         && mbsrtowcs (NULL, &pattern, 0, &state) != (size_t) -1))
        return 0;
    locale_t bytes = newlocale (LC_ALL_MASK, "C", (locale_t) 0);
    if (!bytes) return 0;
    locale_t previous = uselocale (bytes);
    int matched = fnmatch (pat, s, flags) == 0;
    uselocale (previous);
    freelocale (bytes);
    return matched;
}

static int bf_eval (bf_expr *e, bf_pinfo *p, bf_ctx *ctx);

/* Run a single-shot exec for the `\;` form: substitute every `{}` in the
   template with `path`, fork+execvp+waitpid. Return WEXITSTATUS == 0. */
/* -ok/-okdir children read /dev/null (findutils manual). */
static void
bf_child_null_stdin (void)
{
    int fd = open ("/dev/null", O_RDONLY);
    if (fd < 0) { close (0); return; }
    if (fd != 0) { dup2 (fd, 0); close (fd); }
}

static int
bf_exec_once (bf_expr *e, const char *path)
{
    /* Build argv with substitutions. */
    char **argv = malloc ((size_t) (e->exec_argc + 1) * sizeof *argv);
    if (!argv) { builtin_error ("oom"); return 0; }
    for (int i = 0; i < e->exec_argc; i++) {
        const char *t = e->exec_argv[i];
        if (strstr (t, "{}")) {
            /* Replace ALL `{}` occurrences with path. */
            size_t plen = strlen (path), tlen = strlen (t);
            size_t out_cap = tlen + plen + 1;
            char *out = malloc (out_cap);
            if (!out) { for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
            size_t op = 0;
            for (size_t s = 0; s < tlen;) {
                if (t[s] == '{' && t[s+1] == '}') {
                    if (op + plen + 1 > out_cap) {
                        out_cap = (op + plen + 1) * 2;
                        char *no = realloc (out, out_cap);
                        if (!no) { free (out); for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
                        out = no;
                    }
                    memcpy (out + op, path, plen); op += plen; s += 2;
                } else {
                    if (op + 2 > out_cap) {
                        out_cap *= 2;
                        char *no = realloc (out, out_cap);
                        if (!no) { free (out); for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
                        out = no;
                    }
                    out[op++] = t[s++];
                }
            }
            out[op] = '\0';
            argv[i] = out;
        } else {
            argv[i] = strdup (t);
            if (!argv[i]) { for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
        }
    }
    argv[e->exec_argc] = NULL;
    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigaction (SIGCHLD, &chld_dfl, &chld_save);

    sigset_t chld_set, prev_mask;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld_set, &prev_mask);

    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    int rc = 0;
    if (pid == 0) {
        bos_prepare_child ();
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        if (e->exec_ok) bf_child_null_stdin ();
        bos_run_program (argv[0], argv, NULL);
        execvp (argv[0], argv);
        {
            /* As GNU find reports a command it could not run (G219). */
            int err = errno;
            fprintf (stderr, "find: %s: %s\n", bos_q (argv[0]), strerror (err));
            _exit (err == ENOENT ? 127 : 126);
        }
    } else if (pid > 0) {
        int status = 0;
        pid_t w;
        while ((w = bos_waitpid (pid, &status, 0)) < 0 && errno == EINTR) { /* retry */ }
        if (w == pid && WIFSIGNALED (status))
            fprintf (stderr, "find: %s terminated by signal %d\n", bos_q (argv[0]), WTERMSIG (status));
        rc = (w == pid && WIFEXITED (status) && WEXITSTATUS (status) == 0) ? 1 : 0;
    } else {
        builtin_error ("fork: %s", strerror (errno));
    }
    sigprocmask (SIG_SETMASK, &prev_mask, NULL);
    sigaction (SIGCHLD, &chld_save, NULL);
    for (int i = 0; i <= e->exec_argc; i++) free (argv[i]);
    free (argv);
    return rc;
}

/* Run a single-shot exec after chdir(dir), used by -execdir. `{}` is
   substituted with `arg_path`, normally the matched entry basename. */
static int
bf_exec_once_in_dir (bf_expr *e, int fd, const char *dir, const char *arg_path)
{
    char **argv = malloc ((size_t) (e->exec_argc + 1) * sizeof *argv);
    if (!argv) { builtin_error ("oom"); return 0; }
    for (int i = 0; i < e->exec_argc; i++) {
        const char *t = e->exec_argv[i];
        if (strstr (t, "{}")) {
            size_t plen = strlen (arg_path), tlen = strlen (t);
            size_t out_cap = tlen + plen + 1;
            char *out = malloc (out_cap);
            if (!out) { for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
            size_t op = 0;
            for (size_t s = 0; s < tlen;) {
                if (t[s] == '{' && t[s+1] == '}') {
                    if (op + plen + 1 > out_cap) {
                        out_cap = (op + plen + 1) * 2;
                        char *no = realloc (out, out_cap);
                        if (!no) { free (out); for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
                        out = no;
                    }
                    memcpy (out + op, arg_path, plen); op += plen; s += 2;
                } else {
                    if (op + 2 > out_cap) {
                        out_cap *= 2;
                        char *no = realloc (out, out_cap);
                        if (!no) { free (out); for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
                        out = no;
                    }
                    out[op++] = t[s++];
                }
            }
            out[op] = '\0';
            argv[i] = out;
        } else {
            argv[i] = strdup (t);
            if (!argv[i]) { for (int j = 0; j < i; j++) free (argv[j]); free (argv); return 0; }
        }
    }
    argv[e->exec_argc] = NULL;

    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigaction (SIGCHLD, &chld_dfl, &chld_save);

    sigset_t chld_set, prev_mask;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld_set, &prev_mask);

    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    int rc = 0;
    if (pid == 0) {
        bos_prepare_child ();
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        if ((fd == AT_FDCWD ? chdir (dir) : fchdir (fd)) < 0)
            _exit (126);
        if (e->exec_ok) bf_child_null_stdin ();
        bos_run_program (argv[0], argv, NULL);
        execvp (argv[0], argv);
        {
            /* As GNU find reports a command it could not run (G219). */
            int err = errno;
            fprintf (stderr, "find: %s: %s\n", bos_q (argv[0]), strerror (err));
            _exit (err == ENOENT ? 127 : 126);
        }
    } else if (pid > 0) {
        int status = 0;
        pid_t w;
        while ((w = bos_waitpid (pid, &status, 0)) < 0 && errno == EINTR) { /* retry */ }
        if (w == pid && WIFSIGNALED (status))
            fprintf (stderr, "find: %s terminated by signal %d\n", bos_q (argv[0]), WTERMSIG (status));
        rc = (w == pid && WIFEXITED (status) && WEXITSTATUS (status) == 0) ? 1 : 0;
    } else {
        builtin_error ("fork: %s", strerror (errno));
    }
    sigprocmask (SIG_SETMASK, &prev_mask, NULL);
    sigaction (SIGCHLD, &chld_save, NULL);
    for (int i = 0; i <= e->exec_argc; i++) free (argv[i]);
    free (argv);
    return rc;
}

/* Flush a `+`-form pending batch: build argv from template (with `{}`
   replaced by ALL pending paths), fork+execvp+waitpid. */
static int
bf_exec_flush (bf_expr *e, int dir_fd)
{
    if (e->pending_count == 0) return 1;
    /* argv = template[0..argc-2]   (everything except the trailing `{}`)
              + pending_paths[0..count-1]
              + NULL */
    int prefix_n = e->exec_argc - 1;   /* drop the `{}` placeholder */
    size_t total = (size_t) prefix_n + e->pending_count + 1;
    int rc = 0;
    char **argv = malloc (total * sizeof *argv);
    if (!argv) { builtin_error ("oom"); goto reset; }
    int n = 0;
    for (int i = 0; i < prefix_n; i++) argv[n++] = e->exec_argv[i];
    for (size_t i = 0; i < e->pending_count; i++) argv[n++] = e->pending_paths[i];
    argv[n] = NULL;
    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigaction (SIGCHLD, &chld_dfl, &chld_save);

    sigset_t chld_set, prev_mask;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld_set, &prev_mask);

    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid == 0) {
        bos_prepare_child ();
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        if (dir_fd >= 0 && fchdir (dir_fd) < 0) {
            fprintf (stderr, "find: fchdir: %s\n", strerror (errno));
            _exit (126);
        }
        bos_run_program (argv[0], argv, NULL);
        execvp (argv[0], argv);
        {
            /* As GNU find reports a command it could not run (G219). */
            int err = errno;
            fprintf (stderr, "find: %s: %s\n", bos_q (argv[0]), strerror (err));
            _exit (err == ENOENT ? 127 : 126);
        }
    } else if (pid > 0) {
        int status = 0;
        pid_t w;
        while ((w = bos_waitpid (pid, &status, 0)) < 0 && errno == EINTR) { /* retry */ }
        if (w == pid && WIFSIGNALED (status))
            fprintf (stderr, "find: %s terminated by signal %d\n", bos_q (argv[0]), WTERMSIG (status));
        rc = (w == pid && WIFEXITED (status) && WEXITSTATUS (status) == 0) ? 1 : 0;
    } else {
        builtin_error ("fork: %s", strerror (errno));
        rc = 0;
    }
    sigprocmask (SIG_SETMASK, &prev_mask, NULL);
    sigaction (SIGCHLD, &chld_save, NULL);
    free (argv);
reset:
    for (size_t i = 0; i < e->pending_count; i++) free (e->pending_paths[i]);
    e->pending_count = 0;
    e->pending_bytes = 0;
    return rc;
}

/* Directory changes finish local batches. EOF and -quit finish all actions. */
static void
bf_flush_all (bf_expr *e, bf_ctx *ctx, int dir_only)
{
    if (!e || bos_program_is_dead ()) return;
    bf_flush_all (e->a, ctx, dir_only);
    bf_flush_all (e->b, ctx, dir_only);
    if ((e->kind == BF_EXECDIR || (!dir_only && e->kind == BF_EXEC))
        && !bf_exec_flush (e, e->kind == BF_EXECDIR ? ctx->dir_fd : -1))
        ctx->exit_status = 1;
}

static void
bf_flush_dir (bf_ctx *ctx)
{
    if (ctx->dir_batch_pending) {
        bf_flush_all (ctx->root, ctx, 1);
        ctx->dir_batch_pending = 0;
    }
}

/* Append a path to a `+`-form node's pending batch. Flush if batch is
   getting large (env limit minus reserved slack). */
static int
bf_exec_batch_append (bf_expr *e, const char *path, bf_ctx *ctx, int dir_fd)
{
    /* Use a conservative cap — half ARG_MAX or 64 KiB, whichever smaller. */
    long arg_max = sysconf (_SC_ARG_MAX);
    if (arg_max <= 0) arg_max = 131072;
    size_t cap_bytes = (size_t) arg_max / 2;
    if (cap_bytes > 65536) cap_bytes = 65536;
    size_t plen = strlen (path) + 1;
    if (e->pending_count > 0 && e->pending_bytes + plen > cap_bytes
        && !bf_exec_flush (e, dir_fd))
        ctx->exit_status = 1;
    if (e->pending_count >= e->pending_cap) {
        size_t nc = e->pending_cap ? e->pending_cap * 2 : 16;
        char **n = realloc (e->pending_paths, nc * sizeof *n);
        if (!n) goto oom;
        e->pending_paths = n;
        e->pending_cap = nc;
    }
    e->pending_paths[e->pending_count] = strdup (path);
    if (!e->pending_paths[e->pending_count]) goto oom;
    e->pending_count++;
    e->pending_bytes += plen;
    if (dir_fd >= 0) ctx->dir_batch_pending = 1;
    return 1;   /* `+` form is always-true predicate */
oom:
    builtin_error ("oom in -exec batch");
    ctx->exit_status = 1;
    return 1;
}

static char
bf_type_char (mode_t m)
{
    if (S_ISREG (m))  return 'f';
    if (S_ISDIR (m))  return 'd';
    if (S_ISLNK (m))  return 'l';
    if (S_ISFIFO (m)) return 'p';
    if (S_ISSOCK (m)) return 's';
    if (S_ISBLK (m))  return 'b';
    if (S_ISCHR (m))  return 'c';
    return '?';
}

/* ls -l style mode string, e.g. "-rw-r--r--" (GNU -printf %M). */
static void
bf_mode_string (mode_t m, char *b)
{
    b[0] = S_ISDIR (m) ? 'd' : S_ISLNK (m) ? 'l' : S_ISCHR (m) ? 'c'
         : S_ISBLK (m) ? 'b' : S_ISFIFO (m) ? 'p' : S_ISSOCK (m) ? 's' : '-';
    b[1] = (m & S_IRUSR) ? 'r' : '-';
    b[2] = (m & S_IWUSR) ? 'w' : '-';
    b[3] = (m & S_ISUID) ? ((m & S_IXUSR) ? 's' : 'S') : ((m & S_IXUSR) ? 'x' : '-');
    b[4] = (m & S_IRGRP) ? 'r' : '-';
    b[5] = (m & S_IWGRP) ? 'w' : '-';
    b[6] = (m & S_ISGID) ? ((m & S_IXGRP) ? 's' : 'S') : ((m & S_IXGRP) ? 'x' : '-');
    b[7] = (m & S_IROTH) ? 'r' : '-';
    b[8] = (m & S_IWOTH) ? 'w' : '-';
    b[9] = (m & S_ISVTX) ? ((m & S_IXOTH) ? 't' : 'T') : ((m & S_IXOTH) ? 'x' : '-');
    b[10] = '\0';
}

/* A time for %a/%c/%t (KIND 0) or %Ak/%Ck/%Tk.  GNU adds the fraction,
   ten digits, to @ (epoch), + (date+time), S, T and X, and to the
   ctime-like %a/%c/%t form. */
static void
bf_time_string (char kind, const struct timespec *ts, char *buf, size_t sz)
{
    struct tm tm;
    time_t t = ts->tv_sec;
    char frac[16], tmp[128];
    snprintf (frac, sizeof frac, "%09ld0", (long) ts->tv_nsec);
    if (kind == '@')
    {
        snprintf (buf, sz, "%lld.%s", (long long) t, frac);
        return;
    }
    if (!localtime_r (&t, &tm))
    {
        snprintf (buf, sz, "%lld", (long long) t);
        return;
    }
    const char *f = NULL;
    switch (kind)
    {
        case 0:   f = "%a %b %e %H:%M:%S"; break;
        case '+': f = "%Y-%m-%d+%H:%M:%S"; break;
        case 'S': f = "%S"; break;
        case 'T': f = "%H:%M:%S"; break;
        case 'X': f = "%X"; break;
    }
    if (f)
    {
        if (strftime (tmp, sizeof tmp, f, &tm) == 0) tmp[0] = '\0';
        if (kind == 0)
        {
            char year[16];
            strftime (year, sizeof year, "%Y", &tm);
            snprintf (buf, sz, "%s.%s %s", tmp, frac, year);
        }
        else
            snprintf (buf, sz, "%s.%s", tmp, frac);
        return;
    }
    /* %k and %l (hour 0-23 and 1-12, space-padded): musl's strftime has
       neither (G180). */
    if (kind == 'k' || kind == 'l')
    {
        int h = tm.tm_hour;
        if (kind == 'l') h = h % 12 ? h % 12 : 12;
        snprintf (buf, sz, "%2d", h);
        return;
    }
    /* %P is %p in lower case; musl's strftime has no %P. */
    if (kind == 'P')
    {
        if (strftime (buf, sz, "%p", &tm) == 0) buf[0] = '\0';
        for (char *c = buf; *c; c++) *c = (char) tolower ((unsigned char) *c);
        return;
    }
    if (kind == 'Z' && bd_zone_display (&tm, 0, buf, sz))
        return;
    char one[3] = { '%', kind, '\0' };
    if (strftime (buf, sz, one, &tm) == 0) buf[0] = '\0';
}

/* The file system type of DEV (GNU %F), from /proc/self/mountinfo. */
static void
bf_fstype (dev_t dev, char *buf, size_t sz)
{
    snprintf (buf, sz, "unknown");
    FILE *f = fopen ("/proc/self/mountinfo", "r");
    if (!f) return;
    char *line = NULL;
    size_t cap = 0;
    while (getline (&line, &cap, f) > 0)
    {
        unsigned ma, mi;
        if (sscanf (line, "%*s %*s %u:%u", &ma, &mi) != 2) continue;
        if (ma != major (dev) || mi != minor (dev)) continue;
        char *sep = strstr (line, " - ");
        if (!sep) continue;
        char type[64];
        if (sscanf (sep + 3, "%63s", type) == 1)
            snprintf (buf, sz, "%s", type);
        break;
    }
    free (line);
    fclose (f);
}

/* Print VAL under the directive's flags, width and precision (SPEC, the
   text between '%' and the letter), as GNU prints its string fields:
   only '-', the width and the precision matter. */
static void
bf_put_field (FILE *out, const char *spec, size_t speclen, const char *val)
{
    char fmt[64];
    size_t n = 0, i = 0;
    int left = 0;
    for (; i < speclen && strchr ("-+ #0", spec[i]); i++)
        if (spec[i] == '-') left = 1;
    fmt[n++] = '%';
    if (left) fmt[n++] = '-';
    for (; i < speclen && n < sizeof fmt - 2; i++)
        fmt[n++] = spec[i];
    fmt[n++] = 's';
    fmt[n] = '\0';
    fprintf (out, fmt, val);
}

static int
bf_printf_emit (bf_pinfo *p, const char *fmt, FILE *out)
{
    char buf[PATH_MAX + 64];
    for (const char *s = fmt; *s; s++)
    {
        if (*s == '\\')
        {
            s++;
            switch (*s)
            {
                case '\0': putc ('\\', out); return 1;
                case 'a': putc ('\a', out); break;
                case 'b': putc ('\b', out); break;
                case 'c': fflush (out); return 1;   /* stop this format */
                case 'f': putc ('\f', out); break;
                case 'n': putc ('\n', out); break;
                case 'r': putc ('\r', out); break;
                case 't': putc ('\t', out); break;
                case 'v': putc ('\v', out); break;
                case '\\': putc ('\\', out); break;
                default:
                    if (*s >= '0' && *s <= '7')
                    {
                        int v = 0, n = 0;
                        while (n < 3 && *s >= '0' && *s <= '7') { v = v * 8 + (*s - '0'); s++; n++; }
                        s--;
                        putc (v, out);
                    }
                    else
                    {
                        putc ('\\', out);
                        putc (*s, out);
                    }
                    break;
            }
            continue;
        }
        if (*s != '%')
        {
            putc (*s, out);
            continue;
        }

        const char *spec = s + 1, *d = spec;
        while (*d && strchr ("-+ #0", *d)) d++;
        while (isdigit ((unsigned char) *d)) d++;
        if (*d == '.') { d++; while (isdigit ((unsigned char) *d)) d++; }
        size_t speclen = (size_t) (d - spec);
        const char *val = buf;
        buf[0] = '\0';
        switch (*d)
        {
            case '\0':
                return 1;
            case '%':
                putc ('%', out);
                s = d;
                continue;
            case 'p': val = p->path; break;
            case 'P':
                /* Path with the command-line starting point removed (GNU
                   find %P). For root ".", "./a/b" -> "a/b"; the start
                   itself -> "". */
                val = p->path;
                if (p->root && *p->root)
                {
                    size_t rl = strlen (p->root);
                    if (strncmp (val, p->root, rl) == 0)
                    {
                        val += rl;
                        if (*val == '/') val++;
                    }
                }
                break;
            case 'f':
                val = p->base;
                if (*p->path && p->path[strlen (p->path) - 1] == '/' && strcmp (val, "/"))
                {
                    snprintf (buf, sizeof buf, "%s/", val);
                    val = buf;
                }
                break;
            case 'h':
            {
                const char *slash = strrchr (p->path, '/');
                if (!slash) val = ".";
                else if (slash == p->path) val = "/";
                else snprintf (buf, sizeof buf, "%.*s", (int) (slash - p->path), p->path);
                break;
            }
            case 'H': val = p->root ? p->root : ""; break;
            case 'y': buf[0] = bf_type_char (p->st.st_mode); buf[1] = '\0'; break;
            case 'Y':
            {
                struct stat t;
                if (!S_ISLNK (p->st.st_mode)) buf[0] = bf_type_char (p->st.st_mode);
                else if (fstatat (p->parent_fd, p->ent, &t, 0) == 0) buf[0] = bf_type_char (t.st_mode);
                else buf[0] = errno == ELOOP ? 'L' : errno == ENOENT ? 'N' : '?';
                buf[1] = '\0';
                break;
            }
            case 's': snprintf (buf, sizeof buf, "%lld", (long long) p->st.st_size); break;
            case 'b': snprintf (buf, sizeof buf, "%lld", (long long) p->st.st_blocks); break;
            case 'k': snprintf (buf, sizeof buf, "%lld", ((long long) p->st.st_blocks + 1) / 2); break;
            case 'd': snprintf (buf, sizeof buf, "%d", p->depth); break;
            case 'D': snprintf (buf, sizeof buf, "%llu", (unsigned long long) p->st.st_dev); break;
            case 'i': snprintf (buf, sizeof buf, "%llu", (unsigned long long) p->st.st_ino); break;
            case 'n': snprintf (buf, sizeof buf, "%llu", (unsigned long long) p->st.st_nlink); break;
            case 'U': snprintf (buf, sizeof buf, "%lu", (unsigned long) p->st.st_uid); break;
            case 'G': snprintf (buf, sizeof buf, "%lu", (unsigned long) p->st.st_gid); break;
            case 'u':
            {
                struct passwd *pw = getpwuid (p->st.st_uid);
                if (pw) snprintf (buf, sizeof buf, "%s", pw->pw_name);
                else snprintf (buf, sizeof buf, "%lu", (unsigned long) p->st.st_uid);
                break;
            }
            case 'g':
            {
                struct group *gr = getgrgid (p->st.st_gid);
                if (gr) snprintf (buf, sizeof buf, "%s", gr->gr_name);
                else snprintf (buf, sizeof buf, "%lu", (unsigned long) p->st.st_gid);
                break;
            }
            case 'm':
            {
                /* Octal permission bits; the flags work as for printf %o. */
                char ofmt[64];
                size_t n = 0;
                ofmt[n++] = '%';
                for (size_t i = 0; i < speclen && n < sizeof ofmt - 2; i++)
                    if (spec[i] != '+' && spec[i] != ' ') ofmt[n++] = spec[i];
                ofmt[n++] = 'o';
                ofmt[n] = '\0';
                fprintf (out, ofmt, (unsigned) (p->st.st_mode & 07777));
                s = d;
                continue;
            }
            case 'M': bf_mode_string (p->st.st_mode, buf); break;
            case 'l':
            {
                if (S_ISLNK (p->st.st_mode))
                {
                    ssize_t n = readlinkat (p->parent_fd, p->ent, buf, sizeof buf - 1);
                    buf[n < 0 ? 0 : n] = '\0';
                }
                break;
            }
            case 'S':
            {
                double v = p->st.st_size ? (512.0 * (double) p->st.st_blocks) / (double) p->st.st_size : 1.0;
                snprintf (buf, sizeof buf, "%g", v);
                break;
            }
            case 'F': bf_fstype (p->st.st_dev, buf, sizeof buf); break;
            case 'a': bf_time_string (0, &p->st.st_atim, buf, sizeof buf); break;
            case 'c': bf_time_string (0, &p->st.st_ctim, buf, sizeof buf); break;
            case 't': bf_time_string (0, &p->st.st_mtim, buf, sizeof buf); break;
            case 'A':
            case 'B':
            case 'C':
            case 'T':
            {
                struct timespec born = { 0, 0 };
                const struct timespec *ts = *d == 'A' ? &p->st.st_atim
                                          : *d == 'C' ? &p->st.st_ctim : &p->st.st_mtim;
                if (!d[1])
                {
                    fprintf (out, "%%%c", *d);
                    return 1;
                }
                if (!strchr (BF_PRINTF_TIMECHARS, d[1]))
                {
                    /* GNU prints an unknown time letter as %<letter>. */
                    fprintf (out, "%%%c", d[1]);
                    s = d + 1;
                    continue;
                }
                if (*d == 'B')
                {
                    struct statx x;
                    ts = &born;
                    if (statx (AT_FDCWD, p->path, AT_SYMLINK_NOFOLLOW, STATX_BTIME, &x) < 0
                        || !(x.stx_mask & STATX_BTIME))
                    {
                        s = ++d;        /* not known: nothing */
                        continue;
                    }
                    born.tv_sec = x.stx_btime.tv_sec;
                    born.tv_nsec = x.stx_btime.tv_nsec;
                }
                bf_time_string (d[1], ts, buf, sizeof buf);
                d++;
                break;
            }
            default:
                /* Unknown directive: warned about at parse time; printed
                   literally, as GNU does. */
                fputc ('%', out);
                fwrite (spec, 1, speclen, out);
                fputc (*d, out);
                s = d;
                continue;
        }
        bf_put_field (out, spec, speclen, val);
        s = d;
    }
    return 1;
}

/* -ok/-okdir: ask "< CMD ... FILE > ? " on stderr and read one line from
   standard input (GNU reads its standard input, tty or not). A yes
   of the locale agrees; end of input does not. Input is read in
   4096-byte blocks, as GNU's buffered standard input is: what a pipe
   delivered beyond the answers is consumed, and a seekable input is put
   back after the last answer when the search ends (bf_ok_release). */
static int
bf_ok_prompt (bf_expr *e, const char *path, bf_ctx *ctx)
{
    fflush (stdout);
    fprintf (stderr, "< %s ... %s > ? ", e->exec_argv[0], path);
    fflush (stderr);
    char line[256];
    size_t n_line = 0;
    for (;;)
    {
        if (ctx->ok_pos == ctx->ok_len)
        {
            ssize_t n = read (0, ctx->ok_buf, sizeof ctx->ok_buf);
            if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
            if (n <= 0) break;
            ctx->ok_len = (size_t) n;
            ctx->ok_pos = 0;
        }
        char c = ctx->ok_buf[ctx->ok_pos++];
        if (c == '\n') break;
        if (n_line < sizeof line - 1) line[n_line++] = c;
    }
    line[n_line] = 0;
    return yes_answer (line) == 1;
}

static void
bf_ok_release (bf_ctx *ctx)
{
    if (ctx->ok_pos < ctx->ok_len)
        (void) lseek (0, -(off_t) (ctx->ok_len - ctx->ok_pos), SEEK_CUR);
    ctx->ok_pos = ctx->ok_len = 0;
}

/* The file system type of DEV, cached for the last device seen. */
static const char *
bf_fstype_cached (bf_ctx *ctx, dev_t dev)
{
    if (!ctx->fs_valid || ctx->fs_dev != dev)
    {
        bf_fstype (dev, ctx->fs_type, sizeof ctx->fs_type);
        ctx->fs_dev = dev;
        ctx->fs_valid = 1;
    }
    return ctx->fs_type;
}

/* A name as GNU -ls prints it: backslash escapes for space, '"' and
   '\\', \b \f \n \r \t, and \OOO for every other control or non-ASCII
   byte. */
static void
bf_ls_name (FILE *out, const char *s)
{
    for (; *s; s++)
    {
        unsigned char c = (unsigned char) *s;
        switch (c)
        {
            case ' ':  fputs ("\\ ", out); continue;
            case '"':  fputs ("\\\"", out); continue;
            case '\\': fputs ("\\\\", out); continue;
            case '\b': fputs ("\\b", out); continue;
            case '\f': fputs ("\\f", out); continue;
            case '\n': fputs ("\\n", out); continue;
            case '\r': fputs ("\\r", out); continue;
            case '\t': fputs ("\\t", out); continue;
        }
        if (c < 0x20 || c >= 0x7f)
            fprintf (out, "\\%03o", c);
        else
            putc (c, out);
    }
}

/* Print FIELD right- (or with LEFT, left-) aligned in a column whose
   width only grows, as GNU -ls lines up later lines with the widest
   value seen so far. */
static void
bf_ls_col (FILE *out, int *width, const char *field, int left)
{
    int n = (int) strlen (field);
    if (n > *width) *width = n;
    fprintf (out, left ? "%-*s " : "%*s ", *width, field);
}

/* -ls / -fls: `ls -dils` style. 1 KiB blocks (512-byte ones when
   POSIXLY_CORRECT is set); a date with the time when the mtime is at most
   180 days old and at most an hour ahead, else with the year. */
static void
bf_ls_emit (bf_pinfo *p, bf_ctx *ctx, FILE *out)
{
    char f[64], mode[12], when[64];
    struct stat *st = &p->st;
    int *w = ctx->ls_w;

    snprintf (f, sizeof f, "%llu", (unsigned long long) st->st_ino);
    bf_ls_col (out, &w[0], f, 0);
    long long blocks = (long long) st->st_blocks;
    if (!getenv ("POSIXLY_CORRECT")) blocks = (blocks + 1) / 2;
    snprintf (f, sizeof f, "%lld", blocks);
    bf_ls_col (out, &w[1], f, 0);
    bf_mode_string (st->st_mode, mode);
    fprintf (out, "%s ", mode);
    snprintf (f, sizeof f, "%llu", (unsigned long long) st->st_nlink);
    bf_ls_col (out, &w[2], f, 0);
    struct passwd *pw = getpwuid (st->st_uid);
    if (pw) snprintf (f, sizeof f, "%s", pw->pw_name);
    else snprintf (f, sizeof f, "%lu", (unsigned long) st->st_uid);
    bf_ls_col (out, &w[3], f, 1);
    struct group *gr = getgrgid (st->st_gid);
    if (gr) snprintf (f, sizeof f, "%s", gr->gr_name);
    else snprintf (f, sizeof f, "%lu", (unsigned long) st->st_gid);
    bf_ls_col (out, &w[4], f, 1);
    if (S_ISCHR (st->st_mode) || S_ISBLK (st->st_mode))
        snprintf (f, sizeof f, "%3u, %3u", (unsigned) major (st->st_rdev), (unsigned) minor (st->st_rdev));
    else
        snprintf (f, sizeof f, "%lld", (long long) st->st_size);
    bf_ls_col (out, &w[5], f, 0);
    struct tm tm;
    time_t t = st->st_mtime;
    int recent = t >= ctx->now - 180L * 86400 && t <= ctx->now + 3600;
    if (localtime_r (&t, &tm)
        && strftime (when, sizeof when, recent ? "%b %e %H:%M" : "%b %e  %Y", &tm) > 0)
        fputs (when, out);
    else
        fprintf (out, "%lld", (long long) t);
    putc (' ', out);
    bf_ls_name (out, p->path);
    if (S_ISLNK (st->st_mode))
    {
        char target[PATH_MAX + 1];
        ssize_t n = readlinkat (p->parent_fd, p->ent, target, sizeof target - 1);
        if (n >= 0)
        {
            target[n] = '\0';
            fputs (" -> ", out);
            bf_ls_name (out, target);
        }
    }
    putc ('\n', out);
}

static void bf_path_error (const char *path, int err);

/* -mtime/-atime/-ctime N, as GNU find compares them: N is a day count
   that may have a fraction, and the file time is compared exactly with
   START - N days, START being the time the predicate was parsed (the end
   of today under -daystart). N matches an age of at least N days and
   below N+1 days; +N an age above N+1 days; -N an age below N days plus
   one second (GNU widens the newer-than bound by that second). */
static int
bf_day_age_match (const bf_expr *e, const struct timespec *ts)
{
    double off = e->dval * 86400.0;
    if (off > 1e15) off = 1e15;          /* far beyond any file time */
    else if (off < -1e15) off = -1e15;
    double whole = (double) (long long) off;
    double frac = off - whole;
    long long ref_s = (long long) e->tval - (long long) whole;
    long long ref_ns = (long long) e->tnsec - (long long) (frac * 1e9);
    if (e->ncmp > 0)
        ref_s -= 86400;                  /* +N: older than N+1 days */
    else if (e->ncmp < 0)
        ref_s -= 1;                      /* -N: newer than N days + 1 s */
    else
        ref_s -= 86400;                  /* N: window (ref, ref + 1 day] */
    while (ref_ns < 0) { ref_ns += 1000000000LL; ref_s--; }
    while (ref_ns >= 1000000000LL) { ref_ns -= 1000000000LL; ref_s++; }

    long long fs = (long long) ts->tv_sec, fns = (long long) ts->tv_nsec;
    int cmp = fs < ref_s ? -1 : fs > ref_s ? 1
            : fns < ref_ns ? -1 : fns > ref_ns ? 1 : 0;
    if (e->ncmp > 0)
        return cmp < 0;
    if (e->ncmp < 0)
        return cmp > 0;
    if (cmp <= 0)
        return 0;
    /* At or before ref + 1 day. */
    long long hs = ref_s + 86400;
    return fs < hs || (fs == hs && fns <= ref_ns);
}

/* Does -printf FMT use more than the path and what readdir told (MODE, the
   file type, is 0 when unknown)? Scans FMT as bf_printf_emit does. */
static int
bf_printf_needs_stat (const char *fmt, mode_t mode)
{
    for (const char *s = fmt; *s; s++)
    {
        if (*s == '\\')
        {
            if (!*++s || *s == 'c') return 0;
            continue;
        }
        if (*s != '%') continue;
        s++;
        s += strspn (s, "-+ #0123456789.");
        if (!*s) return 0;
        if (strchr ("aAbcCDFgGkmMnsStTuU", *s)) return 1;
        if (strchr ("iyYl", *s) && !mode) return 1;
        if (*s == 'l' && S_ISLNK (mode)) return 1;
    }
    return 0;
}

/* Can E not be evaluated for an entry that could not be examined? */
static int
bf_needs_stat (const bf_expr *e, mode_t mode)
{
    switch (e->kind)
    {
        case BF_TYPE: case BF_INUM:
            return !mode;
        case BF_PRINTF:
            return bf_printf_needs_stat (e->sval, mode);
        case BF_XTYPE: case BF_SIZE: case BF_EMPTY: case BF_NEWER:
        case BF_MTIME: case BF_ATIME: case BF_CTIME:
        case BF_MMIN: case BF_AMIN: case BF_CMIN: case BF_USED:
        case BF_PERM: case BF_USER: case BF_GROUP: case BF_UID: case BF_GID:
        case BF_NOUSER: case BF_NOGROUP:
        case BF_SAMEFILE: case BF_LINKS: case BF_LS: case BF_FSTYPE:
            return 1;
        default:
            return 0;
    }
}

static int
bf_eval (bf_expr *e, bf_pinfo *p, bf_ctx *ctx)
{
    /* What a command said that was not waited for decides nothing: neither a print nor -delete. */
    if (bos_program_is_dead ()) ctx->quit = 1;
    if (ctx->quit) return 0;
    if (!e) return 1;
    if (p->stat_err && bf_needs_stat (e, p->st.st_mode))
    {
        bf_path_error (p->path, p->stat_err);
        ctx->exit_status = 1;
        return 0;
    }
    switch (e->kind)
    {
        case BF_AND:
            return bf_eval (e->a, p, ctx) && bf_eval (e->b, p, ctx);
        case BF_OR:
            return bf_eval (e->a, p, ctx) || bf_eval (e->b, p, ctx);
        case BF_COMMA:
            bf_eval (e->a, p, ctx);
            return bf_eval (e->b, p, ctx);
        case BF_NOT:
            return !bf_eval (e->a, p, ctx);
        case BF_NAME:
            return bf_match_glob (e->sval, p->base, 0);
        case BF_INAME:
            return bf_match_glob (e->sval, p->base, 1);
        case BF_LNAME:
        case BF_ILNAME: {
            if (!S_ISLNK (p->st.st_mode)) return 0;
            char target[PATH_MAX + 1];
            ssize_t len = readlinkat (p->parent_fd, p->ent, target, sizeof target - 1);
            if (len < 0) {
                bf_path_error (p->path, errno);
                ctx->exit_status = 1;
                return 0;
            }
            target[len] = 0;
            return bf_match_glob (e->sval, target, e->kind == BF_ILNAME);
        }
        case BF_PATH:
            return bf_match_glob (e->sval, p->path, 0);
        case BF_IPATH:
            return bf_match_glob (e->sval, p->path, 1);
        case BF_ACCESS:
            return faccessat (p->parent_fd, p->ent, (int) e->nval, 0) == 0;
        case BF_TYPE:
            return (bf_type_bit (bf_type_char (p->st.st_mode)) & e->nval) != 0;
        case BF_XTYPE:
        {
            /* The type -type does not look at: the link itself when the
               walk followed it, else what a symlink points to (a broken
               link stays a link). */
            struct stat t;
            mode_t m = p->st.st_mode;
            if (p->followed) {
                if (fstatat (p->parent_fd, p->ent, &t, AT_SYMLINK_NOFOLLOW) == 0) m = t.st_mode;
            } else if (S_ISLNK (m) && fstatat (p->parent_fd, p->ent, &t, 0) == 0)
                m = t.st_mode;
            return (bf_type_bit (bf_type_char (m)) & e->nval) != 0;
        }
        case BF_SIZE:
        {
            /* Units used, rounded up (GNU find): 1..1024 bytes is 1k. */
            unsigned long long size = p->st.st_size > 0 ? (unsigned long long) p->st.st_size : 0;
            unsigned long long unit = (unsigned long long) e->unit;
            unsigned long long used = size / unit + (size % unit != 0);
            unsigned long long n = (unsigned long long) e->nval;
            switch (e->ncmp)
            {
                case  0: return used == n;
                case  1: return used >  n;
                case -1: return used <  n;
            }
            return 0;
        }
        case BF_USED:
        {
            /* Days from the last status change to the last access, as GNU
               find compares them: never true when the access is older;
               N matches N-1 <= days < N, +N days > N, -N days < N. */
            double d = (double) (p->st.st_atim.tv_sec - p->st.st_ctim.tv_sec)
                     + (double) (p->st.st_atim.tv_nsec - p->st.st_ctim.tv_nsec) / 1e9;
            if (d < 0) return 0;
            d /= 86400.0;
            switch (e->ncmp)
            {
                case  0: return d >= e->dval - 1 && d < e->dval;
                case  1: return d > e->dval;
                case -1: return d < e->dval;
            }
            return 0;
        }
        case BF_FSTYPE:
            return strcmp (bf_fstype_cached (ctx, p->st.st_dev), e->sval) == 0;
        case BF_LS:
            bf_ls_emit (p, ctx, e->out ? e->out : stdout);
            return 1;
        case BF_MTIME:
            return bf_day_age_match (e, &p->st.st_mtim);
        case BF_NEWER:
        {
            /* GNU find compares full-precision times: a file is newer iff
               its time is strictly greater than the reference's, tie-broken
               by nanoseconds. Second-granularity (st_mtime) wrongly treats
               sub-second-newer files as not newer. */
            struct timespec ts = e->ncmp == 'a' ? p->st.st_atim
                               : e->ncmp == 'c' ? p->st.st_ctim : p->st.st_mtim;
            return ts.tv_sec > e->tval
                   || (ts.tv_sec == e->tval && ts.tv_nsec > e->tnsec);
        }
        case BF_SAMEFILE:
            return (long long) p->st.st_ino == e->nval && p->st.st_dev == (dev_t) e->tval;
        case BF_INUM:
        case BF_LINKS:
        {
            unsigned long long v = e->kind == BF_INUM ? (unsigned long long) p->st.st_ino
                                                      : (unsigned long long) p->st.st_nlink;
            unsigned long long n = (unsigned long long) e->nval;
            return e->ncmp > 0 ? v > n : e->ncmp < 0 ? v < n : v == n;
        }
        case BF_ATIME:
            return bf_day_age_match (e, &p->st.st_atim);
        case BF_CTIME:
            return bf_day_age_match (e, &p->st.st_ctim);
        case BF_MMIN:
        case BF_AMIN:
        case BF_CMIN:
        {
            /* GNU find: the operand is in minutes, compared against the
               age in whole seconds. */
            time_t now = e->tval;
            time_t when = e->kind == BF_AMIN ? p->st.st_atime
                        : e->kind == BF_CMIN ? p->st.st_ctime
                        : p->st.st_mtime;
            time_t age = now - when;
            int bucket = 60;
            long long threshold = (long long) e->nval * bucket;
            switch (e->ncmp)
            {
                case  0: return (long long) age >= threshold &&
                                (long long) age <  threshold + bucket;
                case  1: return (long long) age >= threshold + bucket;
                case -1: return (long long) age <  threshold;
            }
            return 0;
        }
        case BF_REGEX:
        case BF_IREGEX:
        {
            regmatch_t m;
            if (!e->re_ok) return 0;
            return regexec (&e->re, p->path, 1, &m, 0) == 0
                   && m.rm_so == 0 && (size_t) m.rm_eo == strlen (p->path);
        }
        case BF_PERM:
        {
            mode_t m = p->st.st_mode & 07777;
            mode_t want = (mode_t) e->nval;
            switch (e->ncmp)
            {
                case  0: return m == want;
                case -1: return (m & want) == want;     /* all bits set */
                case  1: return !want || (m & want) != 0;        /* any bit set */
            }
            return 0;
        }
        case BF_USER:
        case BF_UID:
        case BF_GROUP:
        case BF_GID:
        {
            /* -user/-group always compare exactly (ncmp 0). */
            unsigned long long v = e->kind == BF_USER || e->kind == BF_UID
                ? (unsigned long long) p->st.st_uid : (unsigned long long) p->st.st_gid;
            unsigned long long n = (unsigned long long) e->nval;
            return e->ncmp > 0 ? v > n : e->ncmp < 0 ? v < n : v == n;
        }
        case BF_NOUSER:
            return getpwuid (p->st.st_uid) == NULL;
        case BF_NOGROUP:
            return getgrgid (p->st.st_gid) == NULL;
        case BF_DELETE:
        {
            int rc;
            if (!strcmp (p->path, "."))
                return 1;       /* only its contents can go */
            rc = unlinkat (p->parent_fd, p->ent ? p->ent : p->path,
                           S_ISDIR (p->st.st_mode) ? AT_REMOVEDIR : 0);
            if (rc < 0 && errno == ENOENT && ctx->ignore_race)
                return 1;
            if (rc < 0) {
                int err = errno;
                char *q = bos_quote (p->path);
                builtin_error ("cannot delete %s: %s", q ? q : p->path, strerror (err));
                free (q);
                ctx->exit_status = 1;
            }
            return rc == 0;
        }
        case BF_EXECDIR:
        {
            /* Like -exec but run from the matched file's parent directory;
               {} is replaced with ./basename. */
            char relbuf[PATH_MAX];
            if (e->exec_batch && p->depth > 0) {
                snprintf (relbuf, sizeof relbuf, "./%s", p->base);
                return bf_exec_batch_append (e, relbuf, ctx, ctx->dir_fd);
            }
            if (p->depth > 0) {
                snprintf (relbuf, sizeof relbuf, "./%s", p->base);
                if (e->exec_ok && !bf_ok_prompt (e, p->path, ctx)) return 0;
                return bf_exec_once_in_dir (e, p->parent_fd, NULL, relbuf);
            }
            char dirbuf[PATH_MAX];
            size_t end = strlen (p->path);
            int trailing_slash = end && p->path[end - 1] == '/';
            while (end > 1 && p->path[end - 1] == '/') end--;
            size_t n = end - strlen (p->base);
            if (n || p->path[0] == '/') {
                if (!n) n = 1;
                if (n >= sizeof dirbuf) return 0;
                memcpy (dirbuf, p->path, n);
                dirbuf[n] = '\0';
            } else {
                snprintf (dirbuf, sizeof dirbuf, ".");
            }
            if (!strcmp (p->base, "/"))
                strcpy (relbuf, "/");
            else if (snprintf (relbuf, sizeof relbuf, "./%s%s", p->base,
                               trailing_slash ? "/" : "") >= (int) sizeof relbuf)
                return 0;
            if (e->exec_ok && !bf_ok_prompt (e, p->path, ctx))
                return 0;
            /* The "+" form is true, and a command that fails or cannot run
               makes find exit 1, as with -exec ... + (G220). */
            if (e->exec_batch) {
                /* Starting points have no parent directory stream. */
                if (ctx->dir_fd < 0)
                    ctx->dir_fd = open (dirbuf, O_PATH | O_DIRECTORY | O_CLOEXEC);
                if (ctx->dir_fd < 0) {
                    bf_path_error (dirbuf, errno);
                    ctx->exit_status = 1;
                    return 1;
                }
                return bf_exec_batch_append (e, relbuf, ctx, ctx->dir_fd);
            }
            return bf_exec_once_in_dir (e, AT_FDCWD, dirbuf, relbuf);
        }
        case BF_EMPTY:
            if (S_ISREG (p->st.st_mode)) return p->st.st_size == 0;
            if (S_ISDIR (p->st.st_mode)) {
                int fd = openat (p->parent_fd, p->ent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (fd < 0) return 0;
                DIR *d = fdopendir (fd);
                if (!d) { close (fd); return 0; }
                int empty = 1;
                struct dirent *de;
                while ((de = readdir (d)) != NULL) {
                    if (strcmp (de->d_name, ".") && strcmp (de->d_name, "..")) {
                        empty = 0; break;
                    }
                }
                closedir (d);
                return empty;
            }
            return 0;
        case BF_QUIT:
            bf_flush_all (ctx->root, ctx, 0);
            ctx->dir_batch_pending = 0;
            ctx->quit = 1;
            return 0;
        case BF_PRUNE:
            if (!ctx->postorder)
                ctx->pruned = 1;
            return 1;       /* always true */
        case BF_PRINT:
        case BF_PRINT0:
        {
            FILE *o = e->out ? e->out : stdout;
            fputs (p->path, o);
            putc (e->kind == BF_PRINT0 ? '\0' : '\n', o);
            return 1;
        }
        case BF_PRINTF:
            return bf_printf_emit (p, e->sval, e->out ? e->out : stdout);
        case BF_EXEC:
            if (e->exec_batch)
                return bf_exec_batch_append (e, p->path, ctx, -1);
            if (e->exec_ok && !bf_ok_prompt (e, p->path, ctx))
                return 0;
            return bf_exec_once (e, p->path);
        case BF_MAXDEPTH:
        case BF_MINDEPTH:
        case BF_XDEV:
        case BF_TRUE:
            return 1;
        case BF_FALSE:
            return 0;
    }
    return 0;
}

/* Per-descent-chain (dev,ino) stack for symlink-loop detection under -L.
   GNU find only detects *cyclic* re-entry: a directory that is an
   ancestor of itself in the current descent chain. Two distinct path
   spellings of the same inode (e.g. `tree/d1/x` and `tree/link-to-d1/x`)
   are NOT a loop — both are walked. The earlier implementation used a
   monotonic seen-set which collapsed those spellings and dropped one of
   the walks; that doesn't match GNU and silently lost output. The
   stack is pushed on directory entry and popped on exit so siblings
   don't pollute each other's history. */
typedef struct {
    dev_t dev;
    ino_t ino;
    const char *path; /* borrowed from bf_walk until that frame pops */
} bf_ancestor;

typedef struct {
    int used, cap;
    bf_ancestor *entries;
} bf_seen;

static const char *
bf_chain_path (const bf_seen *s, const struct stat *st)
{
    for (int i = 0; i < s->used; i++) {
        const bf_ancestor *a = &s->entries[i];
        if (a->dev == st->st_dev && a->ino == st->st_ino) return a->path;
    }
    return NULL;
}

static int
bf_chain_push (bf_seen *s, const struct stat *st, const char *path)
{
    if (s->used == s->cap)
    {
        int nc = s->cap ? s->cap * 2 : 16;
        bf_ancestor *entries = realloc (s->entries, nc * sizeof *entries);
        if (!entries) return 0;
        s->entries = entries;
        s->cap = nc;
    }
    s->entries[s->used++] = (bf_ancestor) { st->st_dev, st->st_ino, path };
    return 1;
}

static void
bf_chain_pop (bf_seen *s)
{
    if (s->used > 0) s->used--;
}

/* GNU's "find: 'PATH': REASON" for a file it cannot search. */
static void
bf_path_error (const char *path, int err)
{
    char *q = bos_quote (path);
    builtin_error ("%s: %s", q ? q : path, strerror (err));
    free (q);
}

/* Recursive walker. DE is PATH's directory entry, NULL for a starting point;
   it is not used after the first call that may read the directory again. */
static void
bf_walk (const char *path, int parent_fd, const char *ent, const struct dirent *de,
         int depth, bf_ctx *ctx, bf_seen *seen)
{
    struct stat st;
    int stat_err = 0;
    /* Remember the command-line starting point so -printf %P can strip it. */
    if (depth == 0) {
        if (ctx->dir_fd >= 0) {
            bf_flush_dir (ctx);
            close (ctx->dir_fd);
            ctx->dir_fd = -1;
        }
        ctx->start_path = path;
    }
    /* -L: follow symlinks at every depth.
       -H: follow symlinks only when the path was named on the command
            line (depth == 0).
       -P (default): never follow. */
    int do_stat = (ctx->follow == BF_FOLLOW_ALL)
                || (ctx->follow == BF_FOLLOW_ARGS && depth == 0);
    const char *look = ent ? ent : path;
    int atflags = do_stat ? 0 : AT_SYMLINK_NOFOLLOW;
    int sr = fstatat (parent_fd, look, &st, atflags);
    int followed = do_stat && sr == 0;
    if (sr != 0)
    {
        /* Symlink-follow miss (-L on a dangling link) falls back to lstat
           so the symlink itself is still reported, mirroring GNU find. A
           link loop (ELOOP) is an error, as in GNU find. */
        if (do_stat && errno == ENOENT && fstatat (parent_fd, look, &st, AT_SYMLINK_NOFOLLOW) == 0)
        {
            /* keep going with the symlink-itself stat */
        }
        else
        {
            /* Missing paths are search errors too. A dangling symlink
               successfully handled by lstat above is still searchable.
               -ignore_readdir_race silences a vanished file; a missing
               starting point is still reported (as GNU find does). */
            int err = errno;
            if (ctx->ignore_race && err == ENOENT && depth > 0)
                return;
            /* A readable directory without search permission still gives
               names and types. Like GNU find, evaluate such an entry, and
               report it here only if it might have to be descended into. */
            int listed = de && err == EACCES;
            if (listed)
            {
                stat_err = err;
                memset (&st, 0, sizeof st);
            }
            if (listed && de->d_type != DT_UNKNOWN && de->d_type != DT_DIR
                && !(do_stat && de->d_type == DT_LNK))
            {
                st.st_mode = DTTOIF (de->d_type);
                st.st_ino = de->d_ino;
            }
            else
            {
                bf_path_error (path, err);
                ctx->exit_status = 1;
                if (!listed) return;
            }
        }
    }

    if (ctx->maxdepth >= 0 && depth > ctx->maxdepth) return;
    if (depth == 0) {
        ctx->root_dev = st.st_dev;
        ctx->root_dev_valid = 1;
    }

    /* Cycle detection only for directories — files can't loop. Only
       meaningful under -L: with -P/-H we lstat() at depth>0 so a
       symlinked-back-to-ancestor entry is reported as a symlink and
       never descended into. Under -L we follow at every depth, so a
       directory that's already on the current descent chain (an
       ancestor of itself via symlink) would otherwise recurse
       forever. We do NOT dedup against sibling/cousin chains —
       two distinct path-spellings of the same inode are both walked
       (matching GNU find -L). */
    int is_dir = S_ISDIR (st.st_mode);
    int pushed = 0;
    if (is_dir && ctx->follow == BF_FOLLOW_ALL)
    {
        const char *ancestor = bf_chain_path (seen, &st);
        if (ancestor) {
            char *q = bos_quote (path);
            char *parent = bos_quote (ancestor);
            builtin_error ("File system loop detected; %s is part of the same file system loop as %s.",
                           q ? q : path, parent ? parent : ancestor);
            free (q);
            free (parent);
            ctx->exit_status = 1;
            return;
        }
        pushed = bf_chain_push (seen, &st, path);
        if (!pushed) {
            builtin_error ("%s: cannot allocate directory traversal state", path);
            ctx->exit_status = 1;
            return;
        }
    }

    /* Find the basename. */
    const char *name_path = path;
    char *trimmed = NULL;
    size_t len = strlen (path);
    if (len && path[len - 1] == '/') {
        while (len > 1 && path[len - 1] == '/') len--;
        trimmed = strndup (path, len);
        if (!trimmed) {
            if (pushed) bf_chain_pop (seen);
            builtin_error ("out of memory");
            ctx->exit_status = 1;
            return;
        }
        name_path = trimmed;
    }
    const char *base = strrchr (name_path, '/');
    base = base && base[1] ? base + 1 : name_path;

    bf_pinfo info = { .path = path, .base = base, .root = ctx->start_path, .depth = depth,
                      .followed = followed, .stat_err = stat_err, .st = st,
                      .parent_fd = parent_fd, .ent = look };
    int saved_pruned = ctx->pruned;
    ctx->pruned = 0;

    if (!ctx->postorder && depth >= ctx->mindepth)
    {
        int matched = bf_eval (ctx->root, &info, ctx);
        if (!ctx->quit && matched && !ctx->had_action)
        {
            /* default action: -print */
            fputs (path, stdout);
            putchar (ctx->print0 ? '\0' : '\n');
        }
    }

    if (is_dir && !ctx->quit && !ctx->pruned
        && (ctx->maxdepth < 0 || depth < ctx->maxdepth)
        && (!ctx->xdev || depth == 0 || !ctx->root_dev_valid
            || st.st_dev == ctx->root_dev))
    {
        int oflags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
        if (!do_stat) oflags |= O_NOFOLLOW;
        int fd = openat (parent_fd, look, oflags);
        DIR *d = NULL;
        if (fd >= 0) {
            d = fdopendir (fd);
            if (!d) { int e = errno; close (fd); errno = e; }
        }
        if (d)
        {
            int parent_fd = ctx->dir_fd;
            bf_flush_dir (ctx);
            ctx->dir_fd = dirfd (d);
            struct dirent *de;
            while (!ctx->quit && (de = readdir (d)) != NULL)
            {
                const char *n = de->d_name;
                if (!strcmp (n, ".") || !strcmp (n, "..")) continue;
                size_t pl = strlen (path), nl = strlen (n);
                int slash = (pl == 0 || path[pl - 1] != '/') ? 1 : 0;
                char *child = malloc (pl + slash + nl + 1);
                if (!child) continue;
                memcpy (child, path, pl);
                if (slash) child[pl] = '/';
                memcpy (child + pl + slash, n, nl + 1);
                bf_walk (child, dirfd (d), n, de, depth + 1, ctx, seen);
                free (child);
            }
            bf_flush_dir (ctx);
            ctx->dir_fd = parent_fd;
            closedir (d);
        }
        else
        {
            /* Permission-denied / I/O errors on a directory we already
               reported: warn-and-continue, and flag the run as partial
               (exit 1). ENOENT means the directory vanished between
               stat() and opendir() — silence, mirroring GNU find. */
            if (errno != ENOENT) {
                bf_path_error (path, errno);
                ctx->exit_status = 1;
            }
        }
    }

    if (!ctx->quit && ctx->postorder && depth >= ctx->mindepth)
    {
        int matched = bf_eval (ctx->root, &info, ctx);
        if (!ctx->quit && matched && !ctx->had_action)
        {
            /* default action: -print */
            fputs (path, stdout);
            putchar (ctx->print0 ? '\0' : '\n');
        }
    }

    /* Pop the ancestor-chain entry so a sibling subtree reachable via a
       different path-spelling isn't blocked from descending into the
       same inode. */
    if (pushed) bf_chain_pop (seen);
    ctx->pruned = saved_pruned;
    free (trimmed);
}

static void
bf_walk_files (bf_ctx *ctx, bf_seen *seen, const char *operand)
{
    const char *name = ctx->files0_from;
    int from_stdin = !strcmp (name, "-");
    if (operand) {
        char *q = bos_quote (operand);
        builtin_error ("extra operand %s", q ? q : operand);
        free (q);
        builtin_error ("file operands cannot be combined with -files0-from");
        ctx->exit_status = 1;
        return;
    }
    if (from_stdin && ctx->has_ok) {
        builtin_error ("option -files0-from reading from standard input cannot be combined with -ok, -okdir");
        ctx->exit_status = 1;
        return;
    }
    int fd = from_stdin ? fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3)
                        : open (name, O_RDONLY | O_CLOEXEC);
    FILE *in = fd < 0 ? NULL : fdopen (fd, "r");
    if (!in) {
        int err = errno;
        char *q = bos_quote (name);
        builtin_error ("cannot open %s for reading: %s", q ? q : name, strerror (err));
        free (q);
        if (fd >= 0) close (fd);
        ctx->exit_status = 1;
        return;
    }
    char *path = NULL;
    size_t cap = 0, record = 0;
    while (!ctx->quit) {
        if (getdelim (&path, &cap, 0, in) < 0) {
            if (!feof (in)) {
                builtin_error ("%s: %s", name, strerror (errno));
                ctx->exit_status = 1;
            }
            break;
        }
        record++;
        if (!*path) {
            const char *source = from_stdin ? "(standard input)" : name;
            char *q = bos_quote (source);
            builtin_error ("%s:%zu: invalid zero-length file name", q ? q : source, record);
            free (q);
            ctx->exit_status = 1;
            continue;
        }
        ctx->root_dev_valid = 0;
        bf_walk (path, AT_FDCWD, NULL, NULL, 0, ctx, seen);
    }
    free (path);
    fclose (in);
}

int
find_builtin (WORD_LIST *list)
{
    bf_reported = 0;
    /* Convert WORD_LIST → argv. */
    int argc = 0;
    for (WORD_LIST *p = list; p; p = p->next) argc++;
    if (list && !strcmp (list->word->word, "--help")) {
        builtin_help ();
        return EXECUTION_SUCCESS;
    }
    char **argv = malloc ((argc + 1) * sizeof *argv);
    if (!argv) { builtin_error ("malloc: %s", strerror (errno)); return EXECUTION_FAILURE; }
    int i = 0;
    for (WORD_LIST *p = list; p; p = p->next) argv[i++] = p->word->word;
    argv[argc] = NULL;

    /* POSIX: -H/-L/-P appear before the path list. Last one wins so a
       caller can layer flags. Anything else falls through to path/expr
       handling below. */
    bf_follow follow = BF_FOLLOW_NONE;
    int opt_start = 0;
    while (opt_start < argc) {
        const char *a = argv[opt_start];
        if      (!strcmp (a, "-H")) follow = BF_FOLLOW_ARGS;
        else if (!strcmp (a, "-L")) follow = BF_FOLLOW_ALL;
        else if (!strcmp (a, "-P")) follow = BF_FOLLOW_NONE;
        else if (!strncmp (a, "-D", 2)) {
            /* Debug flags: accepted, and only "help" does anything here. */
            const char *flags = a[2] ? a + 2 : argv[opt_start + 1];
            if (!flags) {
                builtin_error ("Missing argument after the -D option.");
                fputs ("Try 'find --help' for more information.\n", stderr);
                free (argv);
                return EXECUTION_FAILURE;
            }
            if (!a[2]) opt_start++;
            static const char *const known[] = { "exec", "opt", "rates", "search", "stat",
                                                  "time", "tree", "all", "help", "cost", NULL };
            int want_help = 0;
            for (const char *f = flags; *f; ) {
                size_t n = strcspn (f, ",");
                int ok = 0;
                for (int k = 0; known[k]; k++)
                    if (strlen (known[k]) == n && !strncmp (known[k], f, n)) ok = 1;
                if (n == 4 && !strncmp (f, "help", 4)) want_help = 1;
                if (n && !ok) {
                    char *flag = strndup (f, n);
                    builtin_error ("Ignoring unrecognised debug flag %s", bos_q (flag ? flag : f));
                    free (flag);
                }
                f += n;
                if (*f == ',') f++;
            }
            if (want_help) {
                puts ("Valid arguments for -D:\n"
                      "exec       Report each command run by -exec, -execdir, -ok and -okdir\n"
                      "opt        Report how the expression was optimised\n"
                      "rates      Report how often each test succeeded\n"
                      "search     Report each step of the directory walk\n"
                      "stat       Report each stat(2) and lstat(2) call\n"
                      "time       Report time-of-day and timestamp comparisons\n"
                      "tree       Print the parsed expression\n"
                      "all        Turn on every flag except help\n"
                      "help       Print this list");
                fflush (stdout);
                free (argv);
                return EXECUTION_SUCCESS;
            }
        }
        else if (!strncmp (a, "-O", 2)) {
            const char *digits = a + 2;
            if (!*digits || digits[strspn (digits, "0123456789")] ||
                strtoul (digits, NULL, 10) > USHRT_MAX) {
                if (!*digits)
                    builtin_error ("The -O option must be immediately followed by a decimal integer");
                else if (!isdigit ((unsigned char) *digits))
                    builtin_error ("Please specify a decimal number immediately after -O");
                else
                    builtin_error ("invalid optimization level: %s", digits);
                free (argv);
                return EXECUTION_FAILURE;
            }
            /* The traversal evaluates expressions in source order at every level. */
        }
        else break;
        opt_start++;
    }
    if (opt_start < argc && !strcmp (argv[opt_start], "--"))
        opt_start++;
    int eff_argc   = argc - opt_start;
    char **eff_argv = argv + opt_start;

    /* Split argv into PATHs (until first arg starting with - or ! or () and EXPR. */
    int n_paths = 0;
    for (int j = 0; j < eff_argc; j++)
    {
        const char *a = eff_argv[j];
        if (a[0] == '-' || !strcmp (a, "(") || !strcmp (a, "!")) break;
        n_paths++;
    }
    bf_ctx ctx = {0};
    ctx.dir_fd = -1;
    ctx.warn = isatty (STDIN_FILENO) && !getenv ("POSIXLY_CORRECT");
    ctx.maxdepth = -1;
    ctx.mindepth = 0;
    ctx.follow   = follow;
    ctx.now      = time (NULL);
    static const int ls_widths[6] = { 9, 6, 3, 8, 8, 8 };
    memcpy (ctx.ls_w, ls_widths, sizeof ctx.ls_w);

    bf_parse pp = { .argc = eff_argc - n_paths, .argv = eff_argv + n_paths, .pos = 0 };
    if (!bf_files_options (&pp, &ctx)) { free (argv); return EXECUTION_FAILURE; }
    if (pp.pos < pp.argc)
    {
        ctx.root = bf_no_operand (&pp, &ctx, "") ? NULL : bf_parse_list (&pp, &ctx);
        if (ctx.root && pp.pos < pp.argc && !strcmp (pp.argv[pp.pos], ")"))
            builtin_error ("you have too many ')'");
        if (ctx.early_exit)
        {
            bf_free (ctx.root);
            free (argv);
            return EXECUTION_SUCCESS;
        }
        if (!ctx.root || pp.pos != pp.argc)
	        {
	            bf_free (ctx.root);
	            if (!bf_reported) {
	                const char *unparsed = (pp.pos < pp.argc) ? pp.argv[pp.pos] : "(end of args)";
	                builtin_error ("parse error in find expression at: %s", unparsed);
	                builtin_usage ();
	            }
	            free (argv);
	            return EXECUTION_FAILURE;
	        }
    }

    /* -delete implies -depth, under which -prune does nothing: GNU refuses
       rather than delete inside the "pruned" tree, unless -depth is given. */
    if (ctx.saw_delete && ctx.saw_prune && !ctx.explicit_depth) {
        builtin_error ("The -delete action automatically turns on -depth, but -prune does nothing when -depth is in effect.  If you want to carry on anyway, just explicitly use the -depth option.");
        bf_free (ctx.root);
        free (argv);
        return EXECUTION_FAILURE;
    }

    bf_seen seen = {0};
    if (ctx.files0_from)
        bf_walk_files (&ctx, &seen, n_paths ? eff_argv[0] : NULL);
    else {
        for (int j = 0; j < (n_paths ? n_paths : 1) && !ctx.quit; j++) {
            ctx.root_dev_valid = 0;
            bf_walk (n_paths ? eff_argv[j] : ".", AT_FDCWD, NULL, NULL, 0, &ctx, &seen);
        }
    }

    /* Flush any pending `-exec ... +` batches. */
    bf_flush_all (ctx.root, &ctx, 0);
    if (ctx.dir_fd >= 0) close (ctx.dir_fd);
    bf_ok_release (&ctx);

    bf_free (ctx.root);
    free (seen.entries);
    free (argv);
    /* GNU find names standard output, then says "write error". The
       reason is the failed flush's, or what an earlier failed write left. */
    int last_errno = errno;
    errno = 0;
    if (fflush (stdout) != 0 || ferror (stdout)) {
        int e = errno ? errno : last_errno ? last_errno : EIO;
        char *q = bos_quote ("standard output");
        builtin_error ("%s: %s", q ? q : "standard output", strerror (e));
        if (e == EBADF) builtin_error ("write error: %s", strerror (e));
        else builtin_error ("write error");
        free (q);
        clearerr (stdout);
        ctx.exit_status = 1;
    }
    /* Match GNU/BSD find: 0 on full success, 1 if any path could not be
       descended (permission denied, broken non-ENOENT lstat). */
    return ctx.exit_status ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

char *find_doc[] = {
    "POSIX-shape find(1) — recursive directory search.",
    "",
    "    find [-H|-L|-P] [-D FLAGS] [PATH...] [EXPR]",
    "",
    "    -H  follow symlinks only when named on the command line",
    "    -L  follow symlinks at every depth (cycles broken by dev/ino)",
    "    -P  never follow symlinks (default)",
    "    -D FLAGS  debug flags (comma list); accepted, -D help lists them",
    "",
    "    -files0-from FILE  read NUL-separated starting paths (use - for stdin)",
    "    Operators by precedence: !, -a/-and, -o/-or, then comma",
    "",
    "Predicates:",
    "    -name PAT        glob match against basename",
    "    -iname PAT       case-insensitive -name",
    "    -path PAT        glob match against full path (also -wholename)",
    "    -ipath PAT       case-insensitive -path (also -iwholename)",
    "    -type X          X is one of f d l c b p s, or a list such as f,d",
    "    -xtype X         like -type, for a symlink the type -type does not check",
    "    -size N[bcwkMG]  size in units rounded up: +N more / -N fewer than N;",
    "                     b 512 bytes (default), c 1, w 2, k KiB, M MiB, G GiB",
    "    -mtime N         modified N days ago; +N older / -N newer",
    "    -mmin N          modified N minutes ago; +N older / -N newer",
    "    -amin/-cmin N    access/change time in minutes",
    "    -atime/-ctime N  access/change time in days",
    "    -daystart        later -*min/-*time ages count from the end of today",
    "    -perm MODE       exact mode; -MODE all bits; /MODE any bit",
    "                     MODE may be octal or symbolic (u+x,g-w,a=r)",
    "    -user/-group N   owner/group name",
    "    -uid/-gid N      numeric owner/group id",
    "    -nouser/-nogroup owner/group id has no passwd/group entry",
    "    -regex PAT       regex that must match the whole path (Emacs syntax by default)",
    "    -iregex PAT      case-insensitive -regex",
    "    -regextype TYPE  posix-basic, posix-minimal-basic, ed, grep, sed (BRE);",
    "                     posix-extended, posix-egrep, egrep, awk, posix-awk,",
    "                     gnu-awk (ERE); emacs, findutils-default (Emacs)",
    "    -maxdepth N      limit recursion",
    "    -mindepth N      skip output until depth >= N",
    "    -depth, -d       evaluate each directory after its contents (always true)",
    "    -follow          old spelling of -L",
    "    -warn, -nowarn   warn (or not) when a global option follows another argument",
    "    -xdev, -mount    do not descend into directories on other filesystems",
    "    -quit            stop immediately after flushing pending -exec ... + batches",
    "    -prune           skip subtree below this point unless -depth or -delete is used",
    "    -empty           zero-size files / empty directories",
    "    -newer FILE      modified after FILE's mtime",
    "    -anewer/-cnewer FILE, -newerXY REF   X (a, m, c) of the file is newer",
    "                     than Y (a, m, c of REF, or t: REF is a date)",
    "    -samefile FILE   same inode as FILE;  -inum [+-]N;  -links [+-]N",
    "    -used N          accessed N days after the last status change",
    "    -fstype TYPE     on a file system of TYPE (from /proc/self/mountinfo)",
    "    -noleaf          accepted for GNU compatibility (always true)",
    "    -ignore_readdir_race, -noignore_readdir_race",
    "                     do (not) ignore files that vanish while searching",
    "    -executable, -readable, -writable   access(2) allows it",
    "    -true, -false    always true / always false",
    "Operators: -a (implicit), -o, ! / -not, ( )",
    "Actions:",
    "    -print           one path per line (default)",
    "    -print0          NUL-separated paths (pipe to xargs -0)",
    "    -printf FORMAT   GNU directives %% %a %Ak %b %c %Ck %d %D %f %F %g %G %h",
    "                     %H %i %k %l %m %M %n %p %P %s %S %t %Tk %u %U %y %Y with",
    "                     [-][WIDTH][.PREC] (k: strftime letter or @ + S T X);",
    "                     escapes \\a \\b \\c \\f \\n \\r \\t \\v \\\\ \\NNN",
    "    -fprint FILE, -fprint0 FILE, -fprintf FILE FORMAT",
    "                     -print, -print0, -printf into FILE",
    "    -ls, -fls FILE   `ls -dils` style line (1 KiB blocks; 512-byte blocks",
    "                     when POSIXLY_CORRECT is set), to stdout or FILE",
    "    -delete          depth-first unlink/rmdir matched paths",
    "    -exec CMD {} \\;  per-file fork+exec (`{}` substituted)",
    "    -exec CMD {} +   batched: queue paths up to ARG_MAX, then exec",
    "    -execdir CMD ... like -exec but cwd is the file's parent dir",
    "    -ok CMD ... \\;    like -exec ;, after asking `< CMD ... FILE > ?' on",
    "                     stderr; a line from stdin starting with y or Y agrees",
    "    -okdir CMD ... \\; like -execdir ;, asking first as -ok does",
    "Also: -version, --version, -help, --help.",
    "",
    "Out of scope: birth times (-newerB*), SELinux %Z.",
    (char *)NULL
};

struct builtin bashfind_struct = {
    "bashfind",
    find_builtin,
    BUILTIN_ENABLED,
    find_doc,
    "find [-H|-L|-P] [PATH...] [EXPR]",
    0
};
