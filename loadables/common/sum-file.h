/* SPDX-License-Identifier: MIT */
/* GNU/BSD checksum files shared by md5sum and the sha*sum commands. The includer
   defines SUM_NAME, SUM_TAG, SUM_HEX and the SUM_CTX/SUM_* hash calls.
   SUM_TAG and SUM_HEX may be run-time values. Optional hooks, for b2sum's
   -l: SUM_SHORTOPTS, SUM_EXTRA_LONGOPTS (entries), SUM_EXTRA_CASES (switch
   cases) and SUM_LINE_SETUP(p), called on each checksum line before it is
   parsed so the line can choose its own length. */
#ifndef BASHOS_SUM_FILE_H
#define BASHOS_SUM_FILE_H
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <sys/stat.h>

/* The checksum named in the report of a malformed line; SUM_TAG, unless
   that changes from line to line. */
#ifndef SUM_FORMAT_NAME
#define SUM_FORMAT_NAME SUM_TAG
#endif

#include "gnu-quote.h"
#include "shim-prog-name.h"
#include "name-error.h"
#include "gnu-longopt.h"
#include "utility-signal.h"
#include "own-stdin.h"

#define SUM_MAX_HEX 128
#ifndef SUM_SHORTOPTS
#define SUM_SHORTOPTS "bctwz"
#endif

/* GNU's name for a checksum list or a listed file in a diagnostic: quoted
   only when needed, and standard input (a list read from "-") called
   'standard input'. Each returns its own static buffer, replaced on the
   next call. */
static const char *
sum_list_label (const char *file)
{
    static char *shown;
    free (shown);
    shown = bos_quotef (strcmp (file, "-") ? file : "standard input");
    return shown ? shown : file;
}

static const char *
sum_file_label (const char *file)
{
    static char *shown;
    free (shown);
    shown = bos_quotef (file);
    return shown ? shown : file;
}

struct sum_options { int binary, zero, tag, check, quiet, status, strict, warn, ignore; };

/* QUIET_MISSING (--ignore-missing) silences only a file that does not
   exist; GNU reports every other open error, even under --status. */
static int sum_digest(const char *name, char hex[SUM_MAX_HEX + 1], int quiet_missing, int *missing)
{
    int fd = !strcmp(name, "-") ? 0 : open(name, O_RDONLY | O_CLOEXEC);
    *missing = fd < 0 && errno == ENOENT;
    if (fd < 0) {
        if (!(quiet_missing && *missing)) builtin_error("%s: %s", sum_file_label(name), strerror(errno));
        return 1;
    }
    if (strcmp(name, "-") != 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
            builtin_error("%s: %s", sum_file_label(name), strerror(EISDIR));
            close(fd);
            return 1;
        }
    }
    unsigned char data[32768], hash[SUM_MAX_HEX / 2];
    SUM_CTX ctx;
    SUM_INIT(&ctx);
    errno = 0;
    int rc = SUM_STARTS(&ctx);
    while (!rc) {
        ssize_t n = bos_program_is_dead() ? -1 : read(fd, data, sizeof data);
        if (bos_program_is_dead()) { rc = -1; break; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { rc = -1; break; }
        if (!n) break;
        rc = SUM_UPDATE(&ctx, data, (size_t)n);
    }
    if (!rc) rc = SUM_FINISH(&ctx, hash);
    SUM_FREE(&ctx);
    if (strcmp(name, "-") != 0 && close(fd) < 0) { if (!rc) errno = 0; rc = -1; }
    if (rc) {
        if (errno) { bos_name_error(name, errno); return 1; }
        builtin_error("%s: cannot read or hash input", sum_file_label(name));
        return 1;
    }
    for (int i = 0; i < SUM_HEX / 2; i++) snprintf(hex + 2 * i, 3, "%02x", hash[i]);
    return 0;
}

static int sum_needs_escape(const char *s) { return strpbrk(s, "\\\n\r") != NULL; }
static void sum_name(const char *s, int escape)
{
    for (; *s; s++) {
        if (escape && *s == '\\') fputs("\\\\", stdout);
        else if (escape && *s == '\n') fputs("\\n", stdout);
        else if (escape && *s == '\r') fputs("\\r", stdout);
        else putchar((unsigned char)*s);
    }
}

static int sum_unescape(char *s)
{
    char *out = s;
    while (*s) {
        if (*s == '\\') {
            s++;
            if (*s == 'n') *out++ = '\n';
            else if (*s == 'r') *out++ = '\r';
            else if (*s == '\\') *out++ = '\\';
            else return -1;
            s++;
        } else *out++ = *s++;
    }
    *out = 0;
    return 0;
}

static int sum_verify(const char *file, const struct sum_options *o)
{
    FILE *f = !strcmp(file, "-") ? bos_own_stdin() : fopen(file, "r");
    if (!f) {
        if (strcmp(file, "-")) builtin_error("%s: %s", sum_file_label(file), strerror(errno));
        else builtin_error("%s: read error", sum_list_label(file));
        return 1;
    }
    char *line = NULL;
    size_t cap = 0, number = 0, valid = 0, matched = 0, bad = 0, mismatched = 0, unreadable = 0;
    int rc = 0;
    ssize_t n;
    int mode_column = -1;
    while (!bos_program_is_dead() && (n = getline(&line, &cap, f)) >= 0) {
        number++;
        if (n && line[n-1] == '\n') line[--n] = 0;
        if (n && line[n-1] == '\r') line[--n] = 0;
        if (!n || line[0] == '#') continue;
        if ((size_t)n != strlen(line)) goto malformed;
        /* BSD: "TAG (name) = HEX" with the blanks around '(', ')' and '='
           optional, including none. GNU: HEX, then a blank or a tab (one
           is enough), an optional '*', then the name. Leading blanks are
           ignored. A leading '\' still marks an escaped name. */
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        char *name = NULL, *digest = NULL;
        int escape = *p == '\\';
        if (escape) p++;
#ifdef SUM_LINE_SETUP
        SUM_LINE_SETUP(p);
#endif
        size_t tag_len = strlen(SUM_TAG);
        int tagged = 0;
        if (!strncmp(p, SUM_TAG, tag_len)) {
            char *q = p + tag_len;
            if (*q == ' ') q++;
            if (*q == '(') {
                tagged = 1;
                name = q + 1;
                char *end = strrchr (name, ')');
                if (!end) goto malformed;
                *end = 0;
                char *hex = end + 1;
                while (*hex == ' ' || *hex == '\t') hex++;
                if (*hex != '=') goto malformed;
                hex++;
                while (*hex == ' ' || *hex == '\t') hex++;
                if (strlen(hex) != SUM_HEX) goto malformed;
                digest = hex;
            }
        }
        if (!tagged) {
            if (strlen(p) < SUM_HEX + 2) goto malformed;
            for (int i = 0; i < SUM_HEX; i++) if (!isxdigit((unsigned char)p[i])) goto malformed;
            if (p[SUM_HEX] != ' ' && p[SUM_HEX] != '\t') goto malformed;
            char *np = p + SUM_HEX;
            np++;
            int marked = *np == ' ' || *np == '*';
            if (mode_column < 0) mode_column = marked;
            if (mode_column) {
                if (!marked) goto malformed;
                np++;
            }
            digest = p; name = np; p[SUM_HEX] = 0;
        }
        for (int i = 0; i < SUM_HEX; i++) if (!isxdigit((unsigned char)digest[i])) goto malformed;
        if (!*name || (escape && sum_unescape(name))) goto malformed;
        valid++;
        char actual[SUM_MAX_HEX + 1]; int missing = 0;
        int failed = sum_digest(name, actual, o->ignore, &missing);
        if (bos_program_is_dead()) break;
        if (failed && missing && o->ignore) continue;
        int matches = !failed && !strcasecmp(actual, digest);
        matched += matches;
        if (!matches) { rc = 1; if (failed) unreadable++; else mismatched++; }
        if (!o->status && (!o->quiet || !matches)) {
            int escaped = sum_needs_escape(name);
            if (escaped) putchar('\\');
            sum_name(name, escaped);
            printf(": %s\n", matches ? "OK" : failed ? "FAILED open or read" : "FAILED");
        }
        continue;
malformed:
        bad++;
        if (o->warn && !o->status) builtin_error("%s: %zu: improperly formatted %s checksum line", sum_list_label(file), number, SUM_FORMAT_NAME);
    }
    int readable = !ferror(f);
    if (!readable) { builtin_error("%s: read error", sum_list_label(file)); rc = 1; }
    free(line);
    if (fclose(f)) rc = 1;
    /* GNU's summary: with no well-formed line only that error (shown even
       under --status); otherwise, unless --status, the WARNING counts and
       then "no file was verified" when --ignore-missing found no good one. */
    if (!valid && readable) {
        builtin_error("%s: no properly formatted checksum lines found", sum_list_label(file));
        rc = 1;
    } else if (valid) {
        if (!o->status) {
            if (bad) builtin_error(bad == 1 ? "WARNING: %zu line is improperly formatted" : "WARNING: %zu lines are improperly formatted", bad);
            if (unreadable) builtin_error("WARNING: %zu listed file%s could not be read", unreadable, unreadable == 1 ? "" : "s");
            if (mismatched) builtin_error("WARNING: %zu computed checksum%s did NOT match", mismatched, mismatched == 1 ? "" : "s");
        }
        if (o->ignore && !matched) {
            if (!o->status) builtin_error("%s: no file was verified", sum_list_label(file));
            rc = 1;
        }
    }
    if (bad && o->strict) rc = 1;
    return rc;
}

enum { SUM_OPT_TAG = BOS_OPT_FIRST, SUM_OPT_QUIET, SUM_OPT_STATUS, SUM_OPT_STRICT, SUM_OPT_IGNORE };

/* In coreutils' order, which is the order an ambiguous prefix lists. */
static const struct bos_longopt sum_longopts[] = {
    { "binary", BOS_NO_ARG, 'b' },
    { "check", BOS_NO_ARG, 'c' },
    { "ignore-missing", BOS_NO_ARG, SUM_OPT_IGNORE },
    { "quiet", BOS_NO_ARG, SUM_OPT_QUIET },
    { "status", BOS_NO_ARG, SUM_OPT_STATUS },
    { "warn", BOS_NO_ARG, 'w' },
    { "strict", BOS_NO_ARG, SUM_OPT_STRICT },
    { "tag", BOS_NO_ARG, SUM_OPT_TAG },
    { "text", BOS_NO_ARG, 't' },
    { "zero", BOS_NO_ARG, 'z' },
#ifdef SUM_EXTRA_LONGOPTS
    SUM_EXTRA_LONGOPTS
#endif
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static int sum_main(WORD_LIST *list)
{
    struct sum_options o = { .binary = -1 };
    char *stdin_only[] = { "-", NULL }, **files = stdin_only;
    size_t used = 1;
    int rc = 0, c, used_stdin = 0;
    /* --quiet, --status and --warn are one setting in coreutils: the last
       one given is the one a misuse is reported for. */
    const char *verbosity = NULL;
    bos_getopt g;

    bos_getopt_init(&g, bos_shim_prog_name(SUM_NAME), SUM_SHORTOPTS, sum_longopts, list);
    while ((c = bos_getopt_next(&g)) != -1) switch (c) {
        case 'b': o.binary = 1; break;
        case 't': o.binary = 0; break;
        case 'c': o.check = 1; break;
        case 'w': o.warn = 1; verbosity = "warn"; break;
        case 'z': o.zero = 1; break;
        case SUM_OPT_TAG: o.tag = 1; o.binary = 1; break;
        case SUM_OPT_QUIET: o.quiet = 1; verbosity = "quiet"; break;
        case SUM_OPT_STATUS: o.status = 1; verbosity = "status"; break;
        case SUM_OPT_STRICT: o.strict = 1; break;
        case SUM_OPT_IGNORE: o.ignore = 1; break;
#ifdef SUM_EXTRA_CASES
        SUM_EXTRA_CASES
#endif
        case BOS_OPT_HELP:
            printf("Usage: %s [-bctwz] [--tag] [FILE...]\nCheck options: --quiet --status --strict --warn --ignore-missing\nWith no FILE, or FILE '-', read standard input.\n", SUM_NAME);
            goto done;
        case BOS_OPT_VERSION: printf("%s (bash-os) 0.1.1\n", SUM_NAME); goto done;
        default: rc = 1; goto done;
    }
    if (g.noperands) { files = g.operands; used = (size_t)g.noperands; }
    if (verbosity) {
        o.quiet = verbosity[0] == 'q';
        o.status = verbosity[0] == 's';
        o.warn = verbosity[0] == 'w';
    }
    {
        /* coreutils' wording for options that do not fit the mode. */
        const char *why = NULL;
        if (o.tag && !o.binary) why = "--tag does not support --text mode";
        else if (o.check && o.zero) why = "the --zero option is not supported when verifying checksums";
        else if (o.check && o.tag) why = "the --tag option is meaningless when verifying checksums";
        else if (o.check && o.binary >= 0) why = "the --binary and --text options are meaningless when verifying checksums";
        else if (!o.check && o.ignore) why = "the --ignore-missing option is meaningful only when verifying checksums";
        else if (!o.check && verbosity) why = verbosity;
        else if (!o.check && o.strict) why = "the --strict option is meaningful only when verifying checksums";
        if (why == verbosity && why) {
            builtin_error("the --%s option is meaningful only when verifying checksums", verbosity);
            bos_shim_try_help(SUM_NAME); rc = 1; goto done;
        }
        if (why) { builtin_error("%s", why); bos_shim_try_help(SUM_NAME); rc = 1; goto done; }
    }
    for (size_t i = 0; i < used; i++) {
        used_stdin |= !strcmp(files[i], "-");
        if (o.check) { rc |= sum_verify(files[i], &o); continue; }
        char hex[SUM_MAX_HEX + 1]; int missing;
        if (sum_digest(files[i], hex, 0, &missing)) { rc = 1; continue; }
        int escape = !o.zero && sum_needs_escape(files[i]);
        if (escape) putchar('\\');
        if (o.tag) { fputs(SUM_TAG, stdout); fputs(" (", stdout); }
        else printf("%s %c", hex, o.binary > 0 ? '*' : ' ');
        sum_name(files[i], escape);
        if (o.tag) printf(") = %s", hex);
        putchar(o.zero ? 0 : '\n');
    }
done:
    bos_getopt_free(&g);
    if (used_stdin && fcntl(0, F_GETFD) < 0) { builtin_error("standard input: %s", strerror(errno)); rc = 1; }
    if (bos_write_failed()) rc = 1;
    return rc;
}

#endif
