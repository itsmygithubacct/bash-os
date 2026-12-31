/* SPDX-License-Identifier: MIT */
/* Command-line conventions shared by the small util-linux disk tools.
   All option state and open descriptors live in the command process. */
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "finish-output.h"
#include "shim-prog-name.h"

static WORD_LIST *words;
static const char *prog;
static bos_getopt opts;
static int usage_status = 1;
static int lost_status = 1;     /* when the output could not be written */

static void __attribute__((noreturn,format(printf,2,3)))
fail (int status, const char *fmt, ...)
{
    va_list ap;
    fprintf (stderr, "%s: ", prog);
    va_start (ap, fmt);
    vfprintf (stderr, fmt, ap);
    va_end (ap);
    fputc ('\n', stderr);
    if (!status)
        bos_try_help (prog);
    fflush (NULL);
    _exit (status ? status : usage_status);
}

static void
parse (const char *shorts, const struct bos_longopt *options)
{
    bos_pipe_as_given ();
    bos_getopt_init (&opts, prog, shorts, options, words);
}

static int
option (const char *help)
{
    int c = bos_getopt_next (&opts);
    if (c == 'h')
        printf ("%s\n  -h, --help     Show this summary\n  -V, --version  Show release number\n", help);
    else if (c == 'V' && !opts.optarg)
        printf ("%s from util-linux 2.41.5\n", prog);
    else if (c != '?')
        return c;
    else if (opts.silent) return c;
    if (c != '?')
        _exit (bos_finish_output (0) ? lost_status : 0);
    fflush (NULL);
    _exit (usage_status);
}

#define STANDARD {"help",0,'h'}, {"version",0,'V'}, {NULL,0,0}
#define DISK_TOOL(id,name,summary,syntax) \
    int id##_builtin (WORD_LIST *list) { \
        prog = bos_shim_prog_name (name); words = list; \
        return bos_run_apart_output (list, run); \
    } \
    char *id##_doc[] = {summary, "Use " name " --help for options.", NULL}; \
    struct builtin id##_struct = {name, id##_builtin, BUILTIN_ENABLED, id##_doc, syntax, 0}

static inline uint64_t
number (const char *s, int base, uint64_t max, const char *what, int status)
{
    char *end;
    errno = 0;
    unsigned long long n = strtoull (s, &end, base);
    if (end == s || *end) fail (status, "%s: '%s'", what, s);
    if (errno || *s == '-' || n > max)
        fail (status, "%s: '%s': %s", what, s, strerror (ERANGE));
    return n;
}

#include "util-size.h"
static inline uint64_t
quantity (const char *s, const char *what)
{
    uint64_t n;
    int rc = bashos_parse_size (s, &n);
    if (rc) fail (1, "%s: '%s': %s", what, s, strerror (-rc));
    return n;
}

static inline int
device_open (const char *path, int flags)
{
    int fd = open (path, flags | O_CLOEXEC);
    if (fd < 0) fail (1, "cannot open %s: %s", path, strerror (errno));
    return fd;
}

static inline int
lock_mode (const char *arg, int status)
{
    if (!arg) arg = getenv ("LOCK_BLOCK_DEVICE");
    if (!arg || !*arg) return 0;
    if (!strcmp (arg,"yes") || !strcmp (arg,"1")) return LOCK_EX;
    if (!strcmp (arg,"no") || !strcmp (arg,"0")) return 0;
    if (!strcmp (arg,"nonblock")) return LOCK_EX | LOCK_NB;
    fail (status, "unsupported lock mode: %s", arg);
}
