/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include <limits.h>
#include <sys/stat.h>
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "closed-stdout.h"
#include "tac-literal.h"
#include "tac-regex.h"

typedef struct {
    const char *sep;
    size_t len;
    off_t width;
    int before, regex;
    tac_regex re;
} tac_options;

static int
tac_reverse (tac_input *in, tac_options *opt, bl_output *out)
{
    off_t past = in->end, high = past;
    if (!past) return 0;
    off_t low = (past - 1) / opt->width * opt->width;
    for (;;) {
        int rc;
        if (!opt->regex)
            rc = tac_scan_window (in, opt->sep, opt->len, opt->before, low, high, &past, out);
        else if (opt->re.native)
            rc = tac_native_window (in, &opt->re, opt->before, low, past, &past, out);
        else
            rc = tac_byte_window (in, &opt->re, opt->before, low, past, &past, out);
        if (rc < 0) return -1;
        if (!low) return tac_output_range (in, 0, past, out);
        high = low;
        /* The pending prefix controls both the next step and the alignment
           inherited by the next operand. Only offsets grow with the record. */
        if (past - low > opt->width)
            opt->width = low / 2 < opt->width ? low : opt->width * 2;
        if (opt->width > low) opt->width = low;
        low -= opt->width;
    }
}

static int
tac_file (const char *name, tac_options *opt, bl_output *out)
{
    int own = strcmp (name, "-") != 0;
    int fd = own ? open (name, O_RDONLY) : STDIN_FILENO;
    if (fd < 0) {
        builtin_error ("failed to open %s for reading: %s", bos_qaf (name), strerror (errno));
        return -1;
    }
    tac_input in = { .fd = fd };
    struct stat st, dest;
    int rc = fstat (fd, &st);
    if (!rc) {
        int regular = S_ISREG (st.st_mode);
        int shared = regular && !fstat (out->fd, &dest)
            && st.st_dev == dest.st_dev && st.st_ino == dest.st_ino;
        if (S_ISDIR (st.st_mode)) {
            errno = EISDIR;
            rc = -1;
        } else if (regular && !shared)
            in.end = lseek (fd, 0, SEEK_END);
        else {
            if (regular) lseek (fd, 0, SEEK_SET);
            in.fd = tac_spool (fd, NULL, 0);
            in.end = in.fd < 0 ? -1 : lseek (in.fd, 0, SEEK_END);
        }
        if (in.end < 0) rc = -1;
    }
    if (!rc) rc = tac_literal_buffer (&in, opt->regex ? 1 : opt->len);
    if (!rc) rc = tac_reverse (&in, opt, out);
    int e = errno;
    free (in.data);
    if (in.fd >= 0 && in.fd != fd && close (in.fd) < 0 && !rc) { e = errno; rc = -1; }
    if (own && close (fd) < 0 && !rc) { e = errno; rc = -1; }
    if (rc && !out->error && !bos_program_is_dead ())
        builtin_error ("%s: read error: %s", bos_qf (name), strerror (e));
    return rc;
}

static char *tac_doc[] = {
    "tac [OPTION]... [FILE]...",
    "Concatenate and print files in reverse record order within each file.",
    "Use standard input for - or when no files are named.",
    "  -s, --separator=TEXT   split at TEXT (default newline, empty means NUL)",
    "  -b, --before           keep each separator with the record to its right",
    "  -r, --regex            interpret TEXT as a GNU Emacs regex",
    NULL
};

int
tac_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "before", BOS_NO_ARG, 'b' },
        { "regex", BOS_NO_ARG, 'r' },
        { "separator", BOS_REQ_ARG, 's' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args __attribute__ ((cleanup (bos_getopt_free)));
    bos_getopt_init (&args, "tac", "brs:", options, list);
    tac_options opt = { .sep = "\n", .width = 8192 };
    for (int c; (c = bos_getopt_next (&args)) != -1;) {
        switch (c) {
        case 'b': opt.before = 1; break;
        case 'r': opt.regex = 1; break;
        case 's': opt.sep = args.optarg; break;
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("tac"))
                for (int i = 0; tac_doc[i]; i++) puts (tac_doc[i]);
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: puts ("tac (bash-os)"); return EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }
    }
    opt.len = *opt.sep ? strlen (opt.sep) : 1;
    if (opt.regex) {
        if (!*opt.sep) {
            builtin_error ("separator cannot be empty");
            return EXECUTION_FAILURE;
        }
        const char *error = tac_regex_init (&opt.re, opt.sep, opt.len);
        if (error) {
            builtin_error ("%s", error);
            tac_regex_free (&opt.re);
            return EXECUTION_FAILURE;
        }
    } else {
        while ((off_t) opt.len >= opt.width / 2) opt.width *= 2;
    }
    int held = bos_hold_stdout ();
    bl_output out;
    bl_output_init (&out, stdout);
    int failed = 0;
    for (int i = 0; (i == 0 || i < args.noperands) && !out.error && !bos_program_is_dead (); i++)
        if (tac_file (args.noperands ? args.operands[i] : "-", &opt, &out) < 0)
            failed = 1;
    bl_output_flush (&out);
    if (out.error && !bos_program_is_dead ())
        builtin_error ("write error: %s", strerror (out.error));
    bos_release_stdout (held);
    if (opt.regex) tac_regex_free (&opt.re);
    return failed || out.error ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

struct builtin tac_struct = {
    "tac", tac_builtin, BUILTIN_ENABLED, tac_doc, "tac [OPTION]... [FILE]...", 0
};
