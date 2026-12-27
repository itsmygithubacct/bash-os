/* bashxargs.c — POSIX xargs(1) as a bash builtin.
 *
 * Phase A.4 of bash-os shell-ergonomics. Reads arguments from stdin
 * and runs CMD with them in batches.
 *
 *   bashxargs [-0] [-r] [-t] [-p] [-o] [-a FILE] [-E EOF] [-n MAX]
 *             [-L MAX] [-P MAX] [-s SIZE] [-I REPL]
 *             [--process-slot-var=NAME] CMD [ARG...]
 *
 *   -0       NUL-separated input (pairs with `bashfind ... -print0`)
 *   -r       no-run-if-empty
 *   -t       echo command before each invocation
 *   -p       prompt before each invocation (implies -t)
 *   -n MAX   max-args-per-invocation (default: as many as fit)
 *   -L MAX   max nonblank logical input lines per invocation
 *   -P MAX   run up to MAX invocations in parallel
 *   -s SIZE  max command-line bytes per invocation, counting the
 *            template words (CMD + its initial args), each input arg,
 *            and one terminating-NUL byte per word (POSIX/GNU xargs).
 *            Default: GNU's 131072 bytes, within the system limit.
 *   -I REPL  substitute REPL with each input arg, run CMD once per
 *            input (implies -n 1)
 *   -a FILE, --arg-file=FILE  read the items from FILE; the commands
 *            then keep the shell's standard input instead of /dev/null
 *   -E EOF   logical end of input: an item (with -I, a line) equal to EOF
 *            ends the input. -e[EOF] / --eof[=EOF] is the older spelling;
 *            without EOF it disables the string. Ignored with -0 / -d.
 *   -o, --open-tty  give each command /dev/tty as its standard input
 *   --process-slot-var=NAME  export NAME to each command, set to its
 *            parallel slot number (0 .. -P MAX minus one), as GNU xargs
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <ctype.h>
#include <limits.h>
#if defined (_POSIX_SPAWN) && _POSIX_SPAWN >= 0
#  include <spawn.h>
#  if defined (__linux__) && defined (__GLIBC__)
#    include <gnu/libc-version.h>
#  endif
#endif

#include "loadables.h"
#include "input.h"
#include "command-run.h"
#include "shim-prog-name.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "utility-signal.h"

/* This parent-side stdio optimization also stays instrumented in sanitizer
   builds. An older libc or a process that has created threads uses fgetc. */
#if defined (__GLIBC__) && defined (__GNUC__)
#  if __GLIBC_PREREQ (2, 32)
#    define BX_SINGLE_THREADED_STDIO 1
extern char __libc_single_threaded __attribute__ ((weak));
extern FILE _IO_2_1_stdin_ __attribute__ ((weak));
#  endif
#endif

/* The private-stack launcher requires known Linux/glibc LP64 ABIs. Keep
   other targets and instrumented builds on posix_spawn/fork. */
#if defined (__has_feature)
#  if __has_feature (address_sanitizer) || __has_feature (thread_sanitizer) || \
      __has_feature (memory_sanitizer)
#    define BX_SPAWN_INSTRUMENTED 1
#  endif
#endif
#if defined (__SANITIZE_ADDRESS__) || defined (__SANITIZE_THREAD__) || \
    defined (__SANITIZE_MEMORY__)
#  define BX_SPAWN_INSTRUMENTED 1
#endif
#if defined (__linux__) && defined (__GLIBC__) && defined (__LP64__) && \
    (defined (__x86_64__) || defined (__aarch64__)) && \
    defined (__GNUC__) && !defined (BX_SPAWN_INSTRUMENTED)
#  if __GLIBC_PREREQ (2, 34) && defined (_POSIX_SPAWN) && _POSIX_SPAWN >= 0
#    define BX_PRIVATE_SPAWN 1
#    include <stdint.h>
#    include <sys/mman.h>
#    include <dlfcn.h>
#    include <fcntl.h>
#    include <wchar.h>
#    include <asm/unistd.h>
#    if defined (__aarch64__)
#      include <sys/auxv.h>
#    endif
#  endif
#endif

/* GNU/BSD xargs exit status folding. POSIX leaves "some other error" to the
   implementation; we mirror GNU so `lc_tap_compare` against /usr/bin/xargs
   has a chance of agreement and so callers can distinguish kinds of failure.

       0       all invocations succeeded
       123     any invocation exited 1..125
       124     a child exited with status 255 (fatal: stop reading input)
       125     a child was terminated by a signal (fatal)
       126     the command was found but could not be executed
       127     the command was not found
       1       bashxargs itself hit a fatal error (parse, I/O, fork) */
#define BX_OK         0
#define BX_ANY_FAIL   123
#define BX_FATAL_255  124
#define BX_SIGNALED   125
#define BX_NOEXEC     126
#define BX_NOTFOUND   127
#define BX_BAD        1
/* Internal only, never an exit status: exec failed with E2BIG and the
   batch can be split (bx_launch_batch retries it in halves). */
#define BX_TOOBIG     2

/* Why the reading stopped, for where GNU xargs leaves a seekable stdin. */
#define BX_STOP_END   0         /* EOF or an -E end string */
#define BX_STOP_ERROR 1         /* parse or size error, exec failure */
#define BX_STOP_FATAL 2         /* a command exited 255 or was signaled */

/* Standard input given to each command. */
#define BX_STDIN_NULL 0         /* GNU default: /dev/null */
#define BX_STDIN_KEEP 1         /* -a FILE: the shell's own standard input */
#define BX_STDIN_TTY  2         /* -o: /dev/tty */

/* Promote `cur` to `add` if `add` is "worse." The ordering reflects
   POSIX-ish severity (not numeric): notfound/noexec/signaled/fatal_255
   are sticky, then any_fail, then ok. */
static int
bx_fold (int cur, int add)
{
    if (cur == 0) return add;
    if (add == 0) return cur;
    /* Higher severity always wins; both nonzero collapse on max. */
    if (add == BX_NOTFOUND || cur == BX_NOTFOUND) return BX_NOTFOUND;
    if (add == BX_NOEXEC   || cur == BX_NOEXEC)   return BX_NOEXEC;
    if (add == BX_SIGNALED || cur == BX_SIGNALED) return BX_SIGNALED;
    if (add == BX_FATAL_255 || cur == BX_FATAL_255) return BX_FATAL_255;
    return BX_ANY_FAIL;
}

static int
bx_is_fatal (int rc)
{
    return rc == BX_FATAL_255 || rc == BX_SIGNALED
        || rc == BX_NOEXEC    || rc == BX_NOTFOUND;
}

/* Return a literal byte, or -1 for an invalid GNU -d spelling. */
/* Option NOW takes the place of OLD. */
static void
bx_exclusive (const char *old, const char *now)
{
    builtin_error ("warning: options --%s and %s are mutually exclusive, ignoring previous --%s value",
                   old, now, old);
}

static int
bx_delimiter (const char *s)
{
    if (!*s) return -1;
    if (!s[1]) return (unsigned char)*s;
    if (*s++ != '\\') return -1;

    static const char escapes[] = "abfnrtv\\";
    static const char values[] = "\a\b\f\n\r\t\v\\";
    const char *named = strchr (escapes, *s);
    if (named) return (unsigned char)values[named - escapes];

    int base = 8;
    if (*s == 'x') { base = 16; ++s; }
    else if (*s < '0' || *s > '7') return -1;
    char *end;
    errno = 0;
    unsigned long n = strtoul (s, &end, base);
    return !errno && !*end && n <= UCHAR_MAX ? (int)n : -1;
}

static int
bx_parse_positive_int (const char *s, int *out)
{
    char *end = NULL;
    long n;

    errno = 0;
    n = strtol (s, &end, 10);
    if (errno || end == s || *end || n <= 0 || n > INT_MAX)
        return -1;
    *out = (int) n;
    return 0;
}

static int
bx_parse_positive_long (const char *s, long *out)
{
    char *end = NULL;
    long n;

    errno = 0;
    n = strtol (s, &end, 10);
    if (errno || end == s || *end || n <= 0)
        return -1;
    *out = n;
    return 0;
}

/* findutils' numeric option checks: strtol syntax (leading blanks and a
   sign allowed), then the bounds.  CLAMP takes values above MAX silently.
   Returns 0, or -1 after the diagnostic and help hint. */
static int
bx_option_number (int opt, const char *text, long min, long max, int clamp, long *out)
{
    char *end = NULL;
    long n;

    errno = 0;
    n = strtol (text, &end, 10);
    if (end == text || *end) {
        builtin_error ("invalid number \"%s\" for -%c option", text, opt);
        bos_shim_try_help ("xargs");
        return -1;
    }
    if (n < min) {
        builtin_error ("value %s for -%c option should be >= %ld", text, opt, min);
        bos_shim_try_help ("xargs");
        return -1;
    }
    if (n > max) {
        if (!clamp) {
            builtin_error ("value %s for -%c option should be <= %ld", text, opt, max);
            bos_shim_try_help ("xargs");
            return -1;
        }
        n = max;
    }
    *out = n;
    return 0;
}

enum {
    BX_OPT_SLOT_VAR = BOS_OPT_FIRST,
    BX_OPT_SHOW_LIMITS
};

static const struct bos_longopt bx_longopts[] = {
    { "null", BOS_NO_ARG, '0' },
    { "arg-file", BOS_REQ_ARG, 'a' },
    { "delimiter", BOS_REQ_ARG, 'd' },
    { "eof", BOS_OPT_ARG, 'e' },
    { "replace", BOS_OPT_ARG, 'i' },
    { "max-lines", BOS_REQ_ARG, 'L' },
    { "max-args", BOS_REQ_ARG, 'n' },
    { "open-tty", BOS_NO_ARG, 'o' },
    { "max-procs", BOS_REQ_ARG, 'P' },
    { "interactive", BOS_NO_ARG, 'p' },
    { "process-slot-var", BOS_REQ_ARG, BX_OPT_SLOT_VAR },
    { "no-run-if-empty", BOS_NO_ARG, 'r' },
    { "max-chars", BOS_REQ_ARG, 's' },
    { "show-limits", BOS_NO_ARG, BX_OPT_SHOW_LIMITS },
    { "verbose", BOS_NO_ARG, 't' },
    { "exit", BOS_NO_ARG, 'x' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

/* The command of -t and -p, with the words that need it quoted for a shell
   to read back. */
static void
bx_print_command (char **argv, int n)
{
    for (int i = 0; i < n; i++) {
        char *q = NULL, *plain = strdup (argv[i]);
        if (plain) {
            /* bos_quotef also quotes a word for its colon, which only the
               file name at the start of a diagnostic needs. */
            for (char *c = plain; (c = strchr (c, ':')); c++) *c = '_';
            char *test = bos_quotef (plain);
            if (test && strcmp (test, plain)) q = bos_quotef (argv[i]);
            free (test);
            free (plain);
        }
        fprintf (stderr, "%s%s", i ? " " : "", q ? q : argv[i]);
        free (q);
    }
}

static int
bx_prompt_yes (char **argv, int n, int *prompt_error)
{
    bx_print_command (argv, n);
    FILE *tty = fopen ("/dev/tty", "r");
    if (!tty) {
        builtin_error ("failed to open /dev/tty for reading: %s", strerror (errno));
        *prompt_error = 1;
        return 0;
    }
    fputs ("?...", stderr);
    fflush (stderr);

    char ans[16];
    int yes = 0;
    if (fgets (ans, sizeof ans, tty))
        yes = (ans[0] == 'y' || ans[0] == 'Y');
    if (tty) fclose (tty);
    return yes;
}

/* Read one input arg.  In normal POSIX xargs mode, unquoted blanks split
   arguments and quotes/backslashes group or escape bytes.  In line_mode
   (-I), consume one full line/item as the replacement argument. */
typedef struct {
    char *data;
    size_t capacity;
} bx_arg_buffer;

/* Argument boundaries and logical line boundaries are independent. A
   trailing unquoted (or escaped) blank continues the current logical line;
   empty physical lines do not consume -L's count. NUL mode counts records. */
typedef struct {
    size_t line;
    int nonblank, trailing_blank, warned_nul;
} bx_input_state;

static void
bx_input_separator (bx_input_state *input, int c)
{
    if (c == '\n') {
        if (input->nonblank && !input->trailing_blank) {
            input->line++;
            input->nonblank = 0;
        }
    } else
        input->trailing_blank = 1;
}

/* errno from a failed read of the input stream. 0 means a clean EOF. */
static int bx_input_errno;

static void
bx_note_input_error (FILE *in)
{
    if (!in || bx_input_errno || !ferror (in)) return;
    bx_input_errno = errno ? errno : EIO;
}

static inline int
bx_read_byte (FILE *in)
{
#if defined (BX_SINGLE_THREADED_STDIO)
    /* Cookie streams may require locking even before creating threads.
       Keep their fgetc path; ordinary stdin uses the same refill/EOF/error
       body inline, with a fresh single-thread check for every byte. */
    if (in == &_IO_2_1_stdin_ && &__libc_single_threaded &&
        *(volatile char *) &__libc_single_threaded)
        return getc_unlocked (in);
#endif
    return fgetc (in);
}

static char *
bx_read_arg_into (FILE *in, int delimiter, int line_mode, int *errp,
                  bx_arg_buffer *storage, int plain_span,
                  bx_input_state *input, size_t *arg_line)
{
    /* GNU's separators are blanks and newline, not vertical whitespace. */
# define BX_ARG_ISSPACE(c) ((c) == ' ' || (c) == '\t' || (c) == '\n')
#if !defined (BX_SINGLE_THREADED_STDIO) || !defined (__GLIBC__)
    (void) plain_span;
#endif
    size_t cap = storage->capacity, len;
    char *buf = storage->data;
    if (!buf) {
        cap = 64;
        buf = malloc (cap);
        if (!buf) return NULL;
        storage->data = buf;
        storage->capacity = cap;
    }
    int c;

    len = 0;
    if (delimiter < 0) {
        while ((c = bx_read_byte (in)) != EOF && BX_ARG_ISSPACE (c))
            bx_input_separator (input, c);
        if (c == EOF) { bx_note_input_error (in); return NULL; }
    } else {
        c = bx_read_byte (in);
        if (c == EOF) { bx_note_input_error (in); return NULL; }
    }
    if (arg_line) *arg_line = input->line;

    int quote = 0;
    for (;;) {
        if (c == EOF) break;
        if (delimiter >= 0) {
            if (c == delimiter) { input->line++; break; }
        } else {
            if (c == '\n' && quote) {
                if (errp) *errp = quote;
                return NULL;
            }
            if (!quote && (c == '\n' || (!line_mode && BX_ARG_ISSPACE (c)))) {
                bx_input_separator (input, c);
                break;
            }
            input->nonblank = 1;
            input->trailing_blank = (c == ' ' || c == '\t');
            if (c == '\'' || c == '"') {
                if (!quote) { quote = c; c = bx_read_byte (in); continue; }
                if (quote == c) { quote = 0; c = bx_read_byte (in); continue; }
            } else if (c == '\\' && !quote) {
                c = bx_read_byte (in);
                /* GNU discards a final escape at EOF, retaining the word. */
                if (c == EOF) break;
                input->trailing_blank = (c == ' ' || c == '\t');
            }
        }
        if (len + 1 >= cap) {
            if (cap > (size_t) -1 / 2) return NULL;
            size_t new_cap = cap * 2;
            char *nb = realloc (buf, new_cap);
            if (!nb) return NULL;
            buf = nb;
            storage->data = buf;
            storage->capacity = cap = new_cap;
        }
        if (!c && delimiter < 0 && !input->warned_nul) {
            builtin_error ("WARNING: a NUL character occurred in the input.  It cannot be passed through in the argument list.  Did you mean to use the --null option?");
            input->warned_nul = 1;
        }
        buf[len++] = (char) c;
#if defined (BX_SINGLE_THREADED_STDIO) && defined (__GLIBC__)
        /* The caller's ordinary interval excludes nonlocal signal exits.
           A plain run in the current input buffer invokes no refill,
           conversion, or allocation callback. Commit only that run;
           syntax and buffer boundaries retain the scalar path. */
        if (plain_span && delimiter < 0 && !line_mode && !quote && cap - len > 1 &&
            in == &_IO_2_1_stdin_ && &__libc_single_threaded &&
            *(volatile char *) &__libc_single_threaded) {
            const unsigned char *first = (const unsigned char *) in->_IO_read_ptr;
            const unsigned char *end = (const unsigned char *) in->_IO_read_end;
            const unsigned char *next = first;
            size_t room = cap - len - 1;
            while (next < end && (size_t) (next - first) < room) {
                unsigned char byte = *next;
                if (!byte || BX_ARG_ISSPACE (byte) || byte == '\'' || byte == '"' || byte == '\\')
                    break;
                buf[len++] = (char) byte;
                next++;
            }
            if (next != first) input->trailing_blank = 0;
            in->_IO_read_ptr = (char *) next;
        }
#endif
        c = bx_read_byte (in);
    }

    if (c == EOF)
        bx_note_input_error (in);
    if (quote && delimiter < 0) {
        if (errp) *errp = quote;
        return NULL;
    }

    if (c == EOF && len == 0) return NULL;
    buf[len] = '\0';
    return buf;
#undef BX_ARG_ISSPACE
}

static char *
bx_read_arg (FILE *in, int delimiter, int line_mode, int *errp, bx_input_state *input)
{
    bx_arg_buffer storage = { 0 };
    char *arg = bx_read_arg_into (in, delimiter, line_mode, errp, &storage, 0,
                                  input, NULL);
    if (!arg) free (storage.data);
    return arg;
}

typedef struct {
    bx_arg_buffer *args;
    bx_arg_buffer lookahead;
    char **argv;
    size_t capacity;
} bx_batch_buffers;

static void
bx_batch_buffers_cleanup (void *arg)
{
    bx_batch_buffers *buffers = arg;
    for (size_t i = 0; i < buffers->capacity; i++) free (buffers->args[i].data);
    free (buffers->args);
    free (buffers->lookahead.data);
    free (buffers->argv);
}

static void
bx_batch_argv (bx_batch_buffers *buffers, int tmpl_n, size_t batch_n)
{
    for (size_t i = 0; i < batch_n; i++)
        buffers->argv[tmpl_n + i] = buffers->args[i].data;
    buffers->argv[tmpl_n + batch_n] = NULL;
}

static int
bx_batch_reserve (bx_batch_buffers *buffers, size_t capacity, int tmpl_n)
{
    if (capacity > (size_t) INT_MAX - (size_t) tmpl_n ||
        capacity > (size_t) -1 / sizeof *buffers->args ||
        capacity + (size_t) tmpl_n + 1 > (size_t) -1 / sizeof *buffers->argv)
        return -1;
    bx_arg_buffer *args = realloc (buffers->args, capacity * sizeof *args);
    if (!args) return -1;
    memset (args + buffers->capacity, 0,
            (capacity - buffers->capacity) * sizeof *args);
    buffers->args = args;
    buffers->capacity = capacity;
    char **argv = realloc (buffers->argv,
                           (capacity + (size_t) tmpl_n + 1) * sizeof *argv);
    if (!argv) return -1;
    buffers->argv = argv;
    return 0;
}

/* Dispositions do not change while this synchronous builtin is running:
   Bash defers trap commands, and invoked builtins run only in forked children.
   Reuse spawn attributes across batches; child masks still vary between the
   serial and parallel paths and are applied at each launch. */
typedef struct {
    int prepared;
    int untraced;               /* -t could not show a command: xargs ends */
    int mask_error;
    int sigchld_taken;          /* a wait consumed a pending SIGCHLD */
    int stdin_ready;            /* 1: descriptors below are open; -1: unavailable */
    int stdin_copy;             /* the shell's standard input, or -1 when closed */
    int null_fd;                /* /dev/null, given to each command */
    int stdin_mode;             /* BX_STDIN_NULL, _KEEP (-a) or _TTY (-o) */
    const char *slot_name;      /* --process-slot-var NAME, or NULL */
    int slot_value;             /* slot of the command being launched */
    int *slots;                 /* -P pool: slot of each running command */
    /* Statuses as GNU xargs would collect them, for where it leaves a
       seekable stdin (bx_gnu_offset). GNU waits for a serial command only
       before the next launch or at exit, so the last one is "tail". */
    int gnu_fail;               /* a status 1-125 seen before exiting */
    int gnu_tail;               /* the same, seen only while exiting */
    int gnu_fatal;              /* 255 or a signal seen before exiting */
    int gnu_nested;             /* 255 or a signal seen while exiting */
    int e2big_split;            /* E2BIG returns BX_TOOBIG, silently */
    int exec_too_big;           /* one argument alone overflows exec */
#if defined (_POSIX_SPAWN) && _POSIX_SPAWN >= 0
    posix_spawnattr_t attr;
#endif
#if defined (BX_PRIVATE_SPAWN)
    void *stack_map;
    size_t stack_map_size, stack_size, stack_guard;
    uint64_t clone_defaults, clone_ignores;
    uint64_t clone_minimal_defaults;
    int clone_unavailable, sanitizer_state;
    int clone_default_scan;
    uint64_t mask_base;
    int mask_active, mask_interval;
    int streams_flushed;
    char *compact_env[17], *compact_argv[17];
    char compact_text[1024];
    size_t compact_env_bytes;
    /* Zero means unchecked; positive means complete; negative keeps the
       original environment. Only the active ordinary interval caches it. */
    int compact_env_status;
#endif
} bx_spawn_state;


static inline int
bx_plain_span_allowed (const bx_spawn_state *state)
{
#if defined (BX_PRIVATE_SPAWN)
    return state->mask_interval && state->clone_default_scan > 0;
#else
    (void) state;
    return 0;
#endif
}

static void
bx_spawn_state_free (bx_spawn_state *state)
{
    if (state->stdin_ready > 0) {
        close (state->null_fd);
        if (state->stdin_copy >= 0) close (state->stdin_copy);
        state->stdin_ready = 0;
    }
#if defined (BX_PRIVATE_SPAWN)
    if (state->stack_map) munmap (state->stack_map, state->stack_map_size);
#endif
#if defined (_POSIX_SPAWN) && _POSIX_SPAWN >= 0
    if (state->prepared > 0) posix_spawnattr_destroy (&state->attr);
#else
    (void) state;
#endif
}

static void
bx_spawn_state_cleanup (void *state)
{
    bx_spawn_state_free ((bx_spawn_state *) state);
}

#if defined (BX_PRIVATE_SPAWN)
extern void __asan_init (void) __attribute__ ((weak));
extern void __tsan_init (void) __attribute__ ((weak));
extern void __msan_init (void) __attribute__ ((weak));
extern void __ubsan_handle_type_mismatch_v1 (void) __attribute__ ((weak));
extern FILE _IO_2_1_stdout_ __attribute__ ((weak));
extern FILE _IO_2_1_stderr_ __attribute__ ((weak));
extern void *__libc_malloc (size_t) __attribute__ ((weak));
extern void *__libc_calloc (size_t, size_t) __attribute__ ((weak));
extern void *__libc_realloc (void *, size_t) __attribute__ ((weak));
extern void __libc_free (void *) __attribute__ ((weak));

/* Linux clone3 version-zero argument layout: eight aligned 64-bit words.
   CLEAR_SIGHAND is required, never silently retried with weaker flags. */
struct bx_clone_args {
    uint64_t flags, pidfd, child_tid, parent_tid;
    uint64_t exit_signal, stack, stack_size, tls;
};
struct bx_clone_child_args {
    char **argv, **env;
    uint64_t mask, defaults, ignores;
    volatile int error;
};
struct bx_kernel_sigaction {
    uint64_t handler, flags, restorer, mask;
};
static const struct bx_kernel_sigaction bx_kernel_default_action = { 0, 0, 0, 0 };
static const struct bx_kernel_sigaction bx_kernel_ignore_action = { 1, 0, 0, 0 };

/* These original trampolines switch to the kernel-selected private stack
   only in the child. The parent returns on its original stack. Calls to
   the fixed child target are direct, with ABI stack alignment maintained. */
extern long bos_xargs_clone3_start (struct bx_clone_args *, size_t,
                                   struct bx_clone_child_args *)
    __attribute__ ((visibility ("hidden")));
#if defined (__x86_64__)
__asm__ (
    ".pushsection .text\n"
    ".globl bos_xargs_clone3_start\n.hidden bos_xargs_clone3_start\n"
    ".type bos_xargs_clone3_start,@function\n"
    "bos_xargs_clone3_start:\n"
    "endbr64\n"
    "mov $435,%eax\n"
    "syscall\n"
    "test %rax,%rax\n"
    "jnz 1f\n"
    "mov %rdx,%rdi\n"
    "call bos_xargs_clone_child\n"
    "ud2\n"
    "1: ret\n"
    ".size bos_xargs_clone3_start,.-bos_xargs_clone3_start\n"
    ".popsection\n");
#else
__asm__ (
    ".pushsection .text\n.balign 4\n"
    ".globl bos_xargs_clone3_start\n.hidden bos_xargs_clone3_start\n"
    ".type bos_xargs_clone3_start,%function\n"
    "bos_xargs_clone3_start:\n"
    "hint #34\n"
    "mov x8,#435\n"
    "svc #0\n"
    "cbnz x0,1f\n"
    "mov x0,x2\n"
    "bl bos_xargs_clone_child\n"
    "brk #0\n"
    "1: ret\n"
    ".size bos_xargs_clone3_start,.-bos_xargs_clone3_start\n"
    ".popsection\n");
#endif

static inline __attribute__ ((always_inline)) long
bx_kernel_call4 (long number, long first, long second, long third, long fourth)
{
#if defined (__x86_64__)
    long result;
    register long arg4 __asm__ ("r10") = fourth;
    __asm__ volatile ("syscall" : "=a" (result)
                      : "0" (number), "D" (first), "S" (second),
                        "d" (third), "r" (arg4)
                      : "rcx", "r11", "memory", "cc");
    return result;
#else
    register long callno __asm__ ("x8") = number;
    register long arg1 __asm__ ("x0") = first;
    register long arg2 __asm__ ("x1") = second;
    register long arg3 __asm__ ("x2") = third;
    register long arg4 __asm__ ("x3") = fourth;
    __asm__ volatile ("svc #0" : "+r" (arg1)
                      : "r" (callno), "r" (arg2), "r" (arg3), "r" (arg4)
                      : "memory", "cc");
    return arg1;
#endif
}

/* The saved mask includes the invocation's SIGCHLD block. Restore it
   before any callback can change a disposition: blocked ignored signals
   may become pending, and must be discarded while still ignored. Keep
   ownership on failure so normal cleanup or Bash unwind can retry. */
static int
bx_restore_private_mask (bx_spawn_state *state)
{
    if (state->mask_active) {
        long result = bx_kernel_call4 (__NR_rt_sigprocmask, SIG_SETMASK,
                         (long) &state->mask_base, 0, sizeof state->mask_base);
        if (result < 0) {
            state->mask_error = 1;
            errno = (int) -result;
            return -1;
        }
        state->mask_active = state->mask_interval = 0;
    }
    return 0;
}
#endif

static int
bx_end_mask_interval (bx_spawn_state *state)
{
#if defined (BX_PRIVATE_SPAWN)
    /* Discard the snapshot before any restoration attempt or callback,
       including when mask restoration fails and cleanup must retry. */
    state->compact_env_status = 0;
    state->compact_env_bytes = 0;
    state->clone_default_scan = -1;
    return bx_restore_private_mask (state);
#else
    (void) state;
    return 0;
#endif
}

static void
bx_mask_interval_cleanup (void *data)
{
    bx_spawn_state *state = data;
    int saved_errno = errno;
    /* A failed restoration is never reported as success. Retry here
       before resource cleanup; the outer original-mask guard also runs. */
    for (int attempt = 0; attempt < 3; attempt++)
        if (bx_end_mask_interval (state) == 0) break;
    errno = saved_errno;
}

static int
bx_report_read_error (bx_spawn_state *state, int error)
{
    if (bx_end_mask_interval (state) < 0) return -1;
    if (error == '\\') builtin_error ("unterminated escape in input");
    else builtin_error ("unmatched %s quote; by default quotes are special to xargs unless you use the -0 option",
                        error == '\'' ? "single" : "double");
    return 0;
}

#if defined (BX_PRIVATE_SPAWN)

/* A cached disposition snapshot is safe only when no parent callback can
   change it before the next launch. SIGCHLD stays blocked for the whole
   invocation; reject every other caught handler, even if currently blocked.
   Require ordinary byte-oriented standard streams and glibc allocators to
   exclude cookie, conversion and allocation callbacks. Trace/prompt/parallel
   modes are excluded; continuing diagnostics and fork invalidate the proof
   before printf/atfork callbacks can affect another launch. Full required
   maps remain untouched. */
static void
bx_prepare_minimal_defaults (bx_spawn_state *state, uint64_t old_mask)
{
    if (!(old_mask & (UINT64_C (1) << (SIGCHLD - 1))))
        state->clone_default_scan = -1;
    if (state->clone_default_scan) return;
    state->clone_default_scan = -1;
    int saved_errno = errno;
    /* Since 2.34, main-libc allocators no longer invoke legacy hooks.
       libc_malloc_debug and replacement allocators have different public
       entries, so retain the complete maps for those implementations. */
    const char *version = gnu_get_libc_version ();
    if (version[0] != '2' || version[1] != '.' ||
        strtoul (version + 2, NULL, 10) < 34 ||
        !__libc_malloc || !__libc_calloc || !__libc_realloc || !__libc_free ||
        malloc != __libc_malloc || calloc != __libc_calloc ||
        realloc != __libc_realloc || free != __libc_free)
        goto done;
    if (stdin != &_IO_2_1_stdin_ || stdout != &_IO_2_1_stdout_ ||
        stderr != &_IO_2_1_stderr_)
        goto done;
    FILE *streams[] = { stdin, stdout, stderr };
    for (size_t i = 0; i < sizeof streams / sizeof streams[0]; i++) {
        int fd = fileno (streams[i]);
        if (fd < 0 || fcntl (fd, F_GETFD) < 0 || fwide (streams[i], 0) > 0)
            goto done;
    }
    uint64_t ignored = 0;
    for (int sig = 1; sig <= 64; sig++) {
        struct bx_kernel_sigaction action;
        /* Query the kernel directly, including glibc-reserved 32/33. */
        if (bx_kernel_call4 (__NR_rt_sigaction, sig, 0, (long) &action,
                             sizeof (uint64_t)) < 0)
            goto done;
        if (action.handler == 1)
            ignored |= UINT64_C (1) << (sig - 1);
        else if (action.handler != 0 && sig != SIGCHLD)
            goto done;
    }
    state->clone_minimal_defaults = state->clone_defaults & ignored;
    state->clone_default_scan = 1;
done:
    errno = saved_errno;
}

/* No libc, Bash, TLS, allocation, stack protector, or instrumentation may
   run on this shared-VM child path. Sanitized processes never select it. */
static void __attribute__ ((used, noinline, noreturn, no_stack_protector,
                           no_instrument_function, no_profile_instrument_function,
                           no_sanitize ("undefined")))
bos_xargs_clone_child (struct bx_clone_child_args *args)
{
    uint64_t defaults = args->defaults;
    long result = 0;
    while (defaults) {
        int sig = __builtin_ctzll (defaults) + 1;
        defaults &= defaults - 1;
        result = bx_kernel_call4 (__NR_rt_sigaction, sig,
                    (long) &bx_kernel_default_action, 0, sizeof (uint64_t));
        if (result < 0) goto failed;
    }
    uint64_t ignores = args->ignores;
    while (ignores) {
        int sig = __builtin_ctzll (ignores) + 1;
        ignores &= ignores - 1;
        result = bx_kernel_call4 (__NR_rt_sigaction, sig,
                    (long) &bx_kernel_ignore_action, 0, sizeof (uint64_t));
        if (result < 0) goto failed;
    }
    result = bx_kernel_call4 (__NR_rt_sigprocmask, SIG_SETMASK,
                             (long) &args->mask, 0, sizeof (uint64_t));
    if (result < 0) goto failed;
    result = bx_kernel_call4 (__NR_execve, (long) args->argv[0],
                             (long) args->argv, (long) args->env, 0);
failed:
    args->error = result < 0 ? (int) -result : ECHILD;
    bx_kernel_call4 (__NR_exit, 127, 0, 0, 0);
    __builtin_trap ();
}


static int
bx_try_private_spawn (pid_t *pid, char **argv, const sigset_t *mask,
                      bx_spawn_state *state)
{
    if (state->clone_unavailable || argv[0][0] != '/' ||
        !&__libc_single_threaded || !__libc_single_threaded)
        return 0;
    /* Weak references cover static runtimes; lookup also detects a runtime
       loaded after this object was relocated. Check once per invocation:
       Bash traps defer and child builtins fork; dlopen from a C signal
       handler is not supported async-signal-safe behavior. */
    if (!state->sanitizer_state)
        state->sanitizer_state =
            (__asan_init || __tsan_init || __msan_init || __ubsan_handle_type_mismatch_v1 ||
             dlsym (RTLD_DEFAULT, "__asan_init") || dlsym (RTLD_DEFAULT, "__tsan_init") ||
             dlsym (RTLD_DEFAULT, "__msan_init") ||
             dlsym (RTLD_DEFAULT, "__ubsan_handle_type_mismatch_v1")) ? -1 : 1;
    if (state->sanitizer_state < 0) return 0;
#if defined (__aarch64__)
    /* HWCAP2_SME (Linux arm64 UAPI bit 23): conservatively exclude CPUs
       whose active streaming/ZA state would require extra clone handling. */
    if (getauxval (AT_HWCAP2) & (1UL << 23)) return 0;
#endif
    long result;
    if (!state->mask_interval) {
        uint64_t all_signals = UINT64_MAX;
        result = bx_kernel_call4 (__NR_rt_sigprocmask, SIG_BLOCK,
                     (long) &all_signals, (long) &state->mask_base,
                     sizeof state->mask_base);
        if (result < 0) return 0;
        state->mask_active = 1;
    }
    if (!state->stack_map) {
        long page_size = sysconf (_SC_PAGESIZE);
        if (page_size <= 0 || page_size > 1024 * 1024) goto unavailable;
        size_t guard = (size_t) page_size;
        size_t usable = ((65536 + guard - 1) / guard) * guard;
        size_t total = usable + 2 * guard;
        void *mapping = mmap (NULL, total, PROT_NONE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
        if (mapping == MAP_FAILED) goto unavailable;
        state->stack_map = mapping;
        state->stack_map_size = total;
        state->stack_size = usable;
        state->stack_guard = guard;
        if (mprotect ((char *) mapping + guard, usable, PROT_READ | PROT_WRITE) < 0) {
            state->clone_unavailable = 1;
            goto unavailable;
        }
    }
    bx_prepare_minimal_defaults (state, state->mask_base);
    if (!state->mask_interval && state->clone_default_scan > 0) {
        uint64_t supplemental = state->clone_minimal_defaults & ~state->mask_base;
        /* Linux signals 32..64 are realtime, including glibc's reserved
           32/33. Do not retain newly blocked realtime signals: queuing
           them would change ignore behavior and consume queue resources. */
        if (!(supplemental & ~UINT64_C (0x7fffffff))) {
            uint64_t interval_mask = state->mask_base | supplemental;
            result = bx_kernel_call4 (__NR_rt_sigprocmask, SIG_SETMASK,
                         (long) &interval_mask, 0, sizeof interval_mask);
            if (result < 0) goto unavailable;
            state->mask_interval = 1;
        }
    }
    struct bx_clone_child_args child = {
        argv, export_env, 0,
        state->clone_default_scan > 0 ? state->clone_minimal_defaults : state->clone_defaults,
        state->clone_ignores, 0
    };
    /* Native LP64 glibc stores the kernel's 64 signal bits first. */
    memcpy (&child.mask, mask, sizeof child.mask);
    struct bx_clone_args args = {
        .flags = UINT64_C (0x100) | UINT64_C (0x4000) | UINT64_C (0x100000000),
        .exit_signal = SIGCHLD,
        .stack = (uint64_t) (uintptr_t) ((char *) state->stack_map + state->stack_guard),
        .stack_size = state->stack_size
    };
    /* Keep bounded argument/environment copies together in the invocation
       state. An active ordinary interval excludes parent environment
       mutations, so its completed environment snapshot can be reused. Argv
       is copied afresh on every launch, and export rebuilding and callbacks
       end the interval before they run. Never replace Bash's owned data. */
    char **compact_env = state->compact_env;
    char **compact_argv = state->compact_argv;
    char *compact_text = state->compact_text;
    if (state->clone_default_scan > 0) {
        char **originals[2] = { export_env, argv };
        char **copies[2] = { compact_env, compact_argv };
        size_t used = 0;
        size_t first_vector = 0;
        int cache_env = state->mask_interval && state->clone_default_scan > 0;
        if (cache_env && state->compact_env_status) {
            if (state->compact_env_status > 0) {
                child.env = compact_env;
                used = state->compact_env_bytes;
            }
            first_vector = 1;
        }
        for (size_t vector = first_vector; vector < 2; vector++) {
            if (vector == 0) {
                state->compact_env_status = cache_env ? -1 : 0;
                state->compact_env_bytes = 0;
            }
            if (!originals[vector]) continue;
            size_t count = 0, end = used;
            while (originals[vector][count]) {
                if (count == 16) goto next_vector;
                copies[vector][count] = compact_text + end;
                const char *entry = originals[vector][count];
                for (;;) {
                    if (end - used == 512) goto next_vector;
                    char byte = *entry++;
                    compact_text[end++] = byte;
                    if (!byte) break;
                }
                count++;
            }
            copies[vector][count] = NULL;
            if (vector == 0) {
                child.env = compact_env;
                if (cache_env) {
                    state->compact_env_status = 1;
                    state->compact_env_bytes = end;
                }
            } else {
                child.argv = compact_argv;
            }
            used = end;
next_vector:
            ; /* An oversized vector keeps its original pointers. */
        }
    }
    /* No allocations, symbol resolution, or signal handlers may intervene
       between this final threading check and clone3. */
    if (!*(volatile char *) &__libc_single_threaded) goto unavailable;
#if defined (__x86_64__)
    /* The private child stack is not used while a shadow stack is active. */
    unsigned long shadow_stack = 0;
    result = bx_kernel_call4 (__NR_arch_prctl, 0x5005 /* ARCH_SHSTK_STATUS */,
                             (long) &shadow_stack, 0, 0);
    if (result != 0 || shadow_stack != 0) goto unavailable;
#endif
    result = bos_xargs_clone3_start (&args, sizeof args, &child);
    if (result > 0 && child.error) {
        int status;
        while (bos_waitpid ((pid_t) result, &status, 0) < 0 && errno == EINTR) { }
    }
    if (result > 0 && !child.error) {
        *pid = (pid_t) result;
        /* This child may already have executed: return its exact PID
           even if transient-mask restoration failed, and wait for it. */
        if (!state->mask_interval) bx_restore_private_mask (state);
        return 1;
    }
    if (result == -ENOSYS || result == -EINVAL || result == -EPERM)
        state->clone_unavailable = 1;
unavailable:
    return bx_end_mask_interval (state) < 0 ? -1 : 0;
}
#endif

#if defined (_POSIX_SPAWN) && _POSIX_SPAWN >= 0
static int
bx_spawn_needs_full_defaults (void)
{
#if defined (__linux__) && defined (__GLIBC__)
    /* Before 2.38, Linux glibc queries each unspecified disposition in
       every spawn child, then also installs SIG_DFL for ordinary defaults.
       Supplying those defaults once avoids the repeated queries. Newer
       glibc can clear handlers with clone3, so keep its default set small.
       Use the running libc version, not the headers used for compilation. */
    const char *version = gnu_get_libc_version ();
    return version[0] == '2' && version[1] == '.' &&
           strtoul (version + 2, NULL, 10) < 38;
#else
    return 0;
#endif
}
#endif

/* An external executable does not need a writable copy of Bash's address
   space or its child-side builtin cleanup. Set spawn dispositions to what
   bos_prepare_child followed by exec would produce. Untrapped, ordinary
   signals already have the right exec semantics: caught handlers become
   default and inherited ignores remain ignored.

   Interactive terminating-signal restoration and active job-control pipes
   need Bash's full child cleanup, so those contexts retain fork. POSIX spawn
   cannot install SIG_IGN explicitly; if Bash would restore an ignore that
   the parent does not currently have, retain fork there too. */
static int
bx_try_spawn_external (pid_t *pid, char **argv, const sigset_t *mask,
                       bx_spawn_state *state)
{
#if defined (_POSIX_SPAWN) && _POSIX_SPAWN >= 0
    extern SigHandler *original_signals[NSIG];
    if (interactive_shell || job_control ||
        (bos_path_builtin (argv[0]) && builtin_address_internal (argv[0], 0)))
        return 0;
#if defined (PGRP_PIPE)
    int pipes[2];
    save_pgrp_pipe (pipes, 0);
    if (pipes[0] >= 0 || pipes[1] >= 0) return 0;
#endif
    if (state->prepared < 0) return 0;
    if (!state->prepared) {
        sigset_t defaults;
        int full_defaults = bx_spawn_needs_full_defaults ();
        sigemptyset (&defaults);
        for (int sig = 1; sig < NSIG; sig++) {
            int trapped = signal_is_trapped (sig);
            if (!trapped && !signal_is_special (sig)) {
                if (full_defaults && sig != SIGKILL && sig != SIGSTOP) {
                    struct sigaction current;
                    if (sigaction (sig, NULL, &current) < 0) {
                        /* glibc reserves signals 32/33 for its own use;
                           leave unsupported/internal signals to libc. */
                        if (errno != EINVAL) goto unavailable;
                    } else if (current.sa_handler != SIG_IGN &&
                               sigaddset (&defaults, sig) < 0 && errno != EINVAL) {
                        goto unavailable;
                    }
                }
                continue;
            }
            SigHandler *handler = original_signals[sig];
            if (trapped && signal_is_ignored (sig))
                handler = SIG_IGN;
            else if (trapped && signal_is_async_ignored (sig) && handler == SIG_IGN)
                handler = SIG_DFL;
            if (handler == IMPOSSIBLE_TRAP_HANDLER) goto unavailable;
            if (handler == SIG_IGN) {
                struct sigaction current;
                if (sigaction (sig, NULL, &current) < 0 || current.sa_handler != SIG_IGN)
                    goto unavailable;
#if defined (BX_PRIVATE_SPAWN)
                if (sig <= 64)
                    state->clone_ignores |= UINT64_C (1) << (sig - 1);
#endif
            } else {
                struct sigaction current;
                if (sigaction (sig, NULL, &current) < 0) goto unavailable;
                /* Spawn already resets caught handlers before exec, and
                   exec preserves default dispositions. Only an inherited
                   ignore needs an explicit transition to SIG_DFL. */
                if (full_defaults || current.sa_handler == SIG_IGN)
                    sigaddset (&defaults, sig);
#if defined (BX_PRIVATE_SPAWN)
                /* Preserve every Bash-required default independently of
                   the disposition observed while preparing attributes. */
                if (sig <= 64)
                    state->clone_defaults |= UINT64_C (1) << (sig - 1);
#endif
            }
        }
        if (posix_spawnattr_init (&state->attr) != 0) goto unavailable;
        int err = posix_spawnattr_setsigdefault (&state->attr, &defaults);
        if (!err) err = posix_spawnattr_setflags (&state->attr,
                          POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
        if (err) {
            posix_spawnattr_destroy (&state->attr);
            goto unavailable;
        }
        state->prepared = 1;
    }
#if defined (BX_PRIVATE_SPAWN)
    int private_result = bx_try_private_spawn (pid, argv, mask, state);
    if (private_result != 0) return private_result;
#endif
    if (bx_end_mask_interval (state) < 0) return -1;
    int err = posix_spawnattr_setsigmask (&state->attr, mask);
    if (!err) {
        if (strchr (argv[0], '/'))
            err = posix_spawn (pid, argv[0], NULL, &state->attr, argv, export_env);
        else
            err = posix_spawnp (pid, argv[0], NULL, &state->attr, argv, export_env);
    }
    if (!err) return 1;
    /* In particular, execvp's ENOEXEC shell-script fallback is intentional.
       The existing child path also preserves its 126/127 diagnostics and
       status handling for every other spawn/exec failure. */
    return 0;
unavailable:
    state->prepared = -1;
#else
    (void) pid; (void) argv; (void) mask; (void) state;
#endif
    return 0;
}

/* GNU xargs gives each command /dev/null as its standard input, so it cannot
   consume arguments still waiting to be read. Every launch path copies the
   descriptor table when it creates the child, so descriptor 0 points at
   /dev/null only while a child is being started. Both saved descriptors sit
   at 10 or above, clear of Bash's redirections, and close on exec. */
static int
bx_stdin_detach (bx_spawn_state *state)
{
    if (state->stdin_mode == BX_STDIN_KEEP) return 0;
    if (!state->stdin_ready) {
        state->stdin_ready = -1;
        int copy = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 10);
        if (copy >= 0 || errno == EBADF) {
            int opened = open (state->stdin_mode == BX_STDIN_TTY ? "/dev/tty" : "/dev/null",
                               O_RDONLY | O_CLOEXEC);
            int null_fd = opened < 0 ? -1 : fcntl (opened, F_DUPFD_CLOEXEC, 10);
            if (opened >= 0) close (opened);
            if (null_fd >= 0) {
                state->stdin_copy = copy;
                state->null_fd = null_fd;
                state->stdin_ready = 1;
            } else if (copy >= 0)
                close (copy);
        }
    }
    return state->stdin_ready > 0 && dup2 (state->null_fd, STDIN_FILENO) == STDIN_FILENO;
}

/* --process-slot-var: Bash's export environment with NAME=SLOT in place of
   any inherited NAME. The vector borrows Bash's strings; only the vector
   and the NAME=SLOT entry belong to the caller. */
static char **
bx_slot_env (const bx_spawn_state *state)
{
    size_t name_len = strlen (state->slot_name), n = 0;
    while (export_env && export_env[n]) n++;
    char **env = malloc ((n + 2) * sizeof *env);
    char *entry = malloc (name_len + 24);
    if (!env || !entry) { free (env); free (entry); return NULL; }
    snprintf (entry, name_len + 24, "%s=%d", state->slot_name, state->slot_value);
    size_t used = 0;
    for (size_t i = 0; i < n; i++)
        if (strncmp (export_env[i], entry, name_len + 1) != 0)
            env[used++] = export_env[i];
    env[used++] = entry;
    env[used] = NULL;
    return env;
}

static void
bx_slot_env_free (char **env)
{
    if (!env) return;
    size_t n = 0;
    while (env[n]) n++;
    free (env[n - 1]);
    free (env);
}

static void
bx_stdin_attach (const bx_spawn_state *state, int detached)
{
    if (!detached) return;
    int saved = errno;
    if (state->stdin_copy >= 0) dup2 (state->stdin_copy, STDIN_FILENO);
    else close (STDIN_FILENO);
    errno = saved;
}

static pid_t
bx_launch (char **argv, const sigset_t *mask, bx_spawn_state *state)
{
#if defined (BX_PRIVATE_SPAWN)
    /* Exported dynamic variables may run application callbacks during a
       rebuild. The first rebuild precedes the disposition snapshot. */
    if (state->clone_default_scan > 0 && array_needs_making &&
        bx_end_mask_interval (state) < 0)
        return -1;
#endif
    maybe_make_export_env ();
    /* --process-slot-var: every launch path reads export_env while it
       starts the child, so lend it the slot environment for that window. */
    char **slot_env = NULL, **shell_env = export_env;
    char slot_text[24];
    if (state->slot_name) {
        slot_env = bx_slot_env (state);
        if (!slot_env) { errno = ENOMEM; return -1; }
        snprintf (slot_text, sizeof slot_text, "%d", state->slot_value);
        export_env = slot_env;
    }
    /* Only the ordinary active interval excludes every parent output or
       callback between launches. Retry both streams after any failed flush
       and after every invalidation; the first launch always flushes. */
#if defined (BX_PRIVATE_SPAWN)
    if (!state->mask_interval || !state->streams_flushed) {
        int out = fflush (stdout);
        int err = fflush (stderr);
        state->streams_flushed = out == 0 && err == 0;
    }
#else
    fflush (stdout);
    fflush (stderr);
#endif
    pid_t pid;
    int detached = bx_stdin_detach (state);
    int launched = bx_try_spawn_external (&pid, argv, mask, state);
    if (launched != 0) {
        bx_stdin_attach (state, detached);
        export_env = shell_env;
        bx_slot_env_free (slot_env);
        return launched > 0 ? pid : -1;
    }
    /* fork may run application-registered parent atfork callbacks. */
    if (bx_end_mask_interval (state) < 0) {
        bx_stdin_attach (state, detached);
        export_env = shell_env;
        bx_slot_env_free (slot_env);
        return -1;
    }
    int error_pipe[2];
    int have_pipe = pipe2 (error_pipe, O_CLOEXEC) == 0;
    pid = have_pipe ? fork () : -1;
    if (pid == 0) {
        close (error_pipe[0]);
        bos_prepare_child ();
        sigprocmask (SIG_SETMASK, mask, NULL);
        if (state->slot_name) {
            /* A builtin reads the shell variable; a program the environment. */
            extern char **environ;
            SHELL_VAR *slot = bind_variable (state->slot_name, slot_text, 0);
            if (slot) VSETATTR (slot, att_exported);
            environ = slot_env;
        }
        if (bos_path_builtin (argv[0]) && builtin_address_internal (argv[0], 0)) {
            close (error_pipe[1]);
            bos_run_program (argv[0], argv, NULL);
        }
        execvp (argv[0], argv);
        int code = (errno == ENOENT || errno == ENOTDIR) ? 127 : 126;
        unsigned char tag = (unsigned char) code;
        if (errno == E2BIG && state->e2big_split)
            tag = BX_TOOBIG;    /* the parent runs the batch in halves */
        else
            fprintf (stderr, "xargs: %s: %s\n", argv[0], strerror (errno));
        ssize_t sent;
        do sent = write (error_pipe[1], &tag, 1); while (sent < 0 && errno == EINTR);
        _exit (code);
    }
    if (have_pipe) {
        int saved = errno;
        close (error_pipe[1]);
        if (pid > 0) {
            unsigned char tag;
            ssize_t n;
            do n = read (error_pipe[0], &tag, 1); while (n < 0 && errno == EINTR);
            if (n == 1) {
                while (bos_waitpid (pid, NULL, 0) < 0 && errno == EINTR) { }
                pid = -tag;
            }
        }
        close (error_pipe[0]);
        errno = saved;
    }
    bx_stdin_attach (state, detached);
    export_env = shell_env;
    bx_slot_env_free (slot_env);
    return pid;
}

/* -t: show a command line before it runs. Where that cannot be written the
   command does not run, as in GNU xargs. */
static int
bx_trace (char **argv, int n)
{
    bx_print_command (argv, n);
    fputc ('\n', stderr);
    return fflush (stderr) != EOF && !ferror (stderr);
}

/* Run argv[0..n-1]. Returns one of BX_OK / BX_ANY_FAIL / BX_FATAL_255 /
   BX_SIGNALED / BX_NOEXEC / BX_NOTFOUND / BX_BAD. The child encodes its
   own failure to exec: exit 126 = found-but-cannot-exec, exit 127 =
   not-found. Anything else maps directly to its WEXITSTATUS.

   Bash installs its own SIGCHLD handler (waitchld) which calls
   WAITPID(-1, ...) and reaps ANY unwaited child — including ones a
   loadable fork()s directly. The caller blocks SIGCHLD for the whole
   invocation so Bash cannot steal our statuses. Restoring that mask
   once also avoids running Bash's reaper after every already-waited
   serial child. MASK is the separately selected child's mask. */
static int
bx_run (char **argv, int n, int tflag, bx_spawn_state *state,
        const sigset_t *mask)
{
    if (tflag && !bx_trace (argv, n)) { state->untraced = 1; return BX_BAD; }
    pid_t pid = bx_launch (argv, mask, state);
    if (pid > 0) {
        int status = 0;
        int wr;
        while ((wr = bos_waitpid (pid, &status, 0)) < 0 && errno == EINTR) { }
        if (state->mask_error) return BX_BAD;
        if (wr < 0) {
            /* Either ECHILD (someone else reaped — defensive: shouldn't
               happen with SIGCHLD blocked) or a real error. Report it
               and fold to BX_BAD so the caller surfaces a fault rather
               than reading garbage out of `status`. */
            if (bx_end_mask_interval (state) < 0) return BX_BAD;
            builtin_error ("waitpid(%ld): %s", (long) pid, strerror (errno));
            return BX_BAD;
        }
        if (WIFSIGNALED (status)) {
            if (bx_end_mask_interval (state) < 0) return BX_BAD;
            int sig = WTERMSIG (status);
            fprintf (stderr, "xargs: %s: terminated by signal %d\n",
                     argv[0], sig);
            return BX_SIGNALED;
        }
        if (WIFEXITED (status)) {
            int s = WEXITSTATUS (status);
            if (s == 0)   return BX_OK;
            if (s == 255) {
                if (bx_end_mask_interval (state) < 0) return BX_BAD;
                builtin_error ("%s: exited with status 255; aborting", argv[0]);
                return BX_FATAL_255;
            }
            return BX_ANY_FAIL;
        }
        return BX_ANY_FAIL;
    }
    if (state->mask_error) return BX_BAD;
    if (pid < -1) return (int) -pid;
    builtin_error ("fork: %s", strerror (errno));
    return BX_BAD;
}

static void
bx_restore_signal_mask (void *mask)
{
    int saved_errno = errno;
    sigprocmask (SIG_SETMASK, (const sigset_t *) mask, NULL);
    errno = saved_errno;
}

static pid_t
bx_spawn (char **argv, int n, int tflag, bx_spawn_state *state)
{
    if (tflag && !bx_trace (argv, n)) { state->untraced = 1; return -1; }

    sigset_t empty;
    sigemptyset (&empty);
    pid_t pid = bx_launch (argv, &empty, state);
    if (pid == -1 && !state->mask_error)
        builtin_error ("fork: %s", strerror (errno));
    (void)n;
    return pid;
}

/* A successful child still needs reaping if its transient mask restore
   failed. Keep its exact PID without invoking a replacement allocator. */
static void
bx_record_spawn (pid_t pid, const char *cmd, pid_t *pids, char **cmds,
                 int *count, const bx_spawn_state *state)
{
    pids[*count] = pid;
    if (state->slots) state->slots[*count] = state->slot_value;
    cmds[(*count)++] = state->mask_error ? NULL : strdup (cmd);
}

static int
bx_status_to_rc (const char *cmd, int status)
{
    if (WIFSIGNALED (status)) {
        int sig = WTERMSIG (status);
        fprintf (stderr, "xargs: %s: terminated by signal %d\n", cmd, sig);
        return BX_SIGNALED;
    }
    if (WIFEXITED (status)) {
        int s = WEXITSTATUS (status);
        if (s == 0)   return BX_OK;
        if (s == 255) {
            builtin_error ("%s: exited with status 255; aborting", cmd);
            return BX_FATAL_255;
        }
        return BX_ANY_FAIL;
    }
    return BX_ANY_FAIL;
}

/* Wait for one of this invocation's children. Waiting on any child would
   also collect the shell's own background jobs and lose their statuses.
   SIGCHLD stays blocked for the whole call, so an exit leaves it pending and
   sigtimedwait wakes for it; the timeout only bounds a missed wakeup. A
   consumed SIGCHLD is raised again before the call returns to Bash. */
static int
bx_wait_one (pid_t *pids, char **cmds, int *n_pids, int *fatal,
             bx_spawn_state *state)
{
    sigset_t chld;
    sigemptyset (&chld);
    sigaddset (&chld, SIGCHLD);
    while (*n_pids > 0) {
        for (int i = 0; i < *n_pids; i++) {
            int status = 0, rc;
            pid_t pid = waitpid (pids[i], &status, WNOHANG);
            if (pid == 0) continue;
            if (pid < 0) {
                if (errno == EINTR) { i--; continue; }
                builtin_error ("waitpid(%ld): %s", (long) pids[i], strerror (errno));
                rc = BX_BAD;
            } else
                rc = bx_status_to_rc (cmds[i], status);
            free (cmds[i]);
            pids[i] = pids[*n_pids - 1];
            cmds[i] = cmds[*n_pids - 1];
            if (state->slots) state->slots[i] = state->slots[*n_pids - 1];
            (*n_pids)--;
            if (bx_is_fatal (rc)) *fatal = 1;
            return rc;
        }
        if (bos_program_is_dead ()) {
            /* They go on alone. */
            while (*n_pids > 0) free (cmds[--*n_pids]);
            *fatal = 1;
            return BX_SIGNALED;
        }
        struct timespec timeout = { 1, 0 };
        if (sigtimedwait (&chld, NULL, &timeout) == SIGCHLD)
            state->sigchld_taken = 1;
    }
    return BX_OK;
}

/* The lowest slot no running command holds (GNU reuses freed slots). */
static void
bx_pick_slot (bx_spawn_state *state, int running)
{
    if (!state->slots) return;
    for (int slot = 0; ; slot++) {
        int used = 0;
        for (int i = 0; i < running && !used; i++) used = state->slots[i] == slot;
        if (!used) { state->slot_value = slot; return; }
    }
}

static inline int
bx_is_stop_status (int r)
{
    return r == BX_FATAL_255 || r == BX_SIGNALED;
}

/* Record a command's status R for bx_gnu_offset. SERIAL: it was run and
   waited for at once; GNU would wait only when launching the next one.
   AT_EXIT: GNU would see it only in its exit-time wait. */
static void
bx_gnu_note (bx_spawn_state *state, int r, int serial, int at_exit)
{
    if (serial) {
        state->gnu_fail |= state->gnu_tail;
        state->gnu_tail = r == BX_ANY_FAIL;
    } else if (at_exit) {
        state->gnu_tail |= r == BX_ANY_FAIL;
        state->gnu_nested |= bx_is_stop_status (r);
    } else {
        state->gnu_fail |= r == BX_ANY_FAIL;
        state->gnu_fatal |= bx_is_stop_status (r);
    }
}

/* Launch one assembled batch: prompt for -p, then run it, or start it in
   the -P pool after waiting for a free slot. Returns the status to test
   with bx_is_fatal; *rc collects the folded exit status.
   ARGV holds TMPL_N template words, then the batch's arguments. If exec
   fails with E2BIG ("Argument list too long") and the batch has more than
   one argument, nothing ran: as GNU xargs does, run the first half and then
   the rest, each split again if needed. A single argument that is still too
   long stops xargs, as in GNU: exit status 1 (123 after a failed command),
   flagged in state->exec_too_big. */
static int
bx_launch_batch (char **argv, int total, int tmpl_n, int pflag, int tflag,
                 int *prompt_error, int max_p, pid_t *pool_pids, char **pool_cmds,
                 int *pool_n, int *pool_fatal, bx_spawn_state *state,
                 sigset_t *prev_mask, int *rc)
{
    int r = BX_OK;
    if (pflag && !bx_prompt_yes (argv, total, prompt_error)) return r;
    state->e2big_split = 1;
    if (max_p > 1) {
        while (*pool_n >= max_p) {
            r = bx_wait_one (pool_pids, pool_cmds, pool_n, pool_fatal, state);
            *rc = bx_fold (*rc, r);
            bx_gnu_note (state, r, 0, 0);
            if (*pool_fatal) return r;
        }
        bx_pick_slot (state, *pool_n);
        pid_t pid = bx_spawn (argv, total, tflag && !pflag, state);
        if (pid == -BX_TOOBIG) r = BX_TOOBIG;
        else if (pid < 0) { r = pid == -1 ? BX_BAD : (int) -pid; *rc = bx_fold (*rc, r); }
        else bx_record_spawn (pid, argv[0], pool_pids, pool_cmds, pool_n, state);
    } else {
        r = bx_run (argv, total, tflag && !pflag, state, prev_mask);
        if (r != BX_TOOBIG) {
            *rc = bx_fold (*rc, r);
            bx_gnu_note (state, r, 1, 0);
        }
    }
    state->e2big_split = 0;
    if (r != BX_TOOBIG) return r;

    int n = total - tmpl_n, half = n / 2;
    if (n < 2) {
        builtin_error ("can't call exec() due to argument size restrictions");
        state->exec_too_big = 1;
        return BX_BAD;
    }
    /* Split: the template, then each half of the arguments, with its NULL. */
    char **sub = malloc ((size_t) (tmpl_n + (n - half) + 1) * sizeof *sub);
    if (!sub) {
        builtin_error ("%s: %s", argv[0], strerror (ENOMEM));
        *rc = bx_fold (*rc, BX_BAD);
        return BX_BAD;
    }
    memcpy (sub, argv, (size_t) tmpl_n * sizeof *sub);
    for (int start = 0; start < n; start += half, half = n - half) {
        memcpy (sub + tmpl_n, argv + tmpl_n + start, (size_t) half * sizeof *sub);
        sub[tmpl_n + half] = NULL;
        r = bx_launch_batch (sub, tmpl_n + half, tmpl_n, pflag, tflag, prompt_error,
                             max_p, pool_pids, pool_cmds, pool_n, pool_fatal,
                             state, prev_mask, rc);
        if (*prompt_error || state->untraced || state->mask_error || bx_is_fatal (r) || *pool_fatal ||
            state->exec_too_big || r == BX_BAD)
            break;
        if (start + half >= n) break;
    }
    free (sub);
    return r;
}

/* Set when an -E end string stopped the reading. */
static int bx_eof_seen;
/* Where a seekable standard input is left when xargs returns: -1 leaves it
   at the first unread byte, otherwise at this offset (see bx_gnu_offset). */
static off_t bx_seek_to = -1;

/* Leave standard input where GNU xargs 4.10 leaves a separate process's
   input, and never with bytes buffered from it: another builtin may read
   through a different redirection next.
   - A seekable stdin is moved to bx_seek_to, or else to its first unread
     byte, and its buffer dropped. GNU's exit normally repositions stdin
     like this (gnulib close_stdin). After an exit-255 or signal stop it
     exits without that, so its offset stays at the end of the last stdio
     block it read; bx_gnu_offset computes that case.
   - On a pipe the unread buffer is kept for the next builtin reader, except
     after an -E end string: GNU never reads past it. */
static void
bx_close_input (void *fp)
{
    FILE **in = fp;
    if (*in && *in != stdin) fclose (*in);
    else if (*in == stdin && lseek (fileno (stdin), 0, SEEK_CUR) >= 0) {
        if (fflush (stdin) == 0 && bx_seek_to >= 0) {
            /* fseeko alone may refill the buffer from an aligned block;
               the second fflush moves the descriptor back to the target. */
            if (fseeko (stdin, bx_seek_to, SEEK_SET) == 0) fflush (stdin);
        }
    } else if (*in == stdin && bx_eof_seen) __fpurge (stdin);
    *in = NULL;
    bx_eof_seen = 0;
    bx_seek_to = -1;
}

/* The stdio buffer size of GNU xargs's input on glibc: st_blksize when it
   is below BUFSIZ (8192 in glibc), else 8192. */
#define BX_GNU_BUFSIZ 8192

/* What GNU xargs would leave as stdin's offset, for a regular file that
   reading began at START and that it has consumed up to POS. BLOCK says it
   exits without repositioning: its offset is then the end of the stdio
   block holding POS (glibc reads whole blocks from START), bounded by the
   file's end. Returns -1 to leave stdin at POS. */
static off_t
bx_gnu_offset (FILE *in, off_t start, int block)
{
    struct stat st;
    if (!block || in != stdin || start < 0) return -1;
    off_t pos = ftello (in);
    if (pos < start || fstat (fileno (in), &st) < 0 || !S_ISREG (st.st_mode))
        return -1;
    off_t bs = st.st_blksize > 0 && st.st_blksize < BX_GNU_BUFSIZ
               ? (off_t) st.st_blksize : BX_GNU_BUFSIZ;
    off_t rem = (pos - start) % bs;
    if (rem == 0 || st.st_size <= pos) return -1;
    off_t gap = bs - rem;
    /* st_size > pos here, so neither form overflows. */
    return st.st_size - pos > gap ? pos + gap : st.st_size;
}

static long bx_env_bytes (void);

/* Room that exec leaves for a batch's arguments. Linux charges the strings
   of argv and envp and one pointer for each of them against a quarter of
   the stack limit (at most 6 MiB, at least 128 KiB); the -s byte count has
   no pointers. Less the environment, the template, the program's resolved
   path and the slot variable, with GNU's 2048 bytes of headroom. */
static size_t
bx_exec_room (size_t tmpl_bytes, int tmpl_n, const char *slot_var)
{
    long long limit = 6LL << 20;
    struct rlimit rl;
    if (getrlimit (RLIMIT_STACK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
        rl.rlim_cur / 4 < (rlim_t) limit)
        limit = (long long) (rl.rlim_cur / 4);
    if (limit < 131072) limit = 131072;
    long long envc = 0;
    maybe_make_export_env ();
    for (char **e = export_env; e && *e; e++) envc++;
    if (slot_var) envc++;
    limit -= bx_env_bytes () + (slot_var ? (long long) strlen (slot_var) + 16 : 0);
    limit -= (envc + tmpl_n) * (long long) sizeof (char *);
    limit -= (long long) tmpl_bytes + PATH_MAX + 2048;
    return limit > 0 ? (size_t) limit : 0;
}

/* Whether N arguments of BYTES string bytes (each with its NUL) and their
   pointers overflow ROOM. */
static inline int
bx_exceeds_exec_room (size_t bytes, size_t n, size_t room)
{
    return n > room / sizeof (char *) || bytes > room - n * sizeof (char *);
}

/* Bytes of the -I command line for ARG: each word with its NUL, and ARG
   in place of every REPL (none when REPL is empty). */
static size_t
bx_replaced_bytes (char **tmpl, int tmpl_n, const char *repl, const char *arg)
{
    size_t total = 0, rlen = strlen (repl), alen = strlen (arg);
    for (int i = 0; i < tmpl_n; i++) {
        const char *p = tmpl[i], *hit;
        total += strlen (p) + 1;
        if (!rlen) continue;
        while ((hit = strstr (p, repl)) != NULL) {
            total = total - rlen + alen;
            p = hit + rlen;
        }
    }
    return total;
}

/* The rest of a batch-mode configuration, for bx_gnu_read_on. */
typedef struct {
    int delimiter, max_n, max_l, xflag;
    const char *eof_str, *repl;   /* -E string; -I REPL, or NULL */
    char **tmpl;
    int tmpl_n;
    size_t cap_bytes, tmpl_bytes, line_limit;
    size_t exec_room;             /* bx_exec_room */
    size_t max_args;              /* GNU's argument count limit */
} bx_read_on_config;

/* A serial command ended with 255 or a signal and reading stopped. GNU
   xargs has not waited for it yet: it reads on until its next command line
   is complete, waits before launching that, and exits without repositioning
   stdin. Read the same input here, silently and running nothing. HELD is
   the -s argument already read for the next batch (its bytes with the
   NUL), or 0. Returns 1 when GNU would reach that wait, so its offset is
   the end of a stdio block; 0 when its reading ends without another command
   (EOF or -E with nothing pending, a parse or size error): it then finds
   the status at exit, after repositioning stdin at the first unread byte. */
static int
bx_gnu_read_on (FILE *in, const bx_read_on_config *c, bx_arg_buffer *storage,
                const bx_input_state *input_now, size_t held)
{
    bx_input_state input = *input_now;
    size_t n = held ? 1 : 0, bytes = held, batch_line = 0, arg_line = 0;
    int err = 0;
    char *arg;

    input.warned_nul = 1;   /* GNU's messages here would follow the stop */
    if (held && c->tmpl_bytes + held > c->line_limit) return 0;
    while ((arg = bx_read_arg_into (in, c->delimiter, c->repl != NULL, &err,
                                    storage, 0, &input, &arg_line)) != NULL) {
        if (c->eof_str && !strcmp (arg, c->eof_str)) return n > 0;
        if (c->repl)
            return bx_replaced_bytes (c->tmpl, c->tmpl_n, c->repl, arg) <= c->line_limit;
        size_t alen = strlen (arg) + 1;
        if (c->max_l > 0 && n > 0 && arg_line - batch_line >= (size_t) c->max_l)
            return 1;
        if (n > 0 && (size_t) c->tmpl_n + n + 1 > c->max_args) return 1;
        if (n > 0 && bytes + alen > c->cap_bytes)
            return !(c->max_l > 0 || (c->xflag && c->max_n > 0));
        if (n > 0 && !(c->max_l > 0 || (c->xflag && c->max_n > 0)) &&
            bx_exceeds_exec_room (bytes + alen, n + 1, c->exec_room))
            return 1;
        if (c->tmpl_bytes + alen > c->line_limit) return 0;
        if (n == 0) batch_line = arg_line;
        n++;
        bytes += alen;
        if ((c->max_n > 0 && n >= (size_t) c->max_n) ||
            (c->max_l > 0 && input.line - batch_line >= (size_t) c->max_l))
            return 1;
    }
    /* After an unmatched quote GNU runs a pending batch, but not with -x,
       -L or -I. At EOF the pending batch runs. */
    if (err && (c->xflag || c->max_l > 0 || c->repl)) return 0;
    return n > 0;
}

/* The exported environment's bytes, each string with its NUL. */
static long
bx_env_bytes (void)
{
    long env_bytes = 0;
    maybe_make_export_env ();
    for (char **e = export_env; e && *e; e++)
        env_bytes += (long) strlen (*e) + 1;
    return env_bytes;
}

/* The system's argument limit as glibc reports it, which GNU xargs uses:
   at least 131072, or a quarter of the stack limit. musl's sysconf gives
   a fixed 131072 instead. */
static long
bx_arg_max (void)
{
    long arg_max = sysconf (_SC_ARG_MAX);
    struct rlimit rl;
    if (arg_max <= 0) arg_max = 131072;
    if (getrlimit (RLIMIT_STACK, &rl) == 0) {
        rlim_t quarter = rl.rlim_cur == RLIM_INFINITY ? (rlim_t) LONG_MAX
                                                      : rl.rlim_cur / 4;
        if (quarter > (rlim_t) LONG_MAX) quarter = (rlim_t) LONG_MAX;
        if ((long) quarter > arg_max) arg_max = (long) quarter;
    }
    return arg_max;
}

/* GNU's command buffer without -s: 131072 bytes, at most the system's
   argument limit less 2048 bytes and the environment (at least 4096). */
static size_t
bx_default_line_limit (void)
{
    long arg_max = bx_arg_max ();
    long upper = arg_max - 2048 - bx_env_bytes ();
    if (upper > 131072) upper = 131072;
    if (upper < 4096) upper = 4096;
    return (size_t) upper;
}

/* --show-limits, on stderr as GNU xargs prints it: the exported
   environment's bytes (each string and its NUL), the system's argument
   limit less POSIX's 2048 bytes of headroom and the environment, what is
   left after the environment again, and the buffer in use (-s SIZE or
   131072, at most the system limit). With a terminal as input, also the
   notice that xargs goes on to read it. */
static void
bx_show_limits (long s_flag, int rflag, int tty_input, const char *cmd)
{
    long env_bytes = bx_env_bytes ();
    long arg_max = bx_arg_max ();
    long upper = arg_max - 2048 - env_bytes;
    long usable = upper - env_bytes;
    long buffer = s_flag > 0 ? s_flag : 131072;
    if (s_flag > upper)
        builtin_error ("value %ld for -s option should be <= %ld", s_flag, upper);
    if (buffer > upper) buffer = upper;
    fflush (stdout);
    fprintf (stderr,
             "Your environment variables take up %ld bytes\n"
             "POSIX upper limit on argument length (this system): %ld\n"
             "POSIX smallest allowable upper limit on argument length (all systems): %d\n"
             "Maximum length of command we could actually use: %ld\n"
             "Size of command buffer we are actually using: %ld\n"
             "Maximum parallelism (--max-procs must be no greater): %d\n",
             env_bytes, upper, 4096, usable, buffer, INT_MAX);
    if (tty_input) {
        fputs ("\nExecution of xargs will continue now, and it will try to read its input and run commands; if this is not what you wanted to happen, please type the end-of-file keystroke.\n", stderr);
        if (!rflag)
            fprintf (stderr, "Warning: %s will be run at least once.  If you do not want that to happen, then press the interrupt keystroke.\n", cmd);
    }
    fflush (stderr);
}

int
xargs_builtin (WORD_LIST *list)
{
    int delimiter = -1, rflag = 0, tflag = 0, pflag = 0;
    int max_n = 0, max_l = 0, max_p = 1;
    /* Reading stdin in the shell process leaves the EOF flag set for the next
       invocation, which would then build no command lines and exit 0. */
    clearerr (stdin);
    bx_input_errno = 0;
    bx_eof_seen = 0;
    bx_seek_to = -1;
    long s_flag = 0;          /* -s SIZE: 0 = unset (use default cap). */
    char *Iflag = NULL;
    const char *arg_file = NULL;  /* -a FILE */
    const char *eof_str = NULL;   /* -E EOF */
    const char *slot_var = NULL;  /* --process-slot-var NAME */
    int open_tty = 0;             /* -o */
    int show_limits = 0;          /* --show-limits */
    FILE *in = stdin;
    off_t input_start = -1;       /* stdin's offset when reading began */
    int stop = BX_STOP_END, seek_decided = 0;

    /* Parse flags: GNU getopt_long, stopping at the command ("+"). */
    int xflag = 0;
    bos_getopt g;
    int c;
    long num;
    bos_getopt_init (&g, "xargs", "0a:d:E:e::I:i::L:l::n:oP:prs:tx", bx_longopts, list);
    g.posix = 1;
#define BX_USAGE_FAIL() do { bos_getopt_free (&g); return EXECUTION_FAILURE; } while (0)
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case BOS_OPT_HELP:
            bos_getopt_free (&g);
            builtin_help ();
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION:
            bos_getopt_free (&g);
            puts ("xargs (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        case BX_OPT_SHOW_LIMITS:
            show_limits = 1;
            break;
        case '0':
            delimiter = 0;
            break;
        case 'd':
            delimiter = bx_delimiter (g.optarg);
            if (delimiter < 0) {
                if (g.optarg[0] == '\\' && g.optarg[1])
                    builtin_error ("Invalid escape sequence %s in input delimiter specification.", g.optarg);
                else
                builtin_error ("Invalid input delimiter specification %s: the delimiter must be either a single character or an escape sequence starting with \\.", g.optarg);
                BX_USAGE_FAIL ();
            }
            break;
        case 'a':
            arg_file = g.optarg;
            break;
        case 'E':
            eof_str = *g.optarg ? g.optarg : NULL;
            break;
        case 'e':
            /* -e[EOF] and --eof[=EOF] take an optional attached string only. */
            eof_str = g.optarg && *g.optarg ? g.optarg : NULL;
            break;
        case 'o':
            open_tty = 1;
            break;
        case BX_OPT_SLOT_VAR:
            slot_var = g.optarg;
            /* GNU's two diagnostics; it reports an empty NAME only when
               unsetenv fails before the first command. */
            if (strchr (slot_var, '=')) {
                builtin_error ("option --process-slot-var may not be set to a value which includes `='");
                BX_USAGE_FAIL ();
            }
            if (!*slot_var) {
                builtin_error ("failed to unset environment variable : %s", strerror (EINVAL));
                BX_USAGE_FAIL ();
            }
            break;
        case 'r': rflag = 1; break;
        case 't': tflag = 1; break;
        case 'p': pflag = 1; tflag = 1; break;
        case 'x': xflag = 1; break;
        case 'n':
            if (bx_option_number ('n', g.optarg, 1, INT_MAX, 1, &num) < 0) BX_USAGE_FAIL ();
            max_n = (int) num;
            if (max_l || (Iflag && max_n != 1)) {
                bx_exclusive (max_l ? "max-lines" : "replace", "--max-args/-n");
                max_l = 0;
                Iflag = NULL;
            }
            if (Iflag && max_n == 1) max_n = 0;
            break;
        case 'L':
        case 'l': {
            /* -l without a count means one line. */
            const char *text = (c == 'l' && !g.optarg) ? "1" : g.optarg;
            if (bx_option_number (c, text, 1, INT_MAX, 1, &num) < 0) BX_USAGE_FAIL ();
            max_l = (int) num;
            if (max_n || Iflag) {
                bx_exclusive (max_n ? "max-args" : "replace", c == 'L' ? "-L" : "--max-lines/-l");
                max_n = 0;
                Iflag = NULL;
            }
            break;
        }
        case 'P':
            if (bx_option_number ('P', g.optarg, 0, INT_MAX, 0, &num) < 0) BX_USAGE_FAIL ();
            /* -P 0 runs as many as possible; the pool needs a bound. */
            max_p = num == 0 ? 1024 : num > 1024 ? 1024 : (int) num;
            break;
        case 's': {
            char *end = NULL;
            errno = 0;
            num = strtol (g.optarg, &end, 10);
            if (end == g.optarg || *end) {
                builtin_error ("invalid number \"%s\" for -s option", g.optarg);
                bos_shim_try_help ("xargs");
                BX_USAGE_FAIL ();
            }
            /* GNU warns and raises the size to 1; the size check below
               then refuses it. */
            if (num < 1) {
                builtin_error ("value %s for -s option should be >= 1", g.optarg);
                num = 1;
            }
            s_flag = num;
            break;
        }
        case 'I':
        case 'i':
            Iflag = (char *) (g.optarg ? g.optarg : "{}");
            if (max_n || max_l) {
                bx_exclusive (max_n ? "max-args" : "max-lines", "--replace/-I/-i");
                max_n = max_l = 0;
            }
            break;
        default:
            /* getopt's diagnostic is out; usage errors exit 1 (findutils). */
            BX_USAGE_FAIL ();
        }
    }
#undef BX_USAGE_FAIL
    if (eof_str && delimiter >= 0) {
        /* GNU's message carries its own newline, so a blank line follows. */
        builtin_error ("warning: the -E option has no effect if -0 or -d is used.\n");
        eof_str = NULL;
    }

    /* Build template argv. Default if no CMD: echo, found on PATH as GNU
       xargs runs it, so -t traces and diagnostics name "echo". */
    int tmpl_n = g.noperands;
    char **tmpl;
    int default_echo = 0;
    if (tmpl_n == 0) {
        tmpl = malloc (2 * sizeof *tmpl);
        if (!tmpl) { bos_getopt_free (&g); return EXECUTION_FAILURE; }
        tmpl[0] = (char *) "echo";
        tmpl[1] = NULL;
        tmpl_n = 1;
        default_echo = 1;
    } else {
        tmpl = malloc ((size_t) (tmpl_n + 1) * sizeof *tmpl);
        if (!tmpl) { bos_getopt_free (&g); return EXECUTION_FAILURE; }
        for (int i = 0; i < tmpl_n; i++) tmpl[i] = g.operands[i];
        tmpl[tmpl_n] = NULL;
    }
    bos_getopt_free (&g);

    bx_spawn_state spawn_state = { 0 };
    /* GNU: with -a the commands keep xargs' own standard input. */
    spawn_state.stdin_mode = open_tty ? BX_STDIN_TTY
                           : arg_file ? BX_STDIN_KEEP : BX_STDIN_NULL;
    spawn_state.slot_name = slot_var;
#if defined (BX_PRIVATE_SPAWN)
    /* Formatted trace/prompt output and continuing parallel diagnostics
       can invoke application-registered printf conversion callbacks. */
    if (tflag || pflag || max_p > 1) spawn_state.clone_default_scan = -1;
    /* Per-launch slot environments must not reuse a cached snapshot. */
    if (slot_var) spawn_state.clone_default_scan = -1;
#endif
    bx_batch_buffers buffers = { 0 };
    int rc = BX_OK;
    int prompt_error = 0;
    int got_any = 0;
    int too_long = 0;         /* a command line exceeded the byte limit */
    int pool_n = 0, pool_fatal = 0;
    pid_t *pool_pids = NULL;
    char **pool_cmds = NULL;
    sigset_t block_chld, prev_mask;
    int parallel = max_p > 1;
    if (parallel) {
        pool_pids = calloc ((size_t) max_p, sizeof *pool_pids);
        pool_cmds = calloc ((size_t) max_p, sizeof *pool_cmds);
        if (slot_var) spawn_state.slots = calloc ((size_t) max_p, sizeof *spawn_state.slots);
        if (!pool_pids || !pool_cmds || (slot_var && !spawn_state.slots)) {
            free (pool_pids); free (pool_cmds); free (spawn_state.slots); free (tmpl);
            return BX_BAD;
        }
    }
    /* Register restoration before changing the mask, including for Bash
       non-local unwinds. Children receive their separate original/empty
       masks; only this invocation's parent defers SIGCHLD delivery. */
    if (sigprocmask (SIG_SETMASK, NULL, &prev_mask) < 0) {
        builtin_error ("sigprocmask: %s", strerror (errno));
        free (pool_pids); free (pool_cmds); free (tmpl);
        return BX_BAD;
    }
    begin_unwind_frame ("bashxargs-signal-mask");
    add_unwind_protect (bx_restore_signal_mask, &prev_mask);
    add_unwind_protect (bx_spawn_state_cleanup, &spawn_state);
    add_unwind_protect (bx_batch_buffers_cleanup, &buffers);
    add_unwind_protect (bx_mask_interval_cleanup, &spawn_state);
    add_unwind_protect (bx_close_input, &in);
    if (arg_file && strcmp (arg_file, "-") != 0) {
        in = fopen (arg_file, "re");
        if (!in) {
            builtin_error ("Cannot open input file %s: %s", bos_q (arg_file), strerror (errno));
            rc = BX_BAD;
            goto cleanup;
        }
    }
    /* Bash reading its script from this stdin has buffered beyond the
       current command. Give xargs the rest, as a separate GNU xargs would
       read it; the read builtin syncs the same way. */
    if (in == stdin && interactive == 0 && default_buffered_input >= 0 &&
        fd_is_bash_input (0))
        sync_buffered_stream (default_buffered_input);
    if (in == stdin) input_start = ftello (stdin);
    /* -o: GNU opens /dev/tty for each command; failing to open it here
       reports the same error before any command runs. */
    if (open_tty) {
        int tty = open ("/dev/tty", O_RDONLY | O_CLOEXEC);
        if (tty < 0) {
            builtin_error ("'/dev/tty': %s", strerror (errno));
            rc = BX_BAD;
            goto cleanup;
        }
        close (tty);
    }
    if (show_limits)
        bx_show_limits (s_flag, rflag, !arg_file && isatty (0),
                        default_echo ? "echo" : tmpl[0]);
    sigemptyset (&block_chld);
    sigaddset (&block_chld, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &block_chld, NULL) < 0) {
        builtin_error ("sigprocmask: %s", strerror (errno));
        rc = BX_BAD;
        goto cleanup;
    }

    /* GNU xargs refuses a command line whose bytes, counting every argument
       and its terminating NUL, exceed -s SIZE or its 131072-byte buffer. It
       runs the lines already complete, reports "argument line too long" and
       exits 1 rather than launching the oversized command. */
    size_t line_limit = s_flag > 0 ? (size_t) s_flag : bx_default_line_limit ();
    size_t tmpl_bytes = 0;
    for (int i = 0; i < tmpl_n; i++) tmpl_bytes += strlen (tmpl[i]) + 1;
    if (default_echo) tmpl_bytes = sizeof "echo";
    /* GNU checks the size before reading: the command alone must fit. */
    if (s_flag > 0 && (size_t) s_flag < tmpl_bytes) {
        builtin_error ("cannot fit single argument within argument list size limit");
        rc = BX_BAD;
        goto cleanup;
    }

    if (Iflag) {
        /* -I REPL: run CMD once per input, with REPL replaced by the input. */
        char *arg;
        int read_error = 0;
        bx_input_state input = { 0 };
        while ((arg = bx_read_arg (in, delimiter, 1, &read_error, &input)) != NULL) {
            /* -E: with -I a whole input line is compared. */
            if (eof_str && !strcmp (arg, eof_str)) { free (arg); bx_eof_seen = 1; break; }
            got_any = 1;
            char **argv = malloc ((size_t) (tmpl_n + 1) * sizeof *argv);
            if (!argv) { free (arg); break; }
            size_t Ilen = strlen (Iflag);
            size_t alen = strlen (arg);
            for (int i = 0; i < tmpl_n; i++) {
                /* Replace EVERY occurrence of REPL in tmpl[i] with arg.
                   GNU xargs parity: `-I X echo a-X-b-X` with input "foo"
                   yields "echo a-foo-b-foo", not "echo a-foo-b-X". The
                   scan advances past each substitution so a REPL byte
                   that appears inside the input itself does NOT trigger
                   re-substitution (also GNU parity).  Empty REPL → no
                   substitution (avoids an infinite strstr loop and keeps
                   the diagnostic clean; GNU xargs rejects it as "command
                   too long"). */
                if (Ilen == 0) {
                    argv[i] = strdup (tmpl[i]);
                    continue;
                }
                const char *src = tmpl[i];
                size_t nocc = 0;
                const char *scan = src;
                const char *hit;
                while ((hit = strstr (scan, Iflag)) != NULL) {
                    nocc++;
                    scan = hit + Ilen;
                }
                if (nocc == 0) {
                    argv[i] = strdup (tmpl[i]);
                    continue;
                }
                size_t outlen = strlen (src) + nocc * alen - nocc * Ilen;
                char *out = malloc (outlen + 1);
                if (!out) {
                    /* Allocation failure: fall back to template-as-is
                       so the run continues; the missing substitution
                       will surface as a child error. */
                    argv[i] = strdup (tmpl[i]);
                    continue;
                }
                const char *p = src;
                char *o = out;
                while ((hit = strstr (p, Iflag)) != NULL) {
                    size_t lhs = (size_t) (hit - p);
                    memcpy (o, p, lhs); o += lhs;
                    memcpy (o, arg, alen); o += alen;
                    p = hit + Ilen;
                }
                memcpy (o, p, strlen (p) + 1);
                argv[i] = out;
            }
            argv[tmpl_n] = NULL;
            size_t line_bytes = 0;
            for (int i = 0; i < tmpl_n; i++) line_bytes += (argv[i] ? strlen (argv[i]) : 0) + 1;
            if (line_bytes > line_limit) {
                /* -I implies -x. */
                builtin_error ("argument list too long");
                too_long = 1;
                for (int i = 0; i < tmpl_n; i++) free (argv[i]);
                free (argv);
                free (arg);
                break;
            }
            int r = BX_OK;
            if (!pflag || bx_prompt_yes (argv, tmpl_n, &prompt_error)) {
                if (parallel) {
                    while (pool_n >= max_p) {
                        r = bx_wait_one (pool_pids, pool_cmds, &pool_n, &pool_fatal, &spawn_state);
                        rc = bx_fold (rc, r);
                        bx_gnu_note (&spawn_state, r, 0, 0);
                        if (pool_fatal) break;
                    }
                    if (!pool_fatal) {
                        bx_pick_slot (&spawn_state, pool_n);
                        pid_t pid = bx_spawn (argv, tmpl_n, tflag && !pflag, &spawn_state);
                        if (pid < 0) { r = pid == -1 ? BX_BAD : (int) -pid; rc = bx_fold (rc, r); }
                        else bx_record_spawn (pid, argv[0], pool_pids, pool_cmds,
                                              &pool_n, &spawn_state);
                    }
                } else {
                    r = bx_run (argv, tmpl_n, tflag && !pflag, &spawn_state, &prev_mask);
                    rc = bx_fold (rc, r);
                    bx_gnu_note (&spawn_state, r, 1, 0);
                }
            }
            if (spawn_state.mask_error) bx_mask_interval_cleanup (&spawn_state);
            for (int i = 0; i < tmpl_n; i++) free (argv[i]);
            free (argv);
            free (arg);
            if (prompt_error || spawn_state.untraced) { rc = BX_BAD; goto cleanup; }
            if (spawn_state.mask_error) { rc = BX_BAD; goto cleanup; }
            /* GNU xargs aborts after a fatal child (signaled, 255, or
               exec failure). Drop the rest of stdin and stop. */
            if (bx_is_fatal (r) || pool_fatal) {
                stop = bx_is_stop_status (r) ? BX_STOP_FATAL : BX_STOP_ERROR;
                break;
            }
        }
        if (stop == BX_STOP_FATAL && !parallel && input_start >= 0) {
            bx_read_on_config roc = { delimiter, 0, 0, 0, eof_str, Iflag, tmpl,
                                    tmpl_n, 0, tmpl_bytes, line_limit, (size_t) -1,
                                    (size_t) -1 };
            bx_arg_buffer storage = { 0 };
            int block = bx_gnu_read_on (in, &roc, &storage, &input, 0);
            free (storage.data);
            bx_seek_to = bx_gnu_offset (in, input_start, block);
            seek_decided = 1;
        }
        if (too_long) stop = BX_STOP_ERROR;
        if (read_error) {
            stop = BX_STOP_ERROR;
            if (bx_report_read_error (&spawn_state, read_error) < 0) {
                rc = BX_BAD;
                goto cleanup;
            }
            rc = bx_fold (rc, BX_BAD);
        }
    } else {
        /* Batch mode: collect args up to max_n (or per-batch byte limit).
           The command line is at most -s SIZE or GNU's default buffer
           (line_limit). The accumulator (`batch_bytes`) tracks input-arg
           bytes only, so the template overhead (sum of strlen(tmpl[i])+1)
           is subtracted once up front. If the template already meets or
           exceeds the limit, no input can fit — each argument is then
           "argument line too long", as in GNU. */
        size_t cap_bytes = tmpl_bytes < line_limit ? line_limit - tmpl_bytes : 0;
        size_t exec_room = bx_exec_room (tmpl_bytes, tmpl_n, slot_var);
        /* GNU also caps the words of a command line, whatever -x or -L
           say: the argument limit less 2048 bytes and the environment,
           over the pointer size, less 2. */
        long arg_room = bx_arg_max () - 2048 - bx_env_bytes ();
        size_t max_args = arg_room / (long) sizeof (char *) > tmpl_n + 3
                          ? (size_t) (arg_room / (long) sizeof (char *)) - 2
                          : (size_t) tmpl_n + 1;

        size_t batch_n = 0;
        size_t batch_bytes = 0;
        /* Build argv = template + batch, then launch it. */
#define BX_LAUNCH_BATCH() \
        (bx_batch_argv (&buffers, tmpl_n, batch_n), \
         bx_launch_batch (buffers.argv, tmpl_n + (int) batch_n, tmpl_n, pflag, tflag, \
                          &prompt_error, max_p, pool_pids, pool_cmds, &pool_n, \
                          &pool_fatal, &spawn_state, &prev_mask, &rc))
        size_t batch_line = 0, arg_line = 0;
        bx_input_state input = { 0 };
        if (bx_batch_reserve (&buffers, 64, tmpl_n) < 0) {
            rc = BX_BAD;
            goto cleanup;
        }
        for (int i = 0; i < tmpl_n; i++) buffers.argv[i] = tmpl[i];
        char *arg;
        int read_error = 0;
        int aborted_fatal = 0;
        size_t held = 0;        /* -s: bytes of an argument read for the next batch */
        /* Each argument is read into the lookahead slot; one that does not
           fit -s runs the preceding batch first. A batch completed by -n or
           -L runs as soon as its last argument is read. Swapping the slot's
           storage with each batch slot reuses argument capacities without
           copying bytes or overwriting the batch being launched. */
        while ((arg = bx_read_arg_into (in, delimiter, 0, &read_error,
                                       &buffers.lookahead,
                                       bx_plain_span_allowed (&spawn_state),
                                       &input, &arg_line)) != NULL) {
            /* -E: GNU compares each unquoted item and stops reading there. */
            if (eof_str && !strcmp (arg, eof_str)) { bx_eof_seen = 1; break; }
            got_any = 1;
            size_t alen = strlen (arg) + 1;
            int flush = 0;
            if (max_n > 0 && (int) batch_n >= max_n) flush = 1;
            if (max_l > 0 && batch_n > 0 &&
                arg_line - batch_line >= (size_t) max_l) flush = 1;
            /* -L implies GNU's -x; -x keeps an -n batch whole: do not
               split a batch to fit -s. */
            if (batch_n > 0 && (size_t) tmpl_n + batch_n + 1 > max_args) flush = 1;
            if ((max_l > 0 || (xflag && max_n > 0)) && !flush && batch_n > 0 &&
                batch_bytes + alen > cap_bytes) {
                if (bx_end_mask_interval (&spawn_state) < 0) {
                    rc = BX_BAD;
                    goto cleanup;
                }
                builtin_error ("argument list too long");
                too_long = 1;
                batch_n = 0;
                break;
            }
            if (batch_n > 0 && batch_bytes + alen > cap_bytes) flush = 1;
            /* Under a small stack limit the pointers can overflow exec
               first: run the batch before this argument too. A batch that
               -L or -x keeps whole is instead halved if exec fails, as GNU
               does. */
            if (batch_n > 0 && !(max_l > 0 || (xflag && max_n > 0)) &&
                bx_exceeds_exec_room (batch_bytes + alen, batch_n + 1, exec_room))
                flush = 1;
            if (flush) {
                /* -s: the batch is full only now that this argument does
                   not fit; -n and -L batches already ran below. */
                int r = BX_LAUNCH_BATCH ();
                batch_n = 0; batch_bytes = 0;
                if (prompt_error || spawn_state.untraced) { rc = BX_BAD; goto cleanup; }
                if (spawn_state.mask_error) { rc = BX_BAD; goto cleanup; }
                if (bx_is_fatal (r) || pool_fatal) {
                    stop = bx_is_stop_status (r) ? BX_STOP_FATAL : BX_STOP_ERROR;
                    aborted_fatal = 1;
                    held = alen;
                    break;
                }
                if (spawn_state.exec_too_big) { aborted_fatal = too_long = 1; break; }
            }
            /* The batch before it has already run. Stop without launching. */
            if (tmpl_bytes + alen > line_limit) {
                builtin_error ("argument line too long");
                too_long = 1;
                break;
            }
            if (batch_n >= buffers.capacity) {
                if (bx_batch_reserve (&buffers, buffers.capacity * 2, tmpl_n) < 0) {
                    rc = BX_BAD;
                    goto cleanup;
                }
            }
            if (batch_n == 0) batch_line = arg_line;
            bx_arg_buffer spare = buffers.args[batch_n];
            buffers.args[batch_n++] = buffers.lookahead;
            /* Retain the small initial allocation, but do not let large
               arguments accumulate spare capacity across later batches. */
            if (spare.capacity > 64) {
                free (spare.data);
                spare.data = NULL;
                spare.capacity = 0;
            }
            buffers.lookahead = spare;
            batch_bytes += alen;
            /* A batch that -n or -L has completed runs before the next
               read, as GNU xargs does: a command must not wait for input
               that a slow writer has not sent yet. */
            if ((max_n > 0 && (int) batch_n >= max_n) ||
                (max_l > 0 && input.line - batch_line >= (size_t) max_l)) {
                int r = BX_LAUNCH_BATCH ();
                batch_n = 0; batch_bytes = 0;
                if (prompt_error || spawn_state.untraced) { rc = BX_BAD; goto cleanup; }
                if (spawn_state.mask_error) { rc = BX_BAD; goto cleanup; }
                if (bx_is_fatal (r) || pool_fatal) {
                    stop = bx_is_stop_status (r) ? BX_STOP_FATAL : BX_STOP_ERROR;
                    aborted_fatal = 1;
                    break;
                }
                if (spawn_state.exec_too_big) { aborted_fatal = too_long = 1; break; }
            }
        }
        if (stop == BX_STOP_FATAL && !parallel && input_start >= 0) {
            bx_read_on_config roc = { delimiter, max_n, max_l, xflag, eof_str, NULL,
                                    tmpl, tmpl_n, cap_bytes, tmpl_bytes, line_limit,
                                    exec_room, max_args };
            int block = bx_gnu_read_on (in, &roc, &buffers.lookahead, &input, held);
            bx_seek_to = bx_gnu_offset (in, input_start, block);
            seek_decided = 1;
        }
        if (too_long) stop = BX_STOP_ERROR;
        if (read_error) {
            stop = BX_STOP_ERROR;
            if (bx_report_read_error (&spawn_state, read_error) < 0) {
                rc = BX_BAD;
                goto cleanup;
            }
            rc = bx_fold (rc, BX_BAD);
        }
        /* GNU -L only runs complete logical batches after a parse error,
           and -x drops the incomplete batch too (complete -n batches have
           already run). Otherwise the successfully parsed words still run. */
        if (read_error && (xflag || (max_l > 0 &&
                                     input.line - batch_line < (size_t) max_l)))
            batch_n = 0;
        /* Final flush — only if we didn't abort on a fatal child. GNU
           waits for a last serial command only while exiting. */
        if (!aborted_fatal && batch_n > 0) {
            int r = BX_LAUNCH_BATCH ();
            if (!parallel && bx_is_stop_status (r)) spawn_state.gnu_nested = 1;
            if (spawn_state.exec_too_big) { too_long = 1; stop = BX_STOP_ERROR; }
        }
#undef BX_LAUNCH_BATCH
    }

    if (prompt_error || spawn_state.untraced) { rc = BX_BAD; goto cleanup; }

    /* A successful empty read runs CMD once unless -r or -I suppresses it.
       A parse error must not fall through to an empty-input invocation. */
    if (!got_any && !rflag && !Iflag && rc == BX_OK) {
        char **argv = malloc ((size_t) (tmpl_n + 1) * sizeof *argv);
        if (!argv) { rc = bx_fold (rc, BX_BAD); goto cleanup; }
        for (int i = 0; i < tmpl_n; i++) argv[i] = tmpl[i];
        argv[tmpl_n] = NULL;
        int r = BX_OK;
        if (!pflag || bx_prompt_yes (argv, tmpl_n, &prompt_error)) {
            /* The existing no-input parallel case runs synchronously
               with the pool's SIGCHLD guard included in its child mask. */
            sigset_t once_mask = prev_mask;
            if (parallel) sigaddset (&once_mask, SIGCHLD);
            r = bx_run (argv, tmpl_n, tflag && !pflag, &spawn_state, &once_mask);
            rc = bx_fold (rc, r);
            bx_gnu_note (&spawn_state, r, 1, 0);
            if (bx_is_stop_status (r)) spawn_state.gnu_nested = 1;
        }
        if (spawn_state.mask_error) bx_mask_interval_cleanup (&spawn_state);
        free (argv);
        if (prompt_error || spawn_state.untraced) rc = BX_BAD;
    }

cleanup:
    bx_mask_interval_cleanup (&spawn_state);
    if (bx_input_errno) {
        int saved = bx_input_errno;
        bx_input_errno = 0;
        if (in) clearerr (in);
        builtin_error ("error closing file: %s", strerror (saved));
        rc = bx_fold (rc == BX_BAD ? BX_OK : rc, BX_BAD);
    }
    if (spawn_state.mask_error) rc = BX_BAD;
    if (parallel && spawn_state.mask_error) {
        /* A transient-mask failure may follow a successful launch. Reap
           every recorded child without allocation or formatted diagnostics;
           missing command metadata in this path is intentional. */
        while (pool_n > 0) {
            int status;
            pool_n--;
            while (bos_waitpid (pool_pids[pool_n], &status, 0) < 0 && errno == EINTR) { }
            if (pool_cmds[pool_n]) free (pool_cmds[pool_n]);
        }
    } else while (parallel && pool_n > 0) {
        int r = bx_wait_one (pool_pids, pool_cmds, &pool_n, &pool_fatal, &spawn_state);
        rc = bx_fold (rc, r);
        bx_gnu_note (&spawn_state, r, 0, 1);
    }
    if (parallel) {
        free (pool_pids);
        free (pool_cmds);
        free (spawn_state.slots);
        spawn_state.slots = NULL;
    }

    /* GNU exits 1 at once; here the commands already started were waited
       for. A command's failure makes it 123, as GNU's exit-time wait does. */
    if (too_long) rc = bx_fold (rc == BX_BAD ? BX_OK : rc, BX_BAD);
    if (default_echo) free (tmpl); else free (tmpl);
    /* Still blocked: Bash handles it once the mask is restored. */
    if (spawn_state.sigchld_taken) raise (SIGCHLD);
    /* GNU's exit-time wait collects the commands still running. A 255 or
       signal there exits again, through its stdin repositioning. Otherwise
       a status the exit value did not already carry makes it _exit with
       stdin unrepositioned: at the end of input a failure only the last
       wait saw; after an error any failure; any 255 or signal stop. */
    if (!seek_decided && input_start >= 0) {
        int block;
        if (spawn_state.gnu_nested) block = 0;
        else if (spawn_state.gnu_fatal) block = 1;
        else if (stop == BX_STOP_END)
            block = !spawn_state.gnu_fail && spawn_state.gnu_tail;
        else block = spawn_state.gnu_fail || spawn_state.gnu_tail;
        bx_seek_to = bx_gnu_offset (in, input_start, block);
    }
    run_unwind_frame ("bashxargs-signal-mask");
    return rc;
}

char *xargs_doc[] = {
    "Run an enabled builtin or external command for each argument batch.",
    "Build and run command lines from stdin.",
    "",
    "    xargs [-0rtpox] [-a FILE] [-E EOF] [-d DELIM] [-n MAX] [-L MAX]",
    "              [-P MAX] [-s SIZE] [-I REPL] [--process-slot-var=NAME]",
    "              [--show-limits] [CMD [ARG...]]",
    "    xargs --help | --version",
    "",
    "    -d DELIM, --delimiter=DELIM  split literal items at the given byte",
    "    -0        NUL-separated input (pair with `find -print0`)",
    "    -r        no-run-if-empty",
    "    -t        echo command before run",
    "    -p        prompt before run (yes/no)",
    "    -n MAX    max args per invocation",
    "    -L MAX    max nonblank logical input lines per invocation",
    "              (-l[MAX] is the old form; MAX defaults to 1)",
    "    -P MAX    run up to MAX invocations in parallel (0: up to 1024)",
    "    -s SIZE   max command-line bytes per invocation (POSIX/GNU)",
    "    -I REPL   substitute REPL with input arg; run once per input",
    "              (-i[REPL], --replace[=REPL] is the old form; REPL: {})",
    "    -x        exit if an -n batch does not fit in the -s size",
    "    -a FILE, --arg-file=FILE  read items from FILE, not standard input;",
    "              the commands keep the standard input (else /dev/null)",
    "    -E EOF    stop at an input item (with -I, a line) equal to EOF;",
    "              -e[EOF], --eof[=EOF] is the old form (no EOF: none)",
    "    -o, --open-tty  reopen /dev/tty as each command's standard input",
    "    --process-slot-var=NAME  set NAME to the command's -P slot number",
    "    --show-limits  report the command-line length limits on stderr",
    "",
    "Usage errors exit 1, as in GNU findutils.",
    (char *)NULL
};

struct builtin bashxargs_struct = {
    "bashxargs",
    xargs_builtin,
    BUILTIN_ENABLED,
    xargs_doc,
    "xargs [-0rtpox] [-a FILE] [-E EOF] [-d DELIM] [-n MAX] [-L MAX] [-P MAX] [-s SIZE] [-I REPL] [--process-slot-var=NAME] [--show-limits] [CMD [ARG...]]",
    0
};
