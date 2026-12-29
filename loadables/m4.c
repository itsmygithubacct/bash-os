/* SPDX-License-Identifier: MIT */
/* m4: the macro processor. Written for bash-os from POSIX, the descriptions
   of the builtins in the manual of GNU m4 and the observed behaviour of
   version 1.4.19.

   What is read next is on a stack (m4_input) of files, texts and builtins:
   the expansion of a macro is put on top and read again. The arguments of
   the calls that are being read lie one after another in m4_store. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include <ctype.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include "regex-any.h"
#include <sys/resource.h>

enum { M4_FAILED = 1, M4_VERSION_WRONG = 63, M4_NAMES = 4096 };

/* ---- texts that grow ---- */

struct m4_text { char *at; size_t size, room; };

static void
m4_room (struct m4_text *t, size_t more)
{
    if (t->room - t->size <= more)
        t->at = xrealloc (t->at, t->room = (t->size + more) * 2 + 64);
}

static inline void
m4_add_char (struct m4_text *t, char c)
{
    m4_room (t, 1);
    t->at[t->size++] = c;
}

static void
m4_add_bytes (struct m4_text *t, const char *from, size_t n)
{
    m4_room (t, n);
    memcpy (t->at + t->size, from, n);
    t->size += n;
}

static void
m4_add (struct m4_text *t, const char *text)
{
    m4_add_bytes (t, text, strlen (text));
}

/* ---- state ---- */

struct m4_call;
typedef void m4_does (struct m4_call *);

/* Only with arguments; not in the traditional mode; an argument can be a
   builtin. */
enum { M4_NEEDS_ARGUMENTS = 1, M4_EXTENSION = 2, M4_TAKES_BUILTINS = 4 };

struct m4_builtin { const char *name; m4_does *does; int flags; };

struct m4_def {
    struct m4_def *below;               /* what pushdef covered */
    const struct m4_builtin *builtin;   /* or a text */
    char *text;
    size_t size;
    int held;                           /* by the stack and by calls */
};

struct m4_name {
    struct m4_name *next;               /* with the same hash */
    struct m4_def *def;                 /* NULL: not defined */
    int traced;
    char name[];
};

struct m4_source {
    struct m4_source *below;
    const struct m4_builtin *builtin;   /* the value of a builtin, given once */
    char *text;
    size_t at, size;
    const char *file;                   /* where this is from */
    long line;
    int new_line;                       /* the next character begins a line */
    int fd;                             /* -1: only TEXT */
    int is_file, failed;
    int before_end;                     /* a file ended when this was put here */
};

struct m4_arg { size_t at, size; const struct m4_builtin *builtin; };

struct m4_call {
    const char *name;
    int argc;                           /* with the name */
    struct m4_arg *args;                /* of number 1 and up */
};

struct m4_diversion { struct m4_diversion *next; int number; struct m4_text text; };

static struct m4_name *m4_names[M4_NAMES];
static struct m4_source *m4_input;
static const char *m4_file = "";        /* where the last token began */
static long m4_line;
static struct m4_text m4_store, m4_result, m4_token;
static const struct m4_builtin *m4_result_builtin;
static struct m4_arg *m4_args;
static size_t m4_arg_count, m4_arg_room;
static char *m4_left, *m4_right, *m4_comment, *m4_comment_end;     /* the quotes and the comment signs */
static size_t m4_left_size, m4_right_size, m4_comment_size, m4_comment_end_size;
static struct m4_diversion *m4_diversions, *m4_diverted;
static int m4_divert_to;
static struct m4_source *m4_wrapped;    /* what m4wrap has left for the end */
static int m4_status, m4_quiet, m4_fatal, m4_traditional, m4_prefix, m4_sync, m4_shell_status, m4_unbuffered;
static long m4_depth, m4_most_depth, m4_calls;
static const char **m4_folders;
static size_t m4_folder_count;
static const char *m4_odd;              /* definitions with this are worth a warning */
static const char *m4_stack_end;

enum { M4_SHOW_ARGS = 1, M4_SHOW_EXPANSION = 2, M4_SHOW_QUOTES = 4, M4_SHOW_ALL = 8, M4_SHOW_LINE = 16,
       M4_SHOW_FILE = 32, M4_SHOW_PATH = 64, M4_SHOW_CALL = 128, M4_SHOW_INPUT = 256, M4_SHOW_ID = 512 };
static int m4_debug;
static long m4_debug_width;
static FILE *m4_debug_to;

static struct m4_text m4_ended;         /* what to say with -d when a file has ended */
static int m4_file_ended;

/* ---- messages ---- */

static void m4_end (int status);

__attribute__ ((format (printf, 2, 0))) static void
m4_tell (int warning, const char *form, va_list args)
{
    fflush (stdout);
    if (m4_file && *m4_file)
        fprintf (stderr, "m4:%s:%ld: ", m4_file, m4_line);
    else
        fputs ("m4: ", stderr);
    vfprintf (stderr, form, args);
    putc ('\n', stderr);
    fflush (stderr);
    if (!warning || m4_fatal)
        m4_status = M4_FAILED;
    if (m4_fatal > 1)
        m4_end (M4_FAILED);
}

__attribute__ ((format (printf, 1, 2))) static void
m4_warn (const char *form, ...)
{
    va_list args;
    va_start (args, form);
    m4_tell (1, form, args);
    va_end (args);
}

__attribute__ ((format (printf, 1, 2))) static void
m4_error (const char *form, ...)
{
    va_list args;
    va_start (args, form);
    m4_tell (0, form, args);
    va_end (args);
}

/* The input ends where it must not, or something else that is the end. */
__attribute__ ((noreturn)) static void
m4_die (const char *file, long line, const char *what)
{
    m4_file = file;
    m4_line = line;
    m4_error ("%s", what);
    m4_end (M4_FAILED);
    exit (M4_FAILED);
}

/* ---- names ---- */

static struct m4_name *
m4_look_up (const char *name, int make)
{
    unsigned hash = 5381;
    for (const char *p = name; *p; p++)
        hash = hash * 33 ^ (unsigned char) *p;
    struct m4_name **at = &m4_names[hash % M4_NAMES];
    for (; *at; at = &(*at)->next)
        if (!strcmp ((*at)->name, name))
            return *at;
    if (!make)
        return NULL;
    size_t n = strlen (name) + 1;
    struct m4_name *s = *at = xmalloc (sizeof *s + n);
    memset (s, 0, sizeof *s);
    memcpy (s->name, name, n);
    return s;
}

static struct m4_name *
m4_defined (const char *name)
{
    struct m4_name *s = m4_look_up (name, 0);
    return s && s->def ? s : NULL;
}

static void
m4_let_go (struct m4_def *d)
{
    if (--d->held)
        return;
    free (d->text);
    free (d);
}

static void
m4_pop (struct m4_name *s)
{
    struct m4_def *d = s->def;
    s->def = d->below;
    m4_let_go (d);
}

/* Define NAME as TEXT, or as BUILTIN; PUSH keeps what it was. */
static void
m4_define (const char *name, const char *text, size_t size, const struct m4_builtin *builtin, int push)
{
    struct m4_name *s = m4_look_up (name, 1);
    struct m4_def *d = xmalloc (sizeof *d);
    memset (d, 0, sizeof *d);
    d->held = 1;
    d->builtin = builtin;
    if (!builtin) {
        d->text = xmalloc (size + 1);
        memcpy (d->text, text, size);
        d->text[size] = 0;
        d->size = size;
    }
    if (s->def && !push)
        m4_pop (s);
    d->below = s->def;
    s->def = d;
}

/* ---- the output ---- */

static int m4_line_begins = 1;
static long m4_line_written = -1;

static void
m4_put_plain (const char *text, size_t n)
{
    if (m4_divert_to < 0 || !n)
        return;
    if (m4_diverted)
        m4_add_bytes (&m4_diverted->text, text, n);
    else {
        fwrite (text, 1, n, stdout);
        if (m4_unbuffered)
            fflush (stdout);
    }
}

/* Write what was read at LINE, and tell with -s where that is. */
static void
m4_put (const char *text, size_t n, long line)
{
    if (!n || m4_divert_to < 0)
        return;
    if (!m4_sync) {
        m4_put_plain (text, n);
        return;
    }
    if (m4_line_begins) {
        m4_line_begins = 0;
        if (++m4_line_written != line) {
            char *say;
            int size = m4_line_written < 1 && *m4_file ? asprintf (&say, "#line %ld \"%s\"\n", line, m4_file)
                                                       : asprintf (&say, "#line %ld\n", line);
            if (size > 0) {
                m4_put_plain (say, size);
                free (say);
            }
            m4_line_written = line;
        }
    }
    for (size_t i = 0; i < n; i++) {
        if (m4_line_begins) {
            m4_line_begins = 0;
            m4_line_written++;
        }
        m4_line_begins = text[i] == '\n';
    }
    m4_put_plain (text, n);
}

static struct m4_diversion **
m4_find_diversion (int number)
{
    struct m4_diversion **d = &m4_diversions;
    while (*d && (*d)->number < number)
        d = &(*d)->next;
    return d;
}

static void
m4_divert (int number)
{
    if (number == m4_divert_to)
        return;
    m4_divert_to = number;
    m4_line_written = -1;
    m4_diverted = NULL;
    if (number <= 0)
        return;
    struct m4_diversion **d = m4_find_diversion (number);
    if (!*d || (*d)->number != number) {
        struct m4_diversion *new = xmalloc (sizeof *new);
        memset (new, 0, sizeof *new);
        new->number = number;
        new->next = *d;
        *d = new;
    }
    m4_diverted = *d;
}

/* Bring back the text of diversion NUMBER, or of all. */
static void
m4_undivert (int number, int all)
{
    for (struct m4_diversion **d = &m4_diversions; *d;) {
        struct m4_diversion *this = *d;
        if (this == m4_diverted || (!all && this->number != number)) {
            d = &this->next;
            continue;
        }
        *d = this->next;
        if (this->text.size) {
            m4_put_plain (this->text.at, this->text.size);
            m4_line_written = -1;
            m4_line_begins = 1;
        }
        free (this->text.at);
        free (this);
    }
}

__attribute__ ((noreturn)) static void
m4_leave (int status)
{
    if (ferror (stdout) || fflush (stdout) || close (1) < 0) {
        fprintf (stderr, "m4: write error: %s\n", strerror (errno));
        status = status ? status : M4_FAILED;
    }
    if (m4_debug_to && m4_debug_to != stderr)
        fclose (m4_debug_to);
    fflush (stderr);
    _exit (status);
}

static void
m4_end (int status)
{
    m4_leave (status);
}

/* ---- tracing ---- */

static struct m4_text *m4_trace_into;   /* the line of a call, written after the call */

__attribute__ ((format (printf, 1, 2))) static void
m4_trace (const char *form, ...)
{
    char *text;
    va_list args;
    va_start (args, form);
    if (m4_trace_into && vasprintf (&text, form, args) >= 0) {
        m4_add (m4_trace_into, text);
        free (text);
    } else if (m4_debug_to)
        vfprintf (m4_debug_to, form, args);
    va_end (args);
}

static void
m4_trace_head (const char *what)
{
    fflush (stdout);
    m4_trace ("%s:", what);
    if (m4_debug & M4_SHOW_FILE && *m4_file)
        m4_trace ("%s:", m4_file);
    if (m4_debug & M4_SHOW_LINE && *m4_file)
        m4_trace ("%ld:", m4_line);
    m4_trace (" ");
}

static void
m4_trace_text (const char *text, size_t size)
{
    int quotes = m4_debug & M4_SHOW_QUOTES, more = m4_debug_width > 0 && size >= (size_t) m4_debug_width;
    m4_trace ("%s%.*s%s%s", quotes ? m4_left : "", more ? (int) m4_debug_width : (int) size, text, more ? "..." : "",
              quotes ? m4_right : "");
}

static void
m4_trace_call (const char *name, long id)
{
    m4_trace_head ("m4trace");
    m4_trace ("-%ld- ", m4_depth);
    if (m4_debug & M4_SHOW_ID)
        m4_trace ("id %ld: ", id);
    m4_trace ("%s", name);
}

/* The flags of -d and debugmode; -1 when they are wrong. */
static int
m4_debug_flags (const char *text)
{
    static const char letters[] = "aeqtlfpcix";
    int flags = 0;
    if (!text || !*text)
        return M4_SHOW_ARGS | M4_SHOW_EXPANSION | M4_SHOW_QUOTES;
    for (; *text; text++) {
        const char *which = strchr (letters, *text);
        if (*text == 'V')
            flags |= 1023;
        else if (which)
            flags |= 1 << (which - letters);
        else
            return -1;
    }
    return flags;
}

/* ---- the input ---- */

static void
m4_drop_source (void)
{
    struct m4_source *s = m4_input;
    m4_input = s->below;
    if (s->is_file && m4_debug & M4_SHOW_INPUT) {
        const char *file = m4_file;
        long line = m4_line;
        m4_trace_into = &m4_ended;      /* said when the next token is read */
        m4_file = s->file;
        m4_line = s->line + s->new_line;
        m4_trace_head ("m4debug");
        if (m4_input)
            m4_trace ("input reverted to %s, line %ld\n", m4_input->file, m4_input->line);
        else
            m4_trace ("input exhausted\n");
        m4_trace_into = NULL;
        m4_file = file;
        m4_line = line;
    }
    if (s->is_file) {
        if (s->failed)
            m4_status = M4_FAILED;
        if (s->fd > 0)
            close (s->fd);
        m4_file_ended = 1;
    }
    free (s->text);
    free (s);
}

/* More of a file; 0 at its end. */
static int
m4_fill (struct m4_source *s)
{
    if (!s->text)
        s->text = xmalloc (1 << 16);
    ssize_t n = mu_read (s->fd, s->text, 1 << 16);
    if (n < 0) {
        m4_file = s->file;
        m4_line = s->line;
        m4_error ("read error");
        s->failed = 1;
    }
    s->at = 0;
    s->size = n > 0 ? n : 0;
    if (n <= 0)
        s->is_file = 2;                 /* do not read again */
    return n > 0;
}

/* The next character without taking it, -1 at the end, -2 for a builtin. */
static int
m4_peek (void)
{
    for (;;) {
        struct m4_source *s = m4_input;
        if (!s)
            return -1;
        if (s->builtin)
            return -2;
        if (s->at < s->size)
            return (unsigned char) s->text[s->at];
        if (s->is_file == 1 && m4_fill (s))
            continue;
        m4_drop_source ();
    }
}

/* Take the character that m4_peek gave. */
static inline int
m4_take (void)
{
    struct m4_source *s = m4_input;
    int c = (unsigned char) s->text[s->at++];
    if (s->new_line) {
        s->new_line = 0;
        s->line++;
    }
    if (c == '\n' && s->is_file)
        s->new_line = 1;
    return c;
}

/* Take all up to the character A or B, or what there is of it. */
static void
m4_take_until (struct m4_text *to, char a, char b)
{
    struct m4_source *s = m4_input;
    if (!s || s->at >= s->size)
        return;
    const char *from = s->text + s->at, *end = s->text + s->size, *p = from;
    long lines = 0;
    for (; p < end && *p != a && *p != b && *p; p++)
        lines += *p == '\n';
    if (p == from)
        return;
    m4_add_bytes (to, from, p - from);
    s->at += p - from;
    if (s->is_file) {
        s->line += lines + s->new_line - (p[-1] == '\n');
        s->new_line = p[-1] == '\n';
    }
}

static struct m4_source *
m4_new_source (const char *file, long line)
{
    struct m4_source *s = xmalloc (sizeof *s);
    memset (s, 0, sizeof *s);
    s->fd = -1;
    s->file = file;
    s->line = line;
    s->below = m4_input;
    m4_input = s;
    return s;
}

/* Read TEXT, which is freed later, before what is there. */
static void
m4_push_text (char *text, size_t size, const char *file, long line)
{
    while (m4_input && !m4_input->is_file && !m4_input->builtin && m4_input->at >= m4_input->size)
        m4_drop_source ();
    struct m4_source *s = m4_new_source (file, line);
    s->text = text;
    s->size = size;
    s->before_end = m4_file_ended;
}

static void
m4_push_file (int fd, const char *name)
{
    if (m4_debug & M4_SHOW_INPUT) {
        m4_trace_head ("m4debug");
        m4_trace ("input read from %s\n", name);
    }
    struct m4_source *s = m4_new_source (savestring (name), 1);
    s->fd = fd;
    s->is_file = 1;
    m4_line_written = -1;
}

/* Is TEXT next? Then TAKE it. */
static int
m4_match (const char *text, size_t size, int take)
{
    if (!size || m4_peek () != (unsigned char) *text)
        return 0;
    if (size == 1) {
        if (take)
            m4_take ();
        return 1;
    }
    struct m4_source *s = m4_input;
    if (s->size - s->at >= size) {      /* all of it is here */
        if (memcmp (s->text + s->at, text, size))
            return 0;
        for (size_t i = 0; i < size && take; i++)
            m4_take ();
        return 1;
    }
    const char *file = s->file;
    long line = s->line + s->new_line;
    size_t n = 0;
    while (n < size && m4_peek () == (unsigned char) text[n]) {
        m4_take ();
        n++;
    }
    if (n == size && take)
        return 1;
    char *back = xmalloc (n + 1);
    memcpy (back, text, n);
    m4_push_text (back, n, file, line);
    return n == size;
}

/* Does the list of arguments of a call begin here? */
static int
m4_at_list (void)
{
    return m4_peek () == '(' && !m4_match (m4_comment, m4_comment_size, 0) && !m4_match (m4_left, m4_left_size, 0);
}

/* What the end of a file has changed. */
static void
m4_show_ended (void)
{
    if (!m4_file_ended || (m4_input && m4_input->before_end))
        return;
    m4_file_ended = 0;
    m4_line_written = -1;
    if (m4_ended.size) {
        fflush (stdout);
        m4_trace ("%.*s", (int) m4_ended.size, m4_ended.at);
    }
    m4_ended.size = 0;
}

/* A quoted text or a comment ends where it has a NUL. */
static void
m4_cut_token (void)
{
    if (m4_token.size)
        m4_token.size = strnlen (m4_token.at, m4_token.size);
}

enum m4_kind { M4_EOF, M4_WORD, M4_STRING, M4_CHAR, M4_BUILTIN };

/* Read a token into m4_token. The place where it begins becomes the current
   one. */
static enum m4_kind
m4_next (const struct m4_builtin **builtin)
{
    int c = m4_peek ();
    m4_token.size = 0;
    m4_show_ended ();
    if (c == -1)
        return M4_EOF;
    m4_file = m4_input->file;
    m4_line = m4_input->line + m4_input->new_line;
    if (c == -2) {
        *builtin = m4_input->builtin;
        m4_input->builtin = NULL;
        m4_drop_source ();
        return M4_BUILTIN;
    }
    const char *file = m4_file;
    long line = m4_line;
    if (m4_match (m4_comment, m4_comment_size, 1)) {
        m4_add_bytes (&m4_token, m4_comment, m4_comment_size);
        while (!m4_match (m4_comment_end, m4_comment_end_size, 1)) {
            c = m4_peek ();
            m4_show_ended ();
            if (c == -1)
                m4_die (file, line, "ERROR: end of file in comment");
            if (c == -2)
                m4_input->builtin = NULL;
            else
                m4_add_char (&m4_token, m4_take ());
        }
        m4_add_bytes (&m4_token, m4_comment_end, m4_comment_end_size);
        m4_cut_token ();
        return M4_STRING;
    }
    if (isalpha (c) || c == '_') {
        do
            m4_add_char (&m4_token, m4_take ());
        while ((c = m4_peek ()) >= 0 && (isalnum (c) || c == '_'));
        m4_token.at[m4_token.size] = 0;
        return M4_WORD;
    }
    if (m4_match (m4_left, m4_left_size, 1)) {
        for (int deep = 1;;) {
            m4_take_until (&m4_token, *m4_left, *m4_right);
            if (m4_match (m4_right, m4_right_size, 1)) {
                if (!--deep) {
                    m4_cut_token ();
                    return M4_STRING;
                }
                m4_add_bytes (&m4_token, m4_right, m4_right_size);
                continue;
            }
            if (m4_match (m4_left, m4_left_size, 1)) {
                deep++;
                m4_add_bytes (&m4_token, m4_left, m4_left_size);
                continue;
            }
            c = m4_peek ();
            m4_show_ended ();
            if (c == -1)
                m4_die (file, line, "ERROR: end of file in string");
            else if (c == -2)
                m4_input->builtin = NULL;
            else
                m4_add_char (&m4_token, m4_take ());
        }
    }
    if ((c = m4_take ()))
        m4_add_char (&m4_token, c);
    return M4_CHAR;
}

/* ---- calls ---- */

static struct m4_arg *
m4_new_arg (void)
{
    if (m4_arg_count == m4_arg_room)
        m4_args = xrealloc (m4_args, (m4_arg_room = m4_arg_room * 2 + 64) * sizeof *m4_args);
    struct m4_arg *a = &m4_args[m4_arg_count++];
    a->at = m4_store.size;
    a->size = 0;
    a->builtin = NULL;
    return a;
}

/* Argument I of a call, "" when there is none. */
static const char *
m4_arg (const struct m4_call *call, int i)
{
    return !i ? call->name : i < call->argc ? m4_store.at + call->args[i - 1].at : "";
}

static size_t
m4_arg_size (const struct m4_call *call, int i)
{
    return !i ? strlen (call->name) : i < call->argc ? call->args[i - 1].size : 0;
}

static void m4_expand (struct m4_name *);
static m4_does m4_do_debugmode;

/* Read an argument into m4_store; 1 when others follow. */
static int
m4_read_arg (void)
{
    const char *file = m4_input->file;
    long line = m4_input->line;
    size_t which = m4_arg_count;
    const struct m4_builtin *builtin = NULL;
    int c, deep = 0;
    m4_new_arg ();
    while ((c = m4_peek ()) >= 0 && isspace (c))
        m4_take ();
    for (;;) {
        enum m4_kind kind = m4_next (&builtin);
        if (kind == M4_EOF)
            m4_die (file, line, "ERROR: end of file in argument list");
        if (kind == M4_WORD) {
            struct m4_name *s = m4_defined (m4_token.at);
            if (s) {
                m4_expand (s);
                continue;
            }
        } else if (kind == M4_BUILTIN) {
            if (m4_store.size == m4_args[which].at)
                m4_args[which].builtin = builtin;
            continue;
        } else if (kind == M4_CHAR) {
            c = m4_token.size ? *m4_token.at : 0;
            if (!deep && (c == ',' || c == ')')) {
                struct m4_arg *a = &m4_args[which];
                a->size = m4_store.size - a->at;
                m4_add_char (&m4_store, 0);
                return c == ',';
            }
            deep += c == '(' ? 1 : c == ')' ? -1 : 0;
        }
        m4_add_bytes (&m4_store, m4_token.at, m4_token.size);
    }
}

static void
m4_result_quoted (const struct m4_call *call, int i)
{
    m4_add_bytes (&m4_result, m4_left, m4_left_size);
    m4_add_bytes (&m4_result, m4_arg (call, i), m4_arg_size (call, i));
    m4_add_bytes (&m4_result, m4_right, m4_right_size);
}

/* The arguments from FIRST on, with commas. */
static void
m4_result_args (const struct m4_call *call, int first, const char *between, int quoted)
{
    for (int i = first; i < call->argc; i++) {
        if (i > first)
            m4_add (&m4_result, between);
        if (quoted)
            m4_result_quoted (call, i);
        else
            m4_add_bytes (&m4_result, m4_arg (call, i), m4_arg_size (call, i));
    }
}

/* The text of a macro of the user with its arguments. */
static void
m4_fill_in (const struct m4_call *call, const char *text, size_t size)
{
    const char *end = text + size;
    while (text < end) {
        const char *sign = memchr (text, '$', end - text);
        if (!sign || sign + 1 == end) {
            m4_add_bytes (&m4_result, text, end - text);
            return;
        }
        m4_add_bytes (&m4_result, text, sign - text);
        text = sign + 2;
        char c = sign[1];
        if (isdigit ((unsigned char) c)) {
            long n = c - '0';
            for (; !m4_traditional && text < end && isdigit ((unsigned char) *text); text++)
                n = n > INT_MAX / 20 ? n : n * 10 + (*text - '0');
            if (n < call->argc)
                m4_add_bytes (&m4_result, m4_arg (call, n), m4_arg_size (call, n));
        } else if (c == '#') {
            char number[24];
            sprintf (number, "%d", call->argc - 1);
            m4_add (&m4_result, number);
        } else if (c == '*' || c == '@')
            m4_result_args (call, 1, ",", c == '@');
        else {
            m4_add_char (&m4_result, '$');
            text--;
        }
    }
}

/* For other macros a builtin as argument is an empty text. */
static void
m4_only_texts (const struct m4_call *call, const struct m4_builtin *b)
{
    for (int i = 1; i < call->argc && !(b && b->flags & M4_TAKES_BUILTINS); i++)
        if (call->args[i - 1].builtin) {
            call->args[i - 1].builtin = NULL;
            call->args[i - 1].size = 0;
            m4_store.at[call->args[i - 1].at] = 0;
        }
}

/* The macro S has been read: read its arguments and put what it stands for
   before the rest of the input. */
static void
m4_expand (struct m4_name *s)
{
    struct m4_def *d = s->def;
    const char *file = m4_file;
    long line = m4_line;
    if (d->builtin && d->builtin->flags & M4_NEEDS_ARGUMENTS && !m4_at_list ()) {
        /* only a word */
        if (m4_depth)
            m4_add (&m4_store, s->name);
        else
            m4_put (s->name, strlen (s->name), line);
        return;
    }
    if ((const char *) __builtin_frame_address (0) < m4_stack_end)
        m4_die ("", 0, "stack overflow");
    if (++m4_depth > m4_most_depth && m4_most_depth > 0) {
        char say[100];
        sprintf (say, "recursion limit of %ld exceeded, use -L<N> to change it", m4_most_depth);
        m4_die (file, line, say);
    }
    d->held++;
    long id = ++m4_calls;
    int traced = s->traced || m4_debug & M4_SHOW_ALL, calls = m4_debug & M4_SHOW_CALL;
    size_t store = m4_store.size, args = m4_arg_count;
    if (traced && calls) {
        m4_trace_call (s->name, id);
        m4_trace (" ...\n");
    }
    if (m4_at_list ()) {
        m4_take ();
        while (m4_read_arg ())
            ;
    }
    struct m4_text traced_text = { NULL, 0, 0 };
    struct m4_call call = { s->name, m4_arg_count - args + 1, m4_args + args };
    m4_file = file;
    m4_line = line;
    m4_only_texts (&call, d->builtin);
    if (traced) {
        m4_trace_into = calls ? NULL : &traced_text;
        m4_trace_call (s->name, id);
        if (m4_debug & M4_SHOW_ARGS && call.argc > 1) {
            m4_trace ("(");
            for (int i = 1; i < call.argc; i++) {
                if (i > 1)
                    m4_trace (", ");
                if (call.args[i - 1].builtin)
                    m4_trace ("<%s>", call.args[i - 1].builtin->name);
                else
                    m4_trace_text (m4_arg (&call, i), m4_arg_size (&call, i));
            }
            m4_trace (")");
        }
        if (calls) {
            m4_trace (" -> ???\n");
            traced = 2;
        }
        m4_trace_into = NULL;
    }
    m4_result.size = 0;
    m4_result_builtin = NULL;
    if (d->builtin)
        d->builtin->does (&call);
    else
        m4_fill_in (&call, d->text, d->size);
    if (traced) {
        fflush (stdout);
        if (traced < 2 && !(d->builtin && d->builtin->does == m4_do_debugmode))
            m4_trace ("%.*s", (int) traced_text.size, traced_text.at);
        if (m4_debug & M4_SHOW_CALL) {
            m4_trace_call (s->name, id);
            if (call.argc > 1)
                m4_trace ("(...)");
        }
        if (m4_debug & M4_SHOW_EXPANSION && m4_result.size) {
            m4_trace (" -> ");
            m4_trace_text (m4_result.at, m4_result.size);
        }
        m4_trace ("\n");
        if (m4_debug_to)
            fflush (m4_debug_to);
    }
    free (traced_text.at);
    if (m4_result_builtin) {
        struct m4_source *new = m4_new_source (file, line);
        new->builtin = m4_result_builtin;
    } else if (m4_result.size) {
        char *text = xmalloc (m4_result.size);
        memcpy (text, m4_result.at, m4_result.size);
        m4_push_text (text, m4_result.size, file, line);
    }
    m4_let_go (d);
    m4_store.size = store;
    m4_arg_count = args;
    m4_depth--;
}

/* All of the input. */
static void
m4_run (void)
{
    const struct m4_builtin *builtin;
    for (enum m4_kind kind; (kind = m4_next (&builtin)) != M4_EOF;) {
        struct m4_name *s = kind == M4_WORD ? m4_defined (m4_token.at) : NULL;
        if (s)
            m4_expand (s);
        else if (kind != M4_BUILTIN)
            m4_put (m4_token.at, m4_token.size, m4_line);
    }
}

/* ---- what the builtins use ---- */

/* Has CALL from LEAST to MOST arguments? 0 when there are too few. */
static int
m4_counts (const struct m4_call *call, int least, int most)
{
    int few = call->argc - 1 < least, many = most >= 0 && call->argc - 1 > most;
    if ((few || many) && !m4_quiet)
        m4_warn ("Warning: %s arguments to builtin `%s'%s", few ? "too few" : "excess", call->name,
                 few ? "" : " ignored");
    return !few;
}

/* Argument I as a number; 0 when it is none. */
static int
m4_number (const struct m4_call *call, int i, int *to)
{
    const char *text = m4_arg (call, i);
    char *end;
    if (!*text) {
        *to = 0;
        m4_warn ("empty string treated as 0 in builtin `%s'", call->name);
        return 1;
    }
    errno = 0;
    *to = (int) (unsigned) strtoll (text, &end, 10);
    if (*end || end == text) {
        m4_warn ("non-numeric argument to builtin `%s'", call->name);
        return 0;
    }
    if (isspace ((unsigned char) *text))
        m4_warn ("leading whitespace ignored in builtin `%s'", call->name);
    else if (errno == ERANGE)
        m4_warn ("numeric overflow detected in builtin `%s'", call->name);
    return 1;
}

static void
m4_result_number (int n)
{
    char text[24];
    sprintf (text, "%d", n);
    m4_add (&m4_result, text);
}

/* Is argument I the name of a macro and not a builtin? */
static int
m4_is_name (const struct m4_call *call, int i)
{
    if (i >= call->argc || !call->args[i - 1].builtin)
        return 1;
    m4_warn ("Warning: %s: invalid macro name ignored", call->name);
    return 0;
}

static void
m4_set_quotes (const char *left, const char *right)
{
    char *l = savestring (left ? left : "`"), *r = savestring (!left || !right || (*left && !*right) ? "'" : right);
    free (m4_left);
    free (m4_right);
    m4_left = l;
    m4_right = r;
    m4_left_size = strlen (l);
    m4_right_size = strlen (r);
}

static void
m4_set_comment (const char *begin, const char *end)
{
    char *b = savestring (begin ? begin : ""), *e = savestring (!begin ? "" : !end || (*begin && !*end) ? "\n" : end);
    free (m4_comment);
    free (m4_comment_end);
    m4_comment = b;
    m4_comment_end = e;
    m4_comment_size = strlen (b);
    m4_comment_end_size = strlen (e);
}

/* ---- regular expressions ---- */

struct m4_expression { char *text; struct re_pattern_buffer buffer; struct re_registers found; };

/* The expression TEXT, NULL when it is wrong. The last ones are kept. */
static struct m4_expression *
m4_compile (const char *text, const char **why)
{
    static struct m4_expression kept[16];
    static unsigned next;
    for (int i = 0; i < 16; i++)
        if (kept[i].text && !strcmp (kept[i].text, text))
            return &kept[i];
    struct m4_expression *e = &kept[next++ % 16];
    if (e->text) {
        free (e->text);
        regfree (&e->buffer);
        free (e->found.start);
        free (e->found.end);
    }
    memset (e, 0, sizeof *e);
    reg_syntax_t before = re_set_syntax (RE_SYNTAX_EMACS);
    *why = re_compile_pattern (text, strlen (text), &e->buffer);
    re_set_syntax (before);
    if (*why)
        return NULL;
    e->text = savestring (text);
    return e;
}

static struct m4_expression *
m4_compile_for (const struct m4_call *call, int i)
{
    const char *why;
    struct m4_expression *e = m4_compile (m4_arg (call, i), &why);
    if (!e)
        m4_warn ("bad regular expression%s `%s': %s", *call->name == 'r' ? ":" : "", m4_arg (call, i), why);
    return e;
}

/* Add the replacement WITH for what E found in TEXT. */
static void
m4_replace (const char *text, const char *with, const struct m4_expression *e)
{
    static int told;
    for (;;) {
        const char *sign = strchr (with, '\\');
        if (!sign) {
            m4_add (&m4_result, with);
            return;
        }
        m4_add_bytes (&m4_result, with, sign - with);
        with = sign + 2;
        char c = sign[1];
        if (c == '0' && !told) {
            m4_warn ("Warning: \\0 will disappear, use \\& instead in replacements");
            told = 1;
        }
        if (c == '&' || isdigit ((unsigned char) c)) {
            unsigned n = c == '&' ? 0 : c - '0';
            if (n > e->buffer.re_nsub)
                m4_warn ("Warning: sub-expression %u not present", n);
            else if (n < e->found.num_regs && e->found.start[n] >= 0)
                m4_add_bytes (&m4_result, text + e->found.start[n], e->found.end[n] - e->found.start[n]);
        } else if (!c) {
            m4_warn ("Warning: trailing \\ ignored in replacement");
            return;
        } else
            m4_add_char (&m4_result, c);
    }
}

/* ---- builtins: definitions ---- */

/* Does the text that is being defined look like it is for another program? */
static void
m4_check_text (const char *name, const char *text)
{
    struct m4_expression *e;
    const char *why;
    int size = strlen (text);
    if (!m4_odd || !*m4_odd || !(e = m4_compile (m4_odd, &why)))
        return;
    for (int at = 0; at <= size;) {
        int found = re_search (&e->buffer, text, size, at, size - at, &e->found);
        if (found < 0)
            break;
        int end = e->found.end[0];
        m4_warn ("Warning: definition of `%s' contains sequence `%.*s'", name, end - found, text + found);
        at = end > found ? end : found + 1;
    }
}

static void
m4_do_define_as (const struct m4_call *call, int push)
{
    if (!m4_counts (call, 1, 2) || !m4_is_name (call, 1))
        return;
    const struct m4_builtin *builtin = call->argc > 2 ? call->args[1].builtin : NULL;
    if (!builtin)
        m4_check_text (m4_arg (call, 1), m4_arg (call, 2));
    m4_define (m4_arg (call, 1), m4_arg (call, 2), m4_arg_size (call, 2), builtin, push);
}

static void
m4_do_define (struct m4_call *call)
{
    m4_do_define_as (call, 0);
}

static void
m4_do_pushdef (struct m4_call *call)
{
    m4_do_define_as (call, 1);
}

static void
m4_do_undefine (struct m4_call *call)
{
    m4_counts (call, 1, -1);
    for (int i = 1; i < call->argc; i++) {
        struct m4_name *s = m4_defined (m4_arg (call, i));
        while (s && s->def)
            m4_pop (s);
    }
}

static void
m4_do_popdef (struct m4_call *call)
{
    m4_counts (call, 1, -1);
    for (int i = 1; i < call->argc; i++) {
        struct m4_name *s = m4_defined (m4_arg (call, i));
        if (s)
            m4_pop (s);
    }
}

static void
m4_do_defn (struct m4_call *call)
{
    m4_counts (call, 1, -1);
    for (int i = 1; i < call->argc; i++) {
        struct m4_name *s = m4_defined (m4_arg (call, i));
        if (!s)
            continue;
        if (!s->def->builtin) {
            m4_add_bytes (&m4_result, m4_left, m4_left_size);
            m4_add_bytes (&m4_result, s->def->text, s->def->size);
            m4_add_bytes (&m4_result, m4_right, m4_right_size);
        } else if (call->argc == 2)
            m4_result_builtin = s->def->builtin;
        else
            m4_warn ("Warning: cannot concatenate builtin `%s'", m4_arg (call, i));
    }
}

static void
m4_do_ifdef (struct m4_call *call)
{
    if (!m4_counts (call, 2, 3))
        return;
    m4_add (&m4_result, m4_arg (call, m4_defined (m4_arg (call, 1)) ? 2 : 3));
}

static void
m4_do_ifelse (struct m4_call *call)
{
    int n = call->argc - 1, i = 1;
    if (n == 1 || !m4_counts (call, 3, -1))
        return;
    if (n % 3 == 2)
        m4_counts (call, 0, n - 1);
    for (; n >= 3; n -= 3, i += 3) {
        if (!strcmp (m4_arg (call, i), m4_arg (call, i + 1))) {
            i += 2;
            n = 1;
            break;
        }
        if (n <= 5) {
            i += 3;
            n = n > 3;
            break;
        }
    }
    if (n == 1)
        m4_add_bytes (&m4_result, m4_arg (call, i), m4_arg_size (call, i));
}

static int
m4_by_name (const void *a, const void *b)
{
    return strcmp ((*(struct m4_name *const *) a)->name, (*(struct m4_name *const *) b)->name);
}

static void
m4_do_dumpdef (struct m4_call *call)
{
    struct m4_name **list = NULL;
    size_t n = 0;
    if (call->argc > 1) {
        list = xmalloc (call->argc * sizeof *list);
        for (int i = 1; i < call->argc; i++) {
            struct m4_name *s = m4_defined (m4_arg (call, i));
            if (s)
                list[n++] = s;
            else
                m4_warn ("undefined macro `%s'", m4_arg (call, i));
        }
    } else
        for (int pass = 0; pass < 2; pass++) {
            n = 0;
            for (int i = 0; i < M4_NAMES; i++)
                for (struct m4_name *s = m4_names[i]; s; s = s->next)
                    if (s->def) {
                        if (pass)
                            list[n] = s;
                        n++;
                    }
            if (!pass)
                list = xmalloc ((n + 1) * sizeof *list);
        }
    qsort (list, n, sizeof *list, m4_by_name);
    fflush (stdout);
    for (size_t i = 0; i < n; i++) {
        const struct m4_def *d = list[i]->def;
        int quotes = m4_debug & M4_SHOW_QUOTES;
        if (d->builtin)
            m4_trace ("%s:\t<%s>\n", list[i]->name, d->builtin->name);
        else
            m4_trace ("%s:\t%s%s%s\n", list[i]->name, quotes ? m4_left : "", d->text, quotes ? m4_right : "");
    }
    if (m4_debug_to)
        fflush (m4_debug_to);
    free (list);
}

static const struct m4_builtin *m4_find_builtin (const char *);

/* The call that the arguments of CALL are. */
static struct m4_call
m4_inner_call (const struct m4_call *call)
{
    struct m4_call inner = { m4_arg (call, 1), call->argc - 1, call->args + 1 };
    return inner;
}

static void
m4_do_builtin (struct m4_call *call)
{
    if (!m4_counts (call, 1, -1) || !m4_is_name (call, 1))
        return;
    const struct m4_builtin *b = m4_find_builtin (m4_arg (call, 1));
    struct m4_call inner = m4_inner_call (call);
    if (b) {
        m4_only_texts (&inner, b);
        b->does (&inner);
    } else
        m4_warn ("undefined builtin `%s'", m4_arg (call, 1));
}

static void
m4_do_indir (struct m4_call *call)
{
    if (!m4_counts (call, 1, -1) || !m4_is_name (call, 1))
        return;
    struct m4_name *s = m4_defined (m4_arg (call, 1));
    struct m4_call inner = m4_inner_call (call);
    m4_only_texts (&inner, s ? s->def->builtin : NULL);
    if (!s)
        m4_warn ("undefined macro `%s'", m4_arg (call, 1));
    else if (s->def->builtin)
        s->def->builtin->does (&inner);
    else
        m4_fill_in (&inner, s->def->text, s->def->size);
}

/* ---- builtins: tracing ---- */

static void
m4_set_trace (const struct m4_call *call, int on)
{
    for (int i = 0; call->argc == 1 && i < M4_NAMES; i++)
        for (struct m4_name *s = m4_names[i]; s; s = s->next)
            if (s->def || !on)
                s->traced = on;
    for (int i = 1; i < call->argc; i++)
        m4_look_up (m4_arg (call, i), 1)->traced = on;
}

static void
m4_do_traceon (struct m4_call *call)
{
    m4_set_trace (call, 1);
}

static void
m4_do_traceoff (struct m4_call *call)
{
    m4_set_trace (call, 0);
}

static void
m4_do_debugmode (struct m4_call *call)
{
    const char *text = m4_arg (call, 1);
    m4_counts (call, 0, 1);
    if (call->argc == 1) {
        m4_debug = 0;
        return;
    }
    int sign = *text == '+' || *text == '-', flags = m4_debug_flags (text + sign);
    if (flags < 0)
        m4_warn ("Debugmode: bad debug flags: `%s'", text);
    else
        m4_debug = !sign ? flags : *text == '+' ? m4_debug | flags : m4_debug & ~flags;
}

/* What tracing says goes to FILE, or nowhere. */
static int
m4_set_debug_file (const char *file)
{
    FILE *to = !file ? stderr : NULL;
    if (file && *file && !(to = fopen (file, "ae")))
        return 0;
    if (m4_debug_to && m4_debug_to != stderr)
        fclose (m4_debug_to);
    m4_debug_to = to;
    return 1;
}

static void
m4_do_debugfile (struct m4_call *call)
{
    m4_counts (call, 0, 1);
    if (!m4_set_debug_file (call->argc > 1 ? m4_arg (call, 1) : NULL))
        m4_error ("cannot set debug file `%s': %s", m4_arg (call, 1), strerror (errno));
}

/* ---- builtins: the input ---- */

static void
m4_do_dnl (struct m4_call *call)
{
    m4_counts (call, 0, 0);
    for (int c; (c = m4_peek ()) != '\n';) {
        if (c == -1) {
            m4_warn ("Warning: end of file treated as newline");
            return;
        }
        if (c == -2)
            m4_input->builtin = NULL;
        else
            m4_take ();
    }
    m4_take ();
}

static void
m4_do_shift (struct m4_call *call)
{
    m4_counts (call, 1, -1);
    m4_result_args (call, 2, ",", 1);
}

static void
m4_do_changequote (struct m4_call *call)
{
    m4_counts (call, 0, 2);
    m4_set_quotes (call->argc > 1 ? m4_arg (call, 1) : NULL, call->argc > 2 ? m4_arg (call, 2) : NULL);
}

static void
m4_do_changecom (struct m4_call *call)
{
    m4_counts (call, 0, 2);
    m4_set_comment (call->argc > 1 ? m4_arg (call, 1) : NULL, call->argc > 2 ? m4_arg (call, 2) : NULL);
}

static void
m4_do_m4wrap (struct m4_call *call)
{
    m4_counts (call, 1, -1);
    if (m4_traditional)
        m4_add (&m4_result, m4_arg (call, 1));
    else
        m4_result_args (call, 1, " ", 0);
    struct m4_source *input = m4_input;
    char *text = xmalloc (m4_result.size + 1);
    memcpy (text, m4_result.at ? m4_result.at : "", m4_result.size);
    m4_input = m4_wrapped;              /* the last one is read first */
    m4_new_source (m4_file, m4_line);
    m4_input->text = text;
    m4_input->size = m4_result.size;
    m4_wrapped = m4_input;
    m4_input = input;
    m4_result.size = 0;
}

/* Open FILE, which may lie in one of the folders for them. */
static int
m4_open (const char *file, char **found)
{
    struct stat s;
    int why = 0;
    *found = NULL;
    for (size_t i = 0; i <= m4_folder_count && (!i || (*file && *file != '/')); i++) {
        char *path = NULL;
        if (!i)
            path = savestring (file);
        else if (asprintf (&path, "%s/%s", m4_folders[i - 1], file) < 0)
            mu_die (M4_FAILED, "m4: %s", strerror (errno));
        int fd = *file ? open (path, O_RDONLY | O_CLOEXEC) : (errno = ENOENT, -1);
        if (fd >= 0 && !fstat (fd, &s) && S_ISDIR (s.st_mode)) {
            close (fd);
            fd = -1;
            errno = EISDIR;
        }
        if (fd >= 0) {
            if (i && m4_debug & M4_SHOW_PATH) {
                m4_trace_head ("m4debug");
                m4_trace ("path search for `%s' found `%s'\n", file, path);
            }
            *found = path;
            return fd;
        }
        if (!i || why == ENOENT)
            why = errno;
        free (path);
    }
    errno = why;
    return -1;
}

static void
m4_include (const struct m4_call *call, int silent)
{
    char *path;
    if (!m4_counts (call, 1, 1))
        return;
    int fd = m4_open (m4_arg (call, 1), &path);
    if (fd >= 0) {
        m4_push_file (fd, path);
        free (path);
    } else if (!silent)
        m4_error ("cannot open `%s': %s", m4_arg (call, 1), strerror (errno));
}

static void
m4_do_include (struct m4_call *call)
{
    m4_include (call, 0);
}

static void
m4_do_sinclude (struct m4_call *call)
{
    m4_include (call, 1);
}

/* ---- builtins: diversions ---- */

static void
m4_do_divert (struct m4_call *call)
{
    int n = 0;
    m4_counts (call, 0, 1);
    if (call->argc > 1 && !m4_number (call, 1, &n))
        return;
    m4_divert (n);
}

static void
m4_do_divnum (struct m4_call *call)
{
    m4_counts (call, 0, 0);
    m4_result_number (m4_divert_to);
}

static void
m4_do_undivert (struct m4_call *call)
{
    if (call->argc == 1)
        m4_undivert (0, 1);
    for (int i = 1; i < call->argc; i++) {
        const char *text = m4_arg (call, i);
        char *end, *path;
        long n = strtol (text, &end, 10);
        if (!*end && !isspace ((unsigned char) *text)) {
            if (n > 0 && n <= INT_MAX)
                m4_undivert (n, 0);
            continue;
        }
        if (m4_traditional) {
            m4_warn ("non-numeric argument to builtin `%s'", call->name);
            continue;
        }
        int fd = m4_open (text, &path);
        if (fd < 0) {
            m4_warn ("cannot undivert `%s': %s", text, strerror (errno));
            continue;
        }
        char block[8192];
        for (ssize_t got; (got = mu_read (fd, block, sizeof block)) > 0;)
            m4_put_plain (block, got);
        close (fd);
        free (path);
    }
}

/* ---- builtins: texts ---- */

static void
m4_do_len (struct m4_call *call)
{
    if (m4_counts (call, 1, 1))
        m4_result_number (m4_arg_size (call, 1));
}

static void
m4_do_index (struct m4_call *call)
{
    if (!m4_counts (call, 2, 2)) {
        if (call->argc == 2)
            m4_result_number (0);
        return;
    }
    const char *text = m4_arg (call, 1), *at = strstr (text, m4_arg (call, 2));
    m4_result_number (at ? (int) (at - text) : -1);
}

static void
m4_do_substr (struct m4_call *call)
{
    int from, size = m4_arg_size (call, 1), count = size;
    if (!m4_counts (call, 2, 3)) {
        m4_add (&m4_result, m4_arg (call, 1));
        return;
    }
    if (!m4_number (call, 2, &from) || (call->argc > 3 && !m4_number (call, 3, &count)))
        return;
    if (from < 0 || from >= size || count <= 0)
        return;
    m4_add_bytes (&m4_result, m4_arg (call, 1) + from, count < size - from ? count : size - from);
}

/* The characters that TEXT with its ranges stands for. */
static void
m4_ranges (const char *text, struct m4_text *to)
{
    for (const unsigned char *p = (const unsigned char *) text; *p; p++) {
        m4_add_char (to, *p);
        for (; p[1] == '-' && p[2]; p += 2)
            for (int c = *p, last = p[2]; c != last;)
                m4_add_char (to, c += c < last ? 1 : -1);
    }
}

static void
m4_do_translit (struct m4_call *call)
{
    static struct m4_text from, to;
    short map[256];
    if (!m4_counts (call, 2, 3)) {
        m4_add (&m4_result, m4_arg (call, 1));
        return;
    }
    from.size = to.size = 0;
    m4_ranges (m4_arg (call, 2), &from);
    m4_ranges (m4_arg (call, 3), &to);
    for (int i = 0; i < 256; i++)
        map[i] = i;
    for (size_t i = from.size; i-- > 0;)
        map[(unsigned char) from.at[i]] = i < to.size ? (unsigned char) to.at[i] : -1;
    for (const char *p = m4_arg (call, 1); *p; p++)
        if (map[(unsigned char) *p] >= 0)
            m4_add_char (&m4_result, map[(unsigned char) *p]);
}

static void
m4_do_regexp (struct m4_call *call)
{
    if (!m4_counts (call, 2, 3)) {
        if (call->argc == 2)
            m4_result_number (0);
        return;
    }
    const char *text = m4_arg (call, 1);
    int size = m4_arg_size (call, 1);
    struct m4_expression *e = m4_compile_for (call, 2);
    if (!e)
        return;
    int at = re_search (&e->buffer, text, size, 0, size, &e->found);
    if (call->argc == 3)
        m4_result_number (at < 0 ? -1 : at);
    else if (at >= 0)
        m4_replace (text, m4_arg (call, 3), e);
}

static void
m4_do_patsubst (struct m4_call *call)
{
    if (!m4_counts (call, 2, 3)) {
        m4_add (&m4_result, m4_arg (call, 1));
        return;
    }
    const char *text = m4_arg (call, 1);
    int size = m4_arg_size (call, 1);
    struct m4_expression *e = m4_compile_for (call, 2);
    if (!e)
        return;
    for (int at = 0; at <= size;) {
        int found = re_search (&e->buffer, text, size, at, size - at, &e->found);
        if (found < 0) {
            m4_add_bytes (&m4_result, text + at, size - at);
            return;
        }
        m4_add_bytes (&m4_result, text + at, found - at);
        m4_replace (text, m4_arg (call, 3), e);
        at = e->found.end[0];
        if (at == found) {              /* nothing: go on after the next character */
            if (at < size)
                m4_add_char (&m4_result, text[at]);
            at++;
        }
    }
}

/* An argument of format: its text as a number, with the complaints. */
static const char *
m4_format_arg (const struct m4_call *call, int *next)
{
    return *next < call->argc ? m4_arg (call, (*next)++) : NULL;
}

static void
m4_check_number (const char *text, const char *end, int over)
{
    if (!*text)
        m4_warn ("empty string treated as 0");
    else if (*end)
        m4_warn ("non-numeric argument %s", text);
    else if (isspace ((unsigned char) *text))
        m4_warn ("leading whitespace ignored");
    else if (over)
        m4_warn ("numeric overflow detected");
}

static long
m4_format_int (const char *text, int wide)
{
    char *end;
    if (!text)
        return 0;
    errno = 0;
    long n = strtol (text, &end, 10);
    m4_check_number (text, end, errno == ERANGE || (!wide && n != (int) n));
    return wide ? n : (int) n;
}

static double
m4_format_real (const char *text)
{
    char *end;
    if (!text)
        return 0;
    errno = 0;
    double n = strtod (text, &end);
    m4_check_number (text, end, errno == ERANGE);
    return n;
}

static void
m4_do_format (struct m4_call *call)
{
    int next = 2;
    if (!m4_counts (call, 1, -1))
        return;
    for (const char *p = m4_arg (call, 1); *p;) {
        const char *sign = strchr (p, '%');
        if (!sign) {
            m4_add (&m4_result, p);
            return;
        }
        m4_add_bytes (&m4_result, p, sign - p);
        p = sign + 1;
        if (*p == '%') {
            m4_add_char (&m4_result, '%');
            p++;
            continue;
        }
        char flags[8], form[64], size = 0;
        int count = 0, wide = 0, exact = -1;
        for (; *p && strchr ("+-# 0'", *p); p++)
            if (!memchr (flags, *p, count))
                flags[count++] = *p;
        flags[count] = 0;
        if (*p == '*') {
            wide = m4_format_int (m4_format_arg (call, &next), 0);
            p++;
        } else
            for (; isdigit ((unsigned char) *p); p++)
                wide = wide > INT_MAX / 20 ? wide : wide * 10 + (*p - '0');
        if (*p == '.') {
            exact = 0;
            if (*++p == '*') {
                exact = m4_format_int (m4_format_arg (call, &next), 0);
                p++;
            } else
                for (; isdigit ((unsigned char) *p); p++)
                    exact = exact > INT_MAX / 20 ? exact : exact * 10 + (*p - '0');
        }
        if (*p == 'l')
            size = *p++;
        else if (*p == 'h') {
            size = *p++;
            if (*p == 'h') {
                size = 'H';
                p++;
            }
        }
        static const struct { const char *kinds, *flags; int sizes; } known[] = {
            { "di", "+- 0'", 1 }, { "u", "-0'", 1 }, { "o", "-#0", 1 }, { "xX", "-#0", 1 },
            { "c", "-", 0 }, { "s", "-", 0 }, { "fFgG", "+-# 0'", 2 }, { "aAeE", "+-# 0", 2 }
        };
        size_t kind = 0;
        while (kind < 8 && (!*p || !strchr (known[kind].kinds, *p)))
            kind++;
        if (kind == 8 || flags[strspn (flags, known[kind].flags)] || (size && !known[kind].sizes) || (known[kind].sizes == 2 && size && size != 'l')
            || (kind == 4 && exact >= 0)) {
            m4_warn ("Warning: unrecognized specifier in `%s'", m4_arg (call, 1));
            if (*p)
                p++;
            continue;
        }
        const char *text = m4_format_arg (call, &next);
        char *done = NULL;
        int n;
        if (wide > 1 << 26 || wide < -(1 << 26) || exact > 1 << 26)
            n = -1;                     /* nobody wants that */
        else if (kind < 4) {
            long value = m4_format_int (text, size == 'l');
            snprintf (form, sizeof form, "%%%s*.*%s%c", flags, size == 'H' ? "hh" : size == 'h' ? "h" : "l", *p);
            if (kind && !size)
                value = (unsigned) value;
            n = asprintf (&done, form, wide, exact, value);
        } else if (kind == 4) {
            int value = m4_format_int (text, 0);
            snprintf (form, sizeof form, "%%%s*%c", flags, value ? 'c' : 's');
            n = value ? asprintf (&done, form, wide, value) : asprintf (&done, form, wide ? wide - (wide > 0) : 0, "");
        } else if (kind == 5) {
            snprintf (form, sizeof form, "%%%s*.*s", flags);
            n = asprintf (&done, form, wide, exact, text ? text : "");
        } else {
            snprintf (form, sizeof form, "%%%s*.*%c", flags, *p);
            n = asprintf (&done, form, wide, exact, m4_format_real (text));
        }
        if (n > 0)
            m4_add_bytes (&m4_result, done, n);
        if (n >= 0)
            free (done);
        p++;
    }
}

/* ---- builtins: numbers ---- */

static void
m4_do_incr (struct m4_call *call)
{
    int n;
    if (m4_counts (call, 1, 1) && m4_number (call, 1, &n))
        m4_result_number ((int) ((unsigned) n + 1));
}

static void
m4_do_decr (struct m4_call *call)
{
    int n;
    if (m4_counts (call, 1, 1) && m4_number (call, 1, &n))
        m4_result_number ((int) ((unsigned) n - 1));
}

enum m4_wrong { M4_RIGHT, M4_DIVIDED, M4_MODULO, M4_EXPONENT, M4_SYNTAX, M4_OPEN, M4_BAD_INPUT, M4_EXCESS, M4_OPERATOR };

/* The signs of eval. Those of two characters come first. */
enum m4_sign { M4_NOTHING, M4_POWER, M4_LEFT, M4_RIGHTWARDS, M4_LESS_SAME, M4_MORE_SAME, M4_SAME, M4_OTHER, M4_BOTH,
               M4_EITHER, M4_LESS, M4_MORE, M4_ASSIGN, M4_NOT, M4_AND, M4_XOR, M4_OR, M4_PLUS, M4_MINUS, M4_TIMES,
               M4_OVER, M4_REST, M4_INVERT, M4_PAREN, M4_CLOSE, M4_VALUE, M4_BAD_SIGN, M4_UNKNOWN };
static const char *const m4_signs[] = { "", "**", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "<", ">", "=", "!",
                                        "&", "^", "|", "+", "-", "*", "/", "%", "~", "(", ")" };

struct m4_eval { const char *at, *before; enum m4_sign sign; int value; };

/* The next sign or number. */
static void
m4_scan (struct m4_eval *e)
{
    static const char *const bad[] = { "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=", "<<=", ">>=" };
    while (isspace ((unsigned char) *e->at))
        e->at++;
    e->before = e->at;
    const char *p = e->at;
    e->sign = M4_NOTHING;
    if (!*p)
        return;
    if (isdigit ((unsigned char) *p)) {
        unsigned base = 10, value = 0;
        e->sign = M4_VALUE;
        if (*p == '0') {
            p++;
            if (*p == 'x' || *p == 'X')
                base = 16, p++;
            else if (*p == 'b' || *p == 'B')
                base = 2, p++;
            else if (*p == 'r' || *p == 'R') {
                base = 0;
                for (p++; isdigit ((unsigned char) *p) && base <= 36; p++)
                    base = base * 10 + (*p - '0');
                if (!base || base > 36 || *p++ != ':') {
                    e->sign = M4_CLOSE;         /* no value can begin so */
                    return;
                }
            } else
                base = 8;
        }
        for (; *p; p++) {
            unsigned digit = 99;
            if (isalnum ((unsigned char) *p))
                digit = isdigit ((unsigned char) *p) ? *p - '0' : tolower ((unsigned char) *p) - 'a' + 10;
            if (base == 1 ? digit > 1 || (!digit && value) : digit >= base)
                break;
            value = base == 1 ? value + digit : value * base + digit;
        }
        e->value = (int) value;
        e->at = p;
        return;
    }
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        if (!strncmp (p, bad[i], strlen (bad[i]))) {
            e->sign = M4_BAD_SIGN;
            e->at = p + strlen (bad[i]);
            return;
        }
    for (int i = M4_POWER; i <= M4_CLOSE; i++)
        if (!strncmp (p, m4_signs[i], strlen (m4_signs[i]))) {
            e->sign = i;
            e->at = p + strlen (m4_signs[i]);
            return;
        }
    e->sign = M4_UNKNOWN;
    e->at = p + 1;
}

/* How tightly the operators bind; 0 for what is none. */
static int
m4_rank (enum m4_sign sign)
{
    static const char ranks[M4_UNKNOWN + 1] = {
        [M4_EITHER] = 1, [M4_BOTH] = 2, [M4_OR] = 3, [M4_XOR] = 4, [M4_AND] = 5, [M4_SAME] = 6, [M4_OTHER] = 6,
        [M4_ASSIGN] = 6, [M4_LESS] = 7, [M4_MORE] = 7, [M4_LESS_SAME] = 7, [M4_MORE_SAME] = 7, [M4_LEFT] = 8,
        [M4_RIGHTWARDS] = 8, [M4_PLUS] = 9, [M4_MINUS] = 9, [M4_TIMES] = 10, [M4_OVER] = 10, [M4_REST] = 10,
        [M4_POWER] = 11
    };
    return ranks[sign];
}

/* A OP B. The numbers have 32 bits and go round. */
static enum m4_wrong
m4_apply (enum m4_sign op, int a, int b, int *to)
{
    unsigned x = a, y = b;
    switch (op) {
    case M4_AND: *to = a & b; break;
    case M4_XOR: *to = a ^ b; break;
    case M4_OR: *to = a | b; break;
    case M4_ASSIGN: m4_warn ("Warning: recommend ==, not =, for equality operator"); /* fall through */
    case M4_SAME: *to = a == b; break;
    case M4_OTHER: *to = a != b; break;
    case M4_LESS: *to = a < b; break;
    case M4_MORE: *to = a > b; break;
    case M4_LESS_SAME: *to = a <= b; break;
    case M4_MORE_SAME: *to = a >= b; break;
    case M4_LEFT: *to = (int) (x << (y & 31)); break;
    case M4_RIGHTWARDS: *to = a < 0 ? (int) ~(~x >> (y & 31)) : (int) (x >> (y & 31)); break;
    case M4_PLUS: *to = (int) (x + y); break;
    case M4_MINUS: *to = (int) (x - y); break;
    case M4_TIMES: *to = (int) (x * y); break;
    case M4_OVER:
        if (!b)
            return M4_DIVIDED;
        *to = b == -1 ? (int) (0 - x) : a / b;
        break;
    case M4_REST:
        if (!b)
            return M4_MODULO;
        *to = b == -1 ? 0 : a % b;
        break;
    case M4_POWER: {
        unsigned result = 1;
        if (b < 0)
            return M4_EXPONENT;
        if (!a && !b)
            return M4_DIVIDED;
        for (; y; y >>= 1, x *= x)
            if (y & 1)
                result *= x;
        *to = (int) result;
        break;
    }
    default: break;
    }
    return M4_RIGHT;
}

static enum m4_wrong m4_binary (struct m4_eval *, int, int *);

/* A number, a value with a sign before it or one in parentheses. */
static enum m4_wrong
m4_unary (struct m4_eval *e, int *to)
{
    enum m4_sign sign = e->sign;
    enum m4_wrong wrong;
    if ((const char *) __builtin_frame_address (0) < m4_stack_end)
        m4_die ("", 0, "stack overflow");
    switch (sign) {
    case M4_PLUS: case M4_MINUS: case M4_INVERT: case M4_NOT: case M4_PAREN:
        m4_scan (e);
        if (e->sign == M4_UNKNOWN)
            return M4_BAD_INPUT;
        if ((wrong = sign == M4_PAREN ? m4_binary (e, 1, to) : m4_unary (e, to)))
            return wrong;
        if (sign == M4_PAREN) {
            if (e->sign == M4_UNKNOWN)
                return M4_BAD_INPUT;
            if (e->sign == M4_BAD_SIGN)
                return M4_OPERATOR;
            if (e->sign != M4_CLOSE)
                return M4_OPEN;
            m4_scan (e);
            if (e->sign == M4_UNKNOWN)
                return M4_BAD_INPUT;
        } else
            *to = sign == M4_MINUS ? (int) (0u - (unsigned) *to) : sign == M4_INVERT ? ~*to
                  : sign == M4_NOT ? !*to : *to;
        return M4_RIGHT;
    case M4_VALUE:
        *to = e->value;
        m4_scan (e);
        return e->sign == M4_UNKNOWN ? M4_BAD_INPUT : M4_RIGHT;
    case M4_BAD_SIGN:
        return M4_OPERATOR;
    default:
        return M4_SYNTAX;
    }
}

/* What has operators of RANK or tighter. */
static enum m4_wrong
m4_binary (struct m4_eval *e, int rank, int *to)
{
    enum m4_wrong wrong = m4_unary (e, to);
    int other;
    while (!wrong && m4_rank (e->sign) >= rank) {
        enum m4_sign op = e->sign;
        m4_scan (e);
        if (e->sign == M4_UNKNOWN)
            return M4_BAD_INPUT;
        wrong = m4_binary (e, m4_rank (op) + (op != M4_POWER), &other);
        if (op == M4_BOTH || op == M4_EITHER) {
            if (wrong && wrong < M4_SYNTAX && !*to == (op == M4_BOTH))
                wrong = M4_RIGHT, other = 0;    /* it does not matter */
            *to = op == M4_BOTH ? *to && other : *to || other;
        } else if (!wrong)
            wrong = m4_apply (op, *to, other, to);
    }
    return wrong;
}

static void
m4_do_eval (struct m4_call *call)
{
    static const char *const say[] = {
        "", "divide by zero in eval: %s", "modulo by zero in eval: %s", "negative exponent in eval: %s",
        "bad expression in eval: %s", "bad expression in eval (missing right parenthesis): %s",
        "bad expression in eval (bad input): %s", "bad expression in eval (excess input): %s",
        "invalid operator in eval: %s"
    };
    int radix = 10, least = 1, value = 0;
    if (!m4_counts (call, 1, 3))
        return;
    if (*m4_arg (call, 2) && !m4_number (call, 2, &radix))
        return;
    if (radix < 1 || radix > 36) {
        m4_warn ("radix %d in builtin `%s' out of range", radix, call->name);
        return;
    }
    if (call->argc > 3 && !m4_number (call, 3, &least))
        return;
    if (least < 0) {
        m4_warn ("negative width to builtin `%s'", call->name);
        return;
    }
    const char *text = m4_arg (call, 1);
    if (!text[strspn (text, " \t\n\v\f\r")])
        m4_warn ("empty string treated as 0 in builtin `%s'", call->name);
    else {
        struct m4_eval e = { text, text, M4_NOTHING, 0 };
        m4_scan (&e);
        enum m4_wrong wrong = m4_binary (&e, 1, &value);
        if (!wrong && e.sign != M4_NOTHING)
            wrong = e.sign == M4_UNKNOWN ? M4_BAD_INPUT : e.sign == M4_BAD_SIGN ? M4_OPERATOR : M4_EXCESS;
        if (wrong) {
            m4_warn (say[wrong], text);
            return;
        }
    }
    unsigned n = value < 0 ? 0u - (unsigned) value : (unsigned) value;
    if (value < 0)
        m4_add_char (&m4_result, '-');
    char digits[40];
    int count = 0;
    if (radix == 1) {
        for (unsigned zeros = least > 0 && (unsigned) least > n ? (unsigned) least - n : 0; zeros; zeros--)
            m4_add_char (&m4_result, '0');
        for (; n; n--)
            m4_add_char (&m4_result, '1');
        return;
    }
    do
        digits[count++] = "0123456789abcdefghijklmnopqrstuvwxyz"[n % radix];
    while (n /= radix);
    for (int i = count; i < least; i++)
        m4_add_char (&m4_result, '0');
    while (count)
        m4_add_char (&m4_result, digits[--count]);
}

/* ---- builtins: the system ---- */

/* Run argument 1 with the shell; what it writes goes to OUT if that is not
   NULL. */
static void
m4_shell (const struct m4_call *call, struct m4_text *out)
{
    int ends[2];
    if (!m4_counts (call, 1, 1) || !*m4_arg (call, 1)) {
        m4_shell_status = 0;
        return;
    }
    if (m4_debug_to)
        fflush (m4_debug_to);
    for (struct m4_source *s = m4_input; s; s = s->below)
        if (s->is_file && !s->fd && s->at < s->size && lseek (0, -(off_t) (s->size - s->at), SEEK_CUR) >= 0)
            s->size = s->at;            /* the rest is for the command, too */
    if (out)
        mu_pipe (ends);
    pid_t pid = mu_fork ();
    if (!pid) {
        bos_pipe_as_given ();
        if (out)
            mu_move (ends[1], 1);
        mu_shell (m4_arg (call, 1));
    }
    if (out) {
        struct mu_text said = { NULL, 0, 0 };
        close (ends[1]);
        mu_read_all (ends[0], &said);
        close (ends[0]);
        m4_add_bytes (out, said.at, said.size);
        free (said.at);
    }
    int status = mu_wait (pid);
    m4_shell_status = WIFSIGNALED (status) ? WTERMSIG (status) << 8 : WEXITSTATUS (status);
}

static void
m4_do_syscmd (struct m4_call *call)
{
    m4_shell (call, NULL);
}

static void
m4_do_esyscmd (struct m4_call *call)
{
    m4_shell (call, &m4_result);
}

static void
m4_do_sysval (struct m4_call *call)
{
    (void) call;
    m4_result_number (m4_shell_status);
}

static void
m4_make_file (struct m4_call *call)
{
    char *name = NULL;
    const char *form = m4_arg (call, 1);
    size_t n = strlen (form), marks = 0;
    if (!m4_counts (call, 1, 1))
        return;
    while (marks < n && form[n - marks - 1] == 'X')
        marks++;
    if (asprintf (&name, "%s%.*s", form, marks < 6 ? (int) (6 - marks) : 0, "XXXXXX") < 0)
        return;
    int fd = mkstemp (name);
    if (fd < 0)
        m4_warn ("%s: cannot create tempfile `%s': %s", call->name, form, strerror (errno));
    else {
        close (fd);
        m4_add (&m4_result, m4_left);
        m4_add (&m4_result, name);
        m4_add (&m4_result, m4_right);
    }
    free (name);
}

static void
m4_do_mkstemp (struct m4_call *call)
{
    m4_make_file (call);
}

/* The old one only makes a name, with the number of the process. */
static void
m4_do_maketemp (struct m4_call *call)
{
    if (!m4_traditional) {
        m4_make_file (call);
        return;
    }
    if (!m4_counts (call, 1, 1))
        return;
    m4_warn ("recommend using mkstemp instead");
    const char *form = m4_arg (call, 1);
    int n = strlen (form), marks = 0;
    while (marks < n && form[n - marks - 1] == 'X')
        marks++;
    char pid[24];
    int digits = sprintf (pid, "%d", (int) getpid ());
    m4_add_bytes (&m4_result, form, n - marks);
    for (int i = digits; i < marks; i++)
        m4_add_char (&m4_result, '0');
    m4_add (&m4_result, digits > marks ? pid + digits - marks : pid);
}

static void
m4_do_errprint (struct m4_call *call)
{
    m4_counts (call, 1, -1);
    m4_result_args (call, 1, " ", 0);
    fflush (stdout);
    fwrite (m4_result.at ? m4_result.at : "", 1, m4_result.size, stderr);
    fflush (stderr);
    m4_result.size = 0;
}

static void
m4_do_file (struct m4_call *call)
{
    m4_counts (call, 0, 0);
    m4_add (&m4_result, m4_left);
    m4_add (&m4_result, m4_file);
    m4_add (&m4_result, m4_right);
}

static void
m4_do_line (struct m4_call *call)
{
    m4_counts (call, 0, 0);
    m4_result_number (m4_line);
}

static void
m4_do_program (struct m4_call *call)
{
    m4_counts (call, 0, 0);
    m4_add (&m4_result, m4_left);
    m4_add (&m4_result, "m4");
    m4_add (&m4_result, m4_right);
}

static void
m4_do_m4exit (struct m4_call *call)
{
    int status = 0;
    m4_counts (call, 0, 1);
    if (call->argc > 1 && !m4_number (call, 1, &status))
        status = M4_FAILED;
    if (status < 0 || status > 255) {
        m4_warn ("exit status out of range: `%d'", status);
        status = M4_FAILED;
    }
    m4_leave (status ? status : m4_status);
}

static const struct m4_builtin m4_builtins[] = {
    { "__file__", m4_do_file, M4_EXTENSION },
    { "__line__", m4_do_line, M4_EXTENSION },
    { "__program__", m4_do_program, M4_EXTENSION },
    { "builtin", m4_do_builtin, M4_EXTENSION | M4_NEEDS_ARGUMENTS | M4_TAKES_BUILTINS },
    { "changecom", m4_do_changecom, 0 },
    { "changequote", m4_do_changequote, 0 },
    { "debugfile", m4_do_debugfile, M4_EXTENSION },
    { "debugmode", m4_do_debugmode, M4_EXTENSION },
    { "decr", m4_do_decr, M4_NEEDS_ARGUMENTS },
    { "define", m4_do_define, M4_NEEDS_ARGUMENTS | M4_TAKES_BUILTINS },
    { "defn", m4_do_defn, M4_NEEDS_ARGUMENTS },
    { "divert", m4_do_divert, 0 },
    { "divnum", m4_do_divnum, 0 },
    { "dnl", m4_do_dnl, 0 },
    { "dumpdef", m4_do_dumpdef, 0 },
    { "errprint", m4_do_errprint, M4_NEEDS_ARGUMENTS },
    { "esyscmd", m4_do_esyscmd, M4_EXTENSION | M4_NEEDS_ARGUMENTS },
    { "eval", m4_do_eval, M4_NEEDS_ARGUMENTS },
    { "format", m4_do_format, M4_EXTENSION | M4_NEEDS_ARGUMENTS },
    { "ifdef", m4_do_ifdef, M4_NEEDS_ARGUMENTS },
    { "ifelse", m4_do_ifelse, M4_NEEDS_ARGUMENTS },
    { "include", m4_do_include, M4_NEEDS_ARGUMENTS },
    { "incr", m4_do_incr, M4_NEEDS_ARGUMENTS },
    { "index", m4_do_index, M4_NEEDS_ARGUMENTS },
    { "indir", m4_do_indir, M4_EXTENSION | M4_NEEDS_ARGUMENTS | M4_TAKES_BUILTINS },
    { "len", m4_do_len, M4_NEEDS_ARGUMENTS },
    { "m4exit", m4_do_m4exit, 0 },
    { "m4wrap", m4_do_m4wrap, M4_NEEDS_ARGUMENTS },
    { "maketemp", m4_do_maketemp, M4_NEEDS_ARGUMENTS },
    { "mkstemp", m4_do_mkstemp, M4_NEEDS_ARGUMENTS },
    { "patsubst", m4_do_patsubst, M4_EXTENSION | M4_NEEDS_ARGUMENTS },
    { "popdef", m4_do_popdef, M4_NEEDS_ARGUMENTS },
    { "pushdef", m4_do_pushdef, M4_NEEDS_ARGUMENTS | M4_TAKES_BUILTINS },
    { "regexp", m4_do_regexp, M4_EXTENSION | M4_NEEDS_ARGUMENTS },
    { "shift", m4_do_shift, M4_NEEDS_ARGUMENTS },
    { "sinclude", m4_do_sinclude, M4_NEEDS_ARGUMENTS },
    { "substr", m4_do_substr, M4_NEEDS_ARGUMENTS },
    { "syscmd", m4_do_syscmd, M4_NEEDS_ARGUMENTS },
    { "sysval", m4_do_sysval, 0 },
    { "traceoff", m4_do_traceoff, 0 },
    { "traceon", m4_do_traceon, 0 },
    { "translit", m4_do_translit, M4_NEEDS_ARGUMENTS },
    { "undefine", m4_do_undefine, M4_NEEDS_ARGUMENTS },
    { "undivert", m4_do_undivert, 0 },
};
enum { M4_BUILTINS = sizeof m4_builtins / sizeof *m4_builtins };

static const struct m4_builtin *
m4_find_builtin (const char *name)
{
    for (int i = 0; i < M4_BUILTINS; i++)
        if (!strcmp (m4_builtins[i].name, name))
            return &m4_builtins[i];
    return NULL;
}

/* ---- frozen files ---- */

static void
m4_freeze_name (FILE *out, const struct m4_name *s, const struct m4_def *d)
{
    if (!d)
        return;
    m4_freeze_name (out, s, d->below);
    const char *text = d->builtin ? d->builtin->name : d->text;
    fprintf (out, "%c%zu,%zu\n%s%s\n", d->builtin ? 'F' : 'T', strlen (s->name), strlen (text), s->name, text);
}

static void
m4_freeze (const char *file)
{
    FILE *out = fopen (file, "we");
    m4_file = "";
    if (!out) {
        m4_error ("cannot open `%s': %s", file, strerror (errno));
        return;
    }
    fputs ("# This is a frozen state file generated by bash-os m4\nV1\n", out);
    if (strcmp (m4_left, "`") || strcmp (m4_right, "'"))
        fprintf (out, "Q%zu,%zu\n%s%s\n", m4_left_size, m4_right_size, m4_left, m4_right);
    if (strcmp (m4_comment, "#") || strcmp (m4_comment_end, "\n"))
        fprintf (out, "C%zu,%zu\n%s%s\n", m4_comment_size, m4_comment_end_size, m4_comment, m4_comment_end);
    for (int i = 0; i < M4_NAMES; i++)
        for (const struct m4_name *s = m4_names[i]; s; s = s->next)
            m4_freeze_name (out, s, s->def);
    int last = 0;
    for (const struct m4_diversion *d = m4_diversions; d; d = d->next)
        if (d->text.size) {
            fprintf (out, "D%d,%zu\n", d->number, d->text.size);
            fwrite (d->text.at, 1, d->text.size, out);
            putc ('\n', out);
            last = d->number;
        }
    if (last != m4_divert_to)
        fprintf (out, "D%d,0\n\n", m4_divert_to);
    fputs ("# End of frozen state file\n", out);
    if (ferror (out) | fclose (out))
        m4_error ("unable to create frozen state file `%s': %s", file, strerror (errno));
}

struct m4_frozen { FILE *in; long line; const char *name; };

__attribute__ ((noreturn)) static void
m4_thaw_wrong (const struct m4_frozen *f, int status, const char *what)
{
    fprintf (stderr, "m4:%s:%ld: %s\n", f->name, f->line, what);
    exit (status);
}

/* A number after which AFTER follows. */
static long
m4_thaw_number (struct m4_frozen *f, int after)
{
    long n = 0;
    int c = getc (f->in), minus = c == '-', digits = 0;
    if (minus)
        c = getc (f->in);
    for (; isdigit (c) && n < INT_MAX / 20; c = getc (f->in), digits++)
        n = n * 10 + (c - '0');
    if (!digits || c != after)
        m4_thaw_wrong (f, M4_FAILED, digits && after == '\n' ? "expecting line feed in frozen file"
                                                             : "ill-formed frozen file");
    f->line += after == '\n';
    return minus ? -n : n;
}

static char *
m4_thaw_text (struct m4_frozen *f, long size)
{
    struct m4_text text = { NULL, 0, 0 };
    if (size < 0)
        m4_thaw_wrong (f, M4_FAILED, "ill-formed frozen file");
    while (size--) {
        int c = getc (f->in);
        if (c == EOF)
            m4_thaw_wrong (f, M4_FAILED, "premature end of frozen file");
        f->line += c == '\n';
        m4_add_char (&text, c);
    }
    m4_add_char (&text, 0);
    return text.at;
}

/* Take the state from a file that -F wrote. */
static void
m4_thaw (const char *file)
{
    char *path, say[80];
    int fd = m4_open (file, &path);
    if (fd < 0)
        mu_die (M4_FAILED, "m4: cannot open %s: %s", file, strerror (errno));
    struct m4_frozen f = { fdopen (fd, "r"), 1, path };
    int version = 0;
    for (int c; (c = getc (f.in)) != EOF;) {
        if (c == '\n' || c == '#') {
            while (c != '\n' && c != EOF)
                c = getc (f.in);
            f.line++;
            continue;
        }
        if (!version && c != 'V')
            break;
        if (c == 'V') {
            version = m4_thaw_number (&f, '\n');
            if (version > 1) {
                f.line--;
                sprintf (say, "frozen file version %d greater than max supported of 1", version);
                m4_thaw_wrong (&f, M4_VERSION_WRONG, say);
            }
            if (version < 1)
                m4_thaw_wrong (&f, M4_FAILED, "ill-formed frozen file, version directive expected");
            continue;
        }
        if (!strchr ("CDFQT", c))
            m4_thaw_wrong (&f, M4_FAILED, "ill-formed frozen file");
        long one = m4_thaw_number (&f, ','), two = m4_thaw_number (&f, '\n');
        char *first = c == 'D' ? NULL : m4_thaw_text (&f, one), *second = m4_thaw_text (&f, two);
        if (getc (f.in) != '\n')
            m4_thaw_wrong (&f, M4_FAILED, "expecting line feed in frozen file");
        f.line++;
        if (c == 'C')
            m4_set_comment (first, second);
        else if (c == 'Q')
            m4_set_quotes (first, second);
        else if (c == 'T')
            m4_define (first, second, strlen (second), NULL, 1);
        else if (c == 'D') {
            m4_divert (one);
            m4_put_plain (second, two);
        } else if (m4_find_builtin (second))
            m4_define (first, NULL, 0, m4_find_builtin (second), 1);
        free (first);
        free (second);
    }
    if (!version)
        m4_thaw_wrong (&f, M4_FAILED, "expecting character `V' in frozen file");
    fclose (f.in);
    free (path);
}

/* ---- the command ---- */

static void
m4_define_builtins (void)
{
    for (int i = 0; i < M4_BUILTINS; i++) {
        const struct m4_builtin *b = &m4_builtins[i];
        char name[32];
        if (m4_traditional && b->flags & M4_EXTENSION)
            continue;
        snprintf (name, sizeof name, "%s%s", m4_prefix ? "m4_" : "",
                  b->name);
        m4_define (name, NULL, 0, b, 1);
    }
    if (m4_traditional)
        m4_define ("unix", "", 0, NULL, 1);
    else {
        m4_define ("__gnu__", "", 0, NULL, 1);
        m4_define ("__unix__", "", 0, NULL, 1);
    }
}

/* Options that count from their place between the files on. */
struct m4_later { int option, before; const char *text; };

static void
m4_do_later (const struct m4_later *o)
{
    m4_file = "";
    if (o->option == 't')
        m4_look_up (o->text, 1)->traced = 1;
    else if (o->option == 'U') {
        struct m4_name *s = m4_defined (o->text);
        while (s && s->def)
            m4_pop (s);
    } else {
        const char *is = strchr (o->text, '=');
        char *name = savestring (o->text);
        if (is)
            name[is - o->text] = 0;
        m4_check_text (name, is ? is + 1 : "");
        m4_define (name, is ? is + 1 : "", is ? strlen (is + 1) : 0, NULL, 0);
        free (name);
    }
}

static void
m4_read_file (const char *name)
{
    char *path;
    m4_file = "";
    if (!strcmp (name, "-")) {
        m4_push_file (0, "stdin");
        m4_run ();
        return;
    }
    int fd = m4_open (name, &path);
    if (fd < 0) {
        fflush (stdout);
        fprintf (stderr, "m4: cannot open `%s': %s\n", name, strerror (errno));
        m4_status = M4_FAILED;
        return;
    }
    m4_push_file (fd, path);
    free (path);
    m4_run ();
}

static void
m4_main (int argc, char **argv)
{
    enum { ODD = BOS_OPT_FIRST, DEBUG_FILE };
    static const struct bos_longopt names[] = {
        { "arglength", BOS_REQ_ARG, 'l' }, { "debug", BOS_OPT_ARG, 'd' }, { "define", BOS_REQ_ARG, 'D' },
        { "error-output", BOS_REQ_ARG, 'o' }, { "fatal-warnings", BOS_NO_ARG, 'E' }, { "freeze-state", BOS_REQ_ARG, 'F' },
        { "gnu", BOS_NO_ARG, 'g' }, { "hashsize", BOS_REQ_ARG, 'H' }, { "include", BOS_REQ_ARG, 'I' },
        { "interactive", BOS_NO_ARG, 'i' }, { "nesting-limit", BOS_REQ_ARG, 'L' }, { "prefix-builtins", BOS_NO_ARG, 'P' },
        { "quiet", BOS_NO_ARG, 'Q' }, { "reload-state", BOS_REQ_ARG, 'R' }, { "silent", BOS_NO_ARG, 'Q' },
        { "synclines", BOS_NO_ARG, 's' }, { "trace", BOS_REQ_ARG, 't' }, { "traditional", BOS_NO_ARG, 'G' },
        { "undefine", BOS_REQ_ARG, 'U' }, { "debugfile", BOS_OPT_ARG, DEBUG_FILE }, { "warn-macro-sequence", BOS_OPT_ARG, ODD },
        { "diversions", BOS_REQ_ARG, 'N' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP }, { "version", BOS_NO_ARG, BOS_OPT_VERSION }, { NULL, 0, 0 }
    };
    const char *freeze = NULL, *thaw = NULL, *debug_file = NULL;
    int set_debug_file = 0, later_count = 0, ignore = 0;
    struct m4_later *later = xmalloc ((argc + 1) * sizeof *later);
    struct rlimit stack;
    m4_stack_end = (const char *) __builtin_frame_address (0);
    if (getrlimit (RLIMIT_STACK, &stack) || stack.rlim_cur == RLIM_INFINITY || stack.rlim_cur > 64 << 20)
        stack.rlim_cur = 64 << 20;
    m4_stack_end -= stack.rlim_cur - stack.rlim_cur / 8;

    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    m4_folders = xmalloc ((argc + 1) * sizeof *m4_folders);
    bos_getopt g;
    bos_getopt_init (&g, "m4", "B:D:EF:GH:I:L:N:PQR:S:T:U:d::egil:o:st:", names, words);
    g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'B': case 'S': case 'T':
            fprintf (stderr, "m4: warning: `m4 -%c' may be removed in a future release\n", c);
            break;
        case 'N':
            fprintf (stderr, "m4: warning: `m4 %s' is deprecated\n", g.longname ? "--diversions" : "-N");
            break;
        case 'D': case 'U': case 't':
            later[later_count++] = (struct m4_later) { c, g.noperands, g.optarg };
            break;
        case 'E': m4_fatal++; break;
        case 'F': freeze = g.optarg; break;
        case 'G': m4_traditional = 1; break;
        case 'H': break;
        case 'I': m4_folders[m4_folder_count++] = g.optarg; break;
        case 'L': m4_most_depth = atol (g.optarg); break;
        case 'P': m4_prefix = 1; break;
        case 'Q': m4_quiet = 1; break;
        case 'R': thaw = g.optarg; break;
        case 'd': {
            int flags = m4_debug_flags (g.optarg);
            if (flags < 0)
                fprintf (stderr, "m4: bad debug flags: `%s'\n", g.optarg);
            else
                m4_debug = flags;
            break;
        }
        case 'e': fputs ("m4: warning: `m4 -e' is deprecated, use `-i' instead\n", stderr); /* fall through */
        case 'i': m4_unbuffered = ignore = 1; break;
        case 'g': m4_traditional = 0; break;
        case 'l': m4_debug_width = atol (g.optarg); break;
        case 'o': case DEBUG_FILE:
            debug_file = g.optarg;
            set_debug_file = 1;
            break;
        case 's': m4_sync = 1; break;
        case ODD: m4_odd = g.optarg ? g.optarg : "\\$\\({[^}]*}\\|[0-9][0-9]+\\)"; break;
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("m4"))
                builtin_help ();
            exit (EXECUTION_SUCCESS);
        case BOS_OPT_VERSION:
            puts ("m4 (bash-os)");
            exit (EXECUTION_SUCCESS);
        default:
            mu_die (M4_FAILED, "Try `m4 --help' for more information.");
        }
    m4_debug_to = stderr;
    if (set_debug_file && !m4_set_debug_file (debug_file))
        fprintf (stderr, "m4: cannot set debug file `%s': %s\n", debug_file, strerror (errno));
    if (ignore)
        signal (SIGINT, SIG_IGN);
    if (m4_odd) {
        const char *why;
        if (*m4_odd && !m4_compile (m4_odd, &why))
            mu_die (M4_FAILED, "m4: --warn-macro-sequence: bad regular expression `%s': %s", m4_odd, why);
    }
    char *path = getenv ("M4PATH");
    if (path) {
        path = savestring (path);
        for (char *next = path; next;) {
            char *folder = strsep (&next, ":");
            const char **more = xrealloc (m4_folders, (m4_folder_count + argc + 2) * sizeof *more);
            m4_folders = more;
            m4_folders[m4_folder_count++] = *folder ? folder : ".";
        }
    }

    m4_set_quotes (NULL, NULL);
    m4_set_comment ("#", "\n");
    if (thaw)
        m4_thaw (thaw);
    else
        m4_define_builtins ();
    int next = 0;
    for (int i = 0; i < g.noperands || !i; i++) {
        for (; next < later_count && later[next].before <= i; next++)
            m4_do_later (&later[next]);
        m4_read_file (g.noperands ? g.operands[i] : "-");
    }
    for (; next < later_count; next++)
        m4_do_later (&later[next]);

    while (m4_wrapped) {
        m4_input = m4_wrapped;
        m4_wrapped = NULL;
        m4_run ();
    }
    if (freeze)
        m4_freeze (freeze);
    else {
        m4_divert (0);
        m4_undivert (0, 1);
    }
    m4_leave (m4_status);
}

int
m4_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, m4_main);
}

char *m4_doc[] = {
    "Copy the FILEs to standard output and replace the macros in them. Without a",
    "FILE, or for -, read standard input.",
    "",
    "Options:",
    "  -D, --define=NAME[=TEXT]    define NAME as TEXT, or as nothing",
    "  -U, --undefine=NAME         NAME is no macro",
    "  -I, --include=FOLDER        look for included files in FOLDER too",
    "  -s, --synclines             write #line lines with the places in the input",
    "  -P, --prefix-builtins       the names of all builtins begin with m4_",
    "  -G, --traditional           without the additions of GNU m4",
    "  -g, --gnu                   with them, which is the default",
    "  -E, --fatal-warnings        exit with 1 after a warning; twice: at once",
    "  -Q, --quiet, --silent       no warnings about the number of arguments",
    "  -i, --interactive           write at once and ignore interrupts",
    "  -L, --nesting-limit=N       at most N macros within each other",
    "  -F, --freeze-state=FILE     keep the definitions in FILE at the end",
    "  -R, --reload-state=FILE     begin with those of FILE",
    "  -t, --trace=NAME            show each use of the macro NAME",
    "  -d, --debug[=FLAGS]         what to show: a the arguments, e what comes out,",
    "                              q quotes, c each call in steps, x its number, f the",
    "                              file, l the line, t all macros, i changes of the",
    "                              input, p files found in a folder, V all of these",
    "      --debugfile[=FILE]      show it in FILE",
    "  -l, --arglength=N           at most N characters of an argument there",
    "      --warn-macro-sequence[=REGEXP]  warn of definitions that match REGEXP",
    "      --help                  show this help",
    "      --version               show the version",
    "",
    "The folders of the variable M4PATH are searched after those of -I.",
    "",
    "Exit Status:",
    "0, or 1 after an error, 63 for a frozen file of another version, or the",
    "number that m4exit was given.",
    (char *) NULL
};

struct builtin m4_struct = {
    "m4", m4_builtin, BUILTIN_ENABLED, m4_doc,
    "m4 [OPTION]... [FILE]...", 0
};
