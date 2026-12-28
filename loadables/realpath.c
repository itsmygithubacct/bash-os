/* SPDX-License-Identifier: MIT */
/* Resolve names a component at a time. The shell keeps its working directory
   throughout, and no system call needs the entire expanded pathname. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "write-all.h"

enum { REALPATH_TO = BOS_OPT_FIRST, REALPATH_BASE };

static const struct bos_longopt realpath_options[] = {
    { "canonicalize-existing", BOS_NO_ARG, 'e' },
    { "canonicalize-missing", BOS_NO_ARG, 'm' },
    { "logical", BOS_NO_ARG, 'L' },
    { "physical", BOS_NO_ARG, 'P' },
    { "quiet", BOS_NO_ARG, 'q' },
    { "relative-to", BOS_REQ_ARG, REALPATH_TO },
    { "relative-base", BOS_REQ_ARG, REALPATH_BASE },
    { "strip", BOS_NO_ARG, 's' },
    { "no-symlinks", BOS_NO_ARG, 's' },
    { "zero", BOS_NO_ARG, 'z' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

struct realpath_config {
    int existence, order, quiet, verbose, zero;
    const char *to, *base, *array_name;
};

struct realpath_string {
    char *data;
    size_t used, size;
};

/* Leave space for a terminator even when the data came from readlinkat. */
static int
realpath_space (struct realpath_string *s, size_t extra)
{
    if (extra >= SIZE_MAX - s->used) {
        errno = ENOMEM;
        return -1;
    }
    size_t need = s->used + extra + 1;
    if (s->size < need) {
        size_t size = s->size ? s->size : 128;
        while (size < need)
            size = size > SIZE_MAX / 2 ? need : size * 2;
        char *p = realloc (s->data, size);
        if (!p)
            return -1;
        s->data = p;
        s->size = size;
    }
    return 0;
}

static int
realpath_add (struct realpath_string *s, const char *bytes, size_t n)
{
    if (realpath_space (s, n) < 0)
        return -1;
    memcpy (s->data + s->used, bytes, n);
    s->used += n;
    s->data[s->used] = '\0';
    return 0;
}

static void
realpath_pop (struct realpath_string *s)
{
    while (s->used > 1 && s->data[s->used - 1] != '/')
        --s->used;
    if (s->used > 1)
        --s->used;
    s->data[s->used] = '\0';
}

static void
realpath_close (int fd)
{
    if (fd >= 0) {
        int saved = errno;
        close (fd);
        errno = saved;
    }
}

/* Keep the standard descriptors in their original state during the walk,
   including when an operand names one of them through a descriptor link. */
static int
realpath_open (int dir, const char *name, int flags)
{
    int fd = openat (dir, name, flags | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0 && fd <= STDERR_FILENO) {
        int copy = fcntl (fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        realpath_close (fd);
        fd = copy;
    }
    return fd;
}

static int
realpath_same (const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* Some libcs can only return a cwd that fits in the kernel's pathname
   buffer. For a deeper cwd, collect component names from leaf to root. */
static int
realpath_deep_cwd (struct realpath_string *out)
{
    struct realpath_string names = { 0 };
    struct stat here, up;
    int fd = AT_FDCWD, rc = -1;
    if (fstatat (fd, ".", &here, 0) < 0)
        return -1;
    for (;;) {
        int parent = realpath_open (fd, "..", O_RDONLY);
        if (parent < 0)
            goto done;
        realpath_close (fd);
        fd = parent;
        if (fstat (fd, &up) < 0)
            goto done;
        if (realpath_same (&here, &up))
            break;
        DIR *entries = fdopendir (fd);
        if (!entries)
            goto done;
        fd = -1;  /* owned by entries */
        int error = 0;
        for (;;) {
            if (bos_stopped ()) {
                error = EINTR;
                break;
            }
            errno = 0;
            struct dirent *entry = readdir (entries);
            if (!entry) {
                error = errno ? errno : ENOENT;
                break;
            }
            const char *name = entry->d_name;
            struct stat child;
            if (!strcmp (name, ".") || !strcmp (name, "..") ||
                fstatat (dirfd (entries), name, &child, AT_SYMLINK_NOFOLLOW) < 0 ||
                !realpath_same (&here, &child))
                continue;
            if (realpath_add (&names, name, strlen (name)) < 0 ||
                realpath_add (&names, "/", 1) < 0)
                error = errno;
            else {
                fd = realpath_open (dirfd (entries), ".", O_PATH);
                if (fd < 0)
                    error = errno;
            }
            break;
        }
        closedir (entries);
        if (error) {
            errno = error;
            goto done;
        }
        here = up;
    }
    while (names.used) {
        size_t end = --names.used;
        while (names.used && names.data[names.used - 1] != '/')
            --names.used;
        if (realpath_add (out, "/", 1) < 0 ||
            realpath_add (out, names.data + names.used, end - names.used) < 0)
            goto done;
    }
    rc = out->used ? 0 : realpath_add (out, "/", 1);
done:
    realpath_close (fd);
    {
        int saved = errno;
        free (names.data);
        errno = saved;
    }
    return rc;
}

static int
realpath_cwd (struct realpath_string *out)
{
    for (;;) {
        if (realpath_space (out, out->size) < 0)
            return -1;
        if (getcwd (out->data, out->size)) {
            if (out->data[0] != '/') {
                errno = ENOENT;
                return -1;
            }
            out->used = strlen (out->data);
            return 0;
        }
        /* A libc with a fixed internal buffer can also keep returning
           ERANGE after the caller has supplied more than a kernel path. */
        if (errno == ENAMETOOLONG || (errno == ERANGE && out->size >= 8192))
            return realpath_deep_cwd (out);
        if (errno != ERANGE)
            return -1;
    }
}

/* Reacquire a lexical parent after '..' removed a name that might have
   been a symlink. Its directory can differ from the target's parent. */
static int
realpath_reopen (char *path)
{
    int fd = realpath_open (AT_FDCWD, path, O_PATH);
    if (fd >= 0 || (errno != ENAMETOOLONG && errno != ELOOP))
        return fd;
    fd = realpath_open (AT_FDCWD, "/", O_PATH);
    for (char *p = path + 1; fd >= 0 && *p;) {
        if (bos_stopped ()) {
            realpath_close (fd);
            errno = EINTR;
            return -1;
        }
        char *end = strchr (p, '/');
        if (end)
            *end = '\0';
        int next = realpath_open (fd, p, O_PATH);
        realpath_close (fd);
        fd = next;
        if (!end)
            break;
        *end = '/';
        p = end + 1;
    }
    return fd;
}

/* A target inherits what follows the link. In particular, a slash alone
   can follow a missing leaf in -E, while '/.' needs an actual directory. */
enum realpath_tail { RP_END, RP_SLASH, RP_MORE };

struct realpath_input {
    struct realpath_input *outer;
    const char *next;
    enum realpath_tail tail;
    dev_t device, parent_device;
    ino_t inode, parent_inode;
    char *target;
};

struct realpath_walk {
    struct realpath_string path;
    struct realpath_input *input;
    int dir, lexical, mode;
    size_t unresolved;          /* literal names beyond the last open directory */
    unsigned int depth, links;
};

static void
realpath_drop (struct realpath_walk *w)
{
    struct realpath_input *p = w->input;
    w->input = p->outer;
    --w->depth;
    free (p->target);
    free (p);
}

static int
realpath_root (struct realpath_walk *w)
{
    realpath_close (w->dir);
    w->dir = -1;
    w->unresolved = 0;
    w->path.used = 0;
    if (realpath_add (&w->path, "/", 1) < 0)
        return -1;
    if (w->lexical && w->mode == 'm')
        return 0;
    w->dir = realpath_open (AT_FDCWD, "/", O_PATH);
    return w->dir < 0 ? -1 : 0;
}

/* Expand only links that are not already active in this directory. A
   completed target may be visited again later in the same operand. Also
   bound work for acyclic targets that repeatedly expand other links. */
static int
realpath_follow (struct realpath_walk *w, const char *name,
                 const struct stat *st, enum realpath_tail tail)
{
    struct stat parent;
    struct realpath_string text = { 0 };
    if (w->depth >= 1024 || w->links >= 65536) {
        errno = ELOOP;
        return -1;
    }
    if (fstatat (w->dir, ".", &parent, 0) < 0)
        return -1;
    for (struct realpath_input *p = w->input; p->outer; p = p->outer)
        if (p->device == st->st_dev && p->inode == st->st_ino &&
            p->parent_device == parent.st_dev && p->parent_inode == parent.st_ino) {
            errno = ELOOP;
            return -1;
        }

    for (;;) {
        if (realpath_space (&text, text.size) < 0)
            goto fail;
        ssize_t n = readlinkat (w->dir, name, text.data, text.size - 1);
        if (n < 0)
            goto fail;
        if (!n) {
            errno = ENOENT;
            goto fail;
        }
        if ((size_t) n < text.size - 1) {
            text.data[n] = '\0';
            break;
        }
    }
    struct realpath_input *in = malloc (sizeof *in);
    if (!in)
        goto fail;
    *in = (struct realpath_input) {
        .outer = w->input, .next = text.data, .tail = tail,
        .device = st->st_dev, .inode = st->st_ino,
        .parent_device = parent.st_dev, .parent_inode = parent.st_ino,
        .target = text.data
    };
    w->input = in;
    ++w->depth;
    ++w->links;
    return 0;
fail:
    {
        int saved = errno;
        free (text.data);
        errno = saved;
        return -1;
    }
}

/* Missing mode treats a component that cannot be inspected as literal.
   Keep the last usable descriptor so '..' can resume real lookups. */
static int
realpath_unavailable (struct realpath_walk *w, enum realpath_tail tail)
{
    if (w->mode == 'E' && errno == ENOENT) {
        if (tail != RP_MORE)
            return 0;
        /* Strip mode checks the normalized spelling, which may have
           a missing prefix. A later '..' or final '.' still needs an
           actual directory, checked when that component is seen. */
        if (w->lexical) {
            ++w->unresolved;
            return 0;
        }
    }
    if (w->mode != 'm')
        return -1;
    switch (errno) {
    case ENOENT: case ENOTDIR: case ELOOP: case EACCES:
    case EPERM: case ENAMETOOLONG:
        ++w->unresolved;
        return 0;
    default:
        return -1;
    }
}

static int
realpath_up (struct realpath_walk *w)
{
    if (w->path.used == 1)
        return 0;
    realpath_pop (&w->path);
    if (w->unresolved) {
        --w->unresolved;
        return 0;
    }
    if (w->lexical || w->dir == -1) {
        realpath_close (w->dir);
        w->dir = -1;
        return 0;
    }
    int parent = realpath_open (w->dir, "..", O_PATH);
    realpath_close (w->dir);
    w->dir = parent;
    if (parent < 0 && w->mode == 'm' && (errno == EACCES || errno == EPERM))
        return 0;
    return parent < 0 ? -1 : 0;
}

static int
realpath_component (struct realpath_walk *w, const char *part, size_t n,
                    enum realpath_tail tail)
{
    if (*part == '.' && (n == 1 || (n == 2 && part[1] == '.'))) {
        if (w->unresolved && w->mode == 'E' && (n == 2 || tail != RP_MORE)) {
            errno = ENOENT;
            return -1;
        }
        return n == 1 ? 0 : realpath_up (w);
    }

    int text_only = w->lexical && w->mode == 'm';
    if (!text_only && w->dir == -1 && !w->unresolved) {
        w->dir = realpath_reopen (w->path.data);
        if (w->dir < 0 && realpath_unavailable (w, RP_MORE) < 0)
            return -1;
    }
    if (w->path.used > 1 && realpath_add (&w->path, "/", 1) < 0)
        return -1;
    if (realpath_add (&w->path, part, n) < 0)
        return -1;
    if (text_only)
        return 0;
    if (w->unresolved) {
        ++w->unresolved;
        return 0;
    }

    const char *name = w->path.data + w->path.used - n;
    struct stat st;
    int follow = w->lexical;
    if (fstatat (w->dir, name, &st, follow ? 0 : AT_SYMLINK_NOFOLLOW) < 0)
        return realpath_unavailable (w, tail);
    if (!w->lexical && S_ISLNK (st.st_mode)) {
        if (realpath_follow (w, name, &st, tail) < 0)
            return realpath_unavailable (w, tail);
        if (w->input->target[0] == '/')
            return realpath_root (w);
        realpath_pop (&w->path);
        return 0;
    }
    if (tail == RP_END)
        return 0;
    if (!S_ISDIR (st.st_mode)) {
        errno = ENOTDIR;
        return realpath_unavailable (w, tail);
    }
    if (tail == RP_SLASH)
        return 0;

    int next = realpath_open (w->dir, name, O_PATH | (w->lexical ? 0 : O_NOFOLLOW));
    if (next < 0)
        return realpath_unavailable (w, tail);
    /* O_PATH itself does not require search permission. A following dot
       component still has to be searchable even if it adds no text. */
    if (w->mode != 'm' && fstatat (next, ".", &st, 0) < 0) {
        realpath_close (next);
        return -1;
    }
    realpath_close (w->dir);
    w->dir = next;
    return 0;
}

static char *
realpath_scan (const char *name, int mode, int lexical, int need_dir)
{
    struct realpath_input first = {
        .next = name, .tail = need_dir ? RP_SLASH : RP_END
    };
    struct realpath_walk w = {
        .input = &first, .dir = AT_FDCWD, .lexical = lexical, .mode = mode
    };
    if (!*name) {
        errno = ENOENT;
        return NULL;
    }
    if ((*name == '/' ? realpath_root (&w) : realpath_cwd (&w.path)) < 0)
        goto fail;
    for (;;) {
        if (bos_stopped ()) {
            errno = EINTR;
            goto fail;
        }
        struct realpath_input *in = w.input;
        const char *part = in->next + strspn (in->next, "/");
        if (!*part) {
            if (in == &first)
                break;
            realpath_drop (&w);
            continue;
        }
        size_t n = strcspn (part, "/");
        const char *end = part + n;
        in->next = end + strspn (end, "/");
        enum realpath_tail tail = *in->next ? RP_MORE : in->tail;
        if (*end && tail == RP_END)
            tail = RP_SLASH;
        if (realpath_component (&w, part, n, tail) < 0)
            goto fail;
    }
    realpath_close (w.dir);
    return w.path.data;
fail:
    {
        int saved = errno;
        while (w.input != &first)
            realpath_drop (&w);
        realpath_close (w.dir);
        free (w.path.data);
        errno = saved;
        return NULL;
    }
}

/* Logical order validates the names that '..' removes during the first
   walk. Only links left in the resulting name are expanded in the second. */
static char *
realpath_resolve (const struct realpath_config *cfg, const char *name, int origin)
{
    int directory = origin && cfg->existence == 'e';
    char *path = realpath_scan (name, cfg->existence, cfg->order != 'P', directory);
    if (path && cfg->order == 'L') {
        char *physical = realpath_scan (path, cfg->existence, 0, directory);
        int saved = errno;
        free (path);
        errno = saved;
        path = physical;
    }
    if (!path && !cfg->quiet && !bos_stopped ()) {
        int error = errno;
        char *quoted = strlen (name) <= (SIZE_MAX - 8) / 9 ? bos_quotef (name) : NULL;
        builtin_error ("%s: %s", quoted ? quoted : name, strerror (error));
        free (quoted);
    }
    return path;
}

/* Only a separator or end of string can complete a common ancestor. */
static int
realpath_inside (const char *path, const char *base)
{
    if (!base || base[1] == '\0')
        return 1;
    size_t n = strlen (base);
    return !strncmp (path, base, n) && (path[n] == '\0' || path[n] == '/');
}

static int
realpath_relative (struct realpath_string *out, const char *origin, const char *path)
{
    /* Remember the last shared slash. A complete name followed by a
       separator in the longer path is also a common directory. */
    size_t i = 1, start = 1;
    while (origin[i] && origin[i] == path[i]) {
        if (origin[i] == '/')
            start = i + 1;
        ++i;
    }
    if (!origin[i] && !path[i])
        return realpath_add (out, ".", 1);
    const char *up = origin + start, *down = path + start;
    if (!origin[i] && path[i] == '/') {
        up = origin + i;
        down = path + i + 1;
    } else if (!path[i] && origin[i] == '/') {
        up = origin + i + 1;
        down = path + i;
    }
    while (*up) {
        const char *slash = strchr (up, '/');
        if (realpath_add (out, "../", (slash || *down) ? 3 : 2) < 0)
            return -1;
        if (!slash)
            break;
        up = slash + 1;
    }
    return realpath_add (out, down, strlen (down));
}

#define REALPATH_USAGE "realpath [-a varname] [-cEemqsvzLP] [--relative-to=DIR] [--relative-base=DIR] pathname [pathname...]"

char *realpath_doc[] = {
    "Display pathname in canonical form.",
    "",
    "Resolve each PATHNAME in order. By default, follow links as they are",
    "encountered and allow the last component to be missing.",
    "",
    "  -E                          restore the default existence check",
    "  -c, -e, --canonicalize-existing",
    "                              require every component to exist",
    "  -m, --canonicalize-missing   allow missing components anywhere",
    "  -L, --logical               process .. before expanding links",
    "  -P, --physical              expand links before processing ..",
    "  -s, --strip, --no-symlinks  canonicalize . and .. pathname components",
    "                              while retaining symbolic link names",
    "      --relative-to=DIR       express results relative to DIR",
    "      --relative-base=DIR     use relative names only within DIR,",
    "                              using DIR as the origin if none was given",
    "  -q, --quiet                 suppress path errors and, with -a, printing",
    "  -v                          print the input name and -> before each result",
    "  -z, --zero                  end each result with a NUL byte",
    "      --help, --version       display help or the builtin version",
    "",
    "The -a option stores each canonicalized PATHNAME argument in the",
    "indexed array named by varname, starting at index zero. Only successful",
    "results are stored, without the -v prefix or the record terminator.",
    "",
    "Return 1 if any path or operation fails, otherwise return 0.",
    NULL
};

/* Write complete records without leaving a failed record in shell stdio. */
static int
realpath_write (const char *bytes, size_t n)
{
    if (bos_stopped ())
        return -1;
    if (fflush (stdout) == 0 && bos_write_until (STDOUT_FILENO, bytes, n, bos_stopped) == n)
        return 0;
    int error = errno;
    clearerr (stdout);
    if (!bos_stopped ())
        builtin_error ("write error: %s", strerror (error ? error : EIO));
    return -1;
}

static int
realpath_info (int option)
{
    static const char usage[] = "Usage: " REALPATH_USAGE "\n";
    static const char version[] = "realpath (bash-os) 1.0\n";
    if (option == BOS_OPT_VERSION)
        return realpath_write (version, sizeof version - 1);
    if (realpath_write (usage, sizeof usage - 1) < 0)
        return -1;
    for (size_t i = 0; realpath_doc[i]; ++i)
        if (realpath_write (realpath_doc[i], strlen (realpath_doc[i])) < 0 ||
            realpath_write ("\n", 1) < 0)
            return -1;
    return 0;
}

/* Keep the display prefix outside the part passed to the shell array API. */
static int
realpath_format (struct realpath_string *record, const char *name, int verbose,
                 const char *path, const char *origin, size_t *offset)
{
    record->used = 0;
    if (verbose && (realpath_add (record, name, strlen (name)) < 0 ||
                    realpath_add (record, " -> ", 4) < 0))
        return -1;
    *offset = record->used;
    return origin ? realpath_relative (record, origin, path)
                  : realpath_add (record, path, strlen (path));
}

static int
realpath_operands (const struct realpath_config *cfg, const bos_getopt *g)
{
    char *base = NULL, *to = NULL;
    struct realpath_string record = { 0 };
    int rc = EXECUTION_FAILURE;
    int print = !(cfg->quiet && cfg->array_name);
#if defined (ARRAY_VARS)
    SHELL_VAR *array = NULL;
    arrayind_t slot = 0;
#endif
    if (cfg->to && !(to = realpath_resolve (cfg, cfg->to, 1)))
        goto done;
    if (cfg->base && !(base = realpath_resolve (cfg, cfg->base, 1)))
        goto done;
    const char *origin = to ? to : base;
    if (origin && !realpath_inside (origin, base))
        origin = NULL;

    if (cfg->array_name) {
#if defined (ARRAY_VARS)
        if (!valid_identifier (cfg->array_name)) {
            sh_invalidid ((char *) cfg->array_name);
            goto done;
        }
        array = builtin_find_indexed_array ((char *) cfg->array_name, 1);
        if (!array)
            goto done;
#else
        builtin_error ("arrays not available");
        goto done;
#endif
    }

    rc = EXECUTION_SUCCESS;
    for (int i = 0; i < g->noperands; ++i) {
        if (bos_stopped ()) {
            rc = EXECUTION_FAILURE;
            break;
        }
        const char *name = g->operands[i];
        char *path = realpath_resolve (cfg, name, 0);
        if (!path) {
            rc = EXECUTION_FAILURE;
            continue;
        }
        size_t offset;
        const char *from = realpath_inside (path, base) ? origin : NULL;
        int result = realpath_format (&record, name, print && cfg->verbose,
                                      path, from, &offset);
        free (path);
        if (result < 0) {
            builtin_error ("memory exhausted");
            rc = EXECUTION_FAILURE;
            break;
        }
#if defined (ARRAY_VARS)
        if (array && !bind_array_element (array, slot++, record.data + offset, 0)) {
            rc = EXECUTION_FAILURE;
            break;
        }
#endif
        if (print) {
            /* The reserved string terminator doubles as the delimiter. */
            record.data[record.used] = cfg->zero ? '\0' : '\n';
            if (realpath_write (record.data, record.used + 1) < 0) {
                rc = EXECUTION_FAILURE;
                break;
            }
        }
    }
done:
    free (record.data);
    free (base);
    free (to);
    return rc;
}

int
realpath_builtin (WORD_LIST *list)
{
    struct realpath_config cfg = { .existence = 'E', .order = 'P' };
    bos_getopt g;
    int c, rc = EXECUTION_FAILURE;
    bos_getopt_init (&g, "realpath", "a:ceEmLPqsvz", realpath_options, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case 'a': cfg.array_name = g.optarg; break;
        case 'c': cfg.existence = 'e'; break;
        case 'e': case 'E': case 'm': cfg.existence = c; break;
        case 'L': case 'P': case 's': cfg.order = c; break;
        case 'q': cfg.quiet = 1; break;
        case 'v': cfg.verbose = 1; break;
        case 'z': cfg.zero = 1; break;
        case REALPATH_TO: cfg.to = g.optarg; break;
        case REALPATH_BASE: cfg.base = g.optarg; break;
        case BOS_OPT_HELP: case BOS_OPT_VERSION:
            if (realpath_info (c) == 0)
                rc = EXECUTION_SUCCESS;
            goto done;
        default:
            goto done;
        }
    }
    if (!g.noperands) {
        builtin_error ("missing operand");
        bos_try_help ("realpath");
    } else
        rc = realpath_operands (&cfg, &g);
done:
    bos_getopt_free (&g);
    return rc;
}

struct builtin realpath_struct = {
    "realpath", realpath_builtin, BUILTIN_ENABLED, realpath_doc, REALPATH_USAGE, 0
};
