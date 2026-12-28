/* SPDX-License-Identifier: MIT */
/* Validate prospective names without creating or opening the named objects. */
#include <config.h>

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "utility-signal.h"

char *pathchk_doc[] = {
    "Check pathname lengths and portability.",
    "",
    "Check each pathname against the filesystem and its existing directories.",
    "Missing components are allowed. An empty pathname is always an error.",
    "",
    "  -p             Check portable characters and byte limits only.",
    "                 Allow 14 bytes per component and 255 in the whole path.",
    "  -P             Reject a leading hyphen in any component.",
    "  --portability  Combine -p and -P.",
    "  --help         Show this description.",
    "  --version      Show the builtin version.",
    "",
    "Options precede the pathnames. Return 1 if any check fails.",
    (char *) NULL
};

enum { PATHCHK_PORTABLE_NAME = 14, PATHCHK_PORTABLE_PATH = 255 };

static int
pathchk_error (const char *path, int error)
{
    if (!bos_stopped ())
        builtin_error ("%s: %s", bos_qf (path), strerror (error));
    return EXECUTION_FAILURE;
}

static int
pathchk_too_long (const char *name, size_t length, size_t limit, int component)
{
    /* The diagnostic names only the component that crossed its limit. */
    char *part = NULL;
    if (component && name[length]) {
        part = malloc (length + 1);
        if (!part) {
            builtin_error ("memory exhausted");
            return EXECUTION_FAILURE;
        }
        memcpy (part, name, length);
        part[length] = '\0';
        name = part;
    }
    builtin_error ("limit %zu exceeded by length %zu of file name%s %s",
                   limit, length, component ? " component" : "", bos_qaf (name));
    free (part);
    return EXECUTION_FAILURE;
}

/* Return the first overlong component, or NULL if all are within LIMIT. */
static const char *
pathchk_long_component (const char *p, size_t limit)
{
    while (*p) {
        p += strspn (p, "/");
        size_t n = strcspn (p, "/");
        if (n > limit)
            return p;
        p += n;
    }
    return NULL;
}

static int
pathchk_components (const char *path, size_t limit)
{
    const char *part = pathchk_long_component (path, limit);
    if (part)
        return pathchk_too_long (part, strcspn (part, "/"), limit, 1);
    return EXECUTION_SUCCESS;
}

static int
pathchk_portable (const char *path, size_t length)
{
    static const char allowed[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/";
    size_t offset = strspn (path, allowed);
    if (offset < length) {
        /* Identify a whole character when possible. The length checks still
           count bytes, even in a multibyte locale. */
        char bad[MB_LEN_MAX + 1];
        mbstate_t state = { 0 };
        int printable;
        size_t n = bos_quote_next (path + offset, length - offset, &state, &printable);
        memcpy (bad, path + offset, n);
        bad[n] = '\0';
        builtin_error ("non-portable character %s in file name %s",
                       bos_q (bad), bos_qaf (path));
        return EXECUTION_FAILURE;
    }
    if (length > PATHCHK_PORTABLE_PATH)
        return pathchk_too_long (path, length, PATHCHK_PORTABLE_PATH, 0);
    return pathchk_components (path, PATHCHK_PORTABLE_NAME);
}

/* Find the directory whose NAME_MAX applies to the missing suffix. Keep a
   slash on directory prefixes so that the kernel follows directory links.
   Stop at the first existing prefix, even across a mount point. */
static int
pathchk_missing (const char *path, size_t length)
{
    char *prefix = malloc (length + 1);
    if (!prefix) {
        builtin_error ("memory exhausted");
        return EXECUTION_FAILURE;
    }
    memcpy (prefix, path, length + 1);
    size_t start = length;
    const char *dir;
    struct stat st;
    for (;;) {
        while (start && path[start - 1] == '/')
            --start;
        while (start && path[start - 1] != '/')
            --start;
        prefix[start] = '\0';
        if (!start) {
            dir = *path == '/' ? "/" : ".";
            break;
        }
        dir = prefix;
        if (bos_stopped ()) {
            free (prefix);
            return EXECUTION_FAILURE;
        }
        if (stat (dir, &st) == 0)
            break;
        if (errno != ENOENT && errno != ENAMETOOLONG) {
            int error = errno;
            free (prefix);
            return pathchk_error (path, error);
        }
    }

    errno = 0;
    long limit = pathconf (dir, _PC_NAME_MAX);
    int error = errno;
    free (prefix);
    if (limit < 0)
        return error ? pathchk_error (path, error) : EXECUTION_SUCCESS;
    return pathchk_components (path + start, (size_t) limit);
}

static int
pathchk_native (const char *path, size_t length)
{
    /* Let lookup enforce search permission and non-directory errors. The
       final entry may itself be a symlink with no usable target. */
    struct stat st;
    if (lstat (path, &st) == 0)
        return EXECUTION_SUCCESS;
    int error = errno;
    if (error != ENOENT && error != ENAMETOOLONG)
        return pathchk_error (path, error);

    /* A lookup can stop at a missing directory before examining the rest.
       PATH_MAX includes the NUL. A negative result with errno clear gives
       no finite bound. */
    if (length > PATHCHK_PORTABLE_PATH) {
        errno = 0;
        long limit = pathconf (*path == '/' ? "/" : ".", _PC_PATH_MAX);
        if (limit < 0 && errno)
            return pathchk_error (path, errno);
        if (limit > 0 && length >= (size_t) limit)
            return pathchk_too_long (path, length, (size_t) limit - 1, 0);
    }
    /* A short component fits even the portable minimum. Avoid a directory
       search for every separator in a long path of short missing names. */
    if (pathchk_long_component (path, PATHCHK_PORTABLE_NAME)
        && pathchk_missing (path, length) != EXECUTION_SUCCESS)
        return EXECUTION_FAILURE;

    /* Expansion of an intermediate link can also exhaust the system limit. */
    return error == ENOENT ? EXECUTION_SUCCESS : pathchk_error (path, error);
}

static int
pathchk_one (const char *path, int portable, int hyphens)
{
    if (!*path) {
        if (!portable && !hyphens)
            return pathchk_error (path, ENOENT);
        builtin_error ("empty file name");
        return EXECUTION_FAILURE;
    }
    size_t length = strlen (path);
    /* Reserve enough address space for the worst case diagnostic quoting. */
    if (length > (SIZE_MAX - 8) / 9) {
        builtin_error ("file name too long");
        return EXECUTION_FAILURE;
    }
    if (hyphens && (*path == '-' || strstr (path, "/-"))) {
        builtin_error ("leading '-' in a component of file name %s", bos_qaf (path));
        return EXECUTION_FAILURE;
    }
    return portable ? pathchk_portable (path, length) : pathchk_native (path, length);
}

static int
pathchk_run (bos_getopt *args)
{
    int portable = 0, hyphens = 0, opt;
    while ((opt = bos_getopt_next (args)) != -1) {
        switch (opt) {
        case 'p':
            portable = 1;
            break;
        case 'P':
            hyphens = 1;
            break;
        case BOS_OPT_FIRST:
            portable = hyphens = 1;
            break;
        case BOS_OPT_HELP:
            builtin_help ();
            return sh_chkwrite (EXECUTION_SUCCESS);
        case BOS_OPT_VERSION:
            puts ("pathchk (bash-os) 1.0");
            return sh_chkwrite (EXECUTION_SUCCESS);
        default:
            return EXECUTION_FAILURE;
        }
    }
    if (!args->noperands) {
        builtin_error ("missing operand");
        bos_try_help ("pathchk");
        return EXECUTION_FAILURE;
    }

    int status = EXECUTION_SUCCESS;
    for (int i = 0; i < args->noperands; ++i) {
        if (bos_stopped ())
            return EXECUTION_FAILURE;
        if (pathchk_one (args->operands[i], portable, hyphens) != EXECUTION_SUCCESS)
            status = EXECUTION_FAILURE;
    }
    return status;
}

int
pathchk_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "portability", BOS_NO_ARG, BOS_OPT_FIRST },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args;
    bos_getopt_init (&args, "pathchk", "pP", options, list);
    args.posix = 1;
    int status = pathchk_run (&args);
    bos_getopt_free (&args);
    return status;
}

struct builtin pathchk_struct = {
    "pathchk",
    pathchk_builtin,
    BUILTIN_ENABLED,
    pathchk_doc,
    "pathchk [-pP] [--portability] pathname ...",
    0
};
