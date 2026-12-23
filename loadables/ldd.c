/* SPDX-License-Identifier: MIT */
/* ldd: show the shared libraries that programs and libraries need. Written for
   bash-os from the manual pages and the observed behaviour of the ldd of
   glibc 2.41. The program that is asked about is never run: a loader of the
   system reads it. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <elf.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "utility-signal.h"

/* The loaders of glibc that this machine may have. */
static const char *const ldd_loaders[] = {
#if defined (__x86_64__) || defined (__i386__)
    "/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux.so.2", "/libx32/ld-linux-x32.so.2",
#elif defined (__aarch64__) || defined (__arm__)
    "/lib/ld-linux-aarch64.so.1", "/lib/ld-linux-armhf.so.3", "/lib/ld-linux.so.3",
#elif defined (__riscv)
    "/lib/ld-linux-riscv64-lp64d.so.1", "/lib/ld-linux-riscv64-lp64.so.1",
    "/lib/ld-linux-riscv32-ilp32d.so.1",
#elif defined (__powerpc64__)
    "/lib64/ld64.so.2", "/lib64/ld64.so.1",
#elif defined (__s390x__)
    "/lib/ld64.so.1",
#endif
    NULL
};

/* musl's loader for the programs of this machine. */
#if defined (__x86_64__)
# define LDD_MUSL "/lib/ld-musl-x86_64.so.1"
#elif defined (__aarch64__)
# define LDD_MUSL "/lib/ld-musl-aarch64.so.1"
#elif defined (__riscv) && __riscv_xlen == 64
# define LDD_MUSL "/lib/ld-musl-riscv64.so.1"
#elif defined (__i386__)
# define LDD_MUSL "/lib/ld-musl-i386.so.1"
#elif defined (__powerpc64__)
# define LDD_MUSL "/lib/ld-musl-powerpc64le.so.1"
#elif defined (__s390x__)
# define LDD_MUSL "/lib/ld-musl-s390x.so.1"
#else
# define LDD_MUSL NULL
#endif

enum { LDD_DATA = 1, LDD_FUNCTIONS = 2, LDD_UNUSED = 4, LDD_VERBOSE = 8 };

static struct {
    int flags;
    int several;
    char interpreter[PATH_MAX];         /* that the file asks for, or "" */
} ldd;

/* ---- what the file is ---- */

/* Whether FILE is ELF for this machine with a dynamic part. Fills in
   ldd.interpreter. */
static int
ldd_dynamic (const char *file)
{
    ElfW(Ehdr) head;
    ElfW(Phdr) part;
    int found = 0, fd = open (file, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ldd.interpreter[0] = '\0';
    if (fd < 0)
        return 0;
    if (pread (fd, &head, sizeof head, 0) == sizeof head
        && !memcmp (head.e_ident, ELFMAG, SELFMAG)
        && head.e_ident[EI_CLASS] == (sizeof (void *) == 8 ? ELFCLASS64 : ELFCLASS32)
        && head.e_ident[EI_DATA] == (BYTE_ORDER == LITTLE_ENDIAN ? ELFDATA2LSB : ELFDATA2MSB)
        && (head.e_type == ET_EXEC || head.e_type == ET_DYN)
        && head.e_phentsize == sizeof part)
        for (unsigned i = 0; i < head.e_phnum; i++) {
            if (pread (fd, &part, sizeof part, (off_t) (head.e_phoff + i * sizeof part))
                != sizeof part)
                break;
            if (part.p_type == PT_DYNAMIC)
                found = 1;
            else if (part.p_type == PT_INTERP && part.p_filesz > 1
                     && part.p_filesz < sizeof ldd.interpreter) {
                ssize_t n = pread (fd, ldd.interpreter, part.p_filesz, (off_t) part.p_offset);
                ldd.interpreter[n > 0 ? n : 0] = '\0';
            }
        }
    close (fd);
    return found;
}

/* musl's loader for the file, or NULL. The file may name one in another place,
   but anybody can write a file: that loader counts only when it and its folder
   belong to root and nobody else can change them. */
static const char *
ldd_musl (void)
{
    const char *name = strrchr (ldd.interpreter, '/');
    struct stat st;
    if (ldd.interpreter[0]) {
        if (ldd.interpreter[0] != '/' || strncmp (name, "/ld-musl-", 9))
            return NULL;
        if (LDD_MUSL && !strcmp (ldd.interpreter, LDD_MUSL))
            return access (LDD_MUSL, X_OK) ? NULL : LDD_MUSL;
        char real[PATH_MAX];
        if (!realpath (ldd.interpreter, real) || stat (real, &st) < 0
            || !S_ISREG (st.st_mode) || st.st_uid || (st.st_mode & 022)
            || access (real, X_OK) < 0)
            return NULL;
        /* Every folder on the way has to be root's as well. */
        for (char *s; (s = strrchr (real, '/')) && s != real; ) {
            *s = '\0';
            if (stat (real, &st) < 0 || st.st_uid
                || ((st.st_mode & 022) && !(st.st_mode & S_ISVTX)))
                return NULL;
        }
        return ldd.interpreter;
    }
    return LDD_MUSL && !access (LDD_MUSL, X_OK) ? LDD_MUSL : NULL;
}

/* ---- the loader ---- */

/* Run LOADER with OPTION (or NULL) and FILE. TRACE has it show the libraries;
   without it only its complaints are shown. Returns its exit status, 128 + a signal, or -1. */
static int
ldd_load (const char *loader, const char *option, const char *file, int trace)
{
    char *argv[4];
    int n = 0, status;
    argv[n++] = (char *) loader;
    if (option)
        argv[n++] = (char *) option;
    argv[n++] = (char *) file;
    argv[n] = NULL;
    fflush (stdout);
    pid_t pid = fork ();
    if (pid < 0) {
        fprintf (stderr, "ldd: cannot fork: %s\n", strerror (errno));
        return -1;
    }
    if (!pid) {
        extern char **environ;
        environ = export_env;
        bos_pipe_as_given ();
        if (trace) {
            size_t count = 0, k = 0;
            while (environ[count])
                count++;
            char **env = xmalloc ((count + 6) * sizeof *env);
            for (size_t i = 0; i < count; i++)
                if (strncmp (environ[i], "LD_WARN=", 8) && strncmp (environ[i], "LD_BIND_NOW=", 12)
                    && strncmp (environ[i], "LD_VERBOSE=", 11)
                    && strncmp (environ[i], "LD_TRACE_LOADED_OBJECTS=", 24)
                    && (!(ldd.flags & LDD_UNUSED) || strncmp (environ[i], "LD_DEBUG=", 9)))
                    env[k++] = environ[i];
            env[k++] = "LD_TRACE_LOADED_OBJECTS=1";
            env[k++] = ldd.flags & (LDD_DATA | LDD_FUNCTIONS) ? "LD_WARN=yes" : "LD_WARN=";
            env[k++] = ldd.flags & LDD_FUNCTIONS ? "LD_BIND_NOW=yes" : "LD_BIND_NOW=";
            env[k++] = ldd.flags & LDD_VERBOSE ? "LD_VERBOSE=yes" : "LD_VERBOSE=";
            if (ldd.flags & LDD_UNUSED)
                env[k++] = "LD_DEBUG=unused";
            env[k] = NULL;
            environ = env;
            /* What the loader has to say of the file is part of the answer. */
            dup2 (STDOUT_FILENO, STDERR_FILENO);
        } else {
            int null = open ("/dev/null", O_WRONLY);
            if (null >= 0)
                dup2 (null, STDOUT_FILENO);
        }
        execve (loader, argv, environ);
        _exit (127);
    }
    while (bos_waitpid (pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

/* Show the libraries of FILE. Returns 0, or 1 after a message. */
static int
ldd_show (const char *file)
{
    int dynamic = ldd_dynamic (file), rc;
    const char *musl = dynamic ? ldd_musl () : NULL;
    if (!musl || !ldd.interpreter[0])
        for (int i = 0; ldd_loaders[i]; i++) {
            if (access (ldd_loaders[i], X_OK) < 0)
                continue;
            /* 2: a library, which names no loader */
            rc = ldd_load (ldd_loaders[i], "--verify", file, 0);
            if (rc == 0 || rc == 2)
                return ldd_load (ldd_loaders[i], NULL, file, 1) != 0;
        }
    if (!musl) {
        fputs ("\tnot a dynamic executable\n", stderr);
        return 1;
    }
    if (ldd.flags & (LDD_UNUSED | LDD_VERBOSE)) {
        fprintf (stderr, "ldd: %s: musl's loader does not support %s\n", file,
                 ldd.flags & LDD_UNUSED ? "--unused" : "--verbose");
        return 1;
    }
    /* This loader knows no LD_TRACE_LOADED_OBJECTS: it would run the program. */
    rc = ldd_load (musl, "--list", file, 1);
    if (rc >= 128)                      /* a damaged file ended the loader */
        fputs ("\tnot a dynamic executable\n", stderr);
    return rc != 0;
}

static void
ldd_main (int argc, char **argv)
{
    int status = 0;
    for (int i = 1; i < argc; i++) {
        const char *name = argv[i];
        char *file = xmalloc (strlen (name) + 3);
        struct stat st;
        sprintf (file, "%s%s", strchr (name, '/') ? "" : "./", name);
        if (ldd.several)
            printf ("%s:\n", name);
        fflush (stdout);
        if (stat (file, &st) < 0) {
            fprintf (stderr, "ldd: %s: No such file or directory\n", file);
            status = 1;
        } else if (!S_ISREG (st.st_mode)) {
            fprintf (stderr, "ldd: %s: not regular file\n", file);
            status = 1;
        } else if (faccessat (AT_FDCWD, file, R_OK, AT_EACCESS) < 0) {
            fprintf (stderr, "ldd: error: you do not have read permission for `%s'\n", file);
            status = 1;
        } else
            status |= ldd_show (file);
        free (file);
    }
    if (fflush (stdout) || ferror (stdout)) {
        fprintf (stderr, "ldd: write error: %s\n", strerror (errno));
        status = 1;
    }
    _exit (status);
}

/* ---- the command line ---- */

static int
ldd_try_help (void)
{
    fputs ("Try `ldd --help' for more information.\n", stderr);
    return EXECUTION_FAILURE;
}

int
ldd_builtin (WORD_LIST *list)
{
    /* Options stand alone and end at the first file; a long one may be cut
       where it is still the only one. */
    static const struct { const char *name; int flag; size_t shortest; } options[] = {
        { "--data-relocs", LDD_DATA, 3 }, { "--function-relocs", LDD_FUNCTIONS, 3 },
        { "--unused", LDD_UNUSED, 3 }, { "--verbose", LDD_VERBOSE, 6 },
        { "--version", -1, 6 }, { "--help", -2, 3 },
    };
    memset (&ldd, 0, sizeof ldd);
    for (; list && list->word->word[0] == '-'; list = list->next) {
        const char *w = list->word->word;
        size_t n = strlen (w);
        int flag = 0;
        if (!strcmp (w, "--")) {
            list = list->next;
            break;
        }
        if (n == 2)
            flag = w[1] == 'd' ? LDD_DATA : w[1] == 'r' ? LDD_FUNCTIONS
                   : w[1] == 'u' ? LDD_UNUSED : w[1] == 'v' ? LDD_VERBOSE : 0;
        for (size_t i = 0; !flag && i < sizeof options / sizeof *options; i++)
            if (n >= options[i].shortest && !strncmp (w, options[i].name, n))
                flag = options[i].flag;
        if (flag == -1) {
            puts ("ldd (Debian GLIBC 2.41-12+deb13u6) 2.41");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (flag == -2) {
            if (!bos_gnu_help ("ldd"))
                builtin_help ();
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!flag) {
            fflush (stdout);
            if (n > 2 && !strncmp (w, "--ver", n)) {
                fprintf (stderr, "ldd: option `%s' is ambiguous\n", w);
                return EXECUTION_FAILURE;
            }
            fprintf (stderr, "ldd: unrecognized option `%s'\n", w);
            return ldd_try_help ();
        }
        ldd.flags |= flag;
    }
    if (!list) {
        fflush (stdout);
        fputs ("ldd: missing file arguments\n", stderr);
        return ldd_try_help ();
    }
    ldd.several = list->next != NULL;
    return bos_run_apart (list, ldd_main);
}

char *ldd_doc[] = {
    "Show the shared libraries that programs or libraries need.",
    "",
    "The loader of the system finds the libraries; the file itself is not run.",
    "",
    "Options:",
    "  -d, --data-relocs      also report variables that no library has",
    "  -r, --function-relocs  also report functions and variables that no library has",
    "  -u, --unused           show the libraries that the file names but does not use",
    "  -v, --verbose          also show the symbol versions and who provides them",
    "      --version          show the version",
    "      --help             show this help",
    "",
    "Files made for musl are shown by its loader, which has no -u and no -v.",
    "",
    "Exit Status:",
    "0, or 1 when a file has no dynamic part or cannot be read, and with -u when",
    "there are unused libraries.",
    (char *) NULL
};

struct builtin ldd_struct = {
    "ldd", ldd_builtin, BUILTIN_ENABLED, ldd_doc, "ldd [OPTION]... FILE...", 0
};
