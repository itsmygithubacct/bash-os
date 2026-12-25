/* SPDX-License-Identifier: MIT */
/* pldd: the shared objects of a process. Written for bash-os from pldd(1),
   <link.h> and the observed behaviour of glibc 2.41. It reads the list that
   the dynamic loader keeps in the memory of the process. */
#include <config.h>
#include "loadables.h"
#include <ctype.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "gnu-longopt.h"

static int pl_mem, pl_wide;

static int
pl_read (uint64_t at, void *to, size_t n)
{
    return pread (pl_mem, to, n, (off_t) at) == (ssize_t) n;
}

/* The address-sized number at AT; 0 when it cannot be read. */
static uint64_t
pl_word (uint64_t at)
{
    uint64_t wide = 0;
    uint32_t narrow = 0;
    if (pl_wide) return pl_read (at, &wide, 8) ? wide : 0;
    return pl_read (at, &narrow, 4) ? narrow : 0;
}

static int
pl_string (uint64_t at, char *to, size_t size)
{
    size_t n = 0;
    for (; n + 1 < size && pread (pl_mem, to + n, 1, (off_t) (at + n)) == 1; n++)
        if (!to[n]) return 1;
    to[n] = 0;
    return 0;
}

static uint64_t
pl_auxiliary (long pid, uint64_t key)
{
    char path[64];
    uint64_t pair[2] = { 0, 0 };
    uint32_t small[2];
    snprintf (path, sizeof path, "/proc/%ld/auxv", pid);
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    for (;;) {
        if (pl_wide ? read (fd, pair, 16) != 16 : read (fd, small, 8) != 8) break;
        if (!pl_wide) pair[0] = small[0], pair[1] = small[1];
        if (pair[0] == key || !pair[0]) break;
    }
    close (fd);
    return pair[0] == key ? pair[1] : 0;
}

/* The address of the loader's list: DT_DEBUG in the dynamic section, which the
   program headers of the running program lead to. */
static uint64_t
pl_list (long pid)
{
    uint64_t head = pl_auxiliary (pid, AT_PHDR), count = pl_auxiliary (pid, AT_PHNUM), base = 0, dynamic = 0;
    size_t step = pl_wide ? sizeof (Elf64_Phdr) : sizeof (Elf32_Phdr);
    if (!head || count > 4096) return 0;
    for (uint64_t i = 0; i < count; i++) {
        Elf64_Phdr p;
        Elf32_Phdr q;
        if (pl_wide ? !pl_read (head + i * step, &p, sizeof p) : !pl_read (head + i * step, &q, sizeof q)) return 0;
        uint32_t type = pl_wide ? p.p_type : q.p_type;
        uint64_t at = pl_wide ? p.p_vaddr : q.p_vaddr;
        if (type == PT_PHDR) base = head - at;
        else if (type == PT_DYNAMIC) dynamic = at;
    }
    if (!dynamic) return 0;
    int w = pl_wide ? 8 : 4;
    for (uint64_t at = base + dynamic, tag; (tag = pl_word (at)) != DT_NULL; at += 2 * w)
        if (tag == DT_DEBUG) {
            uint64_t debug = pl_word (at + w);
            return debug ? pl_word (debug + w) : 0;     /* r_map after r_version */
        }
    return 0;
}

int
pldd_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "usage", BOS_NO_ARG, 'u' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    static const char more[] = "Try `pldd --help' or `pldd --usage' for more information.\n";
    bos_getopt g;
    int c, status = -1;
    bos_getopt_init (&g, "pldd", "V", longs, list);
    g.no_hint = 1;
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'h':
                puts ("Usage: pldd [OPTION...] PID\nList the shared objects that a process has loaded.\n\n"
                      "      --help     Show this\n      --usage    Show how it is called\n  -V, --version  Show the version");
                status = EXECUTION_SUCCESS;
                break;
            case 'u': puts ("Usage: pldd [-V] [--help] [--usage] [--version] PID"); status = EXECUTION_SUCCESS; break;
            case 'V': puts ("pldd (bash-os)"); status = EXECUTION_SUCCESS; break;
            default: fputs (more, stderr); status = 64; break;
        }
    if (status >= 0) {
        bos_getopt_free (&g);
        return sh_chkwrite (status);
    }
    if (g.noperands != 1) {
        fprintf (stderr, "Exactly one parameter with process ID required.\n%s", more);
        bos_getopt_free (&g);
        return EXECUTION_FAILURE;
    }
    const char *word = g.operands[0];
    char *end, path[64], exe[PATH_MAX], name[PATH_MAX];
    errno = 0;
    long pid = strtol (word, &end, 10);
    if (errno || !isdigit ((unsigned char) *word) || *end || pid > INT_MAX) {
        fprintf (stderr, "pldd: invalid process ID '%s'\n", word);
        bos_getopt_free (&g);
        return EXECUTION_FAILURE;
    }
    bos_getopt_free (&g);
    snprintf (path, sizeof path, "/proc/%ld", pid);
    if (access (path, F_OK) < 0) {
        fprintf (stderr, "pldd: cannot open %s: %s\n", path, strerror (errno));
        return EXECUTION_FAILURE;
    }
    snprintf (path, sizeof path, "/proc/%ld/exe", pid);
    ssize_t n = readlink (path, exe, sizeof exe - 1);
    if (n < 0) {
        fprintf (stderr, "pldd: %s\n", errno == ENOENT ? "no valid program: a thread of the kernel" : "cannot read the link to the program");
        return EXECUTION_FAILURE;
    }
    exe[n] = 0;
    unsigned char ident[EI_NIDENT] = { 0 };
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        if (read (fd, ident, sizeof ident) != sizeof ident) ident[EI_CLASS] = 0;
        close (fd);
    }
    pl_wide = ident[EI_CLASS] == ELFCLASS64;
    snprintf (path, sizeof path, "/proc/%ld/mem", pid);
    if (fd < 0 || (pl_mem = open (path, O_RDONLY | O_CLOEXEC)) < 0) {
        fprintf (stderr, "pldd: cannot attach to process %ld: %s\n", pid, strerror (errno == EACCES ? EPERM : errno));
        return EXECUTION_FAILURE;
    }
    uint64_t map = pl_list (pid);
    int w = pl_wide ? 8 : 4;
    if (!map) {
        close (pl_mem);
        fprintf (stderr, "pldd: %s is not dynamically linked\n", exe);
        return EXECUTION_FAILURE;
    }
    printf ("%ld:\t%s\n", pid, exe);
    /* l_addr, l_name, l_ld, l_next. The program itself has an empty name. */
    for (int i = 0; map && i < 100000; i++, map = pl_word (map + 3 * w)) {
        QUIT;
        if (pl_string (pl_word (map + w), name, sizeof name) && *name) puts (name);
    }
    close (pl_mem);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

char *pldd_doc[] = {
    "List the shared objects that a process has loaded.",
    "",
    "The first line has the process ID and the program, then follows one object",
    "a line, those loaded later too. It needs the rights to trace the process.",
    "",
    "Exit status: 0, 1 for an error, or 64 for wrong options.",
    (char *) NULL
};

struct builtin pldd_struct = {
    "pldd", pldd_builtin, BUILTIN_ENABLED, pldd_doc, "pldd PID", 0
};
