/* SPDX-License-Identifier: MIT */
/* ELF files, of either size and byte order, and archives of them, for size
   and nm. Everything that a file says is checked before it is used. */
#ifndef BASHOS_ELF_READ_H
#define BASHOS_ELF_READ_H

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

struct er_section { const char *name; uint32_t type, link, info; uint64_t flags, addr, offset, size, entry; };
struct er_file {
    const unsigned char *data;
    size_t size;
    int wide, swapped, type, machine;
    struct er_section *sections;
    size_t count;
};

static uint64_t
er_number (const struct er_file *f, size_t at, int bytes)
{
    uint64_t n = 0;
    if (at > f->size || f->size - at < (size_t) bytes) return 0;
    for (int i = 0; i < bytes; i++) n |= (uint64_t) f->data[at + i] << 8 * (f->swapped ? bytes - 1 - i : i);
    return n;
}

/* The string at OFFSET of the string table SECTION, or "" when it is not one. */
static const char *
er_string (const struct er_file *f, size_t section, uint64_t offset)
{
    if (section >= f->count) return "";
    const struct er_section *s = &f->sections[section];
    if (s->type == SHT_NOBITS || s->offset > f->size || s->size > f->size - s->offset || offset >= s->size) return "";
    const char *p = (const char *) f->data + s->offset + offset;
    return memchr (p, 0, s->size - offset) ? p : "";
}

/* Read the sections of the ELF file at DATA; 0 when it is none. */
static int
er_open (struct er_file *f, const unsigned char *data, size_t size)
{
    memset (f, 0, sizeof *f);
    f->data = data;
    f->size = size;
    if (size < sizeof (Elf32_Ehdr) || memcmp (data, ELFMAG, SELFMAG) || (data[EI_CLASS] != ELFCLASS32 && data[EI_CLASS] != ELFCLASS64)
        || (data[EI_DATA] != ELFDATA2LSB && data[EI_DATA] != ELFDATA2MSB)) return 0;
    f->wide = data[EI_CLASS] == ELFCLASS64;
    f->swapped = data[EI_DATA] == ELFDATA2MSB;
    f->type = (int) er_number (f, 16, 2);
    f->machine = (int) er_number (f, 18, 2);
    uint64_t at = f->wide ? er_number (f, 40, 8) : er_number (f, 32, 4);
    size_t step = er_number (f, f->wide ? 58 : 46, 2), count = er_number (f, f->wide ? 60 : 48, 2),
           names = er_number (f, f->wide ? 62 : 50, 2), need = f->wide ? 64 : 40;
    if (!at) return 1;
    if (step < need || at > size || size - at < step) return 0;
    /* Numbers that do not fit the header are in the first section. */
    if (!count) count = f->wide ? er_number (f, at + 32, 8) : er_number (f, at + 20, 4);
    if (names == SHN_XINDEX) names = er_number (f, at + (f->wide ? 40 : 24), 4);
    if (count > (size - at) / step) return 0;
    if (!(f->sections = calloc (count + 1, sizeof *f->sections))) return 0;
    f->count = count;
    for (int pass = 0; pass < 2; pass++)
        for (size_t i = 0; i < count; i++) {
            struct er_section *s = &f->sections[i];
            size_t p = at + i * step;
            if (pass) {
                s->name = er_string (f, names, er_number (f, p, 4));
                continue;
            }
            int w = f->wide ? 8 : 4;
            s->name = "";
            s->type = (uint32_t) er_number (f, p + 4, 4);
            s->flags = er_number (f, p + 8, w);
            s->addr = er_number (f, p + 8 + w, w);
            s->offset = er_number (f, p + 8 + 2 * w, w);
            s->size = er_number (f, p + 8 + 3 * w, w);
            s->link = (uint32_t) er_number (f, p + 8 + 4 * w, 4);
            s->info = (uint32_t) er_number (f, p + 12 + 4 * w, 4);
            s->entry = er_number (f, p + 16 + 5 * w, w);
        }
    return 1;
}

static void
er_close (struct er_file *f)
{
    free (f->sections);
    f->sections = NULL;
    f->count = 0;
}

/* A whole file in memory. */
struct er_map { unsigned char *data; size_t size; const char *path; int thin; };

/* Map PATH for the program SELF. 0, with a message, when it cannot be had. */
static int
er_map (const char *self, const char *path, struct er_map *m)
{
    struct stat st;
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    m->data = NULL;
    m->size = 0;
    m->path = path;
    m->thin = 0;
    if (fd < 0 || fstat (fd, &st) < 0) {
        int why = errno;
        fflush (stdout);
        if (why == ENOENT) fprintf (stderr, "%s: '%s': No such file\n", self, path);
        else fprintf (stderr, "%s: Warning: could not locate '%s'.  reason: %s\n", self, path, strerror (why));
        if (fd >= 0) close (fd);
        return 0;
    }
    const char *odd = S_ISDIR (st.st_mode) ? "is a directory" : !S_ISREG (st.st_mode) ? "is not an ordinary file" : NULL;
    if (odd) {
        fflush (stdout);
        fprintf (stderr, "%s: Warning: '%s' %s\n", self, path, odd);
        close (fd);
        return 0;
    }
    if (st.st_size > 0) {
        void *p = mmap (NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (p != MAP_FAILED) {
            m->data = p;
            m->size = st.st_size;
        }
    }
    close (fd);
    return 1;
}

static void
er_unmap (struct er_map *m)
{
    if (m->data) munmap (m->data, m->size);
    m->data = NULL;
}

/* A thin archive has only the names of its files. */
static int
er_is_archive (struct er_map *m)
{
    m->thin = m->size >= 8 && !memcmp (m->data, "!<thin>\n", 8);
    return m->thin || (m->size >= 8 && !memcmp (m->data, "!<arch>\n", 8));
}

struct er_member { const unsigned char *data; size_t size, at; char kind; char name[1024]; struct er_map own; };

/* The member of the archive at *NEXT, which goes on to the one after it.
   KIND is / for the index, S for the one with wide numbers, N for names and
   0 for a file. */
static int
er_member (const struct er_map *m, size_t *next, struct er_member *out)
{
    static __thread const char *names;
    static __thread size_t names_size;
    size_t at = *next ? *next : 8;
    if (at == 8) names = NULL, names_size = 0;
    if (at > m->size || m->size - at < 60 || m->data[at + 58] != '`') return 0;
    const char *head = (const char *) m->data + at;
    char number[11];
    memcpy (number, head + 48, 10);
    number[10] = 0;
    unsigned long long size = strtoull (number, NULL, 10);
    out->at = at;
    out->data = m->data + at + 60;
    out->own.data = NULL;
    out->kind = 0;
    if (!memcmp (head, "/ ", 2)) out->kind = '/';
    else if (!memcmp (head, "/SYM64/ ", 8)) out->kind = 'S';
    else if (!memcmp (head, "// ", 3)) {
        out->kind = 'N';
        names = (const char *) out->data;
        names_size = size;
    }
    int elsewhere = m->thin && !out->kind;
    if (size > m->size - at - 60) {
        /* Cut off: what there is of a file, but no half table. */
        if (out->kind) {
            names = NULL;
            names_size = 0;
            return 0;
        }
        if (!elsewhere) size = m->size - at - 60;
    }
    out->size = size;
    *next = at + 60 + (elsewhere ? 0 : size + (size & 1));
    size_t n = 0;
    if (elsewhere && names_size && head[1] >= '0' && head[1] <= '9') {
        /* The names are as seen from the archive. */
        const char *slash = strrchr (m->path, '/');
        unsigned long from = strtoul (head + 1, NULL, 10);
        size_t folder = slash ? slash + 1 - m->path : 0;
        if (from < names_size && names[from] != '/' && folder < sizeof out->name - 1) {
            memcpy (out->name, m->path, folder);
            n = folder;
        }
    }
    size_t before = n;
    if (head[0] == '/' && head[1] >= '0' && head[1] <= '9') {
        memcpy (number, head + 1, 10);
        size_t from = strtoull (number, NULL, 10);
        for (; from < names_size && names[from] != '\n' && n + 1 < sizeof out->name; from++) out->name[n++] = names[from];
        if (n > before && out->name[n - 1] == '/') n--;
    } else if (!memcmp (head, "#1/", 3)) {      /* BSD: the name comes first in the data */
        size_t length = strtoull (head + 3, NULL, 10);
        if (m->thin || length > size) return 0;
        for (; n < length && n + 1 < sizeof out->name && out->data[n]; n++) out->name[n] = (char) out->data[n];
        out->data += length;
        out->size -= length;
    } else for (; n < 16 && head[n] != '/' && head[n] != ' '; n++) out->name[n] = head[n];
    out->name[n] = 0;
    return 1;
}

/* The contents of a file of the archive; 0, with a message, when it is a
   thin one and the file is gone. */
static int
er_contents (const char *self, const struct er_map *m, struct er_member *in)
{
    struct stat st;
    if (!m->thin) return 1;
    if (stat (in->name, &st) < 0) {
        int why = errno;
        fflush (stdout);
        fprintf (stderr, "%s: %s: %s\n", self, m->path, strerror (why));
        return 0;
    }
    if (!er_map (self, in->name, &in->own)) return 0;
    in->data = in->own.data;
    in->size = in->own.size;
    return 1;
}

#endif
