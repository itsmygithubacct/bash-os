/* SPDX-License-Identifier: MIT */
/* locale-list.h: which locales of the C library are installed, from the
   folders and the archive in /usr/lib/locale, with the text that locale -av
   shows. The layouts are described where they are read. */
#ifndef BASHOS_LOCALE_LIST_H
#define BASHOS_LOCALE_LIST_H

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LL_FOLDER "/usr/lib/locale"

enum { LL_FIELDS = 16 };
/* TEXT: what LC_IDENTIFICATION has, the last being the encoding. */
struct ll_locale { char *name, *text[LL_FIELDS]; int archived; };
struct ll_list { struct ll_locale *of; int n; };

/* All bytes of PATH, or NULL. */
static unsigned char *
ll_bytes (const char *path, size_t *n)
{
    struct stat st;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    unsigned char *b = NULL;
    *n = 0;
    if (fd < 0)
        return NULL;
    if (!fstat (fd, &st) && S_ISREG (st.st_mode) && st.st_size > 0 && st.st_size < 1 << 30 && (b = malloc ((size_t) st.st_size)))
        for (ssize_t k; *n < (size_t) st.st_size && (k = read (fd, b + *n, (size_t) st.st_size - *n)) > 0;)
            *n += (size_t) k;
    close (fd);
    return b;
}

static uint32_t
ll_number (const unsigned char *p)
{
    uint32_t v;
    memcpy (&v, p, 4);
    return v;
}

/* Text I of the file of one category: a magic number, how many values, and
   where in the file each is. */
static char *
ll_text (const unsigned char *b, size_t n, uint32_t i)
{
    if (!b || n < 8 || i >= ll_number (b + 4) || n < 12 + 4 * (size_t) i)
        return NULL;
    uint32_t at = ll_number (b + 8 + 4 * (size_t) i);
    if (at >= n || !memchr (b + at, 0, n - at))
        return NULL;
    return strdup ((const char *) b + at);
}

/* Texts of LC_IDENTIFICATION in ID; the encoding is value 14 of LC_CTYPE. */
static void
ll_add (struct ll_list *l, const char *name, const unsigned char *id, size_t nid, const unsigned char *type, size_t ntype,
        int archived)
{
    struct ll_locale *more = realloc (l->of, ((size_t) l->n + 1) * sizeof *more);
    if (!more)
        return;
    l->of = more;
    memset (&more[l->n], 0, sizeof *more);
    more[l->n].name = strdup (name);
    more[l->n].archived = archived;
    for (uint32_t i = 0; i + 1 < LL_FIELDS; i++)
        more[l->n].text[i] = ll_text (id, nid, i);
    more[l->n].text[LL_FIELDS - 1] = ll_text (type, ntype, 14);
    if (more[l->n].name)
        l->n++;
}

static int
ll_by_name (const void *a, const void *b)
{
    return strcmp (((const struct ll_locale *) a)->name, ((const struct ll_locale *) b)->name);
}

/* The archive: a magic number, a serial number, then for the table of names,
   the strings and the records each time where it is and how much there is of
   it. An entry of the table has a hash, where the name is and where the
   record is (0: none); a record has a count and for each category place and
   length. */
static void
ll_archive (struct ll_list *l)
{
    size_t n;
    unsigned char *b = ll_bytes (LL_FOLDER "/locale-archive", &n);
    if (b && n >= 56 && ll_number (b) == 0xde020109u) {
        uint64_t table = ll_number (b + 8), count = ll_number (b + 16);
        for (uint64_t i = 0; i < count && table + 12 * (i + 1) <= n; i++) {
            uint64_t name = ll_number (b + table + 12 * i + 4), record = ll_number (b + table + 12 * i + 8);
            if (!record || !name || name >= n || !memchr (b + name, 0, n - name) || record + 4 + 8 * 13 > n)
                continue;
            uint64_t part[2][2];
            int right = 1;
            for (int k = 0; k < 2; k++) {       /* LC_CTYPE is 0, LC_IDENTIFICATION 12 */
                part[k][0] = ll_number (b + record + 4 + (k ? 8 * 12 : 0));
                part[k][1] = ll_number (b + record + 8 + (k ? 8 * 12 : 0));
                right &= part[k][0] <= n && part[k][1] <= n - part[k][0];
            }
            if (right)
                ll_add (l, (const char *) b + name, b + part[1][0], part[1][1], b + part[0][0], part[0][1], 1);
        }
    }
    free (b);
}

/* Those of the archive and then the folders, each sorted by name. */
static struct ll_list
ll_installed (void)
{
    struct ll_list l = { 0 };
    ll_archive (&l);
    int first = l.n;
    if (first)
        qsort (l.of, (size_t) first, sizeof *l.of, ll_by_name);
    DIR *d = opendir (LL_FOLDER);
    for (struct dirent *e; d && (e = readdir (d));) {
        char path[2][600];
        size_t n[2];
        if (*e->d_name == '.')
            continue;
        snprintf (path[0], sizeof path[0], LL_FOLDER "/%s/LC_IDENTIFICATION", e->d_name);
        snprintf (path[1], sizeof path[1], LL_FOLDER "/%s/LC_CTYPE", e->d_name);
        unsigned char *id = ll_bytes (path[0], &n[0]), *type = id ? ll_bytes (path[1], &n[1]) : NULL;
        if (id)
            ll_add (&l, e->d_name, id, n[0], type, type ? n[1] : 0, 0);
        free (id);
        free (type);
    }
    if (d)
        closedir (d);
    if (l.n > first)
        qsort (l.of + first, (size_t) (l.n - first), sizeof *l.of, ll_by_name);
    return l;
}

static void
ll_free (struct ll_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free (l->of[i].name);
        for (int k = 0; k < LL_FIELDS; k++)
            free (l->of[i].text[k]);
    }
    free (l->of);
    memset (l, 0, sizeof *l);
}

/* Are A and B the same locale? The encoding counts without regard to case and
   punctuation: UTF-8 is utf8. */
static __attribute__ ((unused)) int
ll_same (const char *a, const char *b)
{
    size_t n = strcspn (a, ".");
    if (strcspn (b, ".") != n || strncmp (a, b, n))
        return 0;
    for (a += n, b += n;;) {
        while (*a && *a != '@' && !isalnum ((unsigned char) *a))
            a++;
        while (*b && *b != '@' && !isalnum ((unsigned char) *b))
            b++;
        if (*a == '@' || *b == '@' || !*a || !*b)
            return !strcmp (a, b);
        if (tolower ((unsigned char) *a++) != tolower ((unsigned char) *b++))
            return 0;
    }
}

#endif
