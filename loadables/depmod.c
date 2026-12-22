/* SPDX-License-Identifier: MIT */
/* depmod: write the lists of what the kernel modules need, give and serve
   (modules.dep, modules.alias, modules.symbols, ... and their index files),
   as kmod 34 does. Written from the manual pages depmod(8), depmod.d(5) and
   modules.dep(5) and observed output; modules are read in common/kmod-files.h.

   The order of the lines is that of a table of modules (512 slots) and one of
   symbols (2048 slots), with Paul Hsieh's published hash function; other
   programs see only the content, but equal input gives Debian's bytes.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <dirent.h>
#include <regex.h>
#include <stdarg.h>
#include <sys/utsname.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "kmod-files.h"
#include "run-apart.h"

struct dm_module
{
    char *name;
    char *path;                 /* the whole path */
    const char *shown;          /* below the modules' folder, or all of it */
    size_t plain;               /* the length of SHOWN without .xz, .zst */
    long order;                 /* the line in modules.order, or LONG_MAX */
    int index;
    struct kf_strings info;
    struct kf_symbols gives, needs;
    struct dm_module **uses;    /* direct ones, as the symbols come */
    int n_uses;
    int users;                  /* direct ones */
    int place;                  /* in the order for loading */
};

struct dm_symbol { char *name; uint64_t crc; struct dm_module *owner; struct dm_symbol *next; };

struct dm_words { char **v; int n; };

enum { DM_MODULES = 512, DM_SYMBOLS = 2048, DM_FAST = 65536 };

static struct dm_module **dm_list;
static int dm_count, dm_room;
static struct dm_symbol **dm_symbols;   /* DM_FAST chains, for finding */
static size_t dm_symbol_count;
static char *dm_dir;                    /* where the modules are */
static char *dm_release;
static char dm_prefix;
static int dm_verbose, dm_errors, dm_versions, dm_warn, dm_show;

/* From the files of depmod.d. */
static struct dm_words dm_search, dm_exclude, dm_external;
static struct dm_override { char *name, *folder; } *dm_overrides;
static int dm_override_count;

static void dm_say (const char *, const char *, ...) __attribute__ ((format (printf, 2, 3)));
static void
dm_say (const char *kind, const char *format, ...)
{
    char text[PATH_MAX * 2 + 400];
    va_list args;

    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    fflush (stdout);
    builtin_error ("%s: %s", kind, text);
}

static void dm_fatal (const char *, ...) __attribute__ ((format (printf, 1, 2), noreturn));
static void
dm_fatal (const char *format, ...)
{
    char text[PATH_MAX * 2 + 400];
    va_list args;

    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    fflush (stdout);
    builtin_error ("FATAL: %s", text);
    _exit (1);
}

#define dm_error(...) dm_say ("ERROR", __VA_ARGS__)
#define dm_warning(...) dm_say ("WARNING", __VA_ARGS__)

static void
dm_word_add (struct dm_words *l, const char *word)
{
    l->v = kf_alloc (l->v, (size_t) (l->n + 1) * sizeof *l->v);
    l->v[l->n++] = kf_copy (word, strlen (word));
}

/* Paul Hsieh's hash of a text: two bytes at a time, the odd ones signed. */
static uint32_t
dm_hash (const char *text)
{
    size_t n = strlen (text);
    const unsigned char *p = (const unsigned char *) text;
    uint32_t h = (uint32_t) n;

    for (; n >= 4; n -= 4, p += 4)
    {
        h += (uint32_t) (p[0] | p[1] << 8);
        h = h << 16 ^ (uint32_t) (p[2] | p[3] << 8) << 11 ^ h;
        h += h >> 11;
    }
    if (n >= 2)
    {
        h += (uint32_t) (p[0] | p[1] << 8);
        if (n == 3)
        {
            h ^= h << 16;
            h ^= (uint32_t) (int) (signed char) p[2] << 18;
            h += h >> 11;
        }
        else
        {
            h ^= h << 11;
            h += h >> 17;
        }
    }
    else if (n == 1)
    {
        h += (uint32_t) (int) (signed char) p[0];
        h ^= h << 10;
        h += h >> 1;
    }
    h ^= h << 3;
    h += h >> 5;
    h ^= h << 4;
    h += h >> 17;
    h ^= h << 25;
    return h + (h >> 6);
}

/* ---- the configuration ---- */

/* Whether VERSION in a line is for this kernel: `*' or a regular expression. */
static int
dm_for_us (const char *version)
{
    regex_t r;
    int fits;

    if (strcmp (version, "*") == 0)
        return 1;
    if (regcomp (&r, version, REG_EXTENDED | REG_NOSUB) != 0)
        return 0;
    fits = regexec (&r, dm_release, 0, NULL, 0) == 0;
    regfree (&r);
    return fits;
}

static void
dm_config_line (char *line, const char *path, unsigned number)
{
    char *save, *command = strtok_r (line, "\t ", &save), *word;

    if (command == NULL)
        return;
    if (strcmp (command, "search") == 0)
    {
        while ((word = strtok_r (NULL, "\t ", &save)))
            dm_word_add (&dm_search, word);
        return;
    }
    if (strcmp (command, "exclude") == 0)
    {
        while ((word = strtok_r (NULL, "\t ", &save)))
            dm_word_add (&dm_exclude, word);
        return;
    }
    if (strcmp (command, "override") == 0)
    {
        char *name = strtok_r (NULL, "\t ", &save), *version = strtok_r (NULL, "\t ", &save);
        char *folder = strtok_r (NULL, "\t ", &save);

        if (folder)
        {
            if (dm_for_us (version))
            {
                dm_overrides = kf_alloc (dm_overrides, (size_t) (dm_override_count + 1) * sizeof *dm_overrides);
                dm_overrides[dm_override_count].name = kf_copy (name, strlen (name));
                dm_overrides[dm_override_count++].folder = kf_copy (folder, strlen (folder));
            }
            return;
        }
    }
    else if (strcmp (command, "external") == 0)
    {
        char *version = strtok_r (NULL, "\t ", &save), *folder = strtok_r (NULL, "\t ", &save);

        if (folder)
        {
            if (dm_for_us (version))
                for (; folder; folder = strtok_r (NULL, "\t ", &save))
                    dm_word_add (&dm_external, folder);
            return;
        }
    }
    else if (strcmp (command, "include") == 0 || strcmp (command, "make_map_files") == 0)
        return;
    dm_error ("%s:%u: ignoring bad line starting with '%s'", path, number, command);
}

static void
dm_config_file (const char *path)
{
    FILE *in = fopen (path, "re");
    char *line = NULL, *whole = NULL;
    size_t room = 0, length = 0;
    unsigned number = 0;
    ssize_t n;

    if (in == NULL)
    {
        dm_error ("%s: %s", path, strerror (errno));
        return;
    }
    while ((n = getline (&line, &room, in)) >= 0)
    {
        int more;

        number++;
        if (n && line[n - 1] == '\n')
            line[--n] = '\0';
        more = n && line[n - 1] == '\\';
        if (more)
            line[--n] = '\0';
        whole = kf_alloc (whole, length + (size_t) n + 1);
        memcpy (whole + length, line, (size_t) n + 1);
        length += (size_t) n;
        if (more)
            continue;
        if (whole[0] != '#')
            dm_config_line (whole, path, number);
        length = 0;
    }
    if (length && whole[0] != '#')
        dm_config_line (whole, path, number);
    free (line);
    free (whole);
    fclose (in);
}

struct dm_config { char *path; const char *name; int before; };

static int
dm_config_order (const void *a, const void *b)
{
    const struct dm_config *x = a, *y = b;
    int d = strcmp (x->name, y->name);

    return d ? d : x->before - y->before;
}

/* Read the files *.conf of the folders PATHS, or PATHS that are files, in the
   order of their names; of files with one name the first folder's counts. */
static void
dm_config (const struct dm_words *paths)
{
    struct dm_config *files = NULL;
    int count = 0;

    for (int i = 0; i < paths->n; i++)
    {
        const char *path = paths->v[i];
        struct stat st;
        struct dirent *e;
        DIR *d;

        if (stat (path, &st) < 0)
            continue;
        if (!S_ISDIR (st.st_mode))
        {
            const char *slash = strrchr (path, '/');

            files = kf_alloc (files, (size_t) (count + 1) * sizeof *files);
            files[count].path = kf_copy (path, strlen (path));
            files[count].name = files[count].path + (slash ? slash + 1 - path : 0);
            files[count].before = count;
            count++;
            continue;
        }
        d = opendir (path);
        if (d == NULL)
        {
            dm_error ("%s: %s", path, strerror (errno));
            continue;
        }
        while ((e = readdir (d)))
        {
            size_t n = strlen (e->d_name);

            if (e->d_name[0] == '.' || n < 6 || strcmp (e->d_name + n - 5, ".conf") != 0)
                continue;
            if (fstatat (dirfd (d), e->d_name, &st, 0) < 0)
            {
                dm_error ("Cannot stat directory entry: %s%s", path, e->d_name);
                continue;
            }
            if (S_ISDIR (st.st_mode))
            {
                dm_error ("Directories inside directories are not supported: %s/%s", path, e->d_name);
                continue;
            }
            files = kf_alloc (files, (size_t) (count + 1) * sizeof *files);
            files[count].path = kf_join (path, "/", e->d_name);
            files[count].name = strrchr (files[count].path, '/') + 1;
            files[count].before = count;
            count++;
        }
        closedir (d);
    }
    if (count)
        qsort (files, (size_t) count, sizeof *files, dm_config_order);
    for (int i = 0; i < count; i++)
        if (i == 0 || strcmp (files[i].name, files[i - 1].name) != 0)
            dm_config_file (files[i].path);
    for (int i = 0; i < count; i++)
        free (files[i].path);
    free (files);
    if (dm_search.n == 0)
    {
        dm_word_add (&dm_search, "updates");
        dm_word_add (&dm_search, "built-in");
    }
}

/* ---- the modules ---- */

static struct dm_module *dm_names[DM_FAST];     /* open addressing */
static struct dm_module **dm_slots = dm_names;
static size_t dm_slot_count = DM_FAST;

static struct dm_module **
dm_slot (const char *name)
{
    size_t i = dm_hash (name) & (dm_slot_count - 1);

    while (dm_slots[i] && strcmp (dm_slots[i]->name, name) != 0)
        i = (i + 1) & (dm_slot_count - 1);
    return &dm_slots[i];
}

static void
dm_place_path (struct dm_module *m, const char *path)
{
    size_t n = strlen (dm_dir);

    m->path = kf_copy (path, strlen (path));
    m->shown = strncmp (path, dm_dir, n) == 0 && path[n] == '/' ? m->path + n + 1 : m->path;
    if (!kf_is_module_name (m->shown, &m->plain))
        m->plain = strlen (m->shown);
}

static void
dm_add (const char *path)
{
    struct dm_module *m = kf_alloc (NULL, sizeof *m), **slot;

    if ((size_t) dm_count * 2 >= dm_slot_count)
    {
        struct dm_module **old = dm_slots;
        size_t had = dm_slot_count;

        dm_slot_count *= 2;
        dm_slots = kf_alloc (NULL, dm_slot_count * sizeof *dm_slots);
        memset (dm_slots, 0, dm_slot_count * sizeof *dm_slots);
        for (size_t i = 0; i < had; i++)
            if (old[i])
                *dm_slot (old[i]->name) = old[i];
    }
    memset (m, 0, sizeof *m);
    m->name = kf_module_name (path);
    dm_place_path (m, path);
    m->order = LONG_MAX;
    if (dm_count == dm_room)
        dm_list = kf_alloc (dm_list, (size_t) (dm_room = dm_room ? dm_room * 2 : 256) * sizeof *dm_list);
    dm_list[dm_count++] = m;
    slot = dm_slot (m->name);
    *slot = m;
}

/* Whether the folder of SHOWN is FOLDER, or below it. */
static int
dm_below (const char *shown, const char *folder)
{
    size_t n = strlen (folder);

    return strncmp (shown, folder, n) == 0 && shown[n] == '/';
}

static int
dm_rank (const char *path, const char *shown, int *matched)
{
    int built_in = INT_MAX;

    *matched = 0;
    for (int i = 0; i < dm_search.n; i++)
    {
        const char *s = dm_search.v[i];

        if (strcmp (s, "built-in") == 0)
        {
            if (built_in == INT_MAX && shown[0] != '/')
                built_in = i;
        }
        else if (strcmp (s, "external") == 0)
        {
            for (int k = 0; k < dm_external.n; k++)
                if (dm_below (path, dm_external.v[k]))
                    return i;
        }
        else if (dm_below (shown, s))
        {
            *matched = 1;
            return i;
        }
    }
    return built_in;
}

/* Whether the file of NEW goes before that of LAST, which has the same NAME. */
static int
dm_goes_before (const char *name, const struct dm_module *new, const struct dm_module *last)
{
    const char *shown = new->shown, *old = last->shown;
    int a, b, a_matched, b_matched;

    for (int i = dm_override_count; i-- > 0;)
        if (strcmp (dm_overrides[i].name, name) == 0)
        {
            const char *folder = dm_overrides[i].folder;
            size_t n = strlen (folder);

            if (shown[0] != '/' && dm_below (shown, folder) && strchr (shown + n + 1, '/') == NULL)
                return 1;
            if (old[0] != '/' && dm_below (old, folder) && strchr (old + n + 1, '/') == NULL)
                return 0;
        }
    a = dm_rank (new->path, shown, &a_matched);
    b = dm_rank (last->path, old, &b_matched);
    return a < b || (a == b && a_matched && b_matched);
}

static void
dm_found (const char *path)
{
    char *name = kf_module_name (path);
    struct dm_module *old = *dm_slot (name);

    if (old == NULL)
        dm_add (path);
    else
    {
        struct dm_module new = { 0 };

        dm_place_path (&new, path);
        if (dm_goes_before (name, &new, old))
        {
            free (old->path);
            old->path = new.path;
            old->shown = new.shown;
            old->plain = new.plain;
        }
        else
            free (new.path);
    }
    free (name);
}

struct dm_above { dev_t device; ino_t inode; const struct dm_above *next; };

/* Go through a folder: note the modules in it, or with NEWER only say whether
   one is younger than this. */
static int
dm_walk (DIR *d, char *path, size_t length, int depth, const struct dm_above *above, const struct timespec *newer)
{
    struct dm_above here = { .next = above };
    struct dirent *e;
    struct stat st;
    int found = 0;

    if (fstat (dirfd (d), &st) < 0)
        return 0;
    for (; above; above = above->next)
        if (above->device == st.st_dev && above->inode == st.st_ino)
            return 0;           /* a link to a folder that we are in */
    here.device = st.st_dev;
    here.inode = st.st_ino;
    while (!found && (e = readdir (d)))
    {
        size_t n = strlen (e->d_name);
        int kind = e->d_type, skip = 0;

        if (strcmp (e->d_name, ".") == 0 || strcmp (e->d_name, "..") == 0
            || strcmp (e->d_name, "build") == 0 || strcmp (e->d_name, "source") == 0)
            continue;
        if (length + n + 2 > PATH_MAX)
        {
            dm_error ("path is too long %s%s", path, e->d_name);
            continue;
        }
        path[length] = '/';
        memcpy (path + length + 1, e->d_name, n + 1);
        if (kind != DT_REG && kind != DT_DIR)
        {
            if (fstatat (dirfd (d), e->d_name, &st, 0) < 0)
            {
                dm_error ("fstatat(%d, %s): %s", 3 + depth, e->d_name, strerror (errno));
                continue;
            }
            kind = S_ISDIR (st.st_mode) ? DT_DIR : S_ISREG (st.st_mode) ? DT_REG : DT_UNKNOWN;
        }
        if (kind == DT_DIR)
        {
            DIR *sub;
            int fd;

            for (int i = 0; i < dm_exclude.n; i++)
                skip |= strcmp (dm_exclude.v[i], e->d_name) == 0;
            if (skip)
                continue;
            fd = openat (dirfd (d), e->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            sub = fd < 0 ? NULL : fdopendir (fd);
            if (sub == NULL)
            {
                dm_error ("could not open directory %s: %s", path, strerror (errno));
                if (fd >= 0)
                    close (fd);
                continue;
            }
            found = dm_walk (sub, path, length + 1 + n, depth + 1, &here, newer);
            closedir (sub);
        }
        else if (kind != DT_REG)
            dm_error ("unsupported file type %s: %o", path, (unsigned) (st.st_mode & S_IFMT));
        else if (!kf_is_module_name (e->d_name, NULL))
            continue;
        else if (newer)
            found = fstatat (dirfd (d), e->d_name, &st, 0) == 0
                && (st.st_mtim.tv_sec > newer->tv_sec
                    || (st.st_mtim.tv_sec == newer->tv_sec && st.st_mtim.tv_nsec > newer->tv_nsec));
        else
            dm_found (path);
    }
    path[length] = '\0';
    return found;
}

/* All modules below FOLDER; 0 or an error. */
static int
dm_scan (const char *folder, const struct timespec *newer, int *found)
{
    char path[PATH_MAX + 1];
    DIR *d = strlen (folder) < PATH_MAX - 1 ? opendir (folder) : (errno = ENAMETOOLONG, NULL);
    int r;

    if (d == NULL)
    {
        int wrong = errno;
        dm_error ("could not open directory %s: %s", folder, strerror (wrong));
        return wrong;
    }
    strcpy (path, folder);
    r = dm_walk (d, path, strlen (path), 0, NULL, newer);
    if (found)
        *found = r;
    closedir (d);
    return 0;
}

static int
dm_in_table (const void *a, const void *b)
{
    const struct dm_module *x = *(struct dm_module *const *) a, *y = *(struct dm_module *const *) b;
    uint32_t p = dm_hash (x->name) & (DM_MODULES - 1), q = dm_hash (y->name) & (DM_MODULES - 1);

    if (x->order != y->order)
        return x->order < y->order ? -1 : 1;
    return p != q ? (p < q ? -1 : 1) : strcmp (x->name, y->name);
}

/* Open the file NAME of the kernel, which should be there. */
static FILE *
dm_input (const char *name)
{
    char *path = kf_join (dm_dir, "/", name);
    FILE *in = fopen (path, "re");

    if (in == NULL)
        dm_warning ("could not open %s at %s: %s", name, dm_dir, strerror (errno));
    free (path);
    return in;
}

/* The modules in modules.order come first, as they stand there. */
static void
dm_sort (void)
{
    FILE *in = dm_input ("modules.order");
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    long number = 0;

    if (in)
    {
        while ((n = getline (&line, &room, in)) >= 0)
        {
            struct dm_module *m;
            char *name;

            number++;
            if (line[n - 1] != '\n')
            {
                dm_error ("%s/modules.order:%ld corrupted line misses '\\n'", dm_dir, number);
                for (int i = 0; i < dm_count; i++)
                    dm_list[i]->order = LONG_MAX;
                break;
            }
            line[--n] = '\0';
            name = kf_module_name (line);
            m = *dm_slot (name);
            free (name);
            if (m && m->plain == (size_t) n && memcmp (m->shown, line, (size_t) n) == 0
                && m->order == LONG_MAX)
                m->order = number;
        }
        free (line);
        fclose (in);
    }
    if (dm_count)
        qsort (dm_list, (size_t) dm_count, sizeof *dm_list, dm_in_table);
    for (int i = 0; i < dm_count; i++)
        dm_list[i]->index = i;
}

/* ---- the symbols ---- */

static struct dm_symbol *
dm_find_symbol (const char *name)
{
    struct dm_symbol *s;

    if (name[0] == '.')
        name++;
    if (dm_prefix && name[0] == dm_prefix)
        name++;
    for (s = dm_symbols[dm_hash (name) & (DM_FAST - 1)]; s; s = s->next)
        if (strcmp (s->name, name) == 0)
            return s;
    return NULL;
}

/* A symbol given twice belongs to the last module. */
static void
dm_add_symbol (const char *name, uint64_t crc, struct dm_module *owner, int prefixed)
{
    struct dm_symbol **chain, *s;

    if (prefixed && dm_prefix && name[0] == dm_prefix)
        name++;
    chain = &dm_symbols[dm_hash (name) & (DM_FAST - 1)];
    for (s = *chain; s; s = s->next)
        if (strcmp (s->name, name) == 0)
            break;
    if (s == NULL)
    {
        s = kf_alloc (NULL, sizeof *s);
        s->name = kf_copy (name, strlen (name));
        s->next = *chain;
        *chain = s;
        dm_symbol_count++;
    }
    s->crc = crc;
    s->owner = owner;
}

static void
dm_load_modules (void)
{
    for (int i = 0; i < dm_count; i++)
    {
        struct dm_module *m = dm_list[i];
        struct kf_file f;
        int wrong = kf_open (m->path, &f);

        if (wrong == 0)
        {
            kf_symbols (&f, &m->gives, &m->needs);
            kf_modinfo (&f, &m->info);
            kf_close (&f);
        }
        if (wrong)
        {
            dm_error ("failed to load symbols from %s: %s", m->path, strerror (wrong));
            continue;
        }
        for (size_t k = 0; k < m->gives.n; k++)
            dm_add_symbol (m->gives.v[k].name, m->gives.v[k].crc, m, 1);
        kf_symbols_free (&m->gives);
    }
}

/* Module.symvers: CHECKSUM SYMBOL WHERE ...; what the kernel itself gives. */
static int
dm_load_symvers (const char *path)
{
    FILE *in = fopen (path, "re");
    char line[10240];

    if (in == NULL)
        return errno;
    while (fgets (line, sizeof line, in))
    {
        char *save, *end, *crc = strtok_r (line, " \t", &save), *name = strtok_r (NULL, " \t", &save);
        char *where = strtok_r (NULL, " \t", &save);
        unsigned long long value;

        if (where == NULL || strcmp (where, "vmlinux") != 0)
            continue;
        value = strtoull (crc, &end, 16);
        if (end == crc || *end != '\0')
        {
            dm_error ("Invalid symbol version %s: %s", crc, name);
            continue;
        }
        dm_add_symbol (name, value, NULL, 0);
    }
    fclose (in);
    return 0;
}

/* System.map: ADDRESS TYPE NAME; the kernel gives X when there is __ksymtab_X. */
static int
dm_load_system_map (const char *path)
{
    static const char start[] = "__ksymtab_";
    FILE *in = fopen (path, "re");
    char line[10240];
    unsigned number = 0;

    if (in == NULL)
        return errno;
    while (fgets (line, sizeof line, in))
    {
        char *type = strchr (line, ' '), *name = type ? strchr (type + 1, ' ') : NULL;

        number++;
        if (name == NULL)
        {
            dm_error ("%s:%u: invalid line: %s", path, number, line);
            continue;
        }
        name++;
        name[strcspn (name, "\n")] = '\0';
        if (dm_prefix && *name == dm_prefix)
            name++;
        else if (dm_prefix)
            continue;
        if (strncmp (name, start, sizeof start - 1) == 0)
            dm_add_symbol (name + sizeof start - 1, 0, NULL, 0);
    }
    fclose (in);
    return 0;
}

/* ---- dependencies ---- */

static void
dm_find_uses (struct dm_module *m)
{
    for (size_t i = 0; i < m->needs.n; i++)
    {
        const struct kf_symbol *n = &m->needs.v[i];
        const struct dm_symbol *s = dm_find_symbol (n->name);
        int known = 0;

        if (s == NULL)
        {
            if (dm_errors && !n->weak)
                dm_warning ("%s needs unknown symbol %s", m->path, n->name);
            continue;
        }
        if (dm_versions && dm_errors && !n->weak && s->crc != n->crc)
            dm_warning ("%s disagrees about version of symbol %s", m->path, n->name);
        if (s->owner == NULL)
            continue;
        for (int k = 0; k < m->n_uses && !known; k++)
            known = m->uses[k] == s->owner;
        if (known)
            continue;
        if (dm_verbose)
            printf ("%s needs \"%s\": %s\n", m->path, s->name, s->owner->path);
        m->uses = kf_alloc (m->uses, (size_t) (m->n_uses + 1) * sizeof *m->uses);
        m->uses[m->n_uses++] = s->owner;
        s->owner->users++;
    }
    kf_symbols_free (&m->needs);
}

/* Show the circles through FIRST among the modules that are LEFT over, the
   short ones first, and mark who is in one. */
static int
dm_show_circles (struct dm_module *first, const unsigned char *left, unsigned char *circle)
{
    struct step { struct dm_module *m; int from; } *steps = NULL;
    int n = 0, shown = 0;
    enum { DM_MOST_STEPS = 20000, DM_MOST_SHOWN = 100 };

    steps = kf_alloc (NULL, (DM_MOST_STEPS + 1) * sizeof *steps);
    steps[n].m = first;
    steps[n++].from = -1;
    for (int at = 0; at < n && shown < DM_MOST_SHOWN; at++)
        for (int k = 0; k < steps[at].m->n_uses; k++)
        {
            struct dm_module *next = steps[at].m->uses[k];
            int i;

            if (!left[next->index])
                continue;
            if (next == first)
            {
                struct kf_text t = { 0 };
                int *way = kf_alloc (NULL, (size_t) n * sizeof *way), length = 0;

                for (i = at; i >= 0; i = steps[i].from)
                    way[length++] = i;
                while (length--)
                {
                    struct dm_module *m = steps[way[length]].m;

                    circle[m->index] = 1;
                    kf_text_add (&t, m->name, strlen (m->name));
                    kf_text_add (&t, " -> ", 4);
                }
                kf_text_add (&t, first->name, strlen (first->name));
                fflush (stdout);
                builtin_error ("ERROR: Cycle detected: %s", t.p);
                free (t.p);
                free (way);
                shown++;
                continue;
            }
            for (i = at; i >= 0 && steps[i].m != next; i = steps[i].from)
                ;
            if (i < 0 && n < DM_MOST_STEPS)
            {
                steps[n].m = next;
                steps[n++].from = at;
            }
        }
    free (steps);
    return shown;
}

/* Whether a way leads from M back to it. */
static int
dm_in_circle (struct dm_module *m)
{
    unsigned char *seen = kf_alloc (NULL, (size_t) dm_count);
    struct dm_module **stack = kf_alloc (NULL, (size_t) (dm_count + 1) * sizeof *stack);
    int n = 1, found = 0;

    memset (seen, 0, (size_t) dm_count);
    stack[0] = m;
    while (n && !found)
    {
        struct dm_module *x = stack[--n];

        for (int k = 0; k < x->n_uses; k++)
        {
            if (x->uses[k] == m)
                found = 1;
            if (!seen[x->uses[k]->index])
            {
                seen[x->uses[k]->index] = 1;
                stack[n++] = x->uses[k];
            }
        }
    }
    free (seen);
    free (stack);
    return found;
}

/* Give each module its place: after all that use it. */
static void
dm_sort_for_loading (void)
{
    struct dm_module **stack = kf_alloc (NULL, (size_t) (dm_count + 1) * sizeof *stack);
    unsigned char *left, *circle;
    int n = 0, place = 0, count = 0;

    for (int i = 0; i < dm_count; i++)
    {
        dm_list[i]->place = -1;
        if (dm_list[i]->users == 0)
            stack[n++] = dm_list[i];
    }
    while (n)
    {
        struct dm_module *m = stack[--n];

        m->place = place++;
        for (int k = 0; k < m->n_uses; k++)
            if (--m->uses[k]->users == 0)
                stack[n++] = m->uses[k];
    }
    free (stack);
    if (place == dm_count)
        return;
    left = kf_alloc (NULL, (size_t) dm_count);
    circle = kf_alloc (NULL, (size_t) dm_count);
    memset (circle, 0, (size_t) dm_count);
    for (int i = 0; i < dm_count; i++)
    {
        left[i] = dm_list[i]->place < 0 && dm_in_circle (dm_list[i]);
        count += left[i];
    }
    for (int i = 0; i < dm_count; i++)
        if (left[i] && !circle[i])
            dm_show_circles (dm_list[i], left, circle);
    dm_error ("Found %d modules in dependency cycles!", count);
    fflush (stdout);
    _exit (1);
}

static int
dm_by_place (const void *a, const void *b)
{
    return (*(struct dm_module *const *) a)->place - (*(struct dm_module *const *) b)->place;
}

/* All that M needs, directly or not, in the order for loading. */
static int
dm_all_uses (struct dm_module *m, struct dm_module **all, int *mark, int turn)
{
    int n = 0;

    for (int at = -1; at < n; at++)
    {
        struct dm_module *x = at < 0 ? m : all[at];

        for (int k = 0; k < x->n_uses; k++)
            if (mark[x->uses[k]->index] != turn)
            {
                mark[x->uses[k]->index] = turn;
                all[n++] = x->uses[k];
            }
    }
    qsort (all, (size_t) n, sizeof *all, dm_by_place);
    return n;
}

/* ---- writing an index ---- */

struct dm_value { struct dm_value *next; char *text; uint32_t priority; };

struct dm_node
{
    char *prefix;
    struct dm_node *child, *next;       /* the children by letter */
    struct dm_value *values;
    unsigned char letter;
};

struct dm_bytes { unsigned char *p; size_t n, room; };

static struct dm_node *
dm_new_node (const char *prefix, size_t length, unsigned char letter)
{
    struct dm_node *n = kf_alloc (NULL, sizeof *n);

    memset (n, 0, sizeof *n);
    n->prefix = kf_copy (prefix, length);
    n->letter = letter;
    return n;
}

/* Add KEY with TEXT; whether it was there already. */
static int
dm_index_add (struct dm_node *n, const char *key, const char *text, uint32_t priority)
{
    struct dm_value *v, **at;
    int again = 0;

    for (const char *p = key; *p; p++)
        if ((unsigned char) *p > 127)
            dm_fatal ("Module index: bad character '%c'=0x%x - only 7-bit ASCII is supported:\n%s", *p,
                      (unsigned char) *p, key);
    for (;;)
    {
        size_t same = 0;
        struct dm_node **c;

        while (n->prefix[same] && n->prefix[same] == key[same])
            same++;
        if (n->prefix[same])
        {       /* split: what differs goes into a child */
            struct dm_node *rest = dm_new_node (n->prefix + same + 1, strlen (n->prefix + same + 1),
                                                (unsigned char) n->prefix[same]);
            rest->child = n->child;
            rest->values = n->values;
            n->child = rest;
            n->values = NULL;
            n->prefix[same] = '\0';
        }
        key += same;
        if (*key == '\0')
            break;
        for (c = &n->child; *c && (*c)->letter < (unsigned char) *key; c = &(*c)->next)
            ;
        if (*c == NULL || (*c)->letter != (unsigned char) *key)
        {
            struct dm_node *fresh = dm_new_node (key + 1, strlen (key + 1), (unsigned char) *key);

            fresh->next = *c;
            *c = fresh;
            n = fresh;
            break;
        }
        n = *c;
        key++;
    }
    for (v = n->values; v; v = v->next)
        again |= strcmp (v->text, text) == 0;
    for (at = &n->values; *at && (*at)->priority < priority; at = &(*at)->next)
        ;
    v = kf_alloc (NULL, sizeof *v);
    v->text = kf_copy (text, strlen (text));
    v->priority = priority;
    v->next = *at;
    *at = v;
    return again;
}

static void
dm_put (struct dm_bytes *b, const void *p, size_t n)
{
    if (b->n + n > b->room)
        b->p = kf_alloc (b->p, b->room = (b->n + n) * 2);
    memcpy (b->p + b->n, p, n);
    b->n += n;
}

static void
dm_set32 (unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char) (v >> 24);
    p[1] = (unsigned char) (v >> 16);
    p[2] = (unsigned char) (v >> 8);
    p[3] = (unsigned char) v;
}

static void
dm_put32 (struct dm_bytes *b, uint32_t v)
{
    unsigned char p[4];

    dm_set32 (p, v);
    dm_put (b, p, 4);
}

/* Write a node and all below it, and free them; its offset with the flags. */
static uint32_t
dm_put_node (struct dm_bytes *b, struct dm_node *n)
{
    uint32_t where = (uint32_t) b->n;
    size_t children = 0;
    unsigned first = 0, last = 0;

    if (n->prefix[0])
    {
        where |= KF_NODE_PREFIX;
        dm_put (b, n->prefix, strlen (n->prefix) + 1);
    }
    if (n->child)
    {
        struct dm_node *c = n->child;
        unsigned char ends[2];

        first = c->letter;
        while (c->next)
            c = c->next;
        last = c->letter;
        where |= KF_NODE_CHILDREN;
        ends[0] = (unsigned char) first;
        ends[1] = (unsigned char) last;
        dm_put (b, ends, 2);
        children = b->n;
        for (unsigned i = first; i <= last; i++)
            dm_put32 (b, 0);
    }
    if (n->values)
    {
        uint32_t count = 0;

        for (struct dm_value *v = n->values; v; v = v->next)
            count++;
        where |= KF_NODE_VALUES;
        dm_put32 (b, count);
        for (struct dm_value *v = n->values, *next; v; v = next)
        {
            next = v->next;
            dm_put32 (b, v->priority);
            dm_put (b, v->text, strlen (v->text) + 1);
            free (v->text);
            free (v);
        }
    }
    for (struct dm_node *c = n->child, *next; c; c = next)
    {
        size_t at = children + (c->letter - first) * 4u;
        uint32_t to;

        next = c->next;
        to = dm_put_node (b, c);
        dm_set32 (b->p + at, to);
    }
    free (n->prefix);
    free (n);
    return where;
}

static void
dm_write_index (FILE *out, struct dm_node *root)
{
    struct dm_bytes b = { 0 };
    uint32_t where;

    dm_put32 (&b, KF_INDEX_MAGIC);
    dm_put32 (&b, KF_INDEX_VERSION);
    dm_put32 (&b, 0);
    where = dm_put_node (&b, root);
    dm_set32 (b.p + 8, where);
    fwrite (b.p, 1, b.n, out);
    free (b.p);
}

/* ---- the files ---- */

static void
dm_write_dep (FILE *out, struct dm_node *root)
{
    struct dm_module **all = kf_alloc (NULL, (size_t) (dm_count + 1) * sizeof *all);
    int *mark = kf_alloc (NULL, (size_t) dm_count * sizeof *mark);

    memset (mark, 0, (size_t) dm_count * sizeof *mark);
    for (int i = 0; i < dm_count; i++)
    {
        struct dm_module *m = dm_list[i];
        int n = dm_all_uses (m, all, mark, i + 1);
        struct kf_text t = { 0 };

        kf_text_add (&t, m->shown, strlen (m->shown));
        kf_text_add (&t, ":", 1);
        for (int k = 0; k < n; k++)
        {
            kf_text_add (&t, " ", 1);
            kf_text_add (&t, all[k]->shown, strlen (all[k]->shown));
        }
        if (root)
            dm_index_add (root, m->name, t.p, (uint32_t) i);
        else
            fprintf (out, "%s\n", t.p);
        free (t.p);
    }
    free (all);
    free (mark);
}

/* The value of `KEY=value', or NULL when TEXT is another field. */
static const char *
dm_field (const char *text, const char *key)
{
    size_t n = strlen (key);

    if (strncmp (text, key, n) != 0 || (text[n] != '=' && text[n] != '\0'))
        return NULL;
    return text[n] ? text + n + 1 : text + n;
}

static void
dm_alias_add (struct dm_node *root, const char *alias, const char *name, uint32_t priority)
{
    char *key = kf_alias_key (alias);

    if (key == NULL)
    {
        dm_warning ("Unmatched bracket in %s", alias);
        return;
    }
    if (dm_index_add (root, key, name, priority) && dm_warn)
        dm_warning ("duplicate module alias:\n%s %s", key, name);
    free (key);
}

static void
dm_write_info (FILE *out, struct dm_node *root, const char *key, const char *title)
{
    if (out)
        fprintf (out, "%s\n", title);
    for (int i = 0; i < dm_count; i++)
        for (size_t k = 0; k < dm_list[i]->info.n; k++)
        {
            const char *value = dm_field (dm_list[i]->info.v[k], key);

            if (value == NULL)
                continue;
            if (root)
                dm_alias_add (root, value, dm_list[i]->name, (uint32_t) i);
            else if (strcmp (key, "alias") == 0)
                fprintf (out, "alias %s %s\n", value, dm_list[i]->name);
            else
                fprintf (out, "%s %s %s\n", key, dm_list[i]->name, value);
        }
}

static void
dm_write_aliases (FILE *out, struct dm_node *root)
{
    dm_write_info (out, root, "alias", "# Aliases extracted from modules themselves.");
}

static void
dm_write_softdep (FILE *out, struct dm_node *root)
{
    dm_write_info (out, root, "softdep", "# Soft dependencies extracted from modules themselves.");
}

static void
dm_write_weakdep (FILE *out, struct dm_node *root)
{
    dm_write_info (out, root, "weakdep", "# Weak dependencies extracted from modules themselves.");
}

struct dm_sorted { uint32_t slot; const struct dm_symbol *s; };

static int
dm_symbol_order (const void *a, const void *b)
{
    const struct dm_sorted *x = a, *y = b;

    return x->slot != y->slot ? (x->slot < y->slot ? -1 : 1) : strcmp (x->s->name, y->s->name);
}

static void
dm_write_symbols (FILE *out, struct dm_node *root)
{
    struct dm_sorted *all = kf_alloc (NULL, dm_symbol_count * sizeof *all);
    size_t n = 0;

    for (int i = 0; i < DM_FAST; i++)
        for (const struct dm_symbol *s = dm_symbols[i]; s; s = s->next)
            if (s->owner)
            {
                all[n].slot = dm_hash (s->name) & (DM_SYMBOLS - 1);
                all[n++].s = s;
            }
    if (n)
        qsort (all, n, sizeof *all, dm_symbol_order);
    if (out)
        fputs ("# Aliases for symbols, used by symbol_request().\n", out);
    for (size_t i = 0; i < n; i++)
    {
        const struct dm_symbol *s = all[i].s;

        if (root)
        {
            char *key = kf_join ("symbol:", s->name, "");
            if (dm_index_add (root, key, s->owner->name, (uint32_t) s->owner->index) && dm_warn)
                dm_warning ("duplicate module syms:\n%s %s", key, s->owner->name);
            free (key);
        }
        else
            fprintf (out, "alias symbol:%s %s\n", s->name, s->owner->name);
    }
    free (all);
}

/* What is built into the kernel; 0 when there is no list of it. */
static int
dm_index_built_in (struct dm_node *root)
{
    FILE *in = dm_input ("modules.builtin");
    char line[PATH_MAX];

    if (in == NULL)
        return 0;
    while (fgets (line, sizeof line, in))
    {
        char *name;

        if (!((line[0] >= 'a' && line[0] <= 'z') || (line[0] >= 'A' && line[0] <= 'Z')))
        {
            dm_error ("Invalid modules.builtin line: %s", line);
            continue;
        }
        name = kf_module_name (line);
        dm_index_add (root, name, "", 0);
        free (name);
    }
    fclose (in);
    return 1;
}

static int
dm_index_built_in_aliases (struct dm_node *root)
{
    FILE *in = dm_input ("modules.builtin.modinfo");
    char *text = NULL;
    size_t room = 0;
    ssize_t n;
    int skip = 0;

    if (in == NULL)
        return 0;
    while ((n = getdelim (&text, &room, '\0', in)) > 0 && text[n - 1] == '\0')
    {
        char *dot = strchr (text, '.');

        if (skip || dot == NULL || dot == text || strncmp (dot + 1, "alias=", 6) != 0 || dot[7] == '\0')
        {   /* as Debian's: a string without `=' takes the next one with it */
            skip = !skip && dot && strchr (dot, '=') == NULL;
            continue;
        }
        *dot = '\0';
        dm_alias_add (root, dot + 7, text, 0);
    }
    free (text);
    fclose (in);
    return 1;
}

static void
dm_write_devname (FILE *out, struct dm_node *root)
{
    int titled = 0;

    (void) root;
    for (int i = 0; i < dm_count; i++)
    {
        const struct dm_module *m = dm_list[i];
        const char *node = NULL;
        char kind = '\0';
        unsigned major = 0, minor = 0, a, b;

        for (size_t k = 0; k < m->info.n && !(node && kind); k++)
        {
            const char *value = dm_field (m->info.v[k], "alias");

            if (value == NULL)
                continue;
            if (strncmp (value, "devname:", 8) == 0)
                node = value + 8;
            else if (sscanf (value, "char-major-%u-%u", &a, &b) == 2)
            {
                kind = 'c';
                major = a;
                minor = b;
            }
            else if (sscanf (value, "block-major-%u-%u", &a, &b) == 2)
            {
                kind = 'b';
                major = a;
                minor = b;
            }
        }
        if (node == NULL)
            continue;
        if (kind == '\0')
        {
            dm_error ("Module '%s' has devname (%s) but lacks major and minor information. Ignoring.",
                      m->name, node);
            continue;
        }
        if (!titled)
            fputs ("# Device nodes to trigger on-demand module loading.\n", out);
        titled = 1;
        fprintf (out, "%s %s %c%u:%u\n", m->name, node, kind, major, minor);
    }
}

static void
dm_make_folder (const char *path)
{
    char *copy = kf_copy (path, strlen (path));

    for (char *p = copy + 1;; p++)
        if (*p == '/' || *p == '\0')
        {
            char was = *p;
            struct stat st;

            *p = '\0';
            if (mkdir (copy, 0755) < 0 && !(stat (copy, &st) == 0 && S_ISDIR (st.st_mode)))
            {
                int wrong = errno == EEXIST ? ENOTDIR : errno;
                dm_fatal ("could not create directory %s: %s", path, strerror (wrong));
            }
            *p = was;
            if (was == '\0')
                break;
        }
    free (copy);
}

/* Write all files into the folder TO, each under another name first. */
static void
dm_write_all (const char *to)
{
    static const struct
    {
        const char *name;
        void (*text) (FILE *, struct dm_node *);
        void (*index) (FILE *, struct dm_node *);
        int (*other) (struct dm_node *);
    } files[] = {
        { "modules.dep", dm_write_dep, NULL, NULL },
        { "modules.dep.bin", NULL, dm_write_dep, NULL },
        { "modules.alias", dm_write_aliases, NULL, NULL },
        { "modules.alias.bin", NULL, dm_write_aliases, NULL },
        { "modules.softdep", dm_write_softdep, NULL, NULL },
        { "modules.weakdep", dm_write_weakdep, NULL, NULL },
        { "modules.symbols", dm_write_symbols, NULL, NULL },
        { "modules.symbols.bin", NULL, dm_write_symbols, NULL },
        { "modules.builtin.bin", NULL, NULL, dm_index_built_in },
        { "modules.builtin.alias.bin", NULL, NULL, dm_index_built_in_aliases },
        { "modules.devname", dm_write_devname, NULL, NULL },
    };

    if (!dm_show)
        dm_make_folder (to);
    for (size_t i = 0; i < sizeof files / sizeof *files; i++)
    {
        struct dm_node *root = NULL;
        char number[40], *path, *temporary;
        FILE *out;
        int fd, bad;

        if (dm_show)
        {
            if (files[i].text)
                files[i].text (stdout, NULL);
            continue;
        }
        if (!files[i].text)
        {   /* before the file is there: a bad key ends the program */
            root = dm_new_node ("", 0, 0);
            if (files[i].index)
                files[i].index (NULL, root);
            else if (!files[i].other (root))
            {
                free (root->prefix);
                free (root);
                root = NULL;
            }
        }
        path = kf_join (to, "/", files[i].name);
        snprintf (number, sizeof number, ".%ld.tmp", (long) getpid ());
        temporary = kf_join (path, number, "");
        fd = open (temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        out = fd < 0 ? NULL : fdopen (fd, "w");
        if (out == NULL)
            dm_fatal ("could not create %s: %s", temporary, strerror (errno));
        if (files[i].text)
            files[i].text (out, NULL);
        else if (root)
            dm_write_index (out, root);
        bad = ferror (out);
        if (fclose (out) != 0 || bad)
        {
            int wrong = errno;
            unlink (temporary);
            dm_fatal ("could not write %s: %s", path, strerror (wrong));
        }
        if (rename (temporary, path) < 0)
        {
            int wrong = errno;
            unlink (temporary);
            dm_fatal ("could not rename %s to %s: %s", temporary, path, strerror (wrong));
        }
        free (path);
        free (temporary);
    }
}

/* ---- the command ---- */

/* Nothing to do for -A: no module is younger than modules.dep. */
static int
dm_up_to_date (const char *to)
{
    char *path = kf_join (to, "/", "modules.dep");
    struct stat st;
    int found = 1;

    if (stat (path, &st) == 0 && dm_scan (dm_dir, &st.st_mtim, &found) != 0)
        found = 1;
    free (path);
    return !found;
}

static char *
dm_folder (const char *root, const char *below)
{
    char *base, *dir, *with;
    size_t n;

    while (*below == '/')
        below++;
    base = kf_copy (root, strlen (root));
    for (n = strlen (base); n && base[n - 1] == '/';)
        base[--n] = '\0';
    with = *below ? kf_join (base, "/", below) : kf_copy (base, n);
    dir = kf_join (with, "/", dm_release);
    free (base);
    free (with);
    return dir;
}

static void
dm_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "all", BOS_NO_ARG, 'a' }, { "quick", BOS_NO_ARG, 'A' }, { "basedir", BOS_REQ_ARG, 'b' },
        { "moduledir", BOS_REQ_ARG, 'm' }, { "outdir", BOS_REQ_ARG, 'o' }, { "config", BOS_REQ_ARG, 'C' },
        { "symvers", BOS_REQ_ARG, 'E' }, { "filesyms", BOS_REQ_ARG, 'F' }, { "errsyms", BOS_NO_ARG, 'e' },
        { "show", BOS_NO_ARG, 'n' }, { "dry-run", BOS_NO_ARG, 'n' }, { "symbol-prefix", BOS_REQ_ARG, 'P' },
        { "warn", BOS_NO_ARG, 'w' }, { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    static const char *const fakes[] = { "__this_module", "_GLOBAL_OFFSET_TABLE_", "TOC." };
    WORD_LIST *words = NULL;
    bos_getopt g;
    struct utsname u;
    struct dm_words config = { 0 };
    char *root = NULL, *out_root = NULL, *to;
    const char *folder = "lib/modules", *symvers = NULL, *system_map = NULL;
    int c, all = 0, quick = 0, first = 0, wrong;
    unsigned a, b;

    signal (SIGPIPE, SIG_DFL);
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "depmod", "aAb:m:o:C:E:F:enP:wvVh", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'a': all = 1; break;
        case 'A': quick = 1; break;
        case 'b': root = kf_absolute (g.optarg); break;
        case 'm': folder = g.optarg; break;
        case 'o': out_root = kf_absolute (g.optarg); break;
        case 'C': dm_word_add (&config, g.optarg); break;
        case 'E': symvers = g.optarg; break;
        case 'F': system_map = g.optarg; break;
        case 'e': dm_errors = 1; break;
        case 'n': dm_show = 1; break;
        case 'P':
            if (strlen (g.optarg) != 1)
                dm_fatal ("-P only takes a single char");
            dm_prefix = g.optarg[0];
            break;
        case 'w': dm_warn = 1; break;
        case 'v': dm_verbose = 1; break;
        case 'V':
            kf_version ();
            goto out;
        case 'h':
            if (!bos_gnu_help ("depmod"))
                builtin_usage ();
            goto out;
        default:
            fflush (stdout);
            _exit (1);
        }

    if (g.noperands)
    {
        dm_release = g.operands[0];
        if (sscanf (dm_release, "%u.%u", &a, &b) != 2)
        {
            dm_error ("Bad version passed %s", dm_release);
            _exit (1);
        }
        first = 1;
    }
    else
    {
        uname (&u);
        dm_release = u.release;
    }
    if (g.noperands <= first)
        all = 1;
    dm_dir = dm_folder (root ? root : "", folder);
    to = out_root ? dm_folder (out_root, folder) : dm_dir;

    if (config.n == 0)
        for (const char *const *p = (const char *const[]) { "/etc/depmod.d", "/run/depmod.d",
                 "/usr/local/lib/depmod.d", "/usr/lib/depmod.d", "/lib/depmod.d", NULL }; *p; p++)
            dm_word_add (&config, *p);
    dm_config (&config);
    if (dm_errors && !symvers && !system_map)
    {
        dm_warning ("-e needs -E or -F");
        dm_errors = 0;
    }
    if (quick && (dm_show || dm_up_to_date (to)))
        goto out;

    dm_symbols = kf_alloc (NULL, DM_FAST * sizeof *dm_symbols);
    memset (dm_symbols, 0, DM_FAST * sizeof *dm_symbols);
    if (symvers || system_map)
    {
        const char *path = symvers ? symvers : system_map;

        wrong = symvers ? dm_load_symvers (path) : dm_load_system_map (path);
        if (wrong)
            dm_fatal ("could not load %s: %s", path, strerror (wrong));
        dm_versions = symvers != NULL;
    }
    for (size_t i = 0; i < sizeof fakes / sizeof *fakes; i++)
        dm_add_symbol (fakes[i], 0, NULL, 0);
    if (all)
    {
        wrong = dm_scan (dm_dir, NULL, NULL);
        if (wrong)
            dm_fatal ("could not search modules: %s", strerror (wrong));
        for (int i = 0; i < dm_external.n; i++)
            dm_scan (dm_external.v[i], NULL, NULL);
    }
    else
        for (int i = first; i < g.noperands; i++)
        {
            const char *path = g.operands[i];
            char *name;
            struct stat st;

            if (path[0] != '/')
                dm_fatal ("%s: not absolute path.", path);
            if (stat (path, &st) < 0)
                dm_fatal ("could not create module %s: %s", path, strerror (errno));
            name = kf_module_name (path);
            if (*dm_slot (name))
            {
                dm_error ("hash_add_unique %s: %s", name, strerror (EEXIST));
                dm_fatal ("could not add module %s: %s", path, strerror (EEXIST));
            }
            free (name);
            dm_add (path);
        }

    dm_sort ();
    dm_load_modules ();
    for (int i = 0; i < dm_count; i++)
        dm_find_uses (dm_list[i]);
    dm_sort_for_loading ();
    dm_write_all (to);
out:
    fflush (stdout);
    _exit (0);
}

int
depmod_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, dm_main);
}

char *depmod_doc[] = {
    "Write the lists that tell which kernel module needs which others.",
    "",
    "Reads the modules in /lib/modules/VERSION, by default those of the running",
    "kernel, and writes modules.dep, modules.alias, modules.symbols and the other",
    "files that modprobe and modinfo look into. With MODULE files (absolute paths)",
    "only these are looked at.",
    "",
    "  -a, --all              look at all modules, as without a MODULE",
    "  -A, --quick            do nothing when no module is new",
    "  -n, --show, --dry-run  show the text files, write nothing",
    "  -b, --basedir=DIR      look below DIR, not in /",
    "  -m, --moduledir=DIR    the folder of the modules (lib/modules)",
    "  -o, --outdir=DIR       write below DIR (where the modules are)",
    "  -C, --config=PATH      read this file or folder, not the folders depmod.d",
    "  -e, --errsyms          name symbols that nobody gives; needs -E or -F",
    "  -E, --symvers=FILE     a Module.symvers: what the kernel gives, and checksums",
    "  -F, --filesyms=FILE    a System.map: what the kernel gives",
    "  -P, --symbol-prefix=C  this letter stands before each symbol",
    "  -v, --verbose          show which module needs which, and for what",
    "  -w, --warn             name aliases that are there twice",
    "  -V, --version          show the version",
    "  -h, --help             show this help",
    "",
    "Exit Status:",
    "0, or 1 when modules need each other in a circle or after another error.",
    (char *) NULL
};

struct builtin depmod_struct = {
    "depmod", depmod_builtin, BUILTIN_ENABLED, depmod_doc,
    "depmod [-aAenvw] [-b DIR] [-m DIR] [-o DIR] [-C PATH] [-E FILE | -F FILE] [-P C] [VERSION [MODULE]...]", 0
};
