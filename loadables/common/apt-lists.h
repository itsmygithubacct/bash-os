/* SPDX-License-Identifier: MIT */
/* apt-lists.h: the packages apt knows: the files of sources.list, the index
   files kept in /var/lib/apt/lists, the status file of dpkg, and the
   priorities of apt_preferences. For programs in a process of their own.
   Written for bash-os from sources.list(5), apt_preferences(5), deb822(5),
   the format of the repositories and the observed behaviour of apt 3.0.4.
   Nothing is written: each run reads the lists themselves. */
#ifndef BASHOS_APT_LISTS_H
#define BASHOS_APT_LISTS_H

#include <fnmatch.h>
#include <sys/mman.h>
#include <time.h>
#include "apt-config.h"
#include "unpack-run.h"

/* A piece of a file. */
struct al_text { const char *at; size_t n; };

static inline __attribute__ ((unused)) int
al_is (struct al_text t, const char *word)
{
    return strlen (word) == t.n && !strncasecmp (t.at, word, t.n);
}

static char *
al_dup (struct al_text t)
{
    char *s = xmalloc (t.n + 1);
    if (t.n)
        memcpy (s, t.at, t.n);
    s[t.n] = 0;
    return s;
}

static struct al_text
al_trim (struct al_text t)
{
    while (t.n && isspace ((unsigned char) *t.at))
        t.at++, t.n--;
    while (t.n && isspace ((unsigned char) t.at[t.n - 1]))
        t.n--;
    return t;
}

/* ---- files of paragraphs ---- */

struct al_file {
    const struct al_source *source;
    enum { AL_PACKAGES, AL_STATUS, AL_TRANSLATION, AL_SOURCES } kind;
    char *path, *shown;                 /* the shown name of the source, as policy has it */
    const char *data;
    size_t size;
    struct stat st;
    int id, priority;
    char *archive, *codename, *version, *origin, *label, *component, *arch, *site;
    int not_automatic, upgrades, flat;
    char *language;
};

/* All of the file at PATH, unpacked when its name says that it is packed.
   0 when it cannot be read. */
static int
al_load (const char *path, const char **data, size_t *size, struct stat *st)
{
    static const char *const packed[][2] = {
        { ".gz", "gzip" }, { ".xz", "xz" }, { ".bz2", "bzip2" }, { ".lz4", "lz4" }, { ".zst", "zstd" }, { ".lzma", "lzma" }
    };
    const char *program = NULL;
    size_t n = strlen (path);
    int fd = open (path, O_RDONLY | O_CLOEXEC);

    if (fd < 0 || fstat (fd, st) < 0)
        return 0;
    for (size_t i = 0; i < sizeof packed / sizeof *packed; i++) {
        size_t m = strlen (packed[i][0]);
        if (n > m && !strcmp (path + n - m, packed[i][0]))
            program = packed[i][1];
    }
    *data = "";
    *size = 0;
    if (program) {
        char *argv[] = { (char *) program, (char *) "-dc", NULL }, *all = NULL;
        int ends[2], status;
        size_t have = 0, room = 0;
        ssize_t got;
        pid_t child;
        if (pipe2 (ends, O_CLOEXEC) < 0)
            return 0;
        fflush (stdout);
        if (!(child = fork ()))
            bos_unpack_child (argv, fd, ends[1], -1, ends, 2);
        close (ends[1]);
        close (fd);
        for (;;) {
            if (room - have < 65536)
                all = xrealloc (all, room = room * 2 + 131072);
            got = read (ends[0], all + have, room - have - 1);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0)
                break;
            have += (size_t) got;
        }
        close (ends[0]);
        if (child < 0 || waitpid (child, &status, 0) < 0 || status) {
            errno = EIO;
            return 0;
        }
        all[have] = 0;
        *data = all;
        *size = have;
        return 1;
    }
    if (st->st_size > 0) {
        void *map = mmap (NULL, (size_t) st->st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (map == MAP_FAILED)
            return 0;
        *data = map;
        *size = (size_t) st->st_size;
    }
    close (fd);
    return 1;
}

/* The next paragraph of T from *AT; its text has no empty line at the end. */
static int
al_paragraph (struct al_text t, size_t *at, struct al_text *out)
{
    const char *p = t.at + *at, *end = t.at + t.n, *start, *line;

    while (p < end && (*p == '\n' || *p == '\r'))
        p++;
    if (p >= end)
        return 0;
    start = p;
    for (;;) {
        line = memchr (p, '\n', (size_t) (end - p));
        if (!line) {
            p = end;
            break;
        }
        p = line + 1;
        if (p < end && *p == '\r' && p + 1 < end && p[1] == '\n')
            break;
        if (p >= end || *p == '\n')
            break;
    }
    out->at = start;
    out->n = (size_t) (p - start);
    *at = (size_t) (p - t.at);
    return 1;
}

/* Index files and the status file are read without looking for mistakes: a
   name goes on to the next colon, and there are no comments. */
static int al_loose;

/* The next field of paragraph P from *AT: its name, its value without the
   blanks around it, and all of its lines. 0 at the end, -1 for a mistake. */
static int
al_next_field (struct al_text p, size_t *at, struct al_text *name, struct al_text *value, struct al_text *all)
{
    const char *s = p.at + *at, *end = p.at + p.n, *q, *colon;

    if (al_loose) {
        name->at = value->at = s;
        name->n = value->n = 0;
        q = s < end ? memchr (s, '\n', (size_t) (end - s)) : NULL;
        if (!q)
            q = end;
        if (s < end && *s != ' ' && *s != '\t' && *s != '\r') {
            if (!(colon = memchr (s, ':', (size_t) (end - s))))
                return 0;
            if (colon > q && !(q = memchr (colon, '\n', (size_t) (end - colon))))
                q = end;
            goto name;
        }
        all->at = s;
        all->n = (size_t) ((q < end ? q + 1 : end) - s);
        *at += all->n;
        return s < end;
    }

    while (s < end && *s == '#') {
        q = memchr (s, '\n', (size_t) (end - s));
        s = q ? q + 1 : end;
    }
    if (s >= end)
        return 0;
    q = memchr (s, '\n', (size_t) (end - s));
    if (!q)
        q = end;
    if (!(colon = memchr (s, ':', (size_t) (q - s))) || colon == s || isspace ((unsigned char) *s))
        return -1;
name:
    all->at = s;
    while (q < end && q + 1 < end && (q[1] == ' ' || q[1] == '\t')) {
        const char *next = memchr (q + 1, '\n', (size_t) (end - q - 1));
        q = next ? next : end;
    }
    all->n = (size_t) ((q < end ? q + 1 : end) - s);
    name->at = s;
    name->n = (size_t) (colon - s);
    while (name->n && isspace ((unsigned char) name->at[name->n - 1]))
        name->n--;
    value->at = colon + 1;
    value->n = (size_t) (q - colon - 1);
    *value = al_trim (*value);
    *at = (size_t) (all->at - p.at) + all->n;
    return 1;
}

/* Fill a zeroed array in the order requested. For repeated fields the
   last value counts, whether the caller wants one field or a whole record. */
static inline void
al_fields (struct al_text p, const char *const *keys, struct al_text *values, size_t count)
{
    struct al_text name, value, all;
    size_t at = 0;

    while (al_next_field (p, &at, &name, &value, &all) > 0)
        for (size_t i = 0; i < count; i++)
            if (al_is (name, keys[i])) {
                values[i] = value;
                break;
            }
}

static struct al_text
al_field (struct al_text p, const char *wanted)
{
    struct al_text found = { NULL, 0 };
    al_fields (p, &wanted, &found, 1);
    return found;
}

static char *
al_field_text (struct al_text p, const char *wanted)
{
    struct al_text t = al_field (p, wanted);
    return t.at && t.n ? al_dup (t) : NULL;
}

static int
al_yes (const char *s, int otherwise)
{
    return s ? ac_truth (s, otherwise) : otherwise;
}

/* ---- the lists of sources ---- */

struct al_source {
    char *uri, *dist, *where, *trusted, *signed_by;
    int source;                         /* deb-src */
    struct ac_words parts, archs, languages;
    unsigned int targets;               /* a bit for each of al_target_names */
};

static struct al_source *al_sources;
static size_t al_source_count;

static struct al_file *al_files;
static size_t al_file_count;

/* %41 is A. */
static char *
al_unquote (const char *s)
{
    char *out = strdup (s), *o = out;

    for (; *s; s++)
        if (*s == '%' && isxdigit ((unsigned char) s[1]) && isxdigit ((unsigned char) s[2])) {
            char hex[3] = { s[1], s[2], 0 };
            *o++ = (char) strtol (hex, NULL, 16);
            s += 2;
        } else
            *o++ = *s;
    *o = 0;
    return out;
}

/* The address without its scheme when BARE, and without name and password. */
static char *
al_address (const char *uri, int bare)
{
    const char *rest = strstr (uri, "://"), *slash, *at;

    if (!strncmp (uri, "cdrom:[", 7) && (slash = strchr (uri, ']')))
        return dp_text ("%s%.*s%s", bare ? "" : "cdrom://", (int) (slash - uri - 7), uri + 7, slash + 1);
    if (!rest) {
        rest = strchr (uri, ':');
        return strdup (bare && rest ? rest + 1 : uri);
    }
    rest += 3;
    slash = rest + strcspn (rest, "/");
    at = memrchr (rest, '@', (size_t) (slash - rest));
    if (at)
        return dp_text ("%.*s%s", bare ? 0 : (int) (rest - uri), uri, at + 1);
    return strdup (bare ? rest : uri);
}

/* TEXT as a part of a file name in the lists folder. */
static char *
al_quote (const char *p)
{
    char *out = xmalloc (strlen (p) * 3 + 1), *o = out;

    for (; *p; p++)
        if (*p == '/')
            *o++ = '_';
        else if (strchr ("\\|{}[]<>\"^~_=!@#$%^&*", *p) || (unsigned char) *p <= 0x20 || (unsigned char) *p >= 0x7f)
            o += sprintf (o, "%%%02x", (unsigned char) *p);
        else
            *o++ = *p;
    *o = 0;
    return out;
}

static char *
al_file_name (const char *uri)
{
    return al_quote (al_unquote (al_address (uri, 1)));
}

/* A suite in an address: some characters are quoted there already. */
static char *
al_suite_name (const char *suite)
{
    char *out = xmalloc (strlen (suite) * 5 + 1), *o = out;

    for (; *suite; suite++) {
        unsigned char c = (unsigned char) *suite;
        if (c == '~' || c == '+' || c == '%' || c <= 0x20 || c >= 0x7f)
            o += sprintf (o, "%%25%02x", c);
        else
            *o++ = (char) c;
    }
    *o = 0;
    return out;
}

static char *
al_replace (const char *text, const char *from, const char *to)
{
    char *out = strdup (text), *p;

    while ((p = strstr (out, from)))
        out = dp_text ("%.*s%s%s", (int) (p - out), out, to, p + strlen (from));
    return out;
}

struct al_entry {
    char *uri, *dist, *arch, *arch_more, *arch_less, *lang, *lang_more, *lang_less, *target, *target_more, *target_less;
    char *trusted, *signed_by;
    char *wants[3];                     /* yes or no for one kind */
    struct ac_words parts;
};

static void
al_change (struct ac_words *list, const char *set, const char *more, const char *less)
{
    char *w, *save;

    if (set) {
        list->count = 0;
        for (w = strtok_r (strdup (set), ", \t\n", &save); w; w = strtok_r (NULL, ", \t\n", &save))
            ac_push_new (list, w);
    }
    if (more)
        for (w = strtok_r (strdup (more), ", \t\n", &save); w; w = strtok_r (NULL, ", \t\n", &save))
            ac_push_new (list, w);
    if (less)
        for (w = strtok_r (strdup (less), ", \t\n", &save); w; w = strtok_r (NULL, ", \t\n", &save))
            for (size_t i = 0; i < list->count; i++)
                if (!strcmp (list->at[i], w)) {
                    memmove (list->at + i, list->at + i + 1, (list->count - i - 1) * sizeof *list->at);
                    list->count--;
                    i--;
                }
}

/* The kinds of files that a source can be told to have. */
static const char *const al_target_names[] = { "Packages", "Translations", "Sources" };
enum { AT_PACKAGES = 1, AT_TRANSLATIONS = 2, AT_SOURCES = 4 };

static unsigned int
al_targets_of (const struct al_entry *e)
{
    struct ac_words list = { NULL, 0 };
    unsigned int out = 0;

    for (int i = 0; i < 3; i++)
        ac_push (&list, al_target_names[i]);
    al_change (&list, e->target, e->target_more, e->target_less);
    for (int i = 0; i < 3; i++) {
        int there = 0;
        for (size_t k = 0; k < list.count; k++)
            there |= !strcmp (list.at[k], al_target_names[i]);
        if (e->wants[i])
            there = ac_truth (e->wants[i], there);
        if (there)
            out |= 1u << i;
    }
    return out;
}

static void
al_source_add (const struct al_entry *e, int source, const char *where)
{
    struct al_source *s;
    size_t n = strlen (e->uri);

    al_sources = xrealloc (al_sources, (al_source_count + 1) * sizeof *al_sources);
    s = &al_sources[al_source_count++];
    memset (s, 0, sizeof *s);
    s->uri = al_replace (e->uri, "$(ARCH)", ac_find ("APT::Architecture", DP_NATIVE));
    if (n && s->uri[strlen (s->uri) - 1] != '/')
        s->uri = dp_text ("%s/", s->uri);
    s->dist = al_replace (e->dist, "$(ARCH)", ac_find ("APT::Architecture", DP_NATIVE));
    s->where = strdup (where);
    s->source = source;
    s->trusted = e->trusted;
    s->signed_by = e->signed_by;
    s->parts = e->parts;
    s->archs = ac_list ("APT::Architectures");
    al_change (&s->archs, e->arch, e->arch_more, e->arch_less);
    s->languages = ac_list ("Acquire::Languages");
    al_change (&s->languages, e->lang, e->lang_more, e->lang_less);
    s->targets = al_targets_of (e);
}

/* A word of a line of sources.list: quotes and [] may have blanks in them. */
static char *
al_word (const char **text)
{
    const char *p = *text;
    char *out = xmalloc (strlen (p) + 1), *o = out;

    while (isspace ((unsigned char) *p))
        p++;
    if (!*p)
        return NULL;
    for (; *p && !isspace ((unsigned char) *p); p++)
        if (*p == '"') {
            for (p++; *p && *p != '"'; p++)
                *o++ = *p;
            if (!*p)
                return NULL;
        } else if (*p == '[') {
            for (; *p && *p != ']'; p++)
                *o++ = *p;
            if (!*p)
                return NULL;
            *o++ = *p;
        } else
            *o++ = *p;
    *o = 0;
    while (isspace ((unsigned char) *p))
        p++;
    *text = p;
    return out;
}

static int
al_option (struct al_entry *e, const char *name, const char *value)
{
    static const struct { const char *name; size_t at; } known[] = {
        { "trusted", offsetof (struct al_entry, trusted) },
        { "signed-by", offsetof (struct al_entry, signed_by) },
        { "arch", offsetof (struct al_entry, arch) }, { "arch+", offsetof (struct al_entry, arch_more) },
        { "arch-", offsetof (struct al_entry, arch_less) }, { "lang", offsetof (struct al_entry, lang) },
        { "lang+", offsetof (struct al_entry, lang_more) }, { "lang-", offsetof (struct al_entry, lang_less) },
        { "target", offsetof (struct al_entry, target) }, { "target+", offsetof (struct al_entry, target_more) },
        { "target-", offsetof (struct al_entry, target_less) }
    };
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (!strcmp (name, known[i].name))
            *(char **) ((char *) e + known[i].at) = strdup (value);
    for (int i = 0; i < 3; i++)
        if (!strcmp (name, al_target_names[i]))
            e->wants[i] = strdup (value);
    return 1;
}

static int
al_good_uri (const char *uri)
{
    const char *colon = strchr (uri, ':');
    return colon && colon != uri && !memchr (uri, '/', (size_t) (colon - uri));
}

static int
al_read_lines (const char *path)
{
    FILE *in = fopen (path, "re");
    char *line = NULL;
    size_t room = 0;
    int number = 0;

    if (!in) {
        ac_say_errno ('E', dp_text ("Opening %s", path), "ifstream::ifstream");
        return 0;
    }
#define AL_BAD(what) return ac_say ('E', "Malformed entry %d in list file %s (%s)", number, path, what), 0
    while (getline (&line, &room, in) > 0) {
        struct al_entry e;
        const char *p = line;
        char *type, *word;
        int quoted = 0;
        number++;
        memset (&e, 0, sizeof e);
        for (char *q = line; *q; q++)
            if (*q == '"')
                quoted = !quoted;
            else if (*q == '#' && !quoted)
                *q = 0;
        p += strspn (p, " \t\r\n\v\f");
        if (!*p)
            continue;
        type = al_word (&p);
        if (!type || !*p)
            return ac_say ('E', "Malformed line %d in source list %s (type)", number, path), 0;
        if (strcmp (type, "deb") && strcmp (type, "deb-src"))
            return ac_say ('E', "Type '%s' is not known on line %d in source list %s", type, number, path), 0;
        if (*p == '[') {
            for (p++, p += strspn (p, " \t"); *p != ']'; p += strspn (p, " \t")) {
                size_t n = strcspn (p, " \t]\n");
                const char *equals = memchr (p, '=', n);
                if (!*p || *p == '\n')
                    AL_BAD ("[option] unparsable");
                if (!equals)
                    AL_BAD ("[option] not assignment");
                if (equals == p)
                    AL_BAD ("[option] no key");
                if (equals + 1 == p + n)
                    AL_BAD ("[option] no value");
                al_option (&e, dp_text ("%.*s", (int) (equals - p), p), dp_text ("%.*s", (int) (p + n - equals - 1), equals + 1));
                p += n;
            }
            p++;
            p += strspn (p, " \t\r\n");
        }
        if (!(e.uri = al_word (&p)))
            AL_BAD ("URI");
        if (!(e.dist = al_word (&p)))
            AL_BAD ("Suite");
        if (!al_good_uri (e.uri))
            AL_BAD ("URI parse");
        while ((word = al_word (&p)))
            ac_push (&e.parts, word);
        if (*p)
            AL_BAD ("Component");
        if (*e.dist && e.dist[strlen (e.dist) - 1] == '/') {
            if (e.parts.count)
                AL_BAD ("absolute Suite Component");
        } else if (!e.parts.count)
            AL_BAD ("Component");
        al_source_add (&e, type[3] == '-', dp_text ("%s:%d", path, number));
    }
#undef AL_BAD
    fclose (in);
    return 1;
}

/* The fields after the first mistake in a paragraph; the text of the whole
   file is checked before it is used. */
static int
al_check_paragraph (struct al_text p)
{
    struct al_text name, value, all;
    size_t at = 0;
    int r, fields = 0;

    while ((r = al_next_field (p, &at, &name, &value, &all)) > 0)
        fields++;
    return r < 0 ? 0 : fields ? 1 : -1;
}

static struct ac_words
al_words (struct al_text t)
{
    struct ac_words list = { NULL, 0 };
    char *save, *w;

    if (t.at)
        for (w = strtok_r (al_dup (t), " \t\n", &save); w; w = strtok_r (NULL, " \t\n", &save))
            if (*w != '#')
                ac_push (&list, w);
    return list;
}

static int
al_read_paragraphs (const char *path)
{
    static const char *const names[][2] = {
        { "Architectures", "arch" }, { "Architectures-Add", "arch+" }, { "Architectures-Remove", "arch-" },
        { "Languages", "lang" }, { "Languages-Add", "lang+" }, { "Languages-Remove", "lang-" },
        { "Targets", "target" }, { "Targets-Add", "target+" }, { "Targets-Remove", "target-" }
    };
    struct al_text text, p;
    struct stat st;
    size_t at = 0;
    int number = 0, good;

    if (!al_load (path, &text.at, &text.n, &st)) {
        ac_say_errno ('E', dp_text ("Could not open file %s", path), "open");
        return 0;
    }
#define AL_BAD(what) return ac_say ('E', "Malformed entry %d in sources file %s (%s)", number, path, what), 0
    while (al_paragraph (text, &at, &p)) {
        struct ac_words types, uris, suites, parts;
        struct al_entry e;
        if (!(good = al_check_paragraph (p)))
            return ac_say ('E', "Unable to parse package file %s (%d)", path, 1), 0;
        if (good < 0)
            continue;                   /* comments only */
        number++;
        types = al_words (al_field (p, "Types"));
        if (!types.count)
            return ac_say ('E', "Malformed stanza %d in source list %s (type)", number, path), 0;
        if (!al_yes (al_field_text (p, "Enabled"), 1))
            continue;
        uris = al_words (al_field (p, "URIs"));
        suites = al_words (al_field (p, "Suites"));
        parts = al_words (al_field (p, "Components"));
        for (size_t t = 0; t < types.count; t++) {
            if (strcmp (types.at[t], "deb") && strcmp (types.at[t], "deb-src"))
                return ac_say ('E', "Type '%s' is not known on stanza %d in source list %s", types.at[t], number, path), 0;
            if (!uris.count)
                AL_BAD ("URI");
            if (!suites.count)
                AL_BAD ("Suite");
            for (size_t u = 0; u < uris.count; u++) {
                if (!al_good_uri (uris.at[u]))
                    AL_BAD ("URI parse");
                for (size_t s = 0; s < suites.count; s++) {
                    const char *dist = suites.at[s];
                    if (dist[strlen (dist) - 1] == '/') {
                        if (parts.count)
                            AL_BAD ("absolute Suite Component");
                    } else if (!parts.count)
                        AL_BAD ("Component");
                    memset (&e, 0, sizeof e);
                    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
                        char *value = al_field_text (p, names[i][0]);
                        if (value)
                            al_option (&e, names[i][1], value);
                    }
                    e.trusted = al_field_text (p, "Trusted");
                    e.signed_by = al_field_text (p, "Signed-By");
                    e.uri = uris.at[u];
                    e.dist = suites.at[s];
                    e.parts = parts;
                    al_source_add (&e, types.at[t][3] == '-', dp_text ("%s:%d", path, number));
                }
            }
        }
    }
#undef AL_BAD
    return 1;
}

/* Read sources.list and the files of sources.list.d. */
static int
al_read_sources (void)
{
    struct ac_words lists = { NULL, 0 };
    char *path = ac_file ("Dir::Etc::sourcelist"), *dir = ac_dir ("Dir::Etc::sourceparts");
    struct stat st;
    int ok = 1;

    if (*path && !stat (path, &st) && S_ISREG (st.st_mode))
        ok = strlen (path) >= 8 && !strcmp (path + strlen (path) - 8, ".sources")
            ? al_read_paragraphs (path) : al_read_lines (path);
    if (ok && *dir && strcmp (dir, "/dev/null") && !stat (dir, &st) && S_ISDIR (st.st_mode)) {
        struct ac_words files = { NULL, 0 };
        struct dirent **names = NULL;
        int n = scandir (dir, &names, NULL, alphasort);
        (void) lists;
        for (int i = 0; i < n; i++) {
            const char *name = names[i]->d_name, *dot = strrchr (name, '.');
            char *file = dp_text ("%s%s", dir, name);
            if (*name == '.' || stat (file, &st) < 0)
                continue;
            if (!S_ISREG (st.st_mode) || !dot || (strcmp (dot, ".list") && strcmp (dot, ".sources"))) {
                struct ac_words quiet = ac_list ("Dir::Ignore-Files-Silently");
                int silent = 0;
                for (size_t k = 0; k < quiet.count && !silent; k++) {
                    regex_t re;
                    if (regcomp (&re, quiet.at[k], REG_EXTENDED | REG_ICASE | REG_NOSUB))
                        continue;
                    silent = !regexec (&re, name, 0, NULL, 0);
                    regfree (&re);
                }
                if (S_ISREG (st.st_mode) && !silent)
                    ac_say ('N', dot ? "Ignoring file '%s' in directory '%s' as it has an invalid filename extension"
                            : "Ignoring file '%s' in directory '%s' as it has no filename extension", name, dir);
                continue;
            }
            if (name[strspn (name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")])
                continue;
            ac_push (&files, file);
        }
        for (size_t i = 1; i < files.count; i++)
            for (size_t j = i; j && strcmp (files.at[j - 1], files.at[j]) > 0; j--) {
                char *t = files.at[j];
                files.at[j] = files.at[j - 1];
                files.at[j - 1] = t;
            }
        for (size_t i = 0; i < files.count && ok; i++)
            ok = files.at[i][strlen (files.at[i]) - 1] == 't' ? al_read_lines (files.at[i]) : al_read_paragraphs (files.at[i]);
    }
    if (!ok)
        ac_say ('E', "The list of sources could not be read.");
    return ok;
}

/* ---- the index files that are there ---- */

struct al_release {
    char *archive, *codename, *version, *origin, *label;
    int not_automatic, upgrades, there;
};

/* Leave in T, the file PATH, only what is signed in it, if it is a signed
   message; the signature itself is not looked at. */
static int
al_unsign (const char *path, struct al_text *t)
{
    static const char begin[] = "-----BEGIN PGP SIGNED MESSAGE-----", sign[] = "\n-----BEGIN PGP SIGNATURE-----",
        close[] = "\n-----END PGP SIGNATURE-----";
    const char *end = t->at + t->n, *body, *stop, *last, *line;

    if (t->n < sizeof begin || memcmp (t->at, begin, sizeof begin - 1)) {
        char *inside = t->n ? memmem (t->at, t->n, begin, sizeof begin - 1) : NULL;
        if (inside && inside[-1] == '\n')
            return ac_say ('E', "Clearsigned file '%s' does not start with a signed message block.", path), 0;
        if (!t->n)
            return ac_say ('E', "Splitting of clearsigned file %s failed as it doesn't contain all expected parts", path), 0;
        return 1;
    }
    for (line = memchr (t->at, '\n', t->n); line && line + 1 < end && line[1] != '\n'; line = memchr (line + 1, '\n', (size_t) (end - line - 1)))
        if (line[1] == '-')
            return ac_say ('E', "Clearsigned file '%s' contains unexpected line starting with a dash (armor)", path), 0;
    body = line && line + 1 < end ? line + 1 : end;
    stop = memmem (body, (size_t) (end - body), sign, sizeof sign - 1);
    if (!stop)
        return ac_say ('E', "Splitting of clearsigned file %s failed as it doesn't contain all expected parts", path), 0;
    last = memmem (stop + 1, (size_t) (end - stop - 1), close, sizeof close - 1);
    if (!last)
        return ac_say ('E', "Signature in file %s wasn't closed", path), 0;
    for (last += sizeof close - 1; last < end; last++)
        if (!isspace ((unsigned char) *last))
            return ac_say ('E', "Clearsigned file '%s' contains unsigned lines.", path), 0;
    for (t->at = body; t->at < stop && *t->at == '\n'; )
        t->at++;
    t->n = (size_t) (stop + 1 - t->at);
    return 1;
}

/* The Release file of a source; 0 for one that cannot be used. */
static int
al_read_release (const char *base, struct al_release *r)
{
    static const char *const names[] = { "InRelease", "Release" };

    memset (r, 0, sizeof *r);
    for (int i = 0; i < 2 && !r->there; i++) {
        char *path = dp_text ("%s%s", base, names[i]);
        struct al_text t, p;
        struct stat st;
        size_t at = 0;
        if (access (path, F_OK) || !al_load (path, &t.at, &t.n, &st))
            continue;
        if (!al_unsign (path, &t)) {
            ac_say ('E', "The package lists or status file could not be parsed or opened.");
            return 0;
        }
        while (at < t.n && isspace ((unsigned char) t.at[at]))
            at++;
        if (at >= t.n)
            continue;
        at = 0;
        p = (struct al_text) { t.at, 0 };
        al_loose = 1;
        for (struct al_text w, x, all; p.n < t.n && (!p.n || p.at[p.n] != '\n'); )
            if (al_next_field (t, &p.n, &w, &x, &all) <= 0) {
                /* a name without an end, also behind good fields */
                al_loose = 0;
                ac_say ('E', "Unable to parse package file %s (1)", path);
                ac_say ('E', "The package lists or status file could not be parsed or opened.");
                return 0;
            }
        al_loose = 0;
        r->there = 1;
        al_loose = 1;
        r->archive = al_field_text (p, "Suite");
        r->codename = al_field_text (p, "Codename");
        r->version = al_field_text (p, "Version");
        r->origin = al_field_text (p, "Origin");
        r->label = al_field_text (p, "Label");
        r->not_automatic = al_yes (al_field_text (p, "NotAutomatic"), 0);
        r->upgrades = al_yes (al_field_text (p, "ButAutomaticUpgrades"), 0);
        al_loose = 0;
    }
    return 1;
}

static struct al_file *
al_file_new (int kind, const char *path)
{
    struct al_file f = { .kind = kind };

    if (!al_load (path, &f.data, &f.size, &f.st))
        return NULL;
    f.path = strdup (path);
    al_files = xrealloc (al_files, (al_file_count + 1) * sizeof *al_files);
    al_files[al_file_count] = f;
    return &al_files[al_file_count++];
}

/* Take the index file BASE NAME of source S if it is there. */
static void
al_index (const struct al_source *s, const struct al_release *r, const char *base, const char *name, int kind,
          const char *part, const char *arch, const char *shown, const char *language)
{
    static const char *const ends[] = { "", ".zst", ".lz4", ".gz", ".xz", ".bz2", ".lzma" };
    struct al_file *f = NULL;

    for (size_t i = 0; i < sizeof ends / sizeof *ends && !f; i++) {
        char *path = dp_text ("%s%s%s", base, name, ends[i]);
        if (access (path, F_OK))
            continue;
        for (size_t k = 0; k < al_file_count; k++)
            if (!strcmp (al_files[k].path, path))
                return;
        f = al_file_new (kind, path);
    }
    if (!f)
        return;
    f->source = s;
    f->shown = strdup (shown);
    f->component = part ? strdup (part) : NULL;
    f->arch = arch ? strdup (arch) : NULL;
    f->language = language ? strdup (language) : NULL;
    f->flat = !part;
    f->archive = r->archive;
    f->codename = r->codename;
    f->version = r->version;
    f->origin = r->origin;
    f->label = r->label;
    f->not_automatic = r->not_automatic;
    f->upgrades = r->upgrades;
    char *host = al_address (s->uri, 0);
    char *start = strstr (al_unquote (host), "://");
    f->site = start ? strndup (start + 3, strcspn (start + 3, "/:")) : strdup ("");
}

static struct {
    char *target, *where;
} *al_targets;
static size_t al_target_count;

/* Say that a target is there twice, once for each time after the first. */
static int
al_target_new (const struct al_source *s, const char *kind, const char *id, const char *name)
{
    char *key = dp_text ("%s %s", id, name);

    for (size_t i = 0; i < al_target_count; i++)
        if (!strcmp (al_targets[i].target, key)) {
            ac_say ('W', "Target %s (%s) is configured multiple times in %s and %s", kind, name, al_targets[i].where, s->where);
            return 0;
        }
    al_targets = xrealloc (al_targets, (al_target_count + 1) * sizeof *al_targets);
    al_targets[al_target_count].target = key;
    al_targets[al_target_count++].where = s->where;
    return 1;
}

/* Find the index files of all sources; those with the same address and suite
   are taken together, where the first one is. */
static int
al_find_files (void)
{
    char *lists = ac_dir ("Dir::State::lists");
    char *done = xmalloc (al_source_count + 1);

    memset (done, 0, al_source_count + 1);
    for (size_t i = 0; i < al_source_count; i++) {
        struct al_source *first = &al_sources[i];
        struct al_release release;
        size_t n = strlen (first->dist);
        int flat = n && first->dist[n - 1] == '/';
        const char *dist = !strcmp (first->dist, "/") ? "" : first->dist;
        char *address = flat ? dp_text ("%s%s", first->uri, al_suite_name (dist))
            : dp_text ("%sdists/%s/", first->uri, al_suite_name (first->dist));
        char *base = dp_text ("%s%s", lists, al_file_name (address));
        char *site = al_unquote (al_address (first->uri, 0));
        size_t m = strlen (site);

        if (done[i])
            continue;
        while (m && site[m - 1] == '/')
            site[--m] = 0;
        if (!al_read_release (base, &release))
            return 0;
        for (size_t turn = i; turn < 2 * al_source_count - i; turn++) {
            size_t k = turn < al_source_count ? turn : turn - al_source_count + i;
            struct al_source *s = &al_sources[k];
            struct ac_words parts = s->parts;
            if (s->source != (turn < al_source_count))
                continue;               /* source packages come first */
            if (strcmp (s->uri, first->uri) || strcmp (s->dist, first->dist))
                continue;
            done[k] = 1;
            if (flat) {
                const char *name = s->source ? "Sources" : "Packages";
                if (s->targets & (s->source ? AT_SOURCES : AT_PACKAGES) && al_target_new (s, name, base, name))
                    al_index (s, &release, base, name, s->source ? AL_SOURCES : AL_PACKAGES, NULL, NULL,
                              dp_text ("%s %s %s", site, dist, name), NULL);
                if (!s->source && s->targets & AT_TRANSLATIONS)
                    for (size_t l = 0; l < s->languages.count; l++)
                        if (strcmp (s->languages.at[l], "none"))
                            al_index (s, &release, base, s->languages.at[l], AL_TRANSLATION, NULL, NULL,
                                      dp_text ("%s %s Translation-%s", site, dist, s->languages.at[l]), s->languages.at[l]);
                continue;
            }
            for (size_t c = 0; c < parts.count; c++) {
                char *part = parts.at[c], *flatpart = al_quote (part);
                if (s->source) {
                    if (s->targets & AT_SOURCES && al_target_new (s, "Sources", base, dp_text ("%s/source/Sources", part)))
                        al_index (s, &release, base, dp_text ("%s_source_Sources", flatpart), AL_SOURCES, part, NULL,
                                  dp_text ("%s %s/%s Sources", site, s->dist, part), NULL);
                    continue;
                }
                for (size_t a = 0; s->targets & AT_PACKAGES && a <= s->archs.count; a++) {
                    const char *arch = a < s->archs.count ? s->archs.at[a] : "all";
                    if (a < s->archs.count && !strcmp (arch, "all"))
                        continue;           /* it comes last */
                    if (al_target_new (s, "Packages", base, dp_text ("%s/binary-%s/Packages", part, arch)))
                        al_index (s, &release, base, dp_text ("%s_binary-%s_Packages", flatpart, arch), AL_PACKAGES, part, arch,
                                  dp_text ("%s %s/%s %s Packages", site, s->dist, part, arch), NULL);
                }
                for (size_t l = 0; s->targets & AT_TRANSLATIONS && l < s->languages.count; l++) {
                    const char *language = s->languages.at[l];
                    if (strcmp (language, "none") && al_target_new (s, "Translations", base, dp_text ("%s/i18n/Translation-%s", part, language)))
                        al_index (s, &release, base, dp_text ("%s_i18n_Translation-%s", flatpart, al_quote (language)), AL_TRANSLATION, part, NULL,
                                  dp_text ("%s %s/%s Translation-%s", site, s->dist, part, language), language);
                }
            }
        }
    }
    return 1;
}

/* ---- packages ---- */

enum { AD_NONE, AD_DEPENDS, AD_PREDEPENDS, AD_SUGGESTS, AD_RECOMMENDS, AD_CONFLICTS, AD_REPLACES, AD_OBSOLETES,
       AD_BREAKS, AD_ENHANCES };
static const char *const al_dep_names[] = { "", "Depends", "PreDepends", "Suggests", "Recommends", "Conflicts",
                                            "Replaces", "Obsoletes", "Breaks", "Enhances" };
enum { AO_ANY, AO_LE, AO_GE, AO_LT, AO_GT, AO_EQ, AO_NE };
static const char *const al_ops[] = { "", "<=", ">=", "<<", ">>", "=", "!=" };

struct al_ver;
struct al_pkg;

struct al_dep {
    struct al_pkg *target;
    struct al_ver *owner;
    char *version;                      /* or NULL */
    int number;                         /* of the text of the version */
    unsigned char type, op, either, specific;
    unsigned char implicit;             /* 1: for another architecture too, 2: said by none */
    struct al_dep *next, *next_reverse;
};

struct al_provide {
    struct al_pkg *target;
    struct al_ver *owner;
    char *version;                      /* or NULL */
    struct al_provide *next, *next_reverse;
};

struct al_place {                       /* a paragraph in a file */
    int file;
    struct al_text text;
    struct al_place *next;
};

struct al_desc {
    char *md5;                          /* 32 digits or empty */
    const char *language;
    struct al_place *places;
    struct al_desc *next;
};

struct al_ver {
    struct al_pkg *pkg;
    char *version;
    struct dp_version parsed;
    const char *arch;                   /* its own, "all" for all */
    uint64_t hash;
    struct al_place *places;
    struct al_desc *descs;
    struct al_dep *deps, *last_dep;
    struct al_provide *provides;
    struct al_text section, source, source_version, multi, sum;
    int phased, id, importance;         /* 1 is required, 5 is extra, 0 is nothing */
    struct al_ver *next;
};

struct al_group;
struct al_pkg {
    struct al_group *group;
    const char *arch;
    struct al_ver *versions, *current;
    struct al_dep *reverse;
    struct al_provide *provided;
    int id, seen;
    unsigned char state;                /* config-files and so on */
    unsigned char automatic;            /* extended_states */
    struct al_pkg *next;
};

struct al_group {
    char *name;
    uint32_t hash;
    struct al_pkg *packages, *last;
    struct al_group *next;
};

static struct al_group **al_table;      /* in the order of the cache of apt */
static size_t al_table_size;
static size_t al_group_count, al_pkg_count, al_ver_count;
static struct ac_words al_archs;
static const char *al_native;

static uint32_t
al_hash (const char *s, size_t n)
{
    uint32_t h = 5381;
    while (n--)
        h = h * 33 + (uint32_t) (signed char) (*s >= 'A' && *s <= 'Z' ? *s + 32 : *s), s++;
    return h;
}

static struct al_group *
al_group_find (const char *name, size_t n)
{
    uint32_t h = al_hash (name, n);
    for (struct al_group *g = al_table[h % al_table_size]; g; g = g->next)
        if (g->hash == h && strlen (g->name) == n && !memcmp (g->name, name, n))
            return g;
    return NULL;
}

static struct al_group *
al_group_make (const char *name, size_t n)
{
    struct al_group *g = al_group_find (name, n), **at;

    if (g)
        return g;
    g = xmalloc (sizeof *g);
    memset (g, 0, sizeof *g);
    g->name = strndup (name, n);
    g->hash = al_hash (name, n);
    /* the shorter names first */
    for (at = &al_table[g->hash % al_table_size]; *at && (strlen ((*at)->name) < n
                                                          || (strlen ((*at)->name) == n && strcmp ((*at)->name, g->name) < 0)); )
        at = &(*at)->next;
    g->next = *at;
    *at = g;
    al_group_count++;
    return g;
}

static const char *
al_arch_name (const char *s, size_t n)
{
    static struct ac_words known;

    for (size_t i = 0; i < known.count; i++)
        if (strlen (known.at[i]) == n && !memcmp (known.at[i], s, n))
            return known.at[i];
    ac_push (&known, dp_text ("%.*s", (int) n, s));
    return known.at[known.count - 1];
}

static struct al_pkg *
al_pkg_find (const struct al_group *g, const char *arch)
{
    if (g)
        for (struct al_pkg *p = g->packages; p; p = p->next)
            if (!strcmp (p->arch, arch))
                return p;
    return NULL;
}

static void al_pkg_joins (struct al_group *g, struct al_pkg *p);

static struct al_pkg *
al_pkg_make (struct al_group *g, const char *arch)
{
    struct al_pkg *p = al_pkg_find (g, arch);

    if (p)
        return p;
    p = xmalloc (sizeof *p);
    memset (p, 0, sizeof *p);
    p->group = g;
    p->arch = arch;
    p->id = (int) al_pkg_count++;
    if (g->last)
        g->last->next = p;
    else
        g->packages = p;
    g->last = p;
    if (g->packages != p)
        al_pkg_joins (g, p);
    return p;
}

/* The name of P; that of another architecture has it at the end. */
static const char *
al_name (const struct al_pkg *p)
{
    return !strcmp (p->arch, al_native) || !strcmp (p->arch, "all") ? p->group->name
        : dp_text ("%s:%s", p->group->name, p->arch);
}

static int
al_compare (const char *a, const char *b)
{
    struct dp_version x, y;
    char *s = strdup (a), *t = strdup (b);
    int hard, r;

    if (dp_parse_version (s, &x, &hard) && hard)
        x.version = s;
    if (dp_parse_version (t, &y, &hard) && hard)
        y.version = t;
    r = dp_compare (&x, &y);
    free (s);
    free (t);
    return r;
}

static int
al_op_holds (const char *have, int op, const char *want)
{
    if (op == AO_ANY || !want)
        return 1;
    if (!have || !*have)
        return 0;
    int r = al_compare (have, want);
    switch (op) {
    case AO_LE: return r <= 0;
    case AO_GE: return r >= 0;
    case AO_LT: return r < 0;
    case AO_GT: return r > 0;
    case AO_EQ: return !r;
    }
    return r != 0;
}

/* ---- the relations of a version ---- */

/* The number of the version TEXT: 1 for the first one that was read. */
static int
al_text_number (const char *text)
{
    static struct { const char *text; int number; } *known, *old;
    static size_t count, room;
    size_t h, n = room;

    if (count * 2 >= room) {
        old = known;
        room = room ? room * 2 : 4096;
        known = xmalloc (room * sizeof *known);
        memset (known, 0, room * sizeof *known);
        for (size_t i = 0; i < n; i++)
            if (old[i].text) {
                for (h = al_hash (old[i].text, strlen (old[i].text)) & (room - 1); known[h].text; )
                    h = (h + 1) & (room - 1);
                known[h] = old[i];
            }
        free (old);
    }
    for (h = al_hash (text, strlen (text)) & (room - 1); known[h].text; h = (h + 1) & (room - 1))
        if (!strcmp (known[h].text, text))
            return known[h].number;
    known[h].text = text;
    return known[h].number = (int) ++count;
}

static void
al_dep_add (struct al_ver *v, struct al_pkg *target, int type, int op, struct al_text version, int either, int implicit, int specific)
{
    struct al_dep *d = xmalloc (sizeof *d);

    memset (d, 0, sizeof *d);
    d->owner = v;
    d->target = target;
    d->type = (unsigned char) type;
    d->op = (unsigned char) op;
    d->version = op ? al_dup (version) : NULL;
    d->either = (unsigned char) either;
    d->implicit = (unsigned char) implicit;
    d->specific = (unsigned char) specific;
    if (v->last_dep)
        v->last_dep->next = d;
    else
        v->deps = d;
    v->last_dep = d;
    d->number = d->version ? al_text_number (d->version) : 0;
    /* in front goes one whose version was first seen after that of the one
       there; the others go after it */
    if (!target->reverse || d->number > target->reverse->number) {
        d->next_reverse = target->reverse;
        target->reverse = d;
    } else {
        d->next_reverse = target->reverse->next_reverse;
        target->reverse->next_reverse = d;
    }
}

static void
al_provide_add (struct al_ver *v, struct al_pkg *target, struct al_text version)
{
    struct al_provide *p = xmalloc (sizeof *p);

    p->owner = v;
    p->target = target;
    p->version = version.n ? al_dup (version) : NULL;
    if (p->version)
        al_text_number (p->version);
    p->next = v->provides;
    v->provides = p;
    p->next_reverse = target->provided;
    target->provided = p;
}

/* One relation "name:arch (op version)" from *S to END; 0 for a mistake. */
static int
al_relation (const char **s, const char *end, struct al_text *name, struct al_text *arch, int *op, struct al_text *version,
             int *either)
{
    const char *p = *s, *colon;

    while (p < end && isspace ((unsigned char) *p))
        p++;
    name->at = p;
    while (p < end && !isspace ((unsigned char) *p) && !strchr ("(),|", *p))
        p++;
    name->n = (size_t) (p - name->at);
    arch->at = NULL;
    arch->n = 0;
    if ((colon = memchr (name->at, ':', name->n))) {
        arch->at = colon + 1;
        arch->n = name->n - (size_t) (colon - name->at) - 1;
        name->n = (size_t) (colon - name->at);
    }
    *op = AO_ANY;
    version->at = "";
    version->n = 0;
    if (!name->n)
        return 0;
    while (p < end && isspace ((unsigned char) *p))
        p++;
    if (p < end && *p == '(') {
        for (p++; p < end && isspace ((unsigned char) *p); )
            p++;
        if (end - p < 3)
            return 0;
        *op = AO_EQ;
        if (p < end && (*p == '<' || *p == '>')) {
            int less = *p++ == '<';
            if (p < end && *p == (less ? '<' : '>'))
                *op = less ? AO_LT : AO_GT, p++;
            else {
                *op = less ? AO_LE : AO_GE;
                if (p < end && *p == '=')
                    p++;
            }
        } else if (p + 1 < end && *p == '!' && p[1] == '=')
            *op = AO_NE, p += 2;
        else if (p < end && *p == '=')
            p++;
        while (p < end && isspace ((unsigned char) *p))
            p++;
        version->at = p;
        while (p < end && *p != ')')
            p++;
        if (p >= end)
            return 0;
        version->n = (size_t) (p - version->at);
        *version = al_trim (*version);
        if (!version->n)
            return 0;
        for (p++; p < end && isspace ((unsigned char) *p); )
            p++;
    }
    if (p < end && *p != ',' && *p != '|')
        return 0;
    for (*either = p < end && *p == '|', p += p < end; p < end && isspace ((unsigned char) *p); )
        p++;
    *s = p;
    return 1;
}

static struct al_group *al_foreign_group (struct al_text name, struct al_text arch);

/* Is V good for the other architectures too? */
static int
al_for_all (const struct al_ver *v)
{
    if (al_is (v->multi, "foreign"))
        for (size_t i = 0; i < al_archs.count; i++)
            if (!strcmp (al_archs.at[i], v->pkg->arch))
                return 1;
    return 0;
}

static int
al_is_against (const struct al_dep *d)
{
    return (d->type == AD_CONFLICTS || d->type == AD_BREAKS || d->type == AD_REPLACES) && !d->specific && d->implicit != 2;
}

static struct al_text
al_whole (const char *s)
{
    return (struct al_text) { s ? s : "", s ? strlen (s) : 0 };
}

/* P is a new architecture of the group G: what others say against the group,
   and what fulfils it for every architecture, is for P too. */
static void
al_pkg_joins (struct al_group *g, struct al_pkg *p)
{
    struct al_pkg *first = g->packages;
    struct al_dep **against = NULL;
    struct al_provide **offers = NULL;
    size_t n = 0, m = 0;

    for (struct al_dep *d = first->reverse; d; d = d->next_reverse)
        if (al_is_against (d)) {
            against = xrealloc (against, (n + 1) * sizeof *against);
            against[n++] = d;
        }
    for (size_t i = 0; i < n; i++)
        al_dep_add (against[i]->owner, p, against[i]->type, against[i]->op, al_whole (against[i]->version), against[i]->either, 1, 0);
    free (against);
    for (struct al_provide *q = first->provided; q; q = q->next_reverse)
        if (al_for_all (q->owner) && q->owner->pkg->group != g) {
            offers = xrealloc (offers, (m + 1) * sizeof *offers);
            offers[m++] = q;
        }
    while (m--)
        al_provide_add (offers[m]->owner, p, al_whole (offers[m]->version));
    free (offers);
    for (struct al_pkg *q = g->packages; q; q = q->next)
        for (struct al_ver *v = q->versions; v && q != p; v = v->next)
            if (al_for_all (v))
                al_provide_add (v, p, al_whole (v->version));
}

/* What V says of another architecture of its package without words. */
static void
al_against_own (struct al_ver *v, struct al_pkg *other)
{
    if (al_is (v->multi, "same")) {
        al_dep_add (v, other, AD_REPLACES, AO_LT, al_whole (v->version), 0, 2, 0);
        al_dep_add (v, other, AD_BREAKS, AO_NE, al_whole (v->version), 0, 2, 0);
    } else
        al_dep_add (v, other, AD_CONFLICTS, AO_ANY, al_whole (NULL), 0, 2, 0);
}

/* V is a new version in the group G. */
static void
al_ver_joins (struct al_group *g, struct al_ver *v)
{
    int first = v->pkg->versions == v && !v->next;

    for (struct al_pkg *q = g->packages; q; q = q->next) {
        if (q == v->pkg || !q->versions)
            continue;
        al_against_own (v, q);
        for (struct al_ver *w = first ? q->versions : NULL; w; w = w->next)
            al_against_own (w, v->pkg);
    }
}

static void
al_plain_dep (struct al_ver *v, struct al_group *g, int type, int op, struct al_text version, int either)
{
    int against = type == AD_CONFLICTS || type == AD_BREAKS || type == AD_REPLACES;
    struct al_pkg *own = against && g->packages ? al_pkg_find (g, v->pkg->arch) : al_pkg_make (g, v->pkg->arch);

    if (against)
        for (struct al_pkg *q = g->packages; q; q = q->next)
            al_dep_add (v, q, type, op, version, either, q != own, 0);
    else
        al_dep_add (v, own, type, op, version, either, 0, 0);
}

/* The relations in TEXT, the field for TYPE of V. */
static int
al_relations (struct al_ver *v, struct al_text text, int type)
{
    const char *p = text.at, *end = text.at + text.n;

    while (p < end) {
        struct al_text name, arch, version;
        int op, either;
        if (!al_relation (&p, end, &name, &arch, &op, &version, &either))
            return 0;
        if (arch.at) {
            if (arch.n == 6 && !memcmp (arch.at, "native", 6))
                arch.at = al_native, arch.n = strlen (al_native);
            al_dep_add (v, al_pkg_make (al_foreign_group (name, arch), al_native), type, op, version, either, 0, !(arch.n == 3 && !memcmp (arch.at, "any", 3)));
        } else
            al_plain_dep (v, al_group_make (name.at, name.n), type, op, version, either);
    }
    return 1;
}

static void
al_link_specific (struct al_ver *v, struct al_group *g)
{
    al_provide_add (v, al_pkg_make (g, al_native), (struct al_text) { v->version, strlen (v->version) });
}

/* Is V what the name "NAME:ARCH" stands for? */
static int
al_specific_is (const struct al_ver *v, const char *arch)
{
    if (!strcmp (arch, "any"))
        return al_is (v->multi, "allowed");
    return !strcmp (v->pkg->arch, arch);
}

/* The name "NAME:ARCH" is one of its own, which the versions of NAME provide. */
static struct al_group *
al_foreign_group (struct al_text name, struct al_text arch)
{
    char *both = dp_text ("%.*s:%.*s", (int) name.n, name.at, (int) arch.n, arch.at);
    struct al_group *g = al_group_find (both, strlen (both)), *plain;

    if (g) {
        free (both);
        return g;
    }
    if (arch.n != 3 || memcmp (arch.at, "any", 3))
        al_pkg_make (al_group_make (name.at, name.n), al_arch_name (arch.at, arch.n));
    g = al_group_make (both, strlen (both));
    al_pkg_make (g, al_native);
    if ((plain = al_group_find (name.at, name.n)))
        for (struct al_pkg *p = plain->packages; p; p = p->next)
            for (struct al_ver *v = p->versions; v; v = v->next)
                if (al_specific_is (v, both + name.n + 1))
                    al_link_specific (v, g);
    if (plain)
        for (struct al_pkg *p = plain->packages; p; p = p->next)
            for (struct al_provide *q = strcmp (p->arch, both + name.n + 1) ? NULL : p->provided; q; q = q->next_reverse)
                if (q->owner->pkg->group != plain)
                    al_link_specific (q->owner, g);
    return g;
}

/* ---- reading the index files ---- */

enum { AF_PACKAGE, AF_VERSION, AF_ARCH, AF_DEPENDS, AF_PREDEPENDS, AF_CONFLICTS, AF_BREAKS, AF_RECOMMENDS, AF_SUGGESTS,
       AF_REPLACES, AF_ENHANCES, AF_PROVIDES, AF_MULTI, AF_SECTION, AF_SOURCE, AF_ISIZE, AF_MD5, AF_STATUS, AF_PHASED, AF_SHA256, AF_PRIORITY, AF_COUNT };

static const struct { const char *name; size_t n; int type; } al_known[AF_COUNT] = {
    { "Package", 7, 0 }, { "Version", 7, 0 }, { "Architecture", 12, 0 }, { "Depends", 7, AD_DEPENDS },
    { "Pre-Depends", 11, AD_PREDEPENDS }, { "Conflicts", 9, AD_CONFLICTS }, { "Breaks", 6, AD_BREAKS },
    { "Recommends", 10, AD_RECOMMENDS }, { "Suggests", 8, AD_SUGGESTS }, { "Replaces", 8, AD_REPLACES },
    { "Enhances", 8, AD_ENHANCES }, { "Provides", 8, 0 }, { "Multi-Arch", 10, 0 }, { "Section", 7, 0 },
    { "Source", 6, 0 }, { "Installed-Size", 14, 0 }, { "Description-md5", 15, 0 }, { "Status", 6, 0 },
    { "Phased-Update-Percentage", 24, 0 }, { "SHA256", 6, 0 }, { "Priority", 8, 0 }
};

struct al_record {
    struct al_text all, at[AF_COUNT], languages[16];
    int count;                          /* of the descriptions: "" or their languages */
};

/* Split the paragraph at P. 0 at the end, -1 for a mistake. */
static int
al_record_read (struct al_text t, size_t *at, struct al_record *r)
{
    const char *p = t.at + *at, *end = t.at + t.n;

    while (p < end && (*p == '\n' || *p == '\r'))
        p++;
    if (p >= end)
        return 0;
    memset (r, 0, sizeof *r);
    r->all.at = p;
    while (p < end && *p != '\n' && !(*p == '\r' && p + 1 < end && p[1] == '\n')) {
        const char *line = p, *stop = memchr (p, '\n', (size_t) (end - p)), *colon;
        if (!stop)
            stop = end;
        if (*line == ' ' || *line == '\t' || *line == '\r') {
            p = stop < end ? stop + 1 : end;
            continue;
        }
        colon = memchr (line, ':', (size_t) (end - line));
        if (!colon)
            return -1;
        if (colon > stop && !(stop = memchr (colon, '\n', (size_t) (end - colon))))
            stop = end;                 /* a name goes on to the next colon */
        while (stop + 1 < end && (stop[1] == ' ' || stop[1] == '\t')) {
            const char *more = memchr (stop + 1, '\n', (size_t) (end - stop - 1));
            stop = more ? more : end;
        }
        size_t n = (size_t) (colon - line);
        while (n && isspace ((unsigned char) line[n - 1]))
            n--;
        if (n >= 11 && (*line == 'D' || *line == 'd') && !strncasecmp (line, "Description", 11)
            && (n == 11 || (line[11] == '-' && !(n == 15 && !strncasecmp (line + 12, "md5", 3))))) {
            if (r->count < 16)
                r->languages[r->count++] = n == 11 ? (struct al_text) { "", 0 } : (struct al_text) { line + 12, n - 12 };
        } else if (strchr ("PVADCBRSEMIpvadcbrsemi", *line))
            for (int i = 0; i < AF_COUNT; i++)
                if (al_known[i].n == n && !strncasecmp (al_known[i].name, line, n)) {
                    r->at[i] = al_trim ((struct al_text) { colon + 1, (size_t) (stop - colon - 1) });
                    break;
                }
        p = stop < end ? stop + 1 : end;
    }
    r->all.n = (size_t) (p - r->all.at);
    *at = (size_t) (p - t.at);
    return 1;
}

/* A number for what makes two builds of the same version different. */
static uint64_t
al_build_hash (const struct al_record *r)
{
    static const int fields[] = { AF_ISIZE, AF_DEPENDS, AF_PREDEPENDS, AF_CONFLICTS, AF_BREAKS, AF_REPLACES, AF_MULTI };
    uint64_t h = 1469598103934665603ULL;

    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++) {
        struct al_text t = r->at[fields[i]];
        if (!t.n)
            continue;
        for (size_t k = 0; k < t.n; k++)
            if (!isspace ((unsigned char) t.at[k]))
                h = (h ^ (uint64_t) tolower ((unsigned char) t.at[k])) * 1099511628211ULL;
        h = (h ^ (uint64_t) (256 + fields[i])) * 1099511628211ULL;
    }
    return h;
}

static struct al_place *
al_place_add (struct al_place **list, int file, struct al_text text)
{
    struct al_place *p = xmalloc (sizeof *p);

    while (*list)
        list = &(*list)->next;
    p->file = file;
    p->text = text;
    p->next = NULL;
    return *list = p;
}

/* The description of V with this checksum and language: shared by all
   versions of the package that have it. */
static struct al_desc *
al_desc_of (struct al_ver *v, struct al_text md5, struct al_text language)
{
    for (struct al_desc *d = v->descs; d; d = d->next)
        if (strlen (d->md5) == md5.n && !memcmp (d->md5, md5.at, md5.n) && strlen (d->language) == language.n
            && !memcmp (d->language, language.at, language.n))
            return d;
    return NULL;
}

static int al_all_descriptions;         /* how many different ones */

static void
al_describe (struct al_ver *v, int file, const struct al_record *r)
{
    struct al_text md5 = r->at[AF_MD5];

    if (!md5.at)
        md5 = (struct al_text) { "", 0 };
    for (int i = 0; i < r->count; i++) {
        struct al_desc *d = NULL, **at;
        for (struct al_pkg *p = v->pkg->group->packages; p && !d; p = p->next)
            for (struct al_ver *w = p->versions; w && !d; w = w->next)
                d = al_desc_of (w, md5, r->languages[i]);
        if (d && al_desc_of (v, md5, r->languages[i])) {
            al_place_add (&d->places, file, r->all);
            continue;
        }
        struct al_desc *new = xmalloc (sizeof *new);
        if (d) {
            al_place_add (&d->places, file, r->all);
            *new = *d;                  /* another list of the same places */
        } else {
            memset (new, 0, sizeof *new);
            new->md5 = al_dup (md5);
            new->language = al_dup (r->languages[i]);
            al_place_add (&new->places, file, r->all);
            al_all_descriptions++;
        }
        new->next = NULL;
        for (at = &v->descs; *at; )
            at = &(*at)->next;
        *at = new;
    }
    /* the translations that another version with the same text has already */
    for (struct al_pkg *p = r->count ? v->pkg->group->packages : NULL; p; p = p->next)
        for (struct al_ver *w = p->versions; w; w = w->next)
            for (const struct al_desc *d = w == v ? NULL : w->descs; d; d = d->next) {
                struct al_desc **at = &v->descs, *new;
                if (strlen (d->md5) != md5.n || memcmp (d->md5, md5.at, md5.n) || al_desc_of (v, md5, al_whole (d->language)))
                    continue;
                new = xmalloc (sizeof *new);
                *new = *d;
                new->next = NULL;
                while (*at)
                    at = &(*at)->next;
                *at = new;
            }
}

/* Is this the name of a kernel with its version? apt keeps them together. */
static int
al_is_kernel (const char *name)
{
    static const char *const starts[] = { "linux-image-", "gnumach-image-", "kfreebsd-image-" };
    size_t n = strlen (name), m = 0;

    for (int i = 0; i < 3 && !m; i++)
        if (!strncmp (name, starts[i], strlen (starts[i])))
            m = strlen (starts[i]);
    if (!m || (n > 4 && !strcmp (name + n - 4, "-dbg")))
        return 0;
    size_t digits = strspn (name + m, "0123456789");
    return digits && name[m + digits] == '.';
}

/* V provides P, also under its name with the architecture if that is in use. */
static void
al_provide_both (struct al_ver *v, struct al_pkg *p, struct al_text version)
{
    char *both = dp_text ("%s:%s", p->group->name, p->arch);
    struct al_group *g = al_group_find (both, strlen (both));

    al_provide_add (v, p, version);
    if (g && g != p->group)
        al_provide_add (v, al_pkg_make (g, al_native), version);
    free (both);
}

/* Take the relations of V, whose paragraph is R. */
static int
al_take_relations (struct al_ver *v, const struct al_record *r)
{
    for (int i = AF_DEPENDS; i <= AF_ENHANCES; i++) {
        static const int order[] = { AF_PREDEPENDS, AF_DEPENDS, AF_CONFLICTS, AF_BREAKS, AF_RECOMMENDS, AF_SUGGESTS,
                                     AF_REPLACES, AF_ENHANCES };
        int f = order[i - AF_DEPENDS];
        if (r->at[f].n && !al_relations (v, r->at[f], al_known[f].type)) {
            /* The program numbers the fields it knows in the order of their names. */
            static const int numbers[] = { 41, 20, 19, 3, 45, 56, 46, 24 };
            ac_say ('E', "Problem parsing dependency %d of %s:%s=%s", numbers[i - AF_DEPENDS], v->pkg->group->name, v->arch,
                    v->version);
            return 0;
        }
    }
    const char *p = r->at[AF_PROVIDES].at, *end = p + r->at[AF_PROVIDES].n;
    while (p < end) {
        struct al_text name, arch, version;
        int op, either;
        if (!al_relation (&p, end, &name, &arch, &op, &version, &either)) {
            ac_say ('E', "Problem parsing Provides line of %s:%s=%s", v->pkg->group->name, v->arch, v->version);
            return 0;
        }
        if (either || (op != AO_ANY && op != AO_EQ)) {
            ac_say ('W', "Ignoring non-equal Provides for package %.*s in %s:%s=%s", (int) name.n, name.at, v->pkg->group->name,
                    v->arch, v->version);
            continue;
        }
        if (!arch.at && al_is (v->multi, "allowed")) {
            char *any = dp_text ("%.*s:any", (int) name.n, name.at);
            al_provide_add (v, al_pkg_make (al_group_make (any, strlen (any)), al_native), version);
        }
        struct al_group *g = arch.at ? al_foreign_group (name, arch) : al_group_make (name.at, name.n);
        if (g == v->pkg->group && !al_is (v->multi, "foreign"))
            continue;                   /* its own name says nothing new */
        if (arch.at) {
            struct al_group *plain = al_group_find (name.at, name.n);
            if (arch.n == 3 && !memcmp (arch.at, "any", 3))
                al_provide_add (v, al_pkg_make (g, al_native), version);
            else if (plain && plain == v->pkg->group && !al_is (v->multi, "foreign"))
                al_provide_add (v, al_pkg_make (g, al_native), version);
            else
                al_provide_both (v, al_pkg_make (al_group_make (name.at, name.n), al_arch_name (arch.at, arch.n)), version);
        } else if (!al_for_all (v) || !g->packages)
            al_provide_both (v, al_pkg_make (g, v->pkg->arch), version);
        else
            for (struct al_pkg *q = g->packages; q; q = q->next)
                al_provide_both (v, q, version);
    }
    return 1;
}

static const char *const al_levels[] = { "required", "important", "standard", "optional", "extra" };

static int
al_state_of (struct al_text status)
{
    struct ac_words w = al_words (status);

    for (int i = 0; w.count == 3 && i <= DP_INSTALLED; i++)
        if (!strcasecmp (w.at[2], dp_states[i]))
            return i;
    return DP_NOT_INSTALLED;
}

static int al_no_sources;               /* the list of sources is wrong */
static int al_broken;                   /* a file ended in the middle of a name */

static int
al_read_packages (int number)
{
    struct al_file *f = &al_files[number];
    struct al_text text = { f->data, f->size };
    struct al_record r;
    size_t at = 0;
    int got;

    while ((got = al_record_read (text, &at, &r)) > 0) {
        struct al_group *g;
        struct al_text t = r.at[AF_PACKAGE];
        const char *arch = "none";
        char *version;
        struct al_ver *v, **place;
        struct al_pkg *p;
        uint64_t hash;
        int fresh = 1, state = DP_INSTALLED, all = 0;

        if (!t.n) {
            ac_say ('E', "Encountered a section with no Package: header");
            goto bad;
        }
        if (r.at[AF_ARCH].n) {
            all = r.at[AF_ARCH].n == 3 && !memcmp (r.at[AF_ARCH].at, "all", 3);
            arch = al_arch_name (r.at[AF_ARCH].at, r.at[AF_ARCH].n);
        }
        if (f->kind == AL_STATUS)
            state = al_state_of (r.at[AF_STATUS]);
        char *own_name = al_dup (t);
        for (char *c = own_name; *c; c++)
            *c = (char) tolower ((unsigned char) *c);
        g = al_group_make (own_name, strlen (own_name));
        free (own_name);
        p = al_pkg_make (g, all ? al_native : arch);
        if (f->kind == AL_STATUS)
            p->state = (unsigned char) state;
        if (!r.at[AF_VERSION].n) {
            if (r.at[AF_STATUS].n)
                ac_say ('W', "Encountered status field in a non-version description");
            continue;
        }
        version = al_dup (r.at[AF_VERSION]);
        hash = al_build_hash (&r);
        for (place = &p->versions; (v = *place); place = &v->next) {
            int c = !strcmp (version, v->version) ? 0 : al_compare (version, v->version);
            if (c > 0)
                break;
            if (!c && v->hash == hash && !strcmp (v->arch, arch)
                && (!v->sum.n || !r.at[AF_SHA256].n || (v->sum.n == r.at[AF_SHA256].n && !memcmp (v->sum.at, r.at[AF_SHA256].at, v->sum.n)))) {
                fresh = 0;
                break;
            }
        }
        if (fresh) {
            v = xmalloc (sizeof *v);
            memset (v, 0, sizeof *v);
            v->pkg = p;
            v->version = version;
            v->arch = arch;
            v->hash = hash;
            v->section = r.at[AF_SECTION];
            v->source = r.at[AF_SOURCE];
            v->multi = r.at[AF_MULTI];
            if (all && al_is (v->multi, "same")) {
                ac_say ('W', "Architecture: all package '%s' can't be Multi-Arch: same", g->name);
                v->multi.n = 0;
            }
            v->sum = r.at[AF_SHA256];
            v->phased = r.at[AF_PHASED].n ? atoi (al_dup (r.at[AF_PHASED])) : -1;
            v->id = (int) al_ver_count++;
            al_text_number (v->version);
            for (int k = 1; r.at[AF_PRIORITY].n; k++)
                if (k == 6 || al_is (r.at[AF_PRIORITY], al_levels[k - 1])) {
                    v->importance = k;
                    break;
                }
            const char *open = v->source.n ? memchr (v->source.at, '(', v->source.n) : NULL;
            if (open) {
                const char *close = memchr (open, ')', (size_t) (v->source.at + v->source.n - open));
                v->source_version = al_trim ((struct al_text) { open + 1, (size_t) ((close ? close : v->source.at + v->source.n) - open - 1) });
                v->source = al_trim ((struct al_text) { v->source.at, (size_t) (open - v->source.at) });
            }
            if (v->source_version.n)
                al_text_number (al_dup (v->source_version));
            v->next = *place;
            *place = v;
            if (v->source.n)
                al_group_make (v->source.at, v->source.n);
        } else
            free (version);
        al_place_add (&v->places, number, r.all);
        if (fresh)
            al_describe (v, number, &r);
        if (f->kind == AL_STATUS && state != DP_NOT_INSTALLED && state != DP_CONFIG_FILES)
            p->current = v;
        if (fresh) {
            if (!al_take_relations (v, &r)) {
                ac_say ('E', "Error occurred while processing %s (NewVersion2)", g->name);
                goto bad;
            }
            if (al_is (v->multi, "allowed")) {
                char *any = dp_text ("%s:any", g->name);
                if (!al_group_find (any, strlen (any)))
                    al_foreign_group ((struct al_text) { g->name, strlen (g->name) }, (struct al_text) { "any", 3 });
                else
                    al_link_specific (v, al_group_find (any, strlen (any)));
            }
            if (al_is_kernel (g->name)) {
                struct al_group *kernel = al_group_make ("$kernel", 7);
                if (!kernel->packages) {
                    al_pkg_make (kernel, al_native);
                    al_pkg_make (kernel, "$kernel");
                }
                al_provide_add (v, kernel->packages, al_whole (v->version));
            }
            for (struct al_pkg *q = al_for_all (v) ? g->packages : NULL; q; q = q->next)
                if (q != p)
                    al_provide_add (v, q, (struct al_text) { v->version, strlen (v->version) });
            al_ver_joins (g, v);
            char *both = dp_text ("%s:%s", g->name, p->arch);
            struct al_group *own = al_group_find (both, strlen (both));
            if (own && own != g)
                al_link_specific (v, own);
            free (both);
        }
    }
    if (got < 0) {
        ac_say ('E', "Unable to parse package file %s (1)", f->path);
        al_broken = 1;
    }
    return 1;
bad:
    ac_say ('E', "Problem with MergeList %s", f->path);
    ac_say ('E', "The package lists or status file could not be parsed or opened.");
    return 0;
}

/* The descriptions of a translation go to the versions with the same text. */
static int
al_read_translation (int number)
{
    struct al_text text = { al_files[number].data, al_files[number].size };
    struct al_record r;
    size_t at = 0;
    int got;

    while ((got = al_record_read (text, &at, &r)) > 0) {
        struct al_text name = r.at[AF_PACKAGE], md5 = r.at[AF_MD5];
        struct al_group *g;
        if (!name.n) {
            ac_say ('E', "Encountered a section with no Package: header");
            ac_say ('E', "Problem with MergeList %s", al_files[number].path);
            ac_say ('E', "The package lists or status file could not be parsed or opened.");
            return 0;
        }
        g = al_group_find (name.at, name.n);
        if (!g || !md5.n || !r.count)
            continue;
        for (struct al_pkg *p = g->packages; p; p = p->next) {
            struct al_desc *made = NULL, *old;
            int added = 0;
            for (struct al_ver *v = p->versions; v; v = v->next) {
                int same = 0;
                if ((old = al_desc_of (v, md5, r.languages[0]))) {
                    if (!added++)
                        al_place_add (&old->places, number, r.all);
                    continue;
                }
                for (struct al_desc *d = v->descs; d; d = d->next)
                    same |= strlen (d->md5) == md5.n && !memcmp (d->md5, md5.at, md5.n);
                if (!same)
                    continue;
                struct al_desc *new = xmalloc (sizeof *new), **end;
                if (made)
                    *new = *made;
                else {
                    memset (new, 0, sizeof *new);
                    new->md5 = al_dup (md5);
                    new->language = al_dup (r.languages[0]);
                    al_place_add (&new->places, number, r.all);
                    made = new;
                    al_all_descriptions++;
                }
                new->next = NULL;
                for (end = &v->descs; *end; )
                    end = &(*end)->next;
                *end = new;
            }
        }
    }
    if (got < 0) {
        ac_say ('E', "Unable to parse package file %s (1)", al_files[number].path);
        al_broken = 1;
    }
    return 1;
}

/* ---- all of it ---- */

static size_t al_listed;                /* the messages up to the lists of sources */

/* Read the sources and the packages. With SOURCES there has to be an index of source packages. */
static int
al_open (int sources)
{
    char *status = ac_file ("Dir::State::status");
    long buckets = ac_number ("APT::Cache-HashTableSize", 196613);

    al_archs = ac_list ("APT::Architectures");
    al_native = ac_find ("APT::Architecture", DP_NATIVE);
    al_native = al_arch_name (al_native, strlen (al_native));
    al_table_size = buckets > 0 ? (size_t) buckets : 196613;
    al_table = xmalloc (al_table_size * sizeof *al_table);
    memset (al_table, 0, al_table_size * sizeof *al_table);
    if (!al_read_sources ()) {
        al_no_sources = 1;
        return 0;
    }
    if (!al_find_files ())
        return 0;
    al_listed = ac_message_count;
    for (size_t i = 0; i < al_file_count; i++)
        sources &= al_files[i].kind != AL_SOURCES;
    if (sources) {
        ac_say ('E', "You must put some 'deb-src' URIs in your sources.list");
        return 0;
    }
    if (*status) {
        struct al_file *f = al_file_new (AL_STATUS, status);
        if (!f) {
            ac_say_errno ('E', dp_text ("Could not open file %s", status), "open");
            ac_say ('E', "The package lists or status file could not be parsed or opened.");
            return 0;
        }
        f->shown = f->path;
        f->archive = strdup ("now");
        f->site = strdup ("");
    }
    int skipped = 0;
    for (size_t i = 0; i < al_file_count; i++) {
        al_files[i].id = (int) i - skipped;
        skipped += al_files[i].kind == AL_SOURCES;
        if ((al_files[i].kind == AL_PACKAGES || al_files[i].kind == AL_STATUS) && !al_read_packages ((int) i))
            return 0;
        /* a translation is only for what was read before it */
        if (al_files[i].kind == AL_TRANSLATION && !al_read_translation ((int) i))
            return 0;
    }
    if (al_broken) {
        ac_say ('W', "You may want to run apt-get update to correct these problems");
        ac_say ('E', "The package cache file is corrupted");
    }
    return !al_broken;
}

/* ---- priorities ---- */

struct al_pin {
    char *package;                      /* one word of the Package field */
    enum { AP_VERSION, AP_RELEASE, AP_ORIGIN } type;
    char *data;
    int priority;
};

static struct al_pin *al_pins;
static size_t al_pin_count;

/* TEXT fits PATTERN: /a regular expression/, or a pattern of the shell. */
static int
al_fits (const char *pattern, const char *text)
{
    size_t n = strlen (pattern);

    if (n > 1 && *pattern == '/' && pattern[n - 1] == '/') {
        regex_t re;
        int r;
        if (regcomp (&re, dp_text ("%.*s", (int) n - 2, pattern + 1), REG_EXTENDED | REG_ICASE | REG_NOSUB)) {
            ac_say ('W', "Invalid regular expression: %.*s", (int) n - 2, pattern + 1);
            return 0;
        }
        r = !regexec (&re, text, 0, NULL, 0);
        regfree (&re);
        return r;
    }
    return !fnmatch (pattern, text, FNM_CASEFOLD);
}

static int
al_pin_file (int type, const char *data, const struct al_file *f)
{
    if (type == AP_ORIGIN) {
        if (*data == '"' && data[strlen (data) - 1] == '"' && data[1])
            data = dp_text ("%.*s", (int) strlen (data) - 2, data + 1);
        return *data ? f->site && *f->site && al_fits (data, f->site) : 0;
    }
    if (type != AP_RELEASE)
        return 0;
    if (*data && !strchr (data, '=')) {
        if (isdigit ((unsigned char) *data))
            return f->version && al_fits (data, f->version);
        return (f->archive && al_fits (data, f->archive)) || (f->codename && al_fits (data, f->codename));
    }
    char *copy = strdup (data), *save;
    int conditions = 0;
    for (char *w = strtok_r (copy, ",", &save); w; w = strtok_r (NULL, ",", &save)) {
        const char *have = NULL;
        w = al_dup (al_trim ((struct al_text) { w, strlen (w) }));
        if (!*w || w[1] != '=' || !w[2])
            continue;                   /* what is not known is no condition */
        switch (tolower ((unsigned char) *w)) {
        case 'a': have = f->archive; break;
        case 'n': have = f->codename; break;
        case 'v': have = f->version; break;
        case 'o': have = f->origin; break;
        case 'l': have = f->label; break;
        case 'c': have = f->component; break;
        case 'b': have = f->arch; break;
        default: continue;
        }
        conditions++;
        if (!have || !al_fits (w + 2, have))
            return 0;
    }
    /* without any condition it is about what is installed */
    return conditions || f->kind == AL_STATUS;
}

static int
al_pin_names (const struct al_pin *pin, const struct al_ver *v)
{
    const char *name = pin->package, *colon;
    char *only;

    if (!strncmp (name, "src:", 4)) {
        const char *source = v->source.n ? al_dup (v->source) : v->pkg->group->name;
        return !strcmp (v->pkg->arch, al_native) && al_fits (name + 4, source);
    }
    colon = strrchr (name, ':');
    if (colon && !strchr (colon, '/')) {
        only = dp_text ("%.*s", (int) (colon - name), name);
        if (strcmp (colon + 1, "any") && strcmp (colon + 1, v->pkg->arch))
            return 0;
    } else {
        only = (char *) name;
        if (*name != '/' && !strpbrk (name, "*?[") && strcmp (v->pkg->arch, al_native))
            return 0;                   /* a plain name is of this architecture */
    }
    return *only != '/' && !strpbrk (only, "*?[") ? !strcmp (only, v->pkg->group->name) : al_fits (only, v->pkg->group->name);
}

static int
al_pin_fits (const struct al_pin *pin, const struct al_ver *v)
{
    if (!al_pin_names (pin, v))
        return 0;
    if (pin->type == AP_VERSION)
        return al_fits (pin->data, v->version);
    for (const struct al_place *p = v->places; p; p = p->next)
        if (al_pin_file (pin->type, pin->data, &al_files[p->file]))
            return 1;
    return 0;
}

static int
al_read_pins (const char *path)
{
    struct al_text text, p;
    struct stat st;
    size_t at = 0;
    int number = 0;

    if (!al_load (path, &text.at, &text.n, &st)) {
        ac_say_errno ('E', dp_text ("Could not open file %s", path), "open");
        return 0;
    }
    while (al_paragraph (text, &at, &p)) {
        struct ac_words names;
        struct al_pin pin;
        char *value, *end;
        long level;
        int good = al_check_paragraph (p);
        number++;
        if (!good) {
            ac_say ('E', "Unable to parse package file %s (1)", path);
            return 0;
        }
        if (good < 0)
            continue;
        names = al_words (al_field (p, "Package"));
        if (!names.count) {
            ac_say ('E', "Invalid record in the preferences file %s, no Package header", path);
            return 0;
        }
        if (!(value = al_field_text (p, "Pin")))
            continue;
        size_t n = strcspn (value, " \t\n");
        pin.data = al_dup (al_trim ((struct al_text) { value + n, strlen (value + n) }));
        value[n] = 0;
        if (!strcasecmp (value, "version"))
            pin.type = AP_VERSION;
        else if (!strcasecmp (value, "release"))
            pin.type = AP_RELEASE;
        else if (!strcasecmp (value, "origin"))
            pin.type = AP_ORIGIN;
        else {
            ac_say ('W', "Did not understand pin type %s", value);
            continue;
        }
        value = al_field_text (p, "Pin-Priority");
        errno = 0;
        level = value ? strtol (value, &end, 10) : 0;
        if (errno == ERANGE)
            ac_say ('E', "Cannot convert %s to integer: out of range", value);
        if (level < -32768 || level > 32767) {
            ac_say ('E', "%s: Value %s is outside the range of valid pin priorities (-32768 to 32767)", path, value);
            return 0;
        }
        if (!level) {
            ac_say ('E', "No priority (or zero) specified for pin");
            return 0;
        }
        pin.priority = (int) level;
        for (size_t i = 0; i < names.count; i++) {
            pin.package = names.at[i];
            if (!strcmp (pin.package, "*") && names.count == 1 && pin.type == AP_VERSION) {
                ac_say ('W', "Did not understand pin type %s", "version");
                continue;
            }
            al_pins = xrealloc (al_pins, (al_pin_count + 1) * sizeof *al_pins);
            al_pins[al_pin_count++] = pin;
        }
    }
    return 1;
}

/* Read the preferences when the first priority is asked for. A mistake in
   them ends the program unless TOLERANT: then those before it count. */
static void
al_open_pins (int tolerant)
{
    char *path = ac_file ("Dir::Etc::preferences"), *dir = ac_dir ("Dir::Etc::preferencesparts");
    const char *wanted = ac_find ("APT::Default-Release", "");
    struct ac_words files = { NULL, 0 };
    struct stat st;
    static int done;
    int ok = 1, there = 0;

    if (done++)
        return;
    if (*wanted) {
        for (size_t i = 0; i < al_file_count; i++)
            there |= al_pin_file (AP_RELEASE, wanted, &al_files[i]);
        if (!there && !strchr (wanted, '=')) {
            ac_say ('E', "The value '%s' is invalid for APT::Default-Release as such a release is not available in the sources", wanted);
            ac_end (0);
        }
    }
    if (*dir && strcmp (dir, "/dev/null") && !stat (dir, &st) && S_ISDIR (st.st_mode)) {
        ac_folder (dir, "pref", &files);
        for (size_t i = 0; i < files.count && ok; i++)
            ok = al_read_pins (files.at[i]);
    }
    if (ok && *path && !stat (path, &st) && S_ISREG (st.st_mode))
        ok = al_read_pins (path);
    for (size_t i = 0; i < al_file_count; i++) {
        struct al_file *f = &al_files[i];
        int found = 0;
        f->priority = f->kind == AL_STATUS ? 100 : f->not_automatic ? f->upgrades ? 100 : 1 : 500;
        if (*wanted && al_pin_file (AP_RELEASE, wanted, f))
            f->priority = 990, found = 1;       /* before what is said of "*" */
        for (size_t k = 0; k < al_pin_count && !found; k++)
            if (!strcmp (al_pins[k].package, "*") && al_pins[k].type != AP_VERSION && al_pin_file (al_pins[k].type, al_pins[k].data, f)) {
                f->priority = al_pins[k].priority;
                found = 1;
            }
    }
    if (!ok && !tolerant)
        ac_end (0);
}

/* The pin of its own that V has, or NULL. */
static const struct al_pin *
al_pin_of (const struct al_ver *v)
{
    for (size_t i = 0; i < al_pin_count; i++)
        if ((strcmp (al_pins[i].package, "*") || al_pins[i].type == AP_VERSION) && al_pin_fits (&al_pins[i], v))
            return &al_pins[i];
    return NULL;
}

static int
al_priority (const struct al_ver *v)
{
    al_open_pins (0);
    const struct al_pin *pin = al_pin_of (v);
    int best = -32768, only = 1;

    for (const struct al_place *p = v->places; p; p = p->next) {
        const struct al_file *f = &al_files[p->file];
        if (f->kind != AL_STATUS || v->pkg->current == v)
            only = 0;
        else
            continue;                   /* only its settings are left */
        if (f->priority > best)
            best = f->priority;
    }
    return only ? -1 : pin ? pin->priority : best;
}

static struct al_ver *
al_candidate (const struct al_pkg *p)
{
    struct al_ver *best = NULL;
    int most = 0, below = 0;

    for (struct al_ver *v = p->versions; v; v = v->next) {
        int priority = al_priority (v);
        /* an older one than what is there only when it is asked for */
        if (below && priority < 1000)
            continue;
        if (priority > most) {
            most = priority;
            best = v;
        }
        below |= v == p->current;
    }
    return best;
}

static int
al_upgradable (const struct al_pkg *p, const struct al_ver *best)
{
    return p->current && best && al_compare (best->version, p->current->version) > 0;
}

/* ---- descriptions ---- */

/* The description of V in the language that comes first. */
static const struct al_desc *
al_best_desc (const struct al_ver *v)
{
    static struct ac_words languages;

    if (!languages.count)
        languages = ac_list ("Acquire::Languages");
    for (size_t i = 0; i < languages.count && strcmp (languages.at[i], "none"); i++)
        for (const struct al_desc *d = v->descs; d; d = d->next)
            if (!strcmp (d->language, languages.at[i]))
                return d;
    for (const struct al_desc *d = v->descs; d; d = d->next)
        if (!*d->language)
            return d;
    return v->descs;
}

/* The field with the description in the paragraph TEXT: its lines, and the
   name of its field at NAME. */
static struct al_text
al_desc_field (struct al_text text, const char *language, struct al_text *label)
{
    struct al_text name, value, all, found = { NULL, 0 };
    const char *wanted = *language ? dp_text ("Description-%s", language) : "Description";
    size_t at = 0;

    al_loose = 1;
    while (al_next_field (text, &at, &name, &value, &all) > 0)
        if (al_is (name, wanted)) {
            *label = name;
            found = value;
            while (found.at + found.n < all.at + all.n && found.at[found.n] != '\n')
                found.n++;              /* with the blanks at its end */
        }
    al_loose = 0;
    return found;
}

/* ---- the packages that a word means ---- */

struct ap_list { struct al_pkg **at; size_t count; };

/* These arrays start empty and only grow. Reserve the next power of two
   so matching a pattern no longer resizes a list for every package. */
static void *
ap_room (void *items, size_t count, size_t size)
{
    if (count & (count - 1))
        return items;
    return xreallocarray (items, count ? 2 * count : 1, size);
}

static void
ap_add (struct ap_list *list, struct al_pkg *p)
{
    list->at = ap_room (list->at, list->count, sizeof *list->at);
    list->at[list->count++] = p;
}

/* The package of a group that is meant without an architecture. */
static struct al_pkg *
ap_main_package (const struct al_group *g)
{
    struct al_pkg *own = al_pkg_find (g, al_native);

    if (own && own->versions)
        return own;
    for (size_t i = 0; i < al_archs.count; i++) {
        struct al_pkg *p = al_pkg_find (g, al_archs.at[i]);
        if (p && p->versions)
            return p;
    }
    /* one that only a line of the sources names */
    for (struct al_pkg *p = g->packages; p; p = p->next)
        if (p->versions)
            return p;
    return own ? own : g->packages;
}

static struct al_pkg *
ap_of_group (const struct al_group *g, const char *arch)
{
    if (!arch || !strcmp (arch, "any") || !strcmp (arch, "native"))
        return ap_main_package (g);
    return al_pkg_find (g, !strcmp (arch, "all") ? al_native : arch);
}

static struct al_pkg *
ap_find (const char *word)
{
    const char *colon = strrchr (word, ':');
    struct al_group *g = al_group_find (word, colon ? (size_t) (colon - word) : strlen (word));

    return !g ? NULL : ap_of_group (g, colon ? colon + 1 : NULL);
}

/* In the order in which they were read. */
static int
ap_id_order (const void *a, const void *b)
{
    const struct al_pkg *x = *(struct al_pkg *const *) a, *y = *(struct al_pkg *const *) b;
    return x->id < y->id ? -1 : x->id > y->id;
}

static void
ap_sort (struct ap_list *list, size_t from)
{
    if (list->count > from + 1)
        qsort (list->at + from, list->count - from, sizeof *list->at, ap_id_order);
}

/* apt, unlike apt-get and apt-cache, takes a word for a glob only for its '*'
   and for a regular expression only with '^' or '$' at its end. */
static int ap_plain;

/* Only what names have, and '*'. */
static int
ap_simple (const char *word)
{
    while (isalnum ((unsigned char) *word) || (*word && strchr ("*+-.:", *word)))
        word++;
    return !*word;
}

static int
ap_is_regex (const char *word)
{
    size_t n = strlen (word);
    return ap_plain ? *word == '^' || (n && word[n - 1] == '$') : !!strpbrk (word, ".?+*|[^$");
}

static int
ap_is_glob (const char *word)
{
    return strpbrk (word, "*.") ? !ap_plain || ap_simple (word) : !ap_plain && strpbrk (word, "?[]");
}

/* Save the errors of a failed lookup for the point at which each is
   reported. A valid pattern need not match any package. */
struct ap_errors { const char *syntax, *regex; };

static void
ap_missing (const char *word, struct ap_errors errors)
{
    if (errors.syntax)
        ac_say ('E', "%s", errors.syntax);
    else if (*word == '?' || *word == '~')
        return;
    ac_say ('N', "Unable to locate package %s", word);
    word = dp_text ("%.*s", (int) strcspn (word, ":"), word);
    if (ap_is_glob (word))
        ac_say ('N', "Couldn't find any package by glob '%s'", word);
    if (errors.regex)
        ac_say ('E', "Regex compilation error - %s", errors.regex);
    if (ap_is_regex (word))
        ac_say ('N', "Couldn't find any package by regex '%s'", word);
}

static const char *
ap_syntax (const char *word, size_t start, size_t end, const char *message)
{
    char *marks = xmalloc (end + 1);
    memset (marks, ' ', start);
    memset (marks + start, '^', end - start);
    marks[end] = 0;
    char *text = dp_text ("input:%zu-%zu: error: %s\n%s\n%s", start, end, message, word, marks);
    free (marks);
    return text;
}

/* In a word argument leading blanks are skipped, but trailing blanks
   belong to an unquoted word. */
static size_t
ap_skip_space (const char *word, size_t at, size_t end)
{
    while (at < end && isspace ((unsigned char) word[at]))
        at++;
    return at;
}

static const char *
ap_missing_arg (const char *word, size_t at)
{
    return ap_syntax (word, at, strlen (word), "Expected pattern, quoted word, or word");
}

static const char *
ap_unclosed (const char *word, size_t start)
{
    const char *end = strchr (word + start, ')');
    if (end)
        return ap_syntax (word, end + 1 - word, strlen (word), "Expected end of file");
    if (!word[start])
        return ap_missing_arg (word, start);
    return ap_syntax (word, start, strlen (word),
                      "Expected closing parenthesis or comma after last argument, received ");
}

static const char *
ap_arity (const char *word, const char *name, struct al_text args)
{
    size_t count = args.n != 0;
    for (size_t i = 0; i < args.n; i++)
        count += args.at[i] == ',';
    return ap_syntax (word, 0, strlen (word),
                      dp_text ("%s expects 1 arguments, but received %zu arguments", name, count));
}

/* The argument of ?name(...), ~n or ?exact-name(...). A quoted argument
   can contain the operators and punctuation of the pattern language. */
static const char *
ap_name_pattern (const char *word, int exact, struct ac_words *others, const char **error)
{
    size_t len = strlen (word), end = len;
    int short_form = *word == '~';
    size_t start = ap_skip_space (word, short_form ? 2 : exact ? 12 : 6, len);
    const char *arg = word + start;

    if (!short_form) {
        if (word[--end] != ')') {
            *error = ap_unclosed (word, start);
            return NULL;
        }
        if (*arg == '"' || memchr (arg, ',', end - start)) {
            while (end > start && isspace ((unsigned char) word[end - 1]))
                end--;
            if (end > start && word[end - 1] == ',')
                end--;
        }
    }
    if (end >= start + 2 && *arg == '"' && word[end - 1] == '"')
        return dp_text ("%.*s", (int) (end - start - 2), arg + 1);
    size_t bar = start + strcspn (arg, "|");
    if ((start == end && short_form) || (!short_form && *arg == ','))
        *error = ap_missing_arg (word, start);
    else if (start == end || (!short_form && memchr (arg, ',', end - start))) {
        *error = ap_arity (word, exact ? "?exact-name" : "?name",
                           (struct al_text) { arg, end - start });
    } else if (*arg == '(')
        *error = ap_syntax (word, start + 1, len, "Expected pattern after '('");
    else if (short_form) {
        /* ~nA|~nB is the union of two name patterns, unlike ~n"A|B",
           which is a single regular expression. */
        for (; bar < end; bar = start + strcspn (word + start, "|")) {
            if (strncmp (word + bar, "|~n", 3)) {
                *error = ap_syntax (word, bar + 1, len, "Expected pattern after |");
                return NULL;
            }
            ac_push (others, dp_text ("%.*s", (int) (bar - start), word + start));
            start = bar + 3;
        }
        if (start < end)
            return word + start;
        *error = ap_missing_arg (word, end);
    } else if (bar < end)
        *error = ap_syntax (word, start, bar, "Expected closing parenthesis or comma after last argument, received |");
    else
        return dp_text ("%.*s", (int) (end - start), arg);
    return NULL;
}

static struct al_pkg *
al_lookup (const char *name)
{
    size_t n = strcspn (name, ":");
    struct al_group *g = al_group_find (name, n);
    const char *arch = name[n] ? name + n + 1 : al_native;
    if (!strcmp (arch, "any") || !strcmp (arch, "all") || !strcmp (arch, "native"))
        arch = al_native;
    return g ? al_pkg_find (g, arch) : NULL;
}

static struct al_text al_previous_state;

static struct al_pkg *
al_state_package (struct al_text record)
{
    char *name = al_field_text (record, "Package"), *arch = al_field_text (record, "Architecture");
    return name ? al_lookup (arch ? dp_text ("%s:%s", name, arch) : name) : NULL;
}

/* apt already reads this file for package plans. For apt-cache, only
   the automatic selection needs to read it. */
static int
al_read_states (void)
{
    static int done;
    size_t at = 0;
    struct stat st;
    struct al_text text, record;

    if (done)
        return 1;
    if (!al_load (ac_file ("Dir::State::extended_states"), &text.at, &text.n, &st))
        return errno == ENOENT;
    done = 1;
    al_previous_state = text;
    while (al_paragraph (text, &at, &record)) {
        struct al_pkg *p = al_state_package (record);
        if (p)
            p->automatic = al_yes (al_field_text (record, "Auto-Installed"), 0);
    }
    return 1;
}

static struct al_place *
al_origin (struct al_ver *v)
{
    for (struct al_place *r = v->places; r; r = r->next)
        if (al_files[r->file].kind == AL_PACKAGES)
            return r;
    return NULL;
}

/* Package patterns select architectures independently. They restrict the
   set of packages, not the versions displayed for each match. */
static int
ap_matches (struct al_pkg *p, int key)
{
    switch (key) {
    case 'i': return p->current != NULL;
    case 'U': return p->current && al_upgradable (p, al_candidate (p));
    case 'c': return p->state == DP_CONFIG_FILES;
    case 'v': return !p->versions;
    case 'M': return p->automatic;
    case 'E':
        for (struct al_ver *v = p->versions; v; v = v->next)
            if (al_yes (al_field_text (v->places->text, "Essential"), 0))
                return 1;
        return 0;
    case 'o':
        for (struct al_ver *v = p->versions; v; v = v->next)
            if (al_origin (v))
                return 0;
        return p->current != NULL;
    default: return key == 'T';
    }
}

/* Accept the long and short spelling of a state, optionally negated.
   Return the syntax error separately, as the caller may also try a regex. */
static const char *
ap_state_pattern (const char *word, struct ap_list *list)
{
    static const struct { char key; const char *name; } states[] = {
        { 'i', "?installed" }, { 'U', "?upgradable" }, { 'c', "?config-files" },
        { 'v', "?virtual" }, { 'M', "?automatic" }, { 'E', "?essential" },
        { 'o', "?obsolete" }, { 'T', "?true" }, { 'F', "?false" }
    };
    size_t len = strlen (word), n = len;
    const char *s = word;
    int negate = 0, key = 0;

    while (n && (*s == '!' || (n >= 6 && !strncmp (s, "?not(", 5) && s[n - 1] == ')'))) {
        struct al_text arg;
        negate = !negate;
        if (*s == '!') {
            arg = al_trim ((struct al_text) { s + 1, n - 1 });
            if (!arg.n || (*arg.at != '?' && *arg.at != '~'))
                return ap_syntax (word, arg.at - word, len, "Expected pattern");
        } else {
            arg = al_trim ((struct al_text) { s + 5, n - 6 });
            if (!arg.n || (!memchr (arg.at, '(', arg.n) && memchr (arg.at, ',', arg.n)))
                return ap_arity (word, "?not", arg);
        }
        s = arg.at;
        n = arg.n;
    }
    size_t start = s - word;
    if (n == 1 && *s == '?')
        return ap_syntax (word, start, start, "Pattern must have a term/name");
    size_t width = strcspn (s, "(");
    if (width > n)
        width = n;
    for (size_t i = 0; i < sizeof states / sizeof *states; i++) {
        const char *name = states[i].name;
        if ((width == 2 && *s == '~' && s[1] == states[i].key)
            || (width == strlen (name) && !memcmp (s, name, width))) {
            if (width < n) {
                size_t at = ap_skip_space (word, start + width + 1, start + n);
                if (*s == '~')
                    return ap_syntax (word, at, len, "Expected pattern after '('");
                if (at == start + n || word[at] == ',')
                    return ap_missing_arg (word, at);
                if (s[n - 1] != ')')
                    return ap_unclosed (word, at);
                return ap_syntax (word, start, start + n, dp_text ("%s does not expect an argument list", name));
            }
            key = states[i].key;
            break;
        }
    }
    if (!key) {
        if (*s == '~')
            return ap_syntax (word, start, start + n, "Unknown short pattern");
        if (!strcmp (word, "?exact-name") || !strcmp (word, "?name"))
            return ap_syntax (word, 0, len, dp_text ("%s expects an argument list", word));
        return ap_syntax (word, start, start + n, dp_text ("Unrecognized pattern '%.*s'", (int) width, s));
    }
    al_open_pins (0);
    if (key == 'M' && !al_read_states ()) {
        ac_say ('E', "Could not read extended states");
        return NULL;
    }
    for (size_t i = 0; i < al_table_size; i++)
        for (struct al_group *g = al_table[i]; g; g = g->next)
            for (struct al_pkg *p = g->packages; p; p = p->next)
                if (ap_matches (p, key) != negate)
                    ap_add (list, p);
    return NULL;
}

/* Add the packages that WORD means to LIST; 0 when there are none. */
static int
ap_packages (const char *word, struct ap_list *list, struct ap_errors *errors)
{
    struct al_pkg *p = ap_find (word);
    const char *arch = NULL;
    size_t before = list->count;
    struct ac_words others = { NULL, 0 };
    int glob, pattern = 0;

    if (p) {
        ap_add (list, p);
        return 1;
    }
    int exact = !strncmp (word, "?exact-name(", 12);
    if (exact || !strncmp (word, "?name(", 6) || !strncmp (word, "~n", 2)) {
        const char *why = NULL, *arg = ap_name_pattern (word, exact, &others, &why);
        if (arg) {
            al_open_pins (0);
            if (exact) {
                struct al_group *g = al_group_find (arg, strlen (arg));
                for (p = g ? g->packages : NULL; p; p = p->next)
                    ap_add (list, p);
                return list->count > before;
            }
            pattern = 1;
            word = arg;
        } else if (errors) {
            others.count = 0;
            errors->syntax = why;        /* apt-cache also tries a glob and a regex */
        }
        else {
            ac_say ('E', "%s", why);
            return 0;
        }
    } else if (*word == '?' || *word == '~' || (!errors && *word == '!')) {
        const char *why = ap_state_pattern (word, list);
        if (!why)
            return list->count > before;
        if (errors)
            errors->syntax = why;
        else {
            ac_say ('E', "%s", why);
            return 0;
        }
    }
    if (!pattern && (arch = strrchr (word, ':')))
        word = dp_text ("%.*s", (int) (arch++ - word), word);
    glob = !pattern && ap_is_glob (word) && (ap_plain || !strpbrk (word, "^$|+(){}\\"));
    if (glob && *word != '^') {
        for (size_t i = 0; i < al_table_size; i++)
            for (struct al_group *g = al_table[i]; g; g = g->next)
                if (!fnmatch (word, g->name, FNM_CASEFOLD) && (p = ap_of_group (g, arch)))
                    ap_add (list, p);
        if (list->count > before)
            return 1;
    }
    if (!pattern && !ap_is_regex (word))
        return 0;
    regex_t *re = xmalloc ((others.count + 1) * sizeof *re);
    size_t count = 0;
    for (size_t i = 0; i <= others.count; i++) {
        const char *arg = i == others.count ? word : others.at[i];
        int err = regcomp (&re[count], arg, REG_EXTENDED | REG_ICASE | REG_NOSUB);
        if (!err)
            count++;
        else {
            char text[256];
            regerror (err, &re[count], text, sizeof text);
            if (!errors)
                ac_say ('E', "Regex compilation error - %s", text);
            else if (!pattern)
                errors->regex = strdup (text);
        }
    }
    free (others.at);
    for (size_t i = 0; count && i < al_table_size; i++)
        for (struct al_group *g = al_table[i]; g; g = g->next) {
            size_t k = 0;
            while (k < count && regexec (&re[k], g->name, 0, NULL, 0))
                k++;
            if (k == count)
                continue;
            if (!pattern && (p = ap_of_group (g, arch)))
                ap_add (list, p);
            else if (pattern)           /* every architecture, even a purely virtual name */
                for (p = g->packages; p; p = p->next)
                    ap_add (list, p);
        }
    while (count)
        regfree (&re[--count]);
    free (re);
    return list->count > before;
}

/* The version of P that is meant with "=VERSION" or "/SUITE". */
static struct al_ver *
ap_version (const struct al_pkg *p, char mark, const char *want)
{
    for (struct al_ver *v = p->versions; v; v = v->next)
        if (mark == '=') {
            if (al_fits (want, v->version))
                return v;
        } else
            for (const struct al_place *q = v->places; q; q = q->next)
                if (al_pin_file (AP_RELEASE, want, &al_files[q->file]))
                    return v;
    return NULL;
}

/* What the words of "show" mean: versions, and packages without one that fits. */
struct ap_found {
    struct al_ver **at;
    size_t count;
    struct ap_list bare;
    int named, more;                    /* a word meant something; versions left out */
};

/* The first lookup selects candidates. Without -a, show also checks for
   other versions and reports their notices after the candidate notices.
   Keep the matches so each name or pattern visits the cache only once. */
static struct ap_found
ap_choose (struct ac_words words, int all)
{
    struct ap_found found = { NULL, 0, { NULL, 0 }, 0, 0 };
    struct query {
        const char *name, *selector;
        int explicit_name;
        struct ap_list matches;
        struct ap_errors errors;
    } *queries = calloc (words.count, sizeof *queries);

    if (!queries)
        _exit (100);
    if (!all)
        al_open_pins (0);
    for (int pass = all; pass <= 1; pass++)
        for (size_t i = 1; i < words.count; i++) {
            struct query *q = &queries[i];
            if (pass == all) {
                const char *word = words.at[i];
                size_t n = strcspn (word, "=/");
                q->selector = word + n;
                q->name = word[n] ? dp_text ("%.*s", (int) n, word) : word;
                q->explicit_name = *q->name == '?' || *q->name == '~' || ap_find (q->name);
                ap_packages (q->name, &q->matches, &q->errors);
                ap_sort (&q->matches, 0);
            }
            if (!q->matches.count) {
                ap_missing (q->name, q->errors);
                continue;
            }
            found.named = 1;
            for (size_t k = 0; k < q->matches.count; k++) {
                struct al_pkg *p = q->matches.at[k];
                struct al_ver *v = p->versions;
                if (*q->selector) {
                    v = ap_version (p, *q->selector, q->selector + 1);
                    if (!v)
                        ac_say ('N', *q->selector == '=' ? "Version '%s' for '%s' was not found"
                                : "Release '%s' for '%s' was not found", q->selector + 1, al_name (p));
                } else if (!pass) {
                    v = al_candidate (p);
                    if (!v && q->explicit_name)
                        ac_say ('N', "Can't select candidate version from package %s as it has no candidate", al_name (p));
                    for (struct al_ver *other = p->versions; other; other = other->next)
                        found.more += other != v;
                } else if (!v && q->explicit_name)
                    ac_say ('N', "Can't select versions from package '%s' as it is purely virtual", al_name (p));
                if (pass != all)
                    continue;
                if (!v)
                    ap_add (&found.bare, p);
                for (; v; v = all && !*q->selector ? v->next : NULL) {
                    found.at = ap_room (found.at, found.count, sizeof *found.at);
                    found.at[found.count++] = v;
                }
            }
        }
    for (size_t i = 1; i < words.count; i++)
        free (queries[i].matches.at);
    free (queries);
    ap_sort (&found.bare, 0);
    return found;
}

static void
ap_say_found (struct ap_found found)
{
    int more = found.more;
    if (more)
        ac_say ('N', more == 1 ? "There is %d additional record. Please use the '-a' switch to see it"
                : "There are %d additional records. Please use the '-a' switch to see them.", more);
    if (!found.count)
        ac_say ('N', "No packages found");
}

#endif
