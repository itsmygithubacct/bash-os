/* SPDX-License-Identifier: MIT */
/* apt-cache: ask the package lists of apt.
   Written for bash-os from apt-cache(8), apt_preferences(5), sources.list(5)
   and the observed behaviour of apt 3.0.4. The lists are read on each call;
   there is no pkgcache.bin.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */

#include "loadables.h"
#include <langinfo.h>
#include <math.h>
#include "run-apart.h"
#include "apt-lists.h"

#define AC_GRAPH " depends rdepends xvcg dotty "
#define AC_DEPS " depends rdepends "
#define AC_SHOWN " show "
#define AC_TYPES " depends rdepends unmet dotty xvcg "

static const struct ac_option ap_options[] = {
    { 'p', "pkg-cache", "Dir::Cache::pkgcache", AO_VALUE, NULL },
    { 's', "src-cache", "Dir::Cache::srcpkgcache", AO_VALUE, NULL },
    { 0, "with-source", "APT::Sources::With::", AO_VALUE, NULL },
    { 'i', "important", "APT::Cache::Important", AO_YES, " depends rdepends unmet " },
    { 0, "installed", "APT::Cache::Installed", AO_YES, AC_DEPS },
    { 0, "pre-depends", "APT::Cache::ShowPre-Depends", AO_YES, AC_DEPS },
    { 0, "depends", "APT::Cache::ShowDepends", AO_YES, AC_DEPS },
    { 0, "recommends", "APT::Cache::ShowRecommends", AO_YES, AC_DEPS },
    { 0, "suggests", "APT::Cache::ShowSuggests", AO_YES, AC_DEPS },
    { 0, "replaces", "APT::Cache::ShowReplaces", AO_YES, AC_DEPS },
    { 0, "breaks", "APT::Cache::ShowBreaks", AO_YES, AC_DEPS },
    { 0, "conflicts", "APT::Cache::ShowConflicts", AO_YES, AC_DEPS },
    { 0, "enhances", "APT::Cache::ShowEnhances", AO_YES, AC_DEPS },
    { 0, "recurse", "APT::Cache::RecurseDepends", AO_YES, AC_DEPS },
    { 0, "implicit", "APT::Cache::ShowImplicit", AO_YES, AC_DEPS },
    { 'n', "names-only", "APT::Cache::NamesOnly", AO_YES, " search " },
    { 'f', "full", "APT::Cache::ShowFull", AO_YES, " search " },
    { 'a', "all-versions", "APT::Cache::AllVersions", AO_YES, AC_SHOWN },
    { 'g', "generate", "APT::Cache::Generate", AO_YES, NULL },
    { 0, "all-names", "APT::Cache::AllNames", AO_YES, " pkgnames " },
    { 0, "only-source", "APT::Cache::Only-Source", AO_YES, " showsrc " },
    { 0, NULL, NULL, 0, NULL }
};

static const char *const ap_help_text =
    "Usage: apt-cache [options] command\n"
    "       apt-cache [options] show pkg1 [pkg2 ...]\n"
    "\n"
    "Ask the package lists that 'apt-get update' fetched last, and the status file\n"
    "of dpkg. Nothing is fetched and nothing is changed.\n"
    "\n"
    "Commands:\n"
    "  show PKG...       the records of packages; PKG=VERSION, PKG/SUITE for one\n"
    "  search REGEX...   packages with all of these in the name or description\n"
    "  policy [PKG]...   versions and priorities of packages, or of the sources\n"
    "  madison PKG...    one line for each version and source\n"
    "  depends PKG...    what packages need; rdepends PKG...  what needs them\n"
    "  pkgnames [START]  the names of all packages\n"
    "  showsrc PKG...    the records of source packages\n"
    "  showpkg PKG...    versions and relations with their numbers\n"
    "  unmet             relations that nothing fulfils\n"
    "  dotty PKG...      a graph for GraphViz; xvcg PKG...  one for xvcg\n"
    "  dump, dumpavail, stats, gencaches\n"
    "\n"
    "Options:\n"
    "  -a, --no-all-versions   show: all versions, or only the candidate\n"
    "  -f, --full              search: whole records\n"
    "  -n, --names-only        search: only in the names\n"
    "  -i, --important         only Depends and Pre-Depends\n"
    "      --no-depends, --no-recommends, --no-suggests, ...  without that kind\n"
    "      --recurse, --installed, --implicit   for depends and rdepends\n"
    "      --all-names         pkgnames: those that are only spoken of, too\n"
    "      --only-source       showsrc: only names of source packages\n"
    "  -c FILE, -o ITEM=VALUE, -q, --audit   as in apt-config\n"
    "  -h, --help; -v, --version\n";

static void
ap_help (int whole)
{
    fputs ("apt 3.0.4 (" DP_NATIVE "), bash-os\n", stdout);
    if (whole)
        fputs (ap_help_text, stdout);
}

/* ---- the packages that a word means ---- */

struct ap_list { struct al_pkg **at; size_t count; };

static void
ap_add (struct ap_list *list, struct al_pkg *p)
{
    list->at = xrealloc (list->at, (list->count + 1) * sizeof *list->at);
    list->at[list->count++] = p;
}

static void
ap_add_new (struct ap_list *list, struct al_pkg *p)
{
    for (size_t i = 0; i < list->count; i++)
        if (list->at[i] == p)
            return;
    ap_add (list, p);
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
ap_find (const char *word)
{
    const char *colon = strrchr (word, ':');
    struct al_group *g = al_group_find (word, colon ? (size_t) (colon - word) : strlen (word));

    if (!colon)
        return g ? ap_main_package (g) : NULL;
    if (g && (!strcmp (colon + 1, "any") || !strcmp (colon + 1, "native")))
        return ap_main_package (g);
    return al_pkg_find (g, !strcmp (colon + 1, "all") ? al_native : colon + 1);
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

/* Add the packages that WORD means to LIST; 0 when there are none. */
static int
ap_packages (const char *word, struct ap_list *list)
{
    struct al_pkg *p = ap_find (word);
    size_t before = list->count;
    regex_t re;
    int glob, pattern = 0;

    if (p) {
        ap_add (list, p);
        return 1;
    }
    if (!strncmp (word, "?name(", 6) && word[strlen (word) - 1] == ')')
        pattern = 1;
    else if (!strncmp (word, "~n", 2) && word[2] && !strpbrk (word + 1, " ()|&!?~"))
        pattern = 2;
    if (pattern == 2)
        word += 2;
    else if (pattern)
        word = dp_text ("%.*s", (int) strlen (word) - 7, word + 6);
    else if (*word == '?' || *word == '~') {
        ac_say ('E', "The pattern '%s' is not supported here; ?name(REGEX), names, globs and regular expressions are", word);
        return 0;
    }
    if (pattern)
        al_open_pins (0);
    glob = !pattern && strpbrk (word, "*?[]") && !strpbrk (word, "^$|+(){}\\");
    if (glob && *word != '^') {
        for (size_t i = 0; i < al_table_size; i++)
            for (struct al_group *g = al_table[i]; g; g = g->next)
                if (!fnmatch (word, g->name, FNM_CASEFOLD) && (p = ap_main_package (g)))
                    ap_add (list, p);
        if (list->count > before)
            return 1;
    }
    if (!pattern && !strpbrk (word, ".?+*|[^$"))
        return 0;
    if (regcomp (&re, word, REG_EXTENDED | REG_ICASE | REG_NOSUB)) {
        char text[256];
        regerror (regcomp (&re, word, REG_EXTENDED | REG_ICASE | REG_NOSUB), &re, text, sizeof text);
        ac_say ('E', "Regex compilation error - %s", text);
        return 0;
    }
    for (size_t i = 0; i < al_table_size; i++)
        for (struct al_group *g = al_table[i]; g; g = g->next)
            if (!regexec (&re, g->name, 0, NULL, 0) && (p = ap_main_package (g)))
                ap_add (list, p);
    regfree (&re);
    return list->count > before;
}

/* The packages of all words; the wrong ones are named. */
static struct ap_list
ap_operands (struct ac_words words)
{
    struct ap_list list = { NULL, 0 };

    for (size_t i = 1; i < words.count; i++) {
        struct ap_list some = { NULL, 0 };
        if (!ap_packages (words.at[i], &some))
            ac_say ('N', strpbrk (words.at[i], "*?[") ? "Couldn't find any package by glob '%s'"
                    : "Unable to locate package %s", words.at[i]);
        for (size_t k = 0; k < some.count; k++)
            ap_add (&list, some.at[k]);
    }
    return list;
}

/* ---- show ---- */

/* The place of V that its record is taken from: not the status file when
   there is another one. */
static const struct al_place *
ap_place (const struct al_ver *v)
{
    for (const struct al_place *p = v->places; p; p = p->next)
        if (al_files[p->file].kind != AL_STATUS)
            return p;
    return v->places;
}

static void
ap_put (struct al_text t)
{
    fwrite (t.at, 1, t.n, stdout);
}

/* A description; what the locale does not have is shown as question marks. */
static void
ap_put_words (struct al_text t)
{
    static int plain = -1;

    if (plain < 0)
        plain = !strcasecmp (nl_langinfo (CODESET), "ANSI_X3.4-1968") || !strcasecmp (nl_langinfo (CODESET), "ASCII")
            || (MB_CUR_MAX == 1);
    if (!plain) {
        ap_put (t);
        return;
    }
    for (size_t i = 0; i < t.n; i++) {
        unsigned char c = (unsigned char) t.at[i];
        if (c < 0x80)
            putchar (c);
        else if (c >= 0xc0)
            fputs (c >= 0xe0 ? "??" : "?", stdout);
    }
}

/* The record of V with its description in the language that is wanted. */
static void
ap_show (const struct al_ver *v)
{
    const struct al_desc *d = al_best_desc (v);
    struct al_text text = ap_place (v)->text, name, value, all, label = { NULL, 0 }, words = { NULL, 0 };
    size_t at = 0;
    int shown = 0;

    if (d)
        words = al_desc_field (d->places->file != ap_place (v)->file ? d->places->text : text, d->language, &label);
    al_loose = 1;
    while (al_next_field (text, &at, &name, &value, &all) > 0) {
        if (al_is (name, "Description-md5"))
            continue;
        if (name.n >= 11 && !strncasecmp (name.at, "Description", 11) && (name.n == 11 || name.at[11] == '-')) {
            if (!shown && label.at) {
                ap_put (label);
                fputs (": ", stdout);
                if (*d->language)
                    ap_put_words (words);
                else
                    ap_put (words);
                printf ("\nDescription-md5: %s\n", d->md5);
            }
            shown = 1;
            continue;
        }
        ap_put (all);
        if (all.n && all.at[all.n - 1] != '\n')
            putchar ('\n');
    }
    al_loose = 0;
    putchar ('\n');
}

static struct al_ver *
ap_wanted (const struct al_pkg *p)
{
    struct al_ver *v = al_candidate (p);
    return v ? v : p->versions;
}

static int
ap_cmd_show (struct ac_words words)
{
    struct { struct al_ver *v; } *found = NULL;
    size_t count = 0;
    int all = ac_bool ("APT::Cache::AllVersions", 1), names = 0, more = 0;

    if (!all)
        al_open_pins (0);
    for (size_t i = 1; i < words.count; i++) {
        const char *word = words.at[i];
        size_t n = strcspn (word, "=/");
        struct ap_list list = { NULL, 0 };
        char mark = word[n];
        if (!ap_packages (mark ? dp_text ("%.*s", (int) n, word) : word, &list)) {
            for (int k = all; k < 2; k++)
                ac_say ('N', strpbrk (word, "*?[") ? "Couldn't find any package by glob '%s'" : "Unable to locate package %s",
                        mark ? dp_text ("%.*s", (int) n, word) : word);
            continue;
        }
        names = 1;
        ap_sort (&list, 0);
        for (size_t k = 0; k < list.count; k++) {
            struct al_pkg *p = list.at[k];
            struct al_ver *only = NULL;
            if (!p->versions) {
                if (!all)
                    ac_say ('N', "Can't select candidate version from package %s as it has no candidate", al_name (p));
                ac_say ('N', "Can't select versions from package '%s' as it is purely virtual", al_name (p));
                continue;
            }
            if (mark == '=') {
                for (struct al_ver *v = p->versions; v && !only; v = v->next)
                    if (al_fits (word + n + 1, v->version))
                        only = v;
                if (!only)
                    ac_say ('N', "Version '%s' for '%s' was not found", word + n + 1, al_name (p));
            } else if (mark) {
                for (struct al_ver *v = p->versions; v && !only; v = v->next)
                    for (const struct al_place *q = v->places; q && !only; q = q->next)
                        if (al_pin_file (AP_RELEASE, word + n + 1, &al_files[q->file]))
                            only = v;
                if (!only)
                    ac_say ('N', "Release '%s' for '%s' was not found", word + n + 1, al_name (p));
            } else if (!all) {
                if (!(only = al_candidate (p)))
                    ac_say ('N', "Can't select candidate version from package %s as it has no candidate", al_name (p));
                for (struct al_ver *v = p->versions; v; v = v->next)
                    more += v != only;
            }
            if ((mark || !all) && !only)
                continue;
            for (struct al_ver *v = only ? only : p->versions; v; v = only ? NULL : v->next) {
                found = xrealloc (found, (count + 1) * sizeof *found);
                found[count++].v = v;
            }
        }
    }
    for (size_t i = 0; i < count; i++)
        ap_show (found[i].v);
    if (!names) {
        ac_say ('E', "No packages found");
        return 0;
    }
    if (!all && !count)
        ac_say ('N', "No packages found");
    if (more)
        ac_say ('N', more == 1 ? "There is %d additional record. Please use the '-a' switch to see it"
                : "There are %d additional records. Please use the '-a' switch to see them.", more);
    return 1;
}

/* ---- search ---- */

struct ap_hit { struct al_ver *v; const struct al_desc *d; };

static int
ap_hit_order (const void *a, const void *b)
{
    const struct ap_hit *x = a, *y = b;
    const struct al_place *p = x->d ? x->d->places : NULL, *q = y->d ? y->d->places : NULL;

    if (!p || !q)
        return !q - !p;
    if (p->file != q->file)
        return p->file < q->file ? -1 : 1;
    return p->text.at < q->text.at ? -1 : p->text.at > q->text.at;
}

static int
ap_cmd_search (struct ac_words words)
{
    int names = ac_bool ("APT::Cache::NamesOnly", 0), full = ac_bool ("APT::Cache::ShowFull", 0);
    regex_t *patterns;
    struct ap_hit *hits = NULL;
    size_t count = 0;

    al_open_pins (0);
    if (words.count < 2) {
        ac_say ('E', "You must give at least one search pattern");
        return 0;
    }
    patterns = xmalloc (words.count * sizeof *patterns);
    for (size_t i = 1; i < words.count; i++)
        if (regcomp (&patterns[i], words.at[i], REG_EXTENDED | REG_ICASE | REG_NOSUB)) {
            ac_say ('E', "Regex compilation error");
            return 0;
        }
    for (size_t b = 0; b < al_table_size; b++)
        for (struct al_group *g = al_table[b]; g; g = g->next) {
            struct al_pkg *p = ap_main_package (g);
            char *text = NULL;
            struct al_ver *v = p && p->versions ? al_candidate (p) : NULL;
            const struct al_desc *d;
            struct al_text label = { NULL, 0 }, words_of = { NULL, 0 };
            int good = 1;
            if (!v)
                continue;
            if (!(d = al_best_desc (v)))
                continue;
            words_of = al_desc_field (d->places->text, d->language, &label);
            for (size_t i = 1; i < words.count && good; i++) {
                good = !regexec (&patterns[i], g->name, 0, NULL, 0);
                /* what any of its versions provides counts */
                for (const struct al_ver *w = p->versions; w && !good; w = w->next)
                    for (const struct al_provide *q = w->provides; q && !good; q = q->next)
                        good = !regexec (&patterns[i], q->target->group->name, 0, NULL, 0);
                if (!good && !names && words_of.at) {
                    if (!text)
                        text = al_dup (words_of);
                    good = !regexec (&patterns[i], text, 0, NULL, 0);
                }
            }
            free (text);
            if (!good)
                continue;
            if (!(count & (count + 1)))
                hits = xrealloc (hits, (count * 2 + 2) * sizeof *hits);
            hits[count].v = v;
            hits[count++].d = d;
        }
    if (count)
        qsort (hits, count, sizeof *hits, ap_hit_order);

    for (size_t i = 0; i < count; i++) {
        const struct al_desc *d = hits[i].d;
        struct al_text label, text;
        if (full) {
            ap_show (hits[i].v);
            continue;
        }
        printf ("%s", hits[i].v->pkg->group->name);
        if (d) {
            text = al_trim (al_desc_field (d->places->text, d->language, &label));
            fputs (" - ", stdout);
            if (text.at) {
                const char *stop = memchr (text.at, '\n', text.n);
                ap_put_words ((struct al_text) { text.at, stop ? (size_t) (stop - text.at) : text.n });
            }
        }
        putchar ('\n');
    }
    return 1;
}

/* ---- policy and madison ---- */

static void
ap_file_lines (const struct al_file *f)
{
    static const struct { char key; size_t at; } parts[] = {
        { 'v', offsetof (struct al_file, version) }, { 'o', offsetof (struct al_file, origin) },
        { 'a', offsetof (struct al_file, archive) }, { 'n', offsetof (struct al_file, codename) },
        { 'l', offsetof (struct al_file, label) }, { 'c', offsetof (struct al_file, component) },
        { 'b', offsetof (struct al_file, arch) }
    };
    int first = 1;

    printf ("%4d %s\n", f->priority, f->shown);
    fputs ("     release ", stdout);
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) {
        const char *value = *(char *const *) ((const char *) f + parts[i].at);
        if (parts[i].key == 'c' && f->flat && f->kind != AL_STATUS)
            value = "";
        if (!value)
            continue;
        printf ("%s%c=%s", first ? "" : ",", parts[i].key, value);
        first = 0;
    }
    putchar ('\n');
    if (*f->site)
        printf ("     origin %s\n", f->site);
}

static int
ap_cmd_policy (struct ac_words words)
{
    struct ap_list list;

    al_open_pins (1);
    if (words.count == 1) {
        puts ("Package files:");
        for (size_t i = al_file_count; i--; )
            if (al_files[i].kind == AL_PACKAGES || al_files[i].kind == AL_STATUS)
                ap_file_lines (&al_files[i]);
        puts ("Pinned packages:");
        for (size_t b = 0; al_pin_count && b < al_table_size; b++)
            for (struct al_group *g = al_table[b]; g; g = g->next)
                for (struct al_pkg *p = g->packages; p; p = p->next)
                    for (struct al_ver *v = p->versions; v; v = v->next) {
                        const struct al_pin *pin = al_pin_of (v);
                        if (pin)
                            printf ("     %s -> %s with priority %d\n", al_name (p), v->version, pin->priority);
                    }
        return 1;
    }
    list = ap_operands (words);
    for (size_t i = 0; i < list.count; i++) {
        struct al_pkg *p = list.at[i];
        const struct al_ver *c = al_candidate (p);
        printf ("%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n", al_name (p),
                p->current ? p->current->version : "(none)", c ? c->version : "(none)");
        for (const struct al_ver *v = p->versions; v; v = v->next) {
            printf (" %s %s %d", v == p->current ? "***" : "   ", v->version, al_priority (v));
            if (v->phased >= 0 && v->phased != 100)
                printf (" (phased %d%%)", v->phased);
            putchar ('\n');
            for (const struct al_place *q = v->places; q; q = q->next)
                printf ("       %4d %s\n", al_files[q->file].priority, al_files[q->file].shown);
        }
    }
    return 1;
}

/* Is WORD one of the names of the field Binary? */
static int
ap_in_binary (struct al_text field, const char *word)
{
    const char *p = field.at, *end = p + field.n;
    size_t n = strlen (word);

    while (p < end) {
        const char *start;
        while (p < end && (isspace ((unsigned char) *p) || *p == ','))
            p++;
        start = p;
        while (p < end && !isspace ((unsigned char) *p) && *p != ',')
            p++;
        if ((size_t) (p - start) == n && !memcmp (start, word, n))
            return 1;
    }
    return 0;
}

/* Call SHOW for each source record with this name, or with a package of it. */
static int
ap_sources (const char *name, int only_source, int once, void (*show) (const char *, struct al_text, const struct al_file *))
{
    static const char **shown;          /* with ONCE */
    static size_t count;
    int found = 0;

    for (size_t i = 0; i < al_file_count; i++) {
        struct al_text text = { al_files[i].data, al_files[i].size }, p;
        size_t at = 0;
        if (al_files[i].kind != AL_SOURCES)
            continue;
        while (al_paragraph (text, &at, &p)) {
            if (al_is (al_field (p, "Package"), name) || (!only_source && ap_in_binary (al_field (p, "Binary"), name))) {
                size_t k = 0;
                while (k < count && shown[k] != p.at)
                    k++;
                if (once && k < count)
                    continue;
                if (once) {
                    shown = xrealloc (shown, (count + 1) * sizeof *shown);
                    shown[count++] = p.at;
                }
                show (name, p, &al_files[i]);
                found++;
            }
        }
    }
    return found;
}

static void
ap_madison_source (const char *name, struct al_text p, const struct al_file *f)
{
    struct al_text package = al_field (p, "Package"), version = al_field (p, "Version");
    (void) name;
    printf ("%10s | %10s | %s\n", al_dup (package), al_dup (version), f->shown);
}

static int
ap_cmd_madison (struct ac_words words)
{
    int sources = 0;

    for (size_t i = 0; i < al_file_count; i++)
        sources |= al_files[i].kind == AL_SOURCES;
    if (!sources && al_listed) {        /* nothing is said of the lists then */
        ac_message_count -= al_listed;
        memmove (ac_messages, ac_messages + al_listed, ac_message_count * sizeof *ac_messages);
    }
    for (size_t i = 1; i < words.count; i++) {
        struct al_pkg *p = ap_find (words.at[i]);
        int found = p != NULL;
        for (const struct al_ver *v = p ? p->versions : NULL; v; v = v->next)
            for (const struct al_place *q = v->places; q; q = q->next)
                if (al_files[q->file].kind == AL_PACKAGES)
                    printf ("%10s | %10s | %s\n", al_name (p), v->version, al_files[q->file].shown);
        if (ap_sources (words.at[i], 0, 0, ap_madison_source)) {
            found = 1;
            if (i == 1)
                ac_message_count = al_listed;
        }
        if (!found)
            ac_say ('N', "Unable to locate package %s", words.at[i]);
    }
    if (words.count < 2)
        ac_message_count = sources ? al_listed : 0;
    return 1;
}

static void
ap_print_source (const char *name, struct al_text p, const struct al_file *f)
{
    (void) name;
    (void) f;
    ap_put (p);
    if (p.n && p.at[p.n - 1] != '\n')
        putchar ('\n');
    putchar ('\n');
}

static int
ap_cmd_showsrc (struct ac_words words)
{
    int only = ac_bool ("APT::Cache::Only-Source", 0);

    for (size_t i = 1; i < words.count; i++)
        if (!ap_sources (words.at[i], only, 1, ap_print_source))
            ac_say ('W', "Unable to locate package %s", words.at[i]);
    return 1;
}

/* ---- depends and rdepends ---- */

static int
ap_kind_wanted (int type)
{
    static const struct { int type; const char *item; } known[] = {
        { AD_PREDEPENDS, "Pre-Depends" }, { AD_DEPENDS, "Depends" }, { AD_RECOMMENDS, "Recommends" }, { AD_SUGGESTS, "Suggests" },
        { AD_REPLACES, "Replaces" }, { AD_CONFLICTS, "Conflicts" }, { AD_BREAKS, "Breaks" }, { AD_ENHANCES, "Enhances" },
        { AD_OBSOLETES, "Obsoletes" }
    };
    int important = ac_bool ("APT::Cache::Important", 0);

    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (known[i].type == type)
            return ac_bool (dp_text ("APT::Cache::Show%s", known[i].item), !important || type == AD_PREDEPENDS || type == AD_DEPENDS);
    return 1;
}

/* The versions that fulfil D: those of its package, then what provides it. */
static int
ap_satisfies (const struct al_dep *d, const struct al_ver *v)
{
    if (v->pkg == d->target && al_op_holds (v->version, d->op, d->version))
        return 1;
    for (const struct al_provide *q = v->provides; q; q = q->next)
        if (q->target == d->target && (!d->op || (q->version && al_op_holds (q->version, d->op, d->version))))
            return 1;
    return 0;
}

static int
ap_is_any (const struct al_pkg *p)
{
    size_t n = strlen (p->group->name);
    return n > 4 && !strcmp (p->group->name + n - 4, ":any");
}

/* The least important ones first, then by name. */
static int
ap_provider_order (const void *a, const void *b)
{
    const struct al_ver *x = *(const struct al_ver *const *) a, *y = *(const struct al_ver *const *) b;

    if (x->importance != y->importance)
        return x->importance > y->importance ? -1 : 1;
    if (x->pkg != y->pkg) {
        int c = strcmp (x->pkg->group->name, y->pkg->group->name);
        return c ? c : x->pkg->id < y->pkg->id ? -1 : 1;
    }
    return x->id < y->id ? -1 : x->id > y->id;
}

/* The other packages that fulfil D. */
static struct ap_list
ap_providers (const struct al_dep *d)
{
    struct ap_list list = { NULL, 0 };
    const struct al_ver **all;
    size_t count = 0;

    for (const struct al_provide *q = d->target->provided; q; q = q->next_reverse)
        count++;
    all = xmalloc ((count + 1) * sizeof *all);
    count = 0;
    for (const struct al_provide *q = d->target->provided; q; q = q->next_reverse)
        if (q->owner->pkg != d->target && q->owner == q->owner->pkg->versions && ap_satisfies (d, q->owner)
            && !(q->owner->pkg == d->owner->pkg && (d->type == AD_CONFLICTS || d->type == AD_BREAKS)))
            all[count++] = q->owner;
    if (count)
        qsort (all, count, sizeof *all, ap_provider_order);
    for (size_t i = 0; i < count; i++)
        if (!i || all[i]->pkg != all[i - 1]->pkg)
            ap_add_new (&list, all[i]->pkg);
    free (all);
    return list;
}

struct ap_queue { struct al_pkg **at; size_t count; };

static void
ap_later (struct ap_queue *q, struct al_pkg *p)
{
    if (p->seen)
        return;
    p->seen = 1;
    q->at = xrealloc (q->at, (q->count + 1) * sizeof *q->at);
    q->at[q->count++] = p;
}

static int
ap_cmd_depends (struct ac_words words, int reverse)
{
    struct ap_list list = { NULL, 0 };
    struct ap_queue queue = { NULL, 0 }, empty = { NULL, 0 };
    int recurse = ac_bool ("APT::Cache::RecurseDepends", 0), installed = ac_bool ("APT::Cache::Installed", 0);
    int implicit = ac_bool ("APT::Cache::ShowImplicit", 0), versions = ac_bool ("APT::Cache::ShowVersion", 0);
    int only_first = ac_bool ("APT::Cache::ShowOnlyFirstOr", 0), wanted[AD_ENHANCES + 1];

    al_open_pins (0);
    for (int i = 0; i <= AD_ENHANCES; i++)
        wanted[i] = ap_kind_wanted (i);
    for (size_t i = 1; i < words.count; i++) {
        size_t n = strcspn (words.at[i], "=/"), before = list.count;
        ap_packages (dp_text ("%.*s", (int) n, words.at[i]), &list);
        ap_sort (&list, before);
    }
    if (!list.count) {
        ac_say ('E', "No packages found");
        return 0;
    }
    for (size_t i = 0; i < list.count; i++) {
        int real = al_candidate (list.at[i]) != NULL;
        ap_later (real ? &queue : &empty, list.at[i]);
        if (real)
            list.at[i]->seen = 0;       /* it may come once more when it is needed */
    }
    for (size_t i = 0; i < queue.count || empty.count; i++) {
        struct al_pkg *p;
        if (i >= queue.count) {
            /* those without a version come last */
            qsort (empty.at, empty.count, sizeof *empty.at, ap_id_order);
            for (size_t k = 0; k < empty.count; k++)
                printf ("<%s>\n", al_name (empty.at[k]));
            break;
        }
        p = queue.at[i];
        p->seen = 1;
        struct al_ver *v = ap_wanted (p);
        puts (al_name (p));
        if (reverse)
            puts ("Reverse Depends:");
        int either = 0;
        for (struct al_dep *d = reverse ? p->reverse : v->deps; d; d = reverse ? d->next_reverse : d->next) {
            struct al_pkg *shown = reverse ? d->owner->pkg : d->target;
            int last_either = either;
            struct ap_list others = { NULL, 0 };
            either = d->either;
            if (!wanted[d->type] || (!implicit && (d->implicit || (al_is_against (d) && ap_is_any (d->target)))))
                continue;
            if (installed && !shown->current)
                continue;
            if (only_first && last_either && !reverse)
                continue;
            printf (" %c", d->either && !only_first ? '|' : ' ');
            if (reverse)
                fputs (shown->versions ? "" : "<", stdout);
            else
                printf ("%s: %s", al_dep_names[d->type], shown->versions ? "" : "<");
            printf ("%s%s", al_name (shown), shown->versions ? "" : ">");
            if (versions && d->op)
                printf (" (%s %s)", al_ops[d->op], d->version);
            putchar ('\n');
            if (recurse)
                ap_later (al_candidate (shown) ? &queue : &empty, shown);
            /* what else would do */
            others = ap_providers (d);
            for (size_t k = 0; k < others.count; k++) {
                printf ("    %s\n", al_name (others.at[k]));
                if (recurse)
                    ap_later (&queue, others.at[k]);
            }
        }
    }
    return 1;
}

/* ---- pkgnames, showpkg, dump, dumpavail, unmet ---- */

static int
ap_cmd_pkgnames (struct ac_words words)
{
    int all = ac_bool ("APT::Cache::AllNames", 0);
    const char *start = words.count > 1 ? words.at[1] : "";

    for (size_t b = 0; b < al_table_size; b++)
        for (struct al_group *g = al_table[b]; g; g = g->next) {
            /* only the architecture that came first counts */
            int there = all || (g->packages && g->packages->versions);
            if (there && !strncmp (g->name, start, strlen (start)))
                puts (g->name);
        }
    return 1;
}

static int
ap_op_number (const struct al_dep *d)
{
    return d->op | (d->either ? 16 : 0) | (d->implicit == 2 ? 32 : 0) | (d->specific ? 64 : 0);
}

static void
ap_print_descs (const struct al_ver *v, int first)
{
    for (const struct al_desc *d = v->descs; d; d = d->next) {
        printf (" Description Language: %s\n", d->language);
        for (const struct al_place *q = d->places; q; q = first ? NULL : q->next)
            printf ("                 File: %s\n", al_files[q->file].path);
        printf ("                  MD5: %s\n", d->md5);
    }
}

static int
ap_cmd_showpkg (struct ac_words words)
{
    struct ap_list first = { NULL, 0 }, list;
    size_t said = ac_message_count;
    int good = words.count < 2 || ap_packages (words.at[1], &first);

    ac_message_count = good ? 0 : said; /* the warnings go when the first name is good */
    list = ap_operands (words);
    for (size_t i = 0; i < list.count; i++) {
        struct al_pkg *p = list.at[i];
        printf ("Package: %s\nVersions: \n", al_name (p));
        for (const struct al_ver *v = p->versions; v; v = v->next) {
            fputs (v->version, stdout);
            for (const struct al_place *q = v->places; q; q = q->next)
                printf (" (%s)", al_files[q->file].path);
            putchar ('\n');
            ap_print_descs (v, 0);
            putchar ('\n');
        }
        puts ("\nReverse Depends: ");
        for (const struct al_dep *d = p->reverse; d; d = d->next_reverse) {
            printf ("  %s,%s", al_name (d->owner->pkg), al_name (p));
            if (d->version)
                printf (" %s", d->version);
            putchar ('\n');
        }
        puts ("Dependencies: ");
        for (const struct al_ver *v = p->versions; v; v = v->next) {
            printf ("%s - ", v->version);
            for (const struct al_dep *d = v->deps; d; d = d->next)
                printf ("%s (%d %s) ", al_name (d->target), ap_op_number (d), d->version ? d->version : "(null)");
            putchar ('\n');
        }
        puts ("Provides: ");
        for (const struct al_ver *v = p->versions; v; v = v->next) {
            printf ("%s - ", v->version);
            for (const struct al_provide *q = v->provides; q; q = q->next)
                printf ("%s (= %s) ", al_name (q->target), q->version ? q->version : "");
            putchar ('\n');
        }
        puts ("Reverse Provides: ");
        for (const struct al_provide *q = p->provided; q; q = q->next_reverse)
            printf ("%s %s (= %s)\n", al_name (q->owner->pkg), q->owner->version, q->version ? q->version : "");
    }
    return 1;
}

static int
ap_cmd_dump (void)
{
    puts ("Using Versioning System: Standard .deb");
    for (size_t b = 0; b < al_table_size; b++)
        for (struct al_group *g = al_table[b]; g; g = g->next)
            for (struct al_pkg *p = g->packages; p; p = p->next) {
                printf ("Package: %s\n", al_name (p));
                for (const struct al_ver *v = p->versions; v; v = v->next) {
                    printf (" Version: %s\n     File: %s\n", v->version, al_files[v->places->file].path);
                    for (const struct al_dep *d = v->deps; d; d = d->next)
                        printf ("  Depends: %s %s\n", al_name (d->target), d->version ? d->version : "(null)");
                    ap_print_descs (v, 1);
                }
            }
    for (size_t i = al_file_count; i--; ) {
        const struct al_file *f = &al_files[i];
        static const char *const kinds[] = { "Debian Package Index", "Debian dpkg status file", "Debian Translation Index", "" };
        char when[80];
        struct tm tm;
#define AP_OR(s) ((s) && *(s) ? (s) : "(null)")
        if (f->kind == AL_SOURCES)
            continue;
        strftime (when, sizeof when, "%a, %d %b %Y %H:%M:%S +0000", gmtime_r (&f->st.st_mtime, &tm));
        printf ("File: %s\n Type: %s\n Size: %lld\n ID: %d\n Flags: %c\n Time: %s\n Archive: %s\n Component: %s\n"
                " Version: %s\n Origin: %s\n Site: %s\n Label: %s\n Architecture: %s\n", f->path, kinds[f->kind],
                (long long) f->st.st_size, f->id, f->kind == AL_PACKAGES ? 0 : f->kind == AL_STATUS ? 1 : 5, when, AP_OR (f->archive),
                f->kind == AL_STATUS ? "now" : f->flat ? "" : AP_OR (f->component), AP_OR (f->version), AP_OR (f->origin),
                f->kind == AL_STATUS ? "(null)" : f->site,
                AP_OR (f->label), AP_OR (f->arch));
    }
    return 1;
}

static int
ap_place_order (const void *a, const void *b)
{
    const struct al_place *p = *(const struct al_place *const *) a, *q = *(const struct al_place *const *) b;

    if (p->file != q->file)
        return p->file < q->file ? -1 : 1;
    return p->text.at < q->text.at ? -1 : p->text.at > q->text.at;
}

/* The records of the versions that could be installed, for dselect. */
static int
ap_cmd_dumpavail (void)
{
    const struct al_place **all = xmalloc ((al_ver_count + 1) * sizeof *all);
    size_t count = 0;

    for (size_t b = 0; b < al_table_size; b++)
        for (struct al_group *g = al_table[b]; g; g = g->next)
            for (struct al_pkg *p = g->packages; p; p = p->next) {
                const struct al_ver *v = p->versions ? al_candidate (p) : NULL;
                int offered = 0;
                for (const struct al_ver *w = p->versions; w; w = w->next)
                    offered |= al_files[ap_place (w)->file].kind != AL_STATUS;
                if (v && offered)
                    all[count++] = ap_place (v);
            }
    qsort (all, count, sizeof *all, ap_place_order);
    for (size_t i = 0; i < count; i++) {
        struct al_text name, value, line;
        size_t at = 0;
        al_loose = 1;
        while (al_next_field (all[i]->text, &at, &name, &value, &line) > 0) {
            if (al_files[all[i]->file].kind == AL_STATUS && (al_is (name, "Status") || al_is (name, "Config-Version")))
                continue;
            ap_put (line);
            if (line.at[line.n - 1] != '\n')
                putchar ('\n');
        }
        putchar ('\n');
    }
    return 1;
}

static int
ap_dep_is_met (const struct al_dep *d)
{
    for (const struct al_ver *v = d->target->versions; v; v = v->next)
        if (al_op_holds (v->version, d->op, d->version))
            return 1;
    for (const struct al_provide *q = d->target->provided; q; q = q->next_reverse)
        if (ap_satisfies (d, q->owner))
            return 1;
    return 0;
}

static int
ap_cmd_unmet (void)
{
    static const char *const signs[] = { "", "<=", ">=", "<", ">", "=", "!=" };
    int important = ac_bool ("APT::Cache::Important", 0);

    for (size_t b = 0; b < al_table_size; b++)
        for (struct al_group *g = al_table[b]; g; g = g->next)
            for (struct al_pkg *p = g->packages; p; p = p->next)
                for (const struct al_ver *v = p->versions; v; v = v->next) {
                    int said = 0;
                    for (const struct al_dep *d = v->deps, *end; d; d = end->next) {
                        int good = 0;
                        for (end = d; ; end = end->next) {
                            good |= ap_dep_is_met (end);
                            if (!end->either || !end->next)
                                break;
                        }
                        if (good || d->implicit || (d->type != AD_DEPENDS && d->type != AD_PREDEPENDS
                                                    && (important || (d->type != AD_RECOMMENDS && d->type != AD_SUGGESTS && d->type != AD_ENHANCES))))
                            continue;
                        if (!said++)
                            printf ("Package %s version %s has an unmet dep:\n", al_name (p), v->version);
                        printf (" %s: ", al_dep_names[d->type]);
                        for (const struct al_dep *e = d; ; e = e->next) {
                            fputs (al_name (e->target), stdout);
                            if (e->op)
                                printf (" (%s %s)", signs[e->op], e->version);
                            if (e == end)
                                break;
                            fputs (" | ", stdout);
                        }
                        putchar ('\n');
                    }
                }
    return 1;
}

/* ---- stats ---- */

/* A size as apt writes it: at most four digits. */
static const char *
ap_size (double n)
{
    static const char units[] = " kMGTPEZY";
    int i = 0;

    for (; units[i + 1]; i++, n /= 1000) {
        if (n < 100 && i)
            return dp_text ("%.1f %c", n, units[i]);
        if (n < 10000)
            return i ? dp_text ("%.0f %c", n, units[i]) : dp_text ("%.0f ", n);
    }
    return dp_text ("%.0f %c", n, units[i]);
}

static int
ap_cmd_stats (struct ac_words words)
{
    size_t normal = 0, pure = 0, single = 0, mixed = 0, missing = 0, deps = 0, places = 0, desc_places = 0, provides = 0;
    size_t used[2] = { 0, 0 }, longest[2] = { 0, 0 }, shortest[2] = { 0, 0 };

    if (words.count > 1) {
        ac_say ('E', "apt-cache stats does not take any arguments");
        return 0;
    }
    for (size_t b = 0; b < al_table_size; b++) {
        size_t n[2] = { 0, 0 };
        for (struct al_group *g = al_table[b]; g; g = g->next) {
            n[1]++;
            for (struct al_pkg *p = g->packages; p; p = p->next) {
                n[0]++;
                if (p->versions && !p->provided)
                    normal++;
                else if (p->versions)
                    mixed++;
                else if (!p->provided)
                    missing++;
                else if (p->provided->next_reverse)
                    pure++;
                else
                    single++;
                for (const struct al_ver *v = p->versions; v; v = v->next) {
                    for (const struct al_dep *d = v->deps; d; d = d->next)
                        deps++;
                    for (const struct al_place *q = v->places; q; q = q->next)
                        places++;
                    for (const struct al_provide *q = v->provides; q; q = q->next)
                        provides++;
                }
            }
        }
        for (int k = 0; k < 2; k++)
            if (n[k]) {
                used[k]++;
                if (n[k] > longest[k])
                    longest[k] = n[k];
                if (!shortest[k] || n[k] < shortest[k])
                    shortest[k] = n[k];
            }
    }
    (void) desc_places;
    printf ("Total package names: %zu (%s)\n", al_group_count, ap_size ((double) al_group_count * 32));
    printf ("Total package structures: %zu (%s)\n", al_pkg_count, ap_size ((double) al_pkg_count * 44));
    printf ("  Normal packages: %zu\n  Pure virtual packages: %zu\n  Single virtual packages: %zu\n"
            "  Mixed virtual packages: %zu\n  Missing: %zu\n", normal, pure, single, mixed, missing);
    printf ("Total distinct versions: %zu (%s)\n", al_ver_count, ap_size ((double) al_ver_count * 89));
    printf ("Total distinct descriptions: %d (%s)\n", al_all_descriptions, ap_size ((double) al_all_descriptions * 24));
    printf ("Total dependencies: %zu\n", deps);
    printf ("Total ver/file relations: %zu (%s)\n", places, ap_size ((double) places * 16));
    printf ("Total Provides mappings: %zu (%s)\n", provides, ap_size ((double) provides * 24));
    for (int k = 0; k < 2; k++) {
        size_t total = k ? al_group_count : al_pkg_count;
        printf ("Total buckets in %sHashTable: %zu\n  Unused: %zu\n  Used: %zu\n  Utilization: %g%%\n  Average entries: %g\n"
                "  Longest: %zu\n  Shortest: %zu\n", k ? "Grp" : "Pkg", al_table_size, al_table_size - used[k], used[k],
                100.0 * (double) used[k] / (double) al_table_size, used[k] ? (double) total / (double) used[k] : (double) -NAN, longest[k],
                used[k] ? shortest[k] : al_table_size);
    }
    return 1;
}

/* ---- graphs ---- */

static int
ap_cmd_graph (struct ac_words words, int xvcg)
{
    enum { AG_NONE, AG_ASKED, AG_REACHED, AG_DONE };
    struct ap_list list = { NULL, 0 };
    char *flags = xmalloc (al_pkg_count + 1), *shapes = xmalloc (al_pkg_count + 1);
    int only = ac_bool ("APT::Cache::GivenOnly", 0), important = ac_bool ("APT::Cache::Important", 0), changed = 1;

    memset (flags, 0, al_pkg_count + 1);
    memset (shapes, 0, al_pkg_count + 1);
    if (words.count > 1) {
        for (size_t i = 1; i < words.count; i++) {
            struct al_pkg *p = ap_find (words.at[i]);   /* no patterns here */
            if (p)
                ap_add (&list, p);
        }
    }
    for (size_t b = 0; b < al_table_size; b++)
        for (struct al_group *g = al_table[b]; g; g = g->next)
            for (struct al_pkg *p = g->packages; p; p = p->next) {
                if (words.count == 1)
                    flags[p->id] = AG_ASKED;
                /* b box, t triangle, d diamond, h hexagon */
                shapes[p->id] = !p->versions ? p->provided ? 't' : 'h' : p->provided ? 'd' : 'b';
            }
    for (size_t i = 0; i < list.count; i++)
        flags[list.at[i]->id] = AG_ASKED;
    if (xvcg)
        puts ("graph: { title: \"packages\"\nxmax: 700 ymax: 700 x: 30 y: 30\nlayout_downfactor: 8");
    else
        puts ("digraph packages {\nconcentrate=true;\nsize=\"30,40\";");
    while (changed) {
        changed = 0;
        for (size_t b = 0; b < al_table_size; b++)
            for (struct al_group *g = al_table[b]; g; g = g->next)
                for (struct al_pkg *p = g->packages; p; p = p->next) {
                    if (flags[p->id] != AG_ASKED)
                        continue;
                    changed = 1;
                    flags[p->id] = AG_DONE;
                    if (!p->versions)
                        continue;
                    for (const struct al_dep *d = p->versions->deps; d; d = d->next) {
                        const char *color = "";
                        int bad = d->type == AD_CONFLICTS || d->type == AD_BREAKS;
                        if ((important && d->type != AD_PREDEPENDS && d->type != AD_DEPENDS)
                            || d->type == AD_RECOMMENDS || d->type == AD_SUGGESTS || d->type == AD_REPLACES || d->type == AD_ENHANCES)
                            continue;
                        if (d->type == AD_PREDEPENDS)
                            color = xvcg ? "blue" : "[color=blue]";
                        if (bad)
                            color = xvcg ? "lightgreen" : "[color=springgreen]";
                        if (flags[d->target->id] < AG_DONE)
                            flags[d->target->id] = only ? flags[d->target->id] == AG_ASKED ? AG_ASKED : AG_REACHED
                                : d->target->provided || (bad ? ap_dep_is_met (d) : d->target->versions != NULL) ? AG_ASKED : flags[d->target->id] ? flags[d->target->id] : AG_REACHED;
                        if (xvcg) {
                            printf ("edge: { sourcename: \"%s\" targetname: \"%s\" class: 2 ", al_name (p), al_name (d->target));
                            if (*color)
                                printf ("label: \"%s\" color: %s ", d->type == AD_PREDEPENDS ? "predepends" : d->type == AD_BREAKS
                                        ? "breaks" : "conflicts", color);
                            puts ("}");
                        } else
                            printf ("\"%s\" -> \"%s\"%s;\n", al_name (p), al_name (d->target), color);
                    }
                }
    }
    for (size_t b = 0; b < al_table_size; b++)
        for (struct al_group *g = al_table[b]; g; g = g->next)
            for (struct al_pkg *p = g->packages; p; p = p->next) {
                char shape = shapes[p->id];
                const char *name = shape == 'b' ? "box" : shape == 't' ? "triangle" : shape == 'd' ? xvcg ? "rhomb" : "diamond" : xvcg ? "ellipse" : "hexagon";
                int leaf = flags[p->id] == AG_REACHED && p->versions;
                if (!flags[p->id])
                    continue;
                if (xvcg)
                    printf ("node: { title: \"%s\" label: \"%s\" %sshape: %s }\n", al_name (p), al_name (p), leaf ? "color: orange " : "", name);
                else
                    printf ("\"%s\" [%sshape=%s];\n", al_name (p), leaf ? "color=orange," : "", name);
            }
    puts ("}");
    return 1;
}

/* ---- the command line ---- */

static const char *const ap_commands[] = {
    "help", "add", "gencaches", "showsrc", "showpkg", "stats", "dump", "dumpavail", "unmet", "search", "depends", "rdepends",
    "dotty", "xvcg", "show", "pkgnames", "showauto", "policy", "madison", NULL
};

void
bos_apt_cache_main (int argc, char **argv)
{
    struct ac_words words = { NULL, 0 };
    const char *command = ac_command (argc, argv, ap_commands);
    int ok;

    if (!ac_start (argv[0]))
        ac_end (0);
    if (!ac_options (argc, argv, ap_options, command, &words))
        ac_end (0);
    if (!isatty (STDOUT_FILENO) && !ac_item ("quiet"))
        ac_set ("quiet", "1");
    if (ac_bool ("version", 0)) {
        ap_help (0);
        ac_end (1);
    }
    if (ac_bool ("help", 0) || !words.count || (command && !strcmp (command, "help"))) {
        ap_help (1);
        if (!words.count && !ac_bool ("help", 0)) {
            fflush (stdout);
            _exit (1);
        }
        ac_end (1);
    }
    if (!strcmp (argv[0], "apt") && !isatty (1) && !ac_bool ("Apt::Cmd::Disable-Script-Warning", 0))
        fputs ("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n", stderr);
    ac_at_work = 1;
    if (!command || !strcmp (command, "add")) {
        ac_say ('E', "Invalid operation %s", words.at[0]);
        ac_end (0);
    }
    ac_finish ();
#define AP_IS(name) !strcmp (command, name)
    if (ac_item ("APT::Sources::With") && ac_item ("APT::Sources::With")->child) {
        ac_say ('E', "--with-source is not supported by this apt-cache");
        ac_end (0);
    }
    if (!al_open (AP_IS ("showsrc"))) {
        /* Debian's program asks for the sources more than once here. */
        size_t times = AP_IS ("show") ? 1 + (size_t) al_no_sources
            : AP_IS ("showpkg") || (AP_IS ("madison") && !al_no_sources) ? words.count - 1 : 1;
        for (size_t i = 0, n = ac_message_count; i + n < n * times; i++)
            ac_say (ac_messages[i].kind, "%s", ac_messages[i].text);
        ac_end (0);
    }
    bos_pipe_as_given ();          /* a reader that has enough ends it */
    ac_records = AP_IS ("show") || AP_IS ("dumpavail") || AP_IS ("showsrc")
                 || (AP_IS ("search") && ac_bool ("APT::Cache::ShowFull", 0));
    if (AP_IS ("showsrc"))
        ac_message_count = al_listed;   /* it does not read the packages */
    ok = AP_IS ("show") ? ap_cmd_show (words)
        : AP_IS ("search") ? ap_cmd_search (words)
        : AP_IS ("policy") ? ap_cmd_policy (words)
        : AP_IS ("madison") ? ap_cmd_madison (words)
        : AP_IS ("showsrc") ? ap_cmd_showsrc (words)
        : AP_IS ("depends") ? ap_cmd_depends (words, 0)
        : AP_IS ("rdepends") ? ap_cmd_depends (words, 1)
        : AP_IS ("pkgnames") ? ap_cmd_pkgnames (words)
        : AP_IS ("showpkg") ? ap_cmd_showpkg (words)
        : AP_IS ("dump") ? ap_cmd_dump ()
        : AP_IS ("dumpavail") ? ap_cmd_dumpavail ()
        : AP_IS ("unmet") ? ap_cmd_unmet ()
        : AP_IS ("stats") ? ap_cmd_stats (words)
        : AP_IS ("dotty") ? ap_cmd_graph (words, 0)
        : AP_IS ("xvcg") ? ap_cmd_graph (words, 1)
        : (puts ("Reading package lists..."), 1);
    ac_end (ok);
}

int
apt_cache_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, bos_apt_cache_main);
}

char *apt_cache_doc[] = {
    "Ask the package lists of apt, and the status file of dpkg.",
    "",
    "  show PKG...       the records of packages; PKG=VERSION or PKG/SUITE for one",
    "  search REGEX...   packages with all of these in the name or description",
    "  policy [PKG]...   versions and priorities of packages, or of the sources",
    "  madison PKG...    one line for each version and source",
    "  depends PKG...    what packages need; rdepends PKG... what needs them",
    "  pkgnames [START]  the names of all packages",
    "  showsrc PKG...    the records of source packages",
    "  showpkg, unmet, dotty, xvcg, dump, dumpavail, stats, gencaches",
    "",
    "Options:",
    "  -a, --no-all-versions  all versions, or only the candidate (show)",
    "  -f, -n                 whole records; only in the names (search)",
    "  -i, --recurse, --installed, --implicit, --no-recommends...",
    "                         which relations are shown (depends, rdepends)",
    "  -c FILE, -o ITEM=VALUE, -q, --audit   as in apt-config",
    "",
    "The lists are read on each call; nothing is fetched and nothing is written.",
    "",
    "Exit Status:",
    "0, or 100 for an error.",
    (char *) NULL
};

struct builtin apt_cache_struct = {
    "apt-cache", apt_cache_builtin, BUILTIN_ENABLED, apt_cache_doc,
    "apt-cache [OPTION]... COMMAND [ARG]...", 0
};
