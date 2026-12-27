/* SPDX-License-Identifier: MIT */
/* Package front ends. The cache is rebuilt from the same records as apt-cache.
   All state, including mapped indexes, belongs to the command child. */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "apt-lists.h"
#include "_mbedtls_sha256.h"

extern void bos_apt_cache_main (int, char **);
extern int dpkg_builtin (WORD_LIST *);

#define IS(x) (!strcmp (cmd, x))
#define GET(x) ac_bool ("APT::Get::" x, 0)
#define CHANGE " install reinstall remove purge upgrade full-upgrade dist-upgrade autoremove auto-remove autopurge satisfy build-dep "
#define FLAG(c,n,k) { c, n, "APT::Get::" k, AO_YES, NULL }
static const struct ac_option options[] = {
    { 's', "simulate", "APT::Get::Simulate", AO_YES, CHANGE " check clean autoclean auto-clean distclean dist-clean source " },
    { 0, "dry-run", "APT::Get::Simulate", AO_YES, CHANGE " check clean autoclean source " },
    { 0, "just-print", "APT::Get::Simulate", AO_YES, CHANGE },
    { 0, "no-act", "APT::Get::Simulate", AO_YES, CHANGE },
    { 0, "recon", "APT::Get::Simulate", AO_YES, CHANGE },
    FLAG ('y', "yes", "Assume-Yes"), FLAG ('y', "assume-yes", "Assume-Yes"),
    FLAG (0, "assume-no", "Assume-No"), FLAG (0, "print-uris", "Print-URIs"),
    FLAG ('d', "download-only", "Download-Only"), { 'f', "fix-broken", "APT::Get::Fix-Broken", AO_YES, CHANGE " check " },
    FLAG ('m', "ignore-missing", "Fix-Missing"), FLAG (0, "fix-missing", "Fix-Missing"),
    { 'V', "verbose-versions", "APT::Get::Show-Versions", AO_YES, CHANGE }, FLAG ('u', "show-upgraded", "Show-Upgraded"),
    { 0, "reinstall", "APT::Get::ReInstall", AO_YES, CHANGE }, { 0, "purge", "APT::Get::Purge", AO_YES, CHANGE },
    FLAG (0, "only-upgrade", "Only-Upgrade"), FLAG (0, "upgrade", "Upgrade"),
    FLAG (0, "remove", "Remove"), FLAG (0, "download", "Download"),
    FLAG (0, "allow-downgrades", "allow-downgrades"),
    FLAG (0, "allow-unauthenticated", "AllowUnauthenticated"),
    FLAG (0, "allow-change-held-packages", "allow-change-held-packages"),
    FLAG (0, "allow-remove-essential", "allow-remove-essential"),
    { 0, "list-cleanup", "APT::Get::List-Cleanup", AO_YES, " update " },
    { 't', "target-release", "APT::Default-Release", AO_VALUE, NULL },
    { 0, "default-release", "APT::Default-Release", AO_VALUE, NULL },
    { 0, "install-recommends", "APT::Install-Recommends", AO_YES, NULL },
    { 0, "install-suggests", "APT::Install-Suggests", AO_YES, NULL },
    { 'a', "all-versions", "APT::Cache::AllVersions", AO_YES, " list show " },
    { 0, "installed", "APT::Cmd::Installed", AO_YES, " list " },
    { 0, "upgradable", "APT::Cmd::Upgradable", AO_YES, " list " },
    { 0, "manual-installed", "APT::Cmd::Manual-Installed", AO_YES, " list " },
    { 'n', "names-only", "APT::Cache::NamesOnly", AO_YES, " search " },
    { 0, "full", "APT::Cache::Full", AO_YES, " search " },
    { 0, "color", "APT::Color", AO_YES, NULL }, { 0 }
};
static const struct ac_option marks[] = {
    { 0, "color", "APT::Color", AO_YES, NULL },
    { 'f', "file", "Dir::State::extended_states", AO_VALUE,
      " auto manual showauto showmanual showhold showinstall showremove showpurge hold unhold install remove purge " },
#define MARK_CHANGES " auto manual hold unhold install remove purge deinstall minimize-manual "
    { 's', "simulate", "APT::Get::Simulate", AO_YES, MARK_CHANGES },
    { 0, "just-print", "APT::Get::Simulate", AO_YES, MARK_CHANGES },
    { 0, "dry-run", "APT::Get::Simulate", AO_YES, MARK_CHANGES },
    { 0, "no-act", "APT::Get::Simulate", AO_YES, MARK_CHANGES },
    { 0, "recon", "APT::Get::Simulate", AO_YES, MARK_CHANGES },
    { 0 }
};
static const struct ac_option disc[] = {
    { 0, "color", "APT::Color", AO_YES, NULL },
    FLAG ('m', "no-mount", "NoMount"), FLAG ('n', "just-print", "Simulate"),
    FLAG ('a', "thorough", "Thorough"), FLAG ('f', "fast", "Fast"),
    FLAG ('r', "rename", "Rename"), { 'd', "cdrom", "Acquire::cdrom::mount", AO_VALUE, NULL }, { 0 }
};
static const char *const commands[] = {
    "help", "moo", "install", "remove", "purge", "reinstall", "check", "update", "upgrade",
    "dist-upgrade", "full-upgrade", "download", "clean", "autoclean", "auto-clean", "distclean",
    "dist-clean", "autoremove", "auto-remove", "autopurge", "list", "search", "show", "policy",
    "depends", "rdepends", "showsrc", "source", "satisfy", "build-dep", "indextargets",
    "showauto", "showmanual", "showhold", "showinstall", "showremove", "showpurge",
    "auto", "manual", "hold", "unhold", "deinstall", "minimize-manual", "add", "ident", NULL
};
static const char *cmd;
static int apt_style, mark, cdrom, quiet, simulate, uris;
static struct ac_words args;
static struct al_pkg **packages;
struct choice {
    int automatic, requested, remove, needed, saved;
    struct al_ver *install;
};
static struct choice *state;
static int frontend_locked, state_changed;
#define ST(p) state[(p)->id]

static void clear_staging (void);

static void __attribute__ ((noreturn))
fail (const char *what)
{
    clear_staging ();
    ac_say ('E', "%s", what);
    ac_end (0);
}

static int
by_name (const void *a, const void *b)
{
    const struct al_pkg *x = *(struct al_pkg *const *) a, *y = *(struct al_pkg *const *) b;
    int n = strcmp (x->group->name, y->group->name);
    return n ? n : strcmp (x->arch, y->arch);
}

static struct al_pkg *
lookup (const char *name)
{
    size_t n = strcspn (name, ":");
    struct al_group *g = al_group_find (name, n);
    const char *arch = name[n] ? name + n + 1 : al_native;
    if (!strcmp (arch, "any") || !strcmp (arch, "all") || !strcmp (arch, "native"))
        arch = al_native;
    return g ? al_pkg_find (g, arch) : NULL;
}

static struct al_text previous_state;

static struct al_pkg *
state_package (struct al_text record)
{
    char *name = al_field_text (record, "Package"), *arch = al_field_text (record, "Architecture");
    return name ? lookup (arch ? dp_text ("%s:%s", name, arch) : name) : NULL;
}

static void
read_state (void)
{
    size_t n = 0, at = 0;
    struct stat st;
    struct al_text text, record;
    packages = xmalloc ((al_pkg_count + 1) * sizeof *packages);
    state = calloc (al_pkg_count + 1, sizeof *state);
    if (!state)
        fail ("Out of memory");
    for (size_t i = 0; i < al_table_size; i++)
        for (struct al_group *g = al_table[i]; g; g = g->next)
            for (struct al_pkg *p = g->packages; p; p = p->next)
                packages[n++] = p;
    qsort (packages, n, sizeof *packages, by_name);
    if (!al_load (ac_file ("Dir::State::extended_states"), &text.at, &text.n, &st)) {
        if (errno != ENOENT)
            fail ("Could not read extended states");
        return;
    }
    previous_state = text;
    while (al_paragraph (text, &at, &record)) {
        struct al_pkg *p = state_package (record);
        if (p)
            ST (p).automatic = al_yes (al_field_text (record, "Auto-Installed"), 0);
    }
}

static struct al_place *
origin (struct al_ver *v)
{
    for (struct al_place *r = v->places; r; r = r->next)
        if (al_files[r->file].kind == AL_PACKAGES)
            return r;
    return NULL;
}

static const char *
field (struct al_ver *v, const char *key)
{
    char *value = al_field_text (v->places->text, key);
    return value ? value : "";
}

static int
held (struct al_pkg *p)
{
    if (p->current)
        for (struct al_place *r = p->current->places; r; r = r->next)
            if (al_files[r->file].kind == AL_STATUS) {
                char *s = al_field_text (r->text, "Status");
                return s && !strncmp (s, "hold ", 5);
            }
    return 0;
}

static char *
size_label (uint64_t bytes)
{
    if (bytes < 1000)
        return dp_text ("%llu B", (unsigned long long) bytes);
    double value = bytes / 1000.0;
    const char *units[] = { "kB", "MB", "GB", "TB" };
    int i = 0;
    while (value >= 10000 && i < 3)
        value /= 1000, i++;
    return dp_text (value < 10 ? "%.2f %s" : value < 100 ? "%.1f %s" : "%.0f %s", value, units[i]);
}

static const char *
description (struct al_ver *v)
{
    const struct al_desc *desc = al_best_desc (v);
    struct al_text label;
    if (desc && desc->places)
        return al_dup (al_desc_field (desc->places->text, desc->language, &label));
    return field (v, "Description");
}

static void
show_record (struct al_ver *v)
{
    static const char *const fields[] = {
        "Package", "Version", "Status", "Priority", "Essential", "Section", "Source", "Origin",
        "Maintainer", "Original-Maintainer", "Bugs", "Installed-Size", "Provides", "Pre-Depends",
        "Depends", "Recommends", "Suggests", "Conflicts", "Breaks", "Replaces", "Enhances",
        "Homepage", "Tag", NULL
    };
    struct al_place *r = origin (v);
    struct al_file *f = &al_files[v->places->file];
    for (int i = 0; fields[i]; i++) {
        const char *key = fields[i], *value = field (v, key);
        if (!strcmp (key, "Installed-Size"))
            value = *value ? size_label (strtoull (value, NULL, 10) * 1024) : "unknown";
        if (*value)
            printf ("%s: %s\n", key, value);
    }
    printf ("Download-Size: %s\n", r ? size_label (strtoull (field (v, "Size"), NULL, 10)) : "unknown");
    if (v == v->pkg->current)
        printf ("APT-Manual-Installed: %s\n", ST (v->pkg).automatic ? "no" : "yes");
    char *path = f->kind == AL_STATUS ? realpath (f->path, NULL) : NULL;
    printf ("APT-Sources: %s\n", path ? path : f->shown);
    const char *desc = description (v);
    if (*desc)
        printf ("Description: %s\n", desc);
    puts ("");
}

static void
listing (void)
{
    int search = IS ("search"), show = IS ("show"), found = 0;
    regex_t *patterns = xmalloc (args.count * sizeof *patterns);
    if (show && args.count == 1)
        fail ("No packages found");
    if (search && args.count == 1)
        fail ("You must give at least one search pattern");
    if (search)
        for (size_t i = 1; i < args.count; i++)
            if (regcomp (&patterns[i], args.at[i], REG_EXTENDED | REG_ICASE | REG_NOSUB))
                fail ("Regex compilation error");
    if (quiet < 2 && !show)
        puts (search ? "Sorting...\nFull Text Search..." : "Listing...");
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        struct al_ver *best = al_candidate (p);
        int up = p->current && best && al_compare (best->version, p->current->version) > 0;
        if (!best || (ac_bool ("APT::Cmd::Installed", 0) && !p->current)
            || (ac_bool ("APT::Cmd::Upgradable", 0) && !up)
            || (ac_bool ("APT::Cmd::Manual-Installed", 0) && (!p->current || ST (p).automatic)))
            continue;
        const char *name = p->group->name, *desc = search ? description (best) : "";
        int hit = search || args.count == 1;
        for (size_t k = 1; k < args.count; k++) {
            if (search)
                hit &= !regexec (&patterns[k], name, 0, NULL, 0)
                    || (!ac_bool ("APT::Cache::NamesOnly", 0) && !regexec (&patterns[k], desc, 0, NULL, 0));
            else
                hit |= !fnmatch (args.at[k], name, 0) || !strcmp (args.at[k], al_name (p));
        }
        if (!hit)
            continue;
        found++;
        for (struct al_ver *v = p->versions; v; v = v->next) {
            if (v != best && !ac_bool ("APT::Cache::AllVersions", 0))
                continue;
            struct al_place *r = origin (v);
            if (show || ac_bool ("APT::Cache::Full", 0)) {
                show_record (v);
                continue;
            }
            const char *suite = r ? al_files[r->file].archive : "now";
            printf ("%s/%s%s %s %s", name, suite ? suite : "unknown",
                    r && p->current == v ? ",now" : "", v->version, v->arch);
            if (p->current == v)
                printf (" [installed%s]", !r ? ",local" : ST (p).automatic ? ",automatic" : "");
            else if (up && v == best)
                printf (" [upgradable from: %s]", p->current->version);
            putchar ('\n');
            if (!search && ac_bool ("APT::Cache::AllVersions", 0))
                puts ("");
            if (search)
                printf ("  %.*s\n\n", (int) strcspn (desc, "\n"), desc);
        }
    }
    if (show && !found)
        fail ("No packages found");
}

/* Keep a temporary file on the destination filesystem. Never follow a link
   in place of the output or expose an incomplete archive to dpkg. */
static FILE *
temporary (const char *path, char **tmp)
{
    *tmp = dp_text ("%s.XXXXXX", path);
    int fd = mkstemp (*tmp);
    FILE *out = fd < 0 ? NULL : fdopen (fd, "w");
    if (!out)
        fail (dp_text ("Could not create temporary file for %s - %s", path, strerror (errno)));
    return out;
}

static void
publish (FILE *out, char *tmp, const char *path)
{
    int bad = ferror (out) || fchmod (fileno (out), 0644);
    if (fclose (out) || bad || rename (tmp, path)) {
        unlink (tmp);
        fail (dp_text ("Could not write %s", path));
    }
}

static void
lock_dir (const char *dir, const char *name)
{
    char *path = dp_text ("%s%s", dir, name);
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    int fd = open (path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0640);
    if (fd < 0 || fcntl (fd, F_SETLK, &lock))
        fail (dp_text ("Could not get lock %s - %s", path, strerror (errno)));
}

static const char *
local_path (const char *uri)
{
    if (strncmp (uri, "file:/", 6) || (!strncmp (uri, "file://", 7) && uri[7] != '/'))
        fail (dp_text ("Unsupported repository URI %s", uri));
    return al_unquote (uri + 5);
}

static char *
source_base (const struct al_source *s)
{
    return !s->parts.count ? dp_text ("%s%s", s->uri, !strcmp (s->dist, "/") ? "" : s->dist)
        : dp_text ("%sdists/%s/", s->uri, s->dist);
}

/* Ask Debian's verifier to check exactly the bytes we will parse. Never
   search PATH for the verifier. Only a single explicit signing keyring is
   supported. With no verifier or an ambiguous policy, fail closed. */
static struct al_text
release_text (const struct al_source *s)
{
    const char *base = local_path (source_base (s));
    char *path = dp_text ("%sInRelease", base);
    int clear = !access (path, F_OK);
    if (!clear)
        path = dp_text ("%sRelease", base);
    int explicit = al_yes (s->trusted, -1);
    for (size_t i = 0; i < al_source_count; i++) {
        struct al_source *other = &al_sources[i];
        if (!strcmp (s->uri, other->uri) && !strcmp (s->dist, other->dist)
            && (explicit != al_yes (other->trusted, -1)
                || strcmp (s->signed_by ? s->signed_by : "", other->signed_by ? other->signed_by : "")))
            fail ("Conflicting values set for repository authentication");
    }
    if (explicit == 0)
        fail ("The repository is not trusted.");
    FILE *in = fopen (path, "rb");
    if (!in) {
        if (explicit == 1 && errno == ENOENT && !clear)
            return (struct al_text) { NULL, 0 };
        fail (dp_text ("The repository '%s %s Release' does not have a Release file.", s->uri, s->dist));
    }
    FILE *snapshot = tmpfile ();
    char buffer[16384];
    size_t n, total = 0;
    while ((n = fread (buffer, 1, sizeof buffer, in))) {
        total += n;
        if (!snapshot || total > 16 * 1024 * 1024 || fwrite (buffer, 1, n, snapshot) != n)
            fail ("Could not read repository metadata");
    }
    if (!total || ferror (in) || fseek (snapshot, 0, SEEK_SET))
        fail ("Invalid Release file");
    fclose (in);
    if (explicit != 1) {
        const char *key = s->signed_by;
        if (!key || *key != '/' || strpbrk (key, ", \t\n") || (!clear && access (dp_text ("%s.gpg", path), R_OK)))
            fail (dp_text ("The repository '%s %s Release' is not signed.", s->uri, s->dist));
        char dir[] = "/tmp/apt-verify.XXXXXX";
        if (!mkdtemp (dir))
            fail ("Could not open verification directory");
        char *output = dp_text ("%s/verified", dir);
        fflush (stdout);
        pid_t child = fork ();
        if (!child) {
            if (dup2 (fileno (snapshot), 0) < 0 || !freopen ("/dev/null", "w", stdout))
                _exit (1);
            char *env[] = { "LC_ALL=C", "SEQUOIA_CRYPTO_POLICY=/usr/share/apt/default-sequoia.config", NULL };
            if (clear)
                execle ("/usr/bin/sqv", "sqv", "--keyring", key, "--cleartext", "--output", output,
                        "/proc/self/fd/0", (char *) NULL, env);
            else
                execle ("/usr/bin/sqv", "sqv", "--keyring", key, "--signature-file", dp_text ("%s.gpg", path),
                        "/proc/self/fd/0", (char *) NULL, env);
            _exit (1);
        }
        int status;
        int ok = child > 0 && waitpid (child, &status, 0) == child && !status;
        if (ok && clear) {
            fclose (snapshot);
            snapshot = fopen (output, "rb");
            ok = snapshot != NULL;
        }
        unlink (output);
        rmdir (dir);
        if (!ok)
            fail ("The repository signature could not be verified.");
    }
    struct stat st;
    if (fstat (fileno (snapshot), &st) || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024
        || fseek (snapshot, 0, SEEK_SET))
        fail ("Invalid Release file");
    char *data = xmalloc (st.st_size + 1);
    if (fread (data, 1, st.st_size, snapshot) != (size_t) st.st_size || memchr (data, 0, st.st_size))
        fail ("Invalid Release file");
    fclose (snapshot);
    struct al_text text = { data, st.st_size };
    if (clear && explicit == 1 && !al_unsign (path, &text))
        ac_end (0);
    for (int i = 0; i < 2; i++) {
        char *date = al_field_text (text, i ? "Valid-Until" : "Date");
        if (date) {
            struct tm tm = { 0 };
            char *end = strptime (date, "%a, %d %b %Y %H:%M:%S ", &tm);
            if (!end || (strcmp (end, "UTC") && strcmp (end, "GMT") && strcmp (end, "+0000")))
                fail ("Invalid Release date");
            time_t when = timegm (&tm);
            if (i ? when < time (NULL) : when > time (NULL) + 10)
                fail ("Release file is expired or not valid yet");
        }
    }
    return text;
}

/* Verify the uncompressed Packages data, both before publishing an index
   and before trusting a cached record as an archive digest. */
static void
check_index (const struct al_source *s, const char *name, const char *data, size_t size)
{
    struct al_text release = release_text (s);
    if (!release.at)
        return;
    char *lines = al_field_text (release, "SHA256"), *save;
    unsigned char digest[32];
    char hex[65];
    if (!lines || mbedtls_sha256 ((const unsigned char *) data, size, digest, 0))
        fail ("Missing SHA256 index checksums");
    for (int i = 0; i < 32; i++)
        sprintf (hex + 2 * i, "%02x", digest[i]);
    for (char *line = strtok_r (lines, "\n", &save); line; line = strtok_r (NULL, "\n", &save)) {
        char *pos, *hash = strtok_r (line, " \t", &pos);
        char *length = strtok_r (NULL, " \t", &pos), *file = strtok_r (NULL, " \t", &pos);
        if (file && !strcmp (file, name) && !strcasecmp (hash, hex)
            && !strcmp (length, dp_text ("%zu", size)))
            return;
    }
    fail ("Hash Sum mismatch");
}

static void
index_file (const struct al_source *s, const char *base, const char *name, int optional)
{
    char *uri = dp_text ("%s%s", base, name);
    char *dest = dp_text ("%s%s", ac_dir ("Dir::State::lists"), al_file_name (uri));
    if (uris) {
        printf ("'%s.xz' %s 0 \n", uri, al_file_name (uri));
        return;
    }
    const char *path = local_path (uri);
    const char *suffixes[] = { "", ".xz", ".gz", ".bz2", ".lz4", ".zst", NULL };
    for (int i = 0; suffixes[i]; i++) {
        char *src = dp_text ("%s%s", path, suffixes[i]), *tmp;
        struct stat st;
        const char *data;
        size_t size;
        if (stat (src, &st))
            continue;
        if (!S_ISREG (st.st_mode) || !al_load (src, &data, &size, &st))
            fail (dp_text ("Unable to read %s", src));
        check_index (s, name, data, size);
        FILE *out = temporary (dest, &tmp);
        fwrite (data, 1, size, out);
        publish (out, tmp, dest);
        if (quiet < 2)
            printf ("Get:1 %s %s %s [%zu B]\n", s->uri, s->dist, name, size);
        return;
    }
    if (!optional)
        fail (dp_text ("Failed to fetch %s  File not found", uri));
}

static void
update (void)
{
    if (args.count > 1)
        fail ("The update command takes no arguments");
    if (!al_read_sources ())
        ac_end (0);
    if (!uris) {
        const char *dir = ac_dir ("Dir::State::lists");
        mkdir (dir, 0755);
        lock_dir (dir, "lock");
    }
    for (size_t i = 0; i < al_source_count; i++) {
        struct al_source *s = &al_sources[i];
        char *base = source_base (s);
        if (uris)
            printf ("'%sInRelease' %sInRelease 0 \n", base, al_file_name (base));
        else
            release_text (s);
        if (!s->parts.count)
            index_file (s, base, s->source ? "Sources" : "Packages", 0);
        for (size_t j = 0; j < s->parts.count; j++) {
            char *part = s->parts.at[j];
            if (s->source)
                index_file (s, base, dp_text ("%s/source/Sources", part), 0);
            else {
                for (size_t k = 0; k < s->archs.count; k++)
                    if (strcmp (s->archs.at[k], "all"))
                        index_file (s, base, dp_text ("%s/binary-%s/Packages", part, s->archs.at[k]), 0);
                index_file (s, base, dp_text ("%s/binary-all/Packages", part), 1);
            }
        }
    }
    if (!uris && quiet < 2)
        puts ("Reading package lists...");
}

/* file: archives are not retained in APT's cache. Keep a private,
   verified copy until the dpkg child has finished using it. */
static char *staging;
static struct ac_words staged;

static void
clear_staging (void)
{
    for (size_t i = 0; i < staged.count; i++)
        unlink (staged.at[i]);
    if (staging)
        rmdir (staging);
    staging = NULL;
    staged.count = 0;
}

static char *
fetch (struct al_ver *v, int download)
{
    struct al_place *r = origin (v);
    if (!r)
        fail (dp_text ("Can't find a source to download version '%s' of '%s:%s'", v->version,
                       v->pkg->group->name, v->pkg->arch));
    const struct al_source *s = al_files[r->file].source;
    char *file = al_field_text (r->text, "Filename"), *size = al_field_text (r->text, "Size");
    char *hash = al_field_text (r->text, "SHA256");
    if (!file || !size || !hash || strlen (hash) != 64 || strspn (size, "0123456789") != strlen (size))
        fail ("Insufficient information available to perform this download securely");
    char *uri = dp_text ("%s%s", s->uri, file);
    char *name = dp_text ("%s_%s_%s.deb", v->pkg->group->name, al_replace (v->version, ":", "%3a"), v->arch);
    if (dp_bad_name (v->pkg->group->name) || strchr (name, '/') || *name == '-' || *file == '/' || strstr (file, "../"))
        fail ("Invalid package filename");
    if (uris) {
        char *md5 = al_field_text (r->text, "MD5sum");
        printf ("'%s' %s %s %s\n", uri, name, size, download ? dp_text ("SHA256:%s", hash)
                : md5 ? dp_text ("MD5Sum:%s", md5) : "");
        return NULL;
    }
    struct al_file *index = &al_files[r->file];
    check_index (s, index->flat ? "Packages" : dp_text ("%s/binary-%s/Packages", index->component, index->arch),
                 index->data, index->size);
    if (!download && !staging) {
        staging = mkdtemp (dp_text ("%sapt.XXXXXX", ac_dir ("Dir::Cache::archives")));
        if (!staging)
            fail ("Could not create archive staging directory");
    }
    char *dest = download ? name : dp_text ("%s/%s", staging, name), *tmp;
    FILE *in = fopen (local_path (uri), "rb");
    if (!in)
        fail (dp_text ("Failed to fetch %s  %s", uri, strerror (errno)));
    FILE *out = temporary (dest, &tmp);
    unsigned char buffer[32768], sum[32];
    char hex[65];
    size_t n;
    uint64_t total = 0;
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init (&ctx);
    int bad = mbedtls_sha256_starts (&ctx, 0);
    while (!bad && (n = fread (buffer, 1, sizeof buffer, in))) {
        total += n;
        bad = total > strtoull (size, NULL, 10) || mbedtls_sha256_update (&ctx, buffer, n)
            || fwrite (buffer, 1, n, out) != n;
    }
    bad |= ferror (in) || mbedtls_sha256_finish (&ctx, sum);
    mbedtls_sha256_free (&ctx);
    fclose (in);
    if (!bad)
        for (int i = 0; i < 32; i++)
            sprintf (hex + 2 * i, "%02x", sum[i]);
    if (bad || total != strtoull (size, NULL, 10) || strcasecmp (hash, hex)) {
        fclose (out);
        unlink (tmp);
        fail (dp_text ("Failed to fetch %s  Hash Sum mismatch", uri));
    }
    publish (out, tmp, dest);
    if (!download)
        ac_push (&staged, dest);
    if (quiet < 2)
        printf ("Get:1 %.*s %s %s %s [%s]\n", (int) strlen (s->uri) - 1, s->uri, s->dist,
                al_name (v->pkg), v->version, size_label (total));
    return dest;
}

/* Invoke the compiled-in dpkg in a separate process, with selections on
   stdin when needed. bos_run_apart has already restored SIGCHLD. */
static void
dpkg (struct ac_words words, FILE *input)
{
    if (strcmp (ac_file ("Dir::State::status"), "/var/lib/dpkg/status"))
        fail ("Cannot change packages with a nonstandard dpkg status file");
    fflush (stdout);
    pid_t child = fork ();
    if (!child) {
        if (input && (fseek (input, 0, SEEK_SET) || dup2 (fileno (input), 0) < 0))
            _exit (100);
        if (frontend_locked) {
            size_t n = 0;
            while (export_env[n])
                n++;
            char **env = xmalloc ((n + 2) * sizeof *env);
            memcpy (env, export_env, n * sizeof *env);
            env[n] = strdup ("DPKG_FRONTEND_LOCKED=1");
            env[n + 1] = NULL;
            export_env = env;
        }
        WORD_LIST *list = NULL;
        for (size_t i = words.count; i; i--)
            list = make_word_list (make_word (words.at[i - 1]), list);
        _exit (dpkg_builtin (list));
    }
    int status;
    int failed = child < 0 || waitpid (child, &status, 0) < 0 || status;
    clear_staging ();
    if (failed)
        fail ("Sub-process dpkg returned an error code (1)");
}

static void
write_state (void)
{
    char *path = ac_file ("Dir::State::extended_states"), *tmp;
    FILE *out = temporary (path, &tmp);
    size_t at = 0;
    struct al_text record;
    while (previous_state.at && al_paragraph (previous_state, &at, &record)) {
        struct al_pkg *p = state_package (record);
        if (p && al_field (record, "Auto-Installed").n) {
            if (ST (p).remove || !ST (p).automatic || !al_yes (al_field_text (record, "Auto-Installed"), 0))
                continue;
            ST (p).saved = 1;
        }
        fwrite (record.at, 1, record.n, out);
        if (record.n && record.at[record.n - 1] != '\n')
            putc ('\n', out);
        putc ('\n', out);
    }
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        if (ST (p).automatic && !ST (p).saved && !ST (p).remove && (p->current || ST (p).install))
            fprintf (out, "Package: %s\nArchitecture: %s\nAuto-Installed: 1\n\n", p->group->name, p->arch);
    }
    publish (out, tmp, path);
}

static void
mark_packages (void)
{
    int show = !strncmp (cmd, "show", 4), changed = 0, found = 0;
    int automatic_flag = IS ("auto") || IS ("manual");
    FILE *input = NULL;
    if (!show && args.count == 1)
        fail ("No packages found");
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        if (!p->versions || (!p->current && (show || automatic_flag)))
            continue;
        int match = args.count == 1;
        for (size_t k = 1; k < args.count; k++)
            match |= lookup (args.at[k]) == p;
        if (!match)
            continue;
        const char *name = al_name (p);
        if (show) {
            if ((IS ("showauto") && ST (p).automatic) || (IS ("showmanual") && !ST (p).automatic)
                || (IS ("showhold") && held (p)) || (IS ("showinstall") && !held (p)))
                puts (name);
        } else if (IS ("auto") || IS ("manual")) {
            int automatic = IS ("auto");
            printf ("%s%s set to %s installed.\n", name, ST (p).automatic == automatic ? " was already" : "",
                    automatic ? "automatically" : "manually");
            changed |= ST (p).automatic != automatic;
            ST (p).automatic = automatic;
        } else {
            if ((IS ("hold") && held (p)) || (IS ("unhold") && !held (p))) {
                printf ("%s was already %son hold.\n", name, held (p) ? "" : "not ");
                continue;
            }
            if (!input && !(input = tmpfile ()))
                fail ("Could not create selection file");
            const char *selection = IS ("unhold") ? "install" : IS ("remove") ? "deinstall" : cmd;
            fprintf (input, "%s %s\n", name, selection);
            if (IS ("unhold"))
                printf ("Canceled hold on %s.\n", name);
            else if (IS ("hold"))
                printf ("%s set on hold.\n", name);
            else
                printf ("Selected %s for %s.\n", name, IS ("install") ? "installation" : IS ("purge") ? "purge" : "removal");
        }
    }
    if (!show)
        for (size_t i = 1; i < args.count; i++) {
            struct al_pkg *p = lookup (args.at[i]);
            if (!p || !p->versions)
                ac_say ('E', "Unable to locate package %s", args.at[i]);
            else {
                found++;
                if (!p->current && automatic_flag)
                    printf ("%s can not be marked as it is not installed.\n", args.at[i]);
            }
        }
    if (!show && !found)
        fail ("No packages found");
    if (!simulate && !ac_failed) {
        if (changed)
            write_state ();
        if (input) {
            struct ac_words words = { 0 };
            ac_push (&words, "--set-selections");
            dpkg (words, input);
        }
    }
}

static struct al_pkg **order;
static size_t count;
static int installs, removals, upgrades, extras;

static struct al_ver *
planned (struct al_pkg *p)
{
    return ST (p).remove ? NULL : ST (p).install ? ST (p).install : p->current;
}

static int
satisfies (struct al_dep *d)
{
    struct al_ver *v = planned (d->target);
    if (v && al_op_holds (v->version, d->op, d->version))
        return 1;
    for (struct al_provide *pr = d->target->provided; pr; pr = pr->next_reverse)
        if (planned (pr->owner->pkg) == pr->owner && al_op_holds (pr->version, d->op, d->version))
            return 1;
    return 0;
}

static void
schedule (struct al_ver *v, unsigned depth)
{
    struct al_pkg *p = v->pkg;
    if (ST (p).install == v)
        return;
    if (depth > 512 || ST (p).install || ST (p).remove)
        fail ("Unable to correct problems, you have held broken packages.");
    ST (p).install = v;
    for (struct al_dep *d = v->deps; d; d = d->next) {
        if (d->type != AD_DEPENDS && d->type != AD_PREDEPENDS)
            continue;
        struct al_ver *choice = NULL;
        int ok = 0;
        for (;;) {
            ok |= satisfies (d);
            struct al_ver *candidate = al_candidate (d->target);
            if (!choice && candidate && al_op_holds (candidate->version, d->op, d->version))
                choice = candidate;
            if (!d->either || !d->next)
                break;
            d = d->next;
        }
        if (!ok) {
            if (!choice)
                fail ("Unable to correct problems, you have held broken packages.");
            schedule (choice, depth + 1);
        }
    }
    if (!ST (p).requested && !p->current) {
        ST (p).automatic = 1;
        state_changed = 1;
        extras++;
    }
    if (p->current)
        upgrades++;
    else
        installs++;
    order[count++] = p;
}

static void
select_package (char *word, int remove)
{
    size_t n = strcspn (word, "=/");
    char *name = strndup (word, n);
    struct al_pkg *p = lookup (name);
    if (!p || (!p->versions && !p->provided)) {
        ac_say ('E', "Unable to locate package %s", name);
        return;
    }
    if (dp_bad_name (p->group->name) || strpbrk (p->arch, "/ \t\r\n"))
        fail ("Invalid package name");
    if (remove) {
        if (!p->current) {
            if (quiet < 2 || apt_style)
                printf ("Package '%s' is not installed, so not removed\n", name);
        } else if (!ST (p).remove) {
            if (ST (p).install)
                fail ("Conflicting package requests");
            state_changed |= ST (p).automatic;
            ST (p).remove = 1;
            order[count++] = p;
            removals++;
        }
        return;
    }
    struct al_ver *v = al_candidate (p);
    if (word[n]) {
        const char *want = word + n + 1;
        for (v = p->versions; v; v = v->next) {
            struct al_place *r = origin (v);
            if (word[n] == '=' ? !strcmp (want, v->version)
                : r && al_files[r->file].archive && !strcmp (al_files[r->file].archive, want))
                break;
        }
        if (!v && !IS ("download") && quiet < 2)
            printf ("Package %s is not available, but is referred to by another package.\n"
                    "This may mean that the package is missing, has been obsoleted, or\n"
                    "is only available from another source\n\n", name);
        if (!v)
            fail (dp_text ("Version '%s' for '%s' was not found", want, name));
    }
    if (!v)
        fail (dp_text ("Package '%s' has no installation candidate", name));
    if (IS ("download")) {
        fetch (v, 1);
        return;
    }
    if (p->current && !ac_bool ("APT::Get::Upgrade", 1)) {
        if (quiet < 2 || apt_style)
            printf ("Skipping %s, it is already installed and upgrade is not set.\n", name);
        return;
    }
    if (v == p->current && (IS ("reinstall") || GET ("ReInstall")) && !origin (v)) {
        printf ("Reinstallation of %s is not possible, it cannot be downloaded.\n", name);
        return;
    }
    ST (p).requested = 1;
    if (v == p->current && !IS ("reinstall") && !GET ("ReInstall")) {
        if (quiet < 2)
            printf ("%s is already the newest version (%s).\n", name, v->version);
        if (ST (p).automatic) {
            if (quiet < 2)
                printf ("%s set to manually installed.\n", name);
            ST (p).automatic = 0;
            state_changed = 1;
        }
        return;
    }
    if (!p->current && GET ("Only-Upgrade")) {
        printf ("Skipping %s, it is not installed and only upgrades are requested.\n", name);
        return;
    }
    schedule (v, 0);
}

static void
summary (int kind, const char *title)
{
    int any = 0;
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        if (kind == 0 ? !ST (p).remove : !ST (p).install || (kind == 1 ? !!p->current
            : kind == 2 ? !p->current : ST (p).requested || p->current))
            continue;
        if (!any++)
            printf ("%s\n ", title);
        if (GET ("Show-Versions"))
            printf ("%s %s (%s)", any == 1 ? " " : "\n  ", al_name (p),
                    kind == 0 ? p->current->version : ST (p).install->version);
        else
            printf (" %s%s", al_name (p), kind == 0 && (IS ("purge") || GET ("Purge")) ? "*" : "");
    }
    if (any)
        puts (apt_style ? "\n" : "");
}

static void
simulate_order (void)
{
    for (int pass = 0; pass < 2; pass++)
        for (size_t i = 0; i < count; i++) {
            struct al_pkg *p = order[i];
            struct al_ver *v = ST (p).install;
            if (!v) {
                if (!pass)
                    printf ("%s %s [%s]\n", IS ("purge") || GET ("Purge") ? "Purg" : "Remv",
                            al_name (p), p->current->version);
                continue;
            }
            struct al_place *r = origin (v);
            struct al_file *f = r ? &al_files[r->file] : NULL;
            printf ("%s %s", pass ? "Conf" : "Inst", al_name (p));
            if (!pass && p->current)
                printf (" [%s]", p->current->version);
            printf (" (%s %s%s%s [%s])\n", v->version, f && f->origin ? f->origin : "",
                    f && f->archive ? ":" : "", f && f->archive ? f->archive : "localhost", v->arch);
        }
}

static int
essential (struct al_pkg *p)
{
    return p->current && (al_yes (field (p->current, "Essential"), 0)
                          || al_yes (field (p->current, "Protected"), 0));
}

/* Retain all installed alternatives and providers of a reachable dependency.
   A conservative traversal avoids discarding a still-usable alternative. */
static void
retain (struct al_pkg **queue, size_t *end, struct al_pkg *p)
{
    if (planned (p) && !ST (p).needed) {
        ST (p).needed = 1;
        queue[(*end)++] = p;
    }
}

static void
orphans (void)
{
    struct al_pkg **queue = xmalloc ((al_pkg_count + 1) * sizeof *queue);
    size_t end = 0;
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        if (!ST (p).automatic || held (p) || essential (p) || ST (p).install
            || !strncmp (p->group->name, "linux-", 6))
            retain (queue, &end, p);
    }
    for (size_t i = 0; i < end; i++)
        for (struct al_dep *d = planned (queue[i])->deps; d; d = d->next) {
            if (d->type != AD_DEPENDS && d->type != AD_PREDEPENDS && d->type != AD_RECOMMENDS
                && d->type != AD_SUGGESTS)
                continue;
            retain (queue, &end, d->target);
            for (struct al_provide *pr = d->target->provided; pr; pr = pr->next_reverse)
                if (planned (pr->owner->pkg) == pr->owner)
                    retain (queue, &end, pr->owner->pkg);
        }
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        if (planned (p) && !ST (p).needed)
            select_package (strdup (al_name (p)), 1);
    }
}

static void
clean_preview (void)
{
    char *archives = ac_dir ("Dir::Cache::archives"), *lists = ac_dir ("Dir::State::lists");
    printf ("Del %s* %spartial/*\nDel %spartial/*\n", archives, archives, lists);
    if (!IS ("clean"))
        printf ("Del %s*_{Packages,Sources,Translation-*}\n", lists);
    printf ("Del %s %s\n", ac_file ("Dir::Cache::pkgcache"), ac_file ("Dir::Cache::srcpkgcache"));
}

static void
transaction (void)
{
    int automatic = IS ("autoremove") || IS ("auto-remove") || IS ("autopurge");
    int remove = IS ("remove") || IS ("purge") || automatic;
    if (IS ("autopurge"))
        ac_set ("APT::Get::Purge", "1");
    int upgrade = IS ("upgrade") || IS ("full-upgrade") || IS ("dist-upgrade");
    order = xmalloc ((al_pkg_count + 1) * sizeof *order);
    if (quiet < 2) {
        puts ("Building dependency tree...");
        if (!access (ac_file ("Dir::State::extended_states"), F_OK))
            puts ("Reading state information...");
    }
    if (IS ("check") || IS ("autoclean") || IS ("auto-clean"))
        return;
    for (size_t i = 1; i < args.count; i++) {
        char *word = args.at[i];
        size_t n = strlen (word);
        if (n > 1 && strchr ("+-", word[n - 1]) && !lookup (word))
            select_package (strndup (word, n - 1), word[n - 1] == '-');
        else
            select_package (word, remove);
    }
    if (automatic)
        orphans ();
    if (ac_failed)
        ac_end (0);
    if (upgrade)
        for (size_t i = 0; i < al_pkg_count; i++) {
            struct al_pkg *p = packages[i];
            struct al_ver *v = p->current ? al_candidate (p) : NULL;
            if (v && v != p->current && !held (p))
                schedule (v, 0);
        }
    if (quiet < 2 || apt_style) {
        if (!apt_style && upgrade)
            puts ("Calculating upgrade...");
        if (!apt_style)
            summary (3, "The following additional packages will be installed:");
        summary (0, apt_style ? "REMOVING:" : "The following packages will be REMOVED:");
        summary (1, apt_style ? "Installing:" : "The following NEW packages will be installed:");
        summary (2, apt_style ? "Upgrading:" : "The following packages will be upgraded:");
        int warned = 0;
        for (size_t i = 0; i < count; i++)
            if (ST (order[i]).remove && essential (order[i])) {
                if (!warned++)
                    printf ("WARNING: The following essential packages will be removed.\n"
                            "This should NOT be done unless you know exactly what you are doing!\n ");
                printf (" %s", al_name (order[i]));
            }
        if (warned)
            puts ("");
        if (apt_style)
            printf ("Summary:\n  Upgrading: %d, Installing: %d, Removing: %d, Not Upgrading: 0\n", upgrades, installs, removals);
        else
            printf ("%d upgraded, %d newly installed, %d to remove and 0 not upgraded.\n", upgrades, installs, removals);
    }
    if (removals && !ac_bool ("APT::Get::Remove", 1))
        fail ("Packages need to be removed but remove is disabled.");
    if (simulate) {
        simulate_order ();
        return;
    }
    if (quiet < 2 && count && !apt_style) {
        uint64_t bytes = 0;
        uint64_t space = 0;
        for (size_t i = 0; i < count; i++) {
            struct al_pkg *p = order[i];
            struct al_ver *v = ST (p).install;
            if (v) {
                bytes += strtoull (field (v, "Size"), NULL, 10);
                space += strtoull (field (v, "Installed-Size"), NULL, 10) * 1024;
            }
            if (p->current)
                space -= strtoull (field (p->current, "Installed-Size"), NULL, 10) * 1024;
        }
        if (bytes)
            printf ("Need to get 0 B/%s of archives.\n", size_label (bytes));
        if (space > INT64_MAX)
            printf ("After this operation, %s disk space will be freed.\n", size_label (0 - (uint64_t) space));
        else
            printf ("After this operation, %s of additional disk space will be used.\n", size_label (space));
    }
    if (uris) {
        for (size_t i = 0; i < count; i++)
            if (ST (order[i]).install)
                fetch (ST (order[i]).install, 0);
        return;
    }
    for (size_t i = 0; i < count; i++) {
        struct al_pkg *p = order[i];
        struct al_ver *v = ST (p).install;
        if (!v && essential (p))
            fail ("Removing essential system-critical packages is not permitted");
        if (held (p) && !GET ("allow-change-held-packages"))
            fail ("Held packages were changed without --allow-change-held-packages.");
        if (v && p->current && al_compare (v->version, p->current->version) < 0 && !GET ("allow-downgrades"))
            fail ("Packages were downgraded without --allow-downgrades.");
        if (!v)
            for (struct al_dep *d = p->reverse; d; d = d->next_reverse)
                if (planned (d->owner->pkg) == d->owner && (d->type == AD_DEPENDS || d->type == AD_PREDEPENDS))
                    fail ("The following packages have unmet dependencies:");
    }
    if (count && (removals || extras || upgrade) && ((!GET ("Assume-Yes") && quiet < 2) || GET ("Assume-No"))) {
        char answer[32];
        fputs ("Do you want to continue? [Y/n] ", stdout);
        fflush (stdout);
        if (GET ("Assume-No") || !fgets (answer, sizeof answer, stdin) || !strchr ("Yy\n", *answer)) {
            puts ("Abort.");
            fflush (stdout);
            _exit (1);
        }
    }
    struct ac_words words = { 0 };
    if (removals && (installs || upgrades))
        fail ("Mixed installation and removal is not supported");
    ac_push (&words, removals ? (IS ("purge") || GET ("Purge") ? "--purge" : "--remove") : "--install");
    if (installs || upgrades) {
        const char *dir = ac_dir ("Dir::Cache::archives");
        mkdir (dir, 0755);
        lock_dir (dir, "lock");
    }
    for (size_t i = 0; i < count; i++) {
        struct al_pkg *p = order[i];
        if (ST (p).install && !ac_bool ("APT::Get::Download", 1))
            fail ("Download is disabled");
        ac_push (&words, ST (p).install ? fetch (ST (p).install, 0) : al_name (p));
    }
    if (GET ("Download-Only")) {
        clear_staging ();
        if (quiet < 2)
            puts ("Download complete and in download only mode");
        return;
    }
    if (count)
        dpkg (words, NULL);
    if (state_changed)
        write_state ();
}

static void
usage (const char *program)
{
    printf ("apt 3.0.4 (" DP_NATIVE ")\n");
    if (ac_bool ("version", 0)) {
        if (!strcmp (program, "apt-get"))
            puts ("Supported modules:\n*Ver: Standard .deb\n*Pkg:  Debian dpkg interface (Priority 30)\n"
                  " Pkg:  Debian APT solver interface (Priority -1000)\n Pkg:  Debian APT planner interface (Priority -1000)\n"
                  " S.L: 'deb' Debian binary tree\n S.L: 'deb-src' Debian source tree\n Idx: Debian Source Index\n"
                  " Idx: Debian Package Index\n Idx: Debian Translation Index\n Idx: Debian dpkg status file\n"
                  " Idx: Debian deb file\n Idx: Debian dsc file\n Idx: Debian control file\n"
                  " Idx: EDSP scenario file\n Idx: EIPP scenario file");
        return;
    }
    if (mark)
        puts ("Usage: apt-mark [options] {auto|manual} pkg1 [pkg2 ...]\n");
    else
        printf ("Usage: %s [options] command\n\n", program);
    if (mark)
        puts ("Inspect package flags with showauto, showmanual or showhold.\nChange them with auto, manual, hold or unhold.");
    else if (cdrom)
        puts ("Options for optical media: -d DIRECTORY, -m, -n. Media scanning is unavailable.");
    else {
        puts ("Update the package index with update. Use install, remove, purge or download\n"
              "with package names. Use -s to simulate changes or --print-uris to list files.");
        if (apt_style)
            puts ("Inspect packages with list, show, search, policy, depends and rdepends.");
    }
    puts ("Use -c FILE for configuration or -o KEY=VALUE to override one setting.");
}

static void
apt_main (int argc, char **argv)
{
    const char *program = argv[0];
    apt_style = !strcmp (program, "apt");
    mark = !strcmp (program, "apt-mark");
    cdrom = !strcmp (program, "apt-cdrom");
    cmd = ac_command (argc, argv, commands);
    if (apt_style && cmd && (IS ("policy") || IS ("depends") || IS ("rdepends") || IS ("showsrc"))) {
        bos_apt_cache_main (argc, argv);
    }
    if (!ac_start (program))
        ac_end (0);
    const struct ac_option *opts = mark ? marks : cdrom ? disc : options;
    if (cdrom && (!cmd || (!IS ("ident") && !IS ("add")))) {
        static const struct ac_option basic[] = { { 0, "color", "APT::Color", AO_YES, NULL }, { 0 } };
        opts = basic;
    }
    if (!ac_options (argc, argv, opts, cmd, &args))
        ac_end (0);
    if (ac_bool ("version", 0) || ac_bool ("help", 0) || !args.count || (cmd && IS ("help"))) {
        usage (program);
        if (!args.count && !ac_bool ("version", 0) && !ac_bool ("help", 0)) {
            fflush (stdout);
            _exit (1);
        }
        ac_end (1);
    }
    if (!isatty (1) && !ac_item ("quiet"))
        ac_set ("quiet", "1");
    if (apt_style && !isatty (1) && !ac_bool ("Apt::Cmd::Disable-Script-Warning", 0))
        fputs ("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n", stderr);
    ac_at_work = 1;
    quiet = ac_number ("quiet", 0);
    simulate = GET ("Simulate");
    uris = GET ("Print-URIs");
    bos_pipe_as_given ();
    if (!cmd || strcmp (cmd, args.at[0]))
        fail (dp_text ("Invalid operation %s", args.at[0]));
    if (cdrom) {
        if (IS ("ident") || IS ("add")) {
            struct stat st;
            ac_default ("Acquire::cdrom::mount", "/media/cdrom/");
            char *mount = ac_dir ("Acquire::cdrom::mount");
            printf ("Using CD-ROM mount point %s\n", mount);
            if (!GET ("NoMount"))
                puts ("Mounting CD-ROM...");
            else if (stat (mount, &st))
                ac_say_errno ('E', dp_text ("Unable to stat the mount point %s", mount), "stat");
            ac_say ('E', "Failed to mount the cdrom.");
            fail ("No CD-ROM could be auto-detected or found using the default mount point.\n"
                  "You may try the --cdrom option to set the CD-ROM mount point.\n"
                  "See 'man apt-cdrom' for more information about the CD-ROM auto-detection and mount point.");
        }
        fail (dp_text ("Invalid operation %s", cmd));
    }
    if (mark && !(IS ("auto") || IS ("manual") || IS ("hold") || IS ("unhold") || IS ("install")
                  || IS ("remove") || IS ("deinstall") || IS ("purge") || !strncmp (cmd, "show", 4)))
        fail (dp_text ("Invalid operation %s", cmd));
    if (IS ("moo")) {
        puts ("                 (__) \n                 (oo) \n           /------\\/ \n          / |    ||   \n"
              "         *  /\\---/\\ \n            ~~   ~~   \n...\"Have you mooed today?\"...");
        ac_end (1);
    }
    ac_finish ();
    if (IS ("update")) {
        update ();
        ac_end (1);
    }
    int query = apt_style && (IS ("list") || IS ("show") || IS ("search"));
    if (!mark && simulate && (IS ("clean") || IS ("distclean") || IS ("dist-clean"))) {
        clean_preview ();
        ac_end (1);
    }
    if (!mark && !query && !IS ("download") && !IS ("install") && !IS ("reinstall") && !IS ("remove")
        && !IS ("autoremove") && !IS ("auto-remove") && !IS ("autopurge")
        && !(simulate && (IS ("autoclean") || IS ("auto-clean")))
        && !IS ("purge") && !IS ("upgrade") && !IS ("dist-upgrade") && !IS ("full-upgrade") && !IS ("check"))
        fail (dp_text ("Invalid operation %s", cmd));
    if (!mark && !query && !IS ("download")) {
        if (apt_style && simulate)
            puts ("");
        if (quiet < 2)
            puts ("Reading package lists...");
    }
    if (!mark && !query && !IS ("download") && !IS ("check") && !simulate && !uris && !GET ("Download-Only")) {
        if (strcmp (ac_file ("Dir::State::status"), "/var/lib/dpkg/status"))
            fail ("Cannot change packages with a nonstandard dpkg status file");
        lock_dir ("/var/lib/dpkg/", "lock-frontend");
        frontend_locked = 1;
    }
    if (mark && !simulate && (IS ("auto") || IS ("manual"))
        && !strcmp (ac_file ("Dir::State::extended_states"), "/var/lib/apt/extended_states"))
        lock_dir ("/var/lib/dpkg/", "lock-frontend");
    if (!al_open (0))
        ac_end (0);
    read_state ();
    if (mark)
        mark_packages ();
    else if (query)
        listing ();
    else if (IS ("download")) {
        if (args.count == 1)
            fail ("Handler silently failed");
        for (size_t i = 1; i < args.count; i++)
            select_package (args.at[i], 0);
    } else
        transaction ();
    ac_end (1);
}

int
apt_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, apt_main);
}

char *apt_doc[] = {
    "Inspect package lists and manage Debian packages.",
    "Use list, show, search or policy to inspect the cache.",
    "Use update, install, remove, purge or download with local repositories.",
    "Use -s to simulate changes and --print-uris to inspect downloads.",
    (char *) NULL
};
struct builtin apt_struct = {
    "apt", apt_builtin, BUILTIN_ENABLED, apt_doc, "apt [OPTION]... COMMAND [ARG]...", 0
};
