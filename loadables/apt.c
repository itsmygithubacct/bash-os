/* SPDX-License-Identifier: MIT */
/* Package front ends. The cache is rebuilt from the same records as apt-cache.
   All state, including mapped indexes, belongs to the command child. */
#include <config.h>
#include <sys/utsname.h>
#include "loadables.h"
#include "hex.h"
#include "run-apart.h"
#include "program-behind.h"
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
    { 'a', "all-versions", "APT::Cmd::All-Versions", AO_YES, " list " },
    { 'a', "all-versions", "APT::Cache::AllVersions", AO_YES, " show " },
    { 'v', "verbose", "APT::Cmd::List-Include-Summary", AO_YES, " list " },
    { 0, "installed", "APT::Cmd::Installed", AO_YES, " list " },
    { 0, "upgradable", "APT::Cmd::Upgradable", AO_YES, " list " },
    { 0, "manual-installed", "APT::Cmd::Manual-Installed", AO_YES, " list " },
    { 'n', "names-only", "APT::Cache::NamesOnly", AO_YES, " search " },
    { 'f', "full", "APT::Cache::ShowFull", AO_YES, " search " },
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
    "changelog", "edit-sources", "modernize-sources", "dselect-upgrade", "auto", "manual", "hold", "unhold", "deinstall", "minimize-manual", "add", "ident", NULL
};
static const char *cmd;
static int apt_style, mark, cdrom, quiet, simulate, uris;
static struct ac_words args;
static struct al_pkg **packages;
struct choice {
    int automatic, requested, remove, needed, saved, visited, early;
    struct al_ver *install, *want;
};
static struct choice *state;
#define ST(p) state[(p)->id]

static void clear_staging (void);
static void mark_needed (void);
static void discard_transfers (void);

static void __attribute__ ((noreturn))
fail (const char *what)
{
    clear_staging ();
    discard_transfers ();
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

/* Bytes below 10000, then units of 1000 with up to four digits. */
static char *
size_label (uint64_t bytes)
{
    static const char units[] = "kMGTPE";
    double value = bytes / 1000.0;
    int i = 0;
    if (bytes < 10000)
        return dp_text ("%llu B", (unsigned long long) bytes);
    for (; value >= 10000; i++)
        value /= 1000;
    return dp_text ("%.*f %cB", value < 100, value, units[i]);
}

/* A Packages entry without a positive size cannot supply an archive. */
static uint64_t
download_size (struct al_ver *v)
{
    struct al_place *r = origin (v);
    char *text = r ? al_field_text (r->text, "Size") : NULL;
    uint64_t size = text ? strtoull (text, NULL, 10) : 0;
    free (text);
    return size;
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

/* The version whose description speaks for P: the candidate, or without one
   the newest of a list, or the newest at all. */
static struct al_ver *
speaker (const struct al_pkg *p)
{
    struct al_ver *v = al_candidate (p);
    if (!v)
        for (v = p->versions; v && !origin (v); )
            v = v->next;
    return v ? v : p->versions;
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
    struct al_file *f = &al_files[v->places->file];
    uint64_t size = download_size (v);
    for (int i = 0; fields[i]; i++) {
        const char *key = fields[i], *value = i ? field (v, key) : al_name (v->pkg);
        if (!strcmp (key, "Installed-Size")) {
            uint64_t blocks = strtoull (value, NULL, 10);
            value = blocks ? size_label (blocks * 1024) : "unknown";
        }
        if (*value)
            printf ("%s: %s\n", key, value);
    }
    printf ("Download-Size: %s\n", size ? size_label (size) : "unknown");
    if (v == v->pkg->current)
        printf ("APT-Manual-Installed: %s\n", ST (v->pkg).automatic ? "no" : "yes");
    char *path = f->kind == AL_STATUS ? realpath (f->path, NULL) : NULL;
    printf ("APT-Sources: %s\n", path ? path : f->shown);
    const char *desc = description (al_candidate (v->pkg) ? v : speaker (v->pkg));
    if (*desc)
        printf ("Description: %s\n", desc);
    puts ("");
}

static void
show (void)
{
    struct ap_found found = ap_choose (args, ac_bool ("APT::Cache::AllVersions", 0));

    if (!found.named)
        fail ("No packages found");
    for (size_t i = 0; i < found.count; i++)
        show_record (found.at[i]);
    for (size_t i = 0; i < found.bare.count; i++)
        if (!i || found.bare.at[i] != found.bare.at[i - 1])
            printf ("Package: %s\nState: not a real package (virtual)\n", al_name (found.bare.at[i]));
    ap_say_found (found);
}

static int
in_status (const struct al_ver *v)
{
    for (const struct al_place *r = v->places; r; r = r->next)
        if (al_files[r->file].kind == AL_STATUS)
            return 1;
    return 0;
}

/* One line for V: name, suites, version, architecture and state. */
static void
list_line (struct al_ver *v, struct al_ver *best)
{
    struct al_pkg *p = v->pkg;
    int here = p->current == v, listed = 0;
    int up = p->current && best && al_compare (best->version, p->current->version) > 0;

    printf ("%s/", p->group->name);
    for (struct al_place *r = v->places; r; r = r->next)
        if (al_files[r->file].kind == AL_PACKAGES) {
            const char *suite = al_files[r->file].archive;
            printf ("%s%s", listed++ ? "," : "", suite ? suite : "unknown");
        }
    if (in_status (v))
        printf ("%snow", listed ? "," : "");
    printf (" %s %s", v->version, v->arch);
    if (here && up)
        printf (" [installed,upgradable to: %s]", best->version);
    else if (here)
        printf (" [installed%s]", !download_size (v) ? ",local" : !ST (p).needed ? ",auto-removable"
                : ST (p).automatic ? ",automatic" : "");
    else if (up && v == best)
        printf (" [upgradable from: %s]", p->current->version);
    else if (!p->current && p->state == DP_CONFIG_FILES)
        printf (" [residual-config]");
    putchar ('\n');
}

/* The description of P below its line: the first line of it, or all. */
static void
list_words (struct al_pkg *p, struct al_ver *best, int full)
{
    const char *words = best || p->current ? description (speaker (p)) : "(none)";

    fputs ("  ", stdout);
    for (; *words && (*words != '\n' || full); words++) {
        putchar (*words);
        if (*words == '\n')
            putchar (' ');
    }
    puts ("\n");
}

/* By name and architecture as one word, "name:arch". */
static int
by_label (const void *a, const void *b)
{
    const struct al_pkg *x = *(struct al_pkg *const *) a, *y = *(struct al_pkg *const *) b;
    const char *m = x->group->name, *n = y->group->name;
    while (*m && *m == *n)
        m++, n++;
    return *m == *n ? strcmp (x->arch, y->arch)
        : (unsigned char) (*m ? *m : ':') - (unsigned char) (*n ? *n : ':');
}

static void
list (void)
{
    int all = ac_bool ("APT::Cmd::All-Versions", 0), words = ac_bool ("APT::Cmd::List-Include-Summary", 0);
    int installed = ac_bool ("APT::Cmd::Installed", 0);
    int upgradable = !installed && ac_bool ("APT::Cmd::Upgradable", 0);
    int manual = !installed && !upgradable && ac_bool ("APT::Cmd::Manual-Installed", 0);

    int every = args.count == 1;
    struct ap_list found = { NULL, 0 };
    if (quiet < 2)
        puts ("Listing...");
    for (size_t k = 1; k < args.count && !ac_failed; k++) {
        const char *word = args.at[k];
        if (*word == '?' || *word == '~')
            ap_packages (word, &found, NULL);
        else if (!ap_simple (word))
            ac_say ('E', "%s", ap_syntax (word, 0, strlen (word), "Expected pattern"));
        if (ac_failed)
            args.count = k;             /* only the words before it count */
    }
    for (size_t k = 0; k < found.count; k++)
        ST (found.at[k]).requested = 1;
    free (found.at);
    qsort (packages, al_pkg_count, sizeof *packages, by_label);
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        struct al_ver *best = p->versions ? al_candidate (p) : NULL;
        struct al_ver *v = installed ? p->current : best ? best : p->versions;
        int hit = every || ST (p).requested;
        for (size_t k = 1; k < args.count && !hit; k++)
            hit = ap_simple (args.at[k]) && !fnmatch (args.at[k], p->group->name, FNM_CASEFOLD);
        if (!hit || !v || (manual && (!p->current || !best || ST (p).automatic))
            || (upgradable && (!p->current || !best || al_compare (best->version, p->current->version) <= 0)))
            continue;
        for (v = all ? p->versions : v; v; v = all ? v->next : NULL) {
            list_line (v, best);
            if (words)
                list_words (p, best, 0);
        }
        if (all)
            puts ("");
    }
}

static void
search (void)
{
    int names = ac_bool ("APT::Cache::NamesOnly", 0), full = ac_bool ("APT::Cache::ShowFull", 0);
    regex_t *patterns = xmalloc (args.count * sizeof *patterns);

    if (args.count == 1)
        fail ("You must give at least one search pattern");
    for (size_t i = 1; i < args.count; i++)
        if (regcomp (&patterns[i], args.at[i], REG_EXTENDED | REG_ICASE | REG_NOSUB))
            fail ("Regex compilation error");
    if (quiet < 2)
        puts ("Sorting...\nFull Text Search...");
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_pkg *p = packages[i];
        if (!p->versions || p != ap_main_package (p->group))
            continue;
        struct al_ver *best = al_candidate (p);
        const char *words = names ? "" : description (speaker (p));
        int hit = 1;
        for (size_t k = 1; k < args.count && hit; k++)
            hit = !regexec (&patterns[k], p->group->name, 0, NULL, 0)
                || (!names && !regexec (&patterns[k], words, 0, NULL, 0));
        if (!hit)
            continue;
        list_line (best ? best : p->versions, best);
        list_words (p, best, full);
    }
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

#include "apt-acquire.h"

/* sqv accepts a signature made before a key expired. Require a currently
   usable certificate too. Ask GnuPG to interpret the self-signatures on
   precisely the selected rings without consulting a user's trust database.
   Treat a questionable signing subkey conservatively as sqv reports the
   primary certificate fingerprint, not always the signing subkey. */
static int
live_signer (FILE *signers, struct ac_words keys)
{
    struct ac_words args = { 0 }, live = { 0 }, rejected = { 0 };
    const char *options[] = { "/usr/bin/gpg", "--no-options", "--batch", "--no-keyring",
        "--no-autostart", "--no-auto-key-retrieve", "--trust-model", "always",
        "--homedir", scratch, "--with-colons", "--show-keys", NULL };
    for (int i = 0; options[i]; i++)
        ac_push (&args, options[i]);
    for (size_t i = 0; i < keys.count; i++)
        ac_push (&args, keys.at[i]);
    FILE *info = tmpfile ();
    if (!info)
        return 0;
    pid_t child = fork ();
    if (!child) {
        if (dup2 (fileno (info), STDOUT_FILENO) < 0)
            _exit (1);
        char *env[] = { "LC_ALL=C", NULL };
        execve (args.at[0], args.at, env);
        _exit (1);
    }
    int rc;
    if (child < 0 || waitpid (child, &rc, 0) != child || rc)
        return 0;
    rewind (info);
    char line[16384], *primary = NULL;
    int bad = 0, fingerprint = 0;
    while (fgets (line, sizeof line, info)) {
        if (!strchr (line, '\n'))
            return 0;
        char *rest = line, *f[12];
        for (int i = 0; i < 12; i++)
            f[i] = strsep (&rest, ":");
        if (!strcmp (f[0], "pub") || !strcmp (f[0], "sub")) {
            if (!f[11])
                return 0;
            int invalid = strpbrk (f[1], "reid") != NULL || strchr (f[11], 'D')
                || (*f[6] && strtoll (f[6], NULL, 10) <= time (NULL));
            fingerprint = !strcmp (f[0], "pub");
            if (fingerprint) {
                primary = NULL;
                bad = invalid;
            } else if (invalid && primary && strpbrk (f[11], "sS"))
                ac_push_new (&rejected, primary);
        } else if (fingerprint && !strcmp (f[0], "fpr")) {
            if (!f[9] || !*f[9])
                return 0;
            primary = strdup (f[9]);
            ac_push_new (bad ? &rejected : &live, primary);
            fingerprint = 0;
        }
    }
    if (ferror (info))
        return 0;
    fclose (info);
    rewind (signers);
    while (fgets (line, sizeof line, signers)) {
        line[strcspn (line, "\r\n")] = 0;
        int ok = 0;
        for (size_t i = 0; i < live.count; i++)
            ok |= !strcasecmp (line, live.at[i]);
        for (size_t i = 0; i < rejected.count; i++)
            if (!strcasecmp (line, rejected.at[i]))
                ok = 0;
        if (ok)
            return 1;
    }
    return 0;
}

/* sqv checks key and signature validity using Debian's crypto policy.
   gpgv also reports expired and revoked keys on its machine-readable fd,
   including cases where the process exit code alone would accept them. */
static void
verify_release (const struct al_source *s, FILE **input, const char *signature)
{
    struct ac_words keys = keyrings (s), w = { 0 };
    int sqv = bos_program_behind ("/usr/bin/sqv") && bos_program_behind ("/usr/bin/gpg");
    if (!sqv && !bos_program_behind ("/usr/bin/gpgv"))
        fail ("Repository verification needs sqv with gpg, or gpgv. No indexes were accepted.");
    FILE *status = tmpfile ();
    char *output = work_file (".verified");
    if (!status)
        fail ("Unable to check repository signature");
    ac_push (&w, sqv ? "/usr/bin/sqv" : "/usr/bin/gpgv");
    for (size_t i = 0; i < keys.count; i++) {
        ac_push (&w, "--keyring");
        ac_push (&w, keys.at[i]);
    }
    if (!sqv)
        ac_push (&w, "--status-fd=1");
    if (!signature) {
        if (sqv)
            ac_push (&w, "--cleartext");
        ac_push (&w, "--output");
        ac_push (&w, output);
    } else {
        if (sqv)
            ac_push (&w, "--signature-file");
        ac_push (&w, signature);
    }
    ac_push (&w, "/proc/self/fd/0");
    pid_t child = fork ();
    if (!child) {
        if (dup2 (fileno (*input), 0) < 0 || dup2 (fileno (status), 1) < 0)
            _exit (1);
        char *env[] = { "LC_ALL=C", "SEQUOIA_CRYPTO_POLICY=/usr/share/apt/default-sequoia.config", NULL };
        execve (w.at[0], w.at, env);
        _exit (1);
    }
    int rc;
    if (child < 0 || waitpid (child, &rc, 0) != child || rc)
        fail ("The repository signature could not be verified.");
    if (sqv && !live_signer (status, keys))
        fail ("No current, unrevoked signing key was found for this repository.");
    if (!sqv) {
        char line[4096];
        int valid = 0;
        rewind (status);
        while (fgets (line, sizeof line, status)) {
            if (strncmp (line, "[GNUPG:] ", 9) || !strchr (line, '\n'))
                fail ("Invalid verifier status");
            char *tag = line + 9;
            if (!strncmp (tag, "VALIDSIG ", 9)) {
                struct ac_words f = al_words ((struct al_text) { tag, strlen (tag) });
                if (f.count < 10 || (strcmp (f.at[8], "8") && strcmp (f.at[8], "9") && strcmp (f.at[8], "10")))
                    fail ("Weak or unknown digest on Release signature");
                valid++;
            } else if (strstr (tag, "EXP") || strstr (tag, "REV") || strstr (tag, "BADSIG")
                       || strstr (tag, "ERRSIG") || strstr (tag, "NODATA"))
                fail ("Bad, expired or revoked repository signature");
        }
        if (ferror (status) || !valid)
            fail ("No valid repository signature");
    }
    fclose (status);
    if (!signature) {
        fclose (*input);
        *input = fopen (output, "rb");
        if (!*input)
            fail ("Cannot read verified Release metadata");
    }
}

struct release_info {
    struct al_text text;
    const char *path, *signature;
    int clear, checked;
};
static struct release_info *releases;

static struct al_text
release_text (const struct al_source *s)
{
    if (!releases) {
        releases = calloc (al_source_count, sizeof *releases);
        if (!releases)
            fail ("Out of memory");
    }
    struct release_info *r = releases + (s - al_sources);
    if (r->checked)
        return r->text;
    const char *base = source_base (s);
    int trust = al_yes (s->trusted, -1);
    for (size_t i = 0; i < al_source_count; i++) {
        struct al_source *other = &al_sources[i];
        if (!strcmp (s->uri, other->uri) && !strcmp (s->dist, other->dist)
            && (trust != al_yes (other->trusted, -1)
                || strcmp (s->signed_by ? s->signed_by : "", other->signed_by ? other->signed_by : "")))
            fail ("Conflicting values set for repository authentication");
    }
    if (trust == 0 || (network_uri (base) && trust == 1))
        fail ("Unsigned network repositories and explicitly untrusted sources require system APT");
    char *cached = dp_text ("%s%s", ac_dir ("Dir::State::lists"), al_file_name (base));
    const char *path = transfer (dp_text ("%sInRelease", base), ".in", dp_text ("%sInRelease", cached), 16777216);
    int clear = path && !access (path, F_OK);
    if (!clear) {
        path = transfer (dp_text ("%sRelease", base), ".rel", dp_text ("%sRelease", cached), 16777216);
        if (path && !access (path, F_OK) && trust != 1) {
            r->signature = transfer (dp_text ("%sRelease.gpg", base), ".sig", NULL, 1048576);
            if (!r->signature || access (r->signature, R_OK))
                fail ("The repository is not signed.");
        }
    }
    FILE *in = path ? fopen (path, "rb") : NULL;
    if (!in) {
        if (trust == 1 && path && errno == ENOENT && !clear) {
            r->checked = 1;
            return r->text;
        }
        fail (dp_text ("The repository '%s %s Release' does not have a Release file.", s->uri, s->dist));
    }
    r->clear = clear;
    /* Authenticate and publish the very same bytes even if a file:
       repository changes while the verifier is running. */
    r->path = work_file (".metadata");
    FILE *snapshot = fopen (r->path, "w+ex");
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
    if (r->signature) {
        const char *copy = work_file (".signature");
        FILE *sig = fopen (r->signature, "rb"), *out = fopen (copy, "wex");
        if (!sig || !out)
            fail ("Cannot read detached signature");
        total = 0;
        while ((n = fread (buffer, 1, sizeof buffer, sig))) {
            total += n;
            if (total > 1048576 || fwrite (buffer, 1, n, out) != n)
                fail ("Invalid detached signature");
        }
        if (!total || ferror (sig) || fclose (out))
            fail ("Invalid detached signature");
        fclose (sig);
        r->signature = copy;
    }
    if (trust != 1)
        verify_release (s, &snapshot, r->signature);
    struct stat st;
    if (fstat (fileno (snapshot), &st) || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024
        || fseek (snapshot, 0, SEEK_SET))
        fail ("Invalid Release file");
    char *data = xmalloc (st.st_size + 1);
    if (fread (data, 1, st.st_size, snapshot) != (size_t) st.st_size || memchr (data, 0, st.st_size))
        fail ("Invalid Release file");
    fclose (snapshot);
    struct al_text text = { data, st.st_size };
    if (clear && trust == 1 && !al_unsign (path, &text))
        fail ("Malformed InRelease");
    size_t at = 0;
    struct al_text key, value, all;
    int validity = 0, dates = 0, hashes = 0;
    while (at < text.n) {
        if (al_next_field (text, &at, &key, &value, &all) <= 0)
            fail ("Malformed Release metadata");
        validity += al_is (key, "Valid-Until");
        dates += al_is (key, "Date");
        hashes += al_is (key, "SHA256");
    }
    if (dates > 1 || validity > 1 || hashes != 1)
        fail ("Ambiguous Release metadata or missing SHA256 checksums");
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
    r->checked = 1;
    return r->text = text;
}

struct index_digest {
    const char *hash;
    uint64_t size;
};

static struct index_digest
index_digest (struct al_text release, const char *name)
{
    if (!release.at)
        return (struct index_digest) { 0 };
    char *lines = al_field_text (release, "SHA256"), *save;
    struct index_digest result = { 0 };
    if (!lines)
        return result;
    for (char *line = strtok_r (lines, "\n", &save); line; line = strtok_r (NULL, "\n", &save)) {
        char *pos, *hash = strtok_r (line, " \t", &pos);
        char *length = strtok_r (NULL, " \t", &pos), *file = strtok_r (NULL, " \t", &pos);
        if (!file || strcmp (file, name))
            continue;
        if (result.hash || strlen (hash) != 64 || strspn (hash, "0123456789abcdefABCDEF") != 64
            || strspn (length, "0123456789") != strlen (length))
            fail ("Invalid Release checksum");
        result.hash = hash;
        result.size = strtoull (length, NULL, 10);
    }
    return result;
}

static void
check_digest (struct index_digest want, const char *data, size_t size)
{
    unsigned char digest[32];
    char hex[65];
    if (!want.hash || want.size != size || mbedtls_sha256 ((const unsigned char *) data, size, digest, 0))
        fail ("Missing or incorrect SHA256 index checksum");
    bos_hex_text (digest, sizeof digest, hex);
    if (strcasecmp (want.hash, hex))
        fail ("Hash Sum mismatch");
}

static void
check_index (const struct al_source *s, const char *name, const char *data, size_t size)
{
    struct al_text release = release_text (s);
    if (release.at)
        check_digest (index_digest (release, name), data, size);
}

struct index_job {
    const struct al_source *source;
    const char *base, *name, *output;
    int optional;
};
static struct index_job *jobs_to_fetch;
static size_t njobs;
static struct ac_words pending_files, destinations;

static const char *
pending (const char *uri)
{
    char *path = work_file (".ready");
    ac_push (&pending_files, path);
    ac_push (&destinations, dp_text ("%s%s", ac_dir ("Dir::State::lists"), al_file_name (uri)));
    return path;
}

static void
queue_metadata (const char *base, const char *name, const char *path)
{
    const char *data;
    size_t size;
    struct stat st;
    if (!path)
        return;
    if (!al_load (path, &data, &size, &st))
        fail ("Cannot read repository metadata");
    const char *dest = pending (dp_text ("%s%s", base, name));
    char *tmp;
    FILE *out = temporary (dest, &tmp);
    fwrite (data, 1, size, out);
    publish (out, tmp, dest);
}

static void
index_file (const struct al_source *s, const char *base, const char *name, int optional)
{
    char *uri = dp_text ("%s%s", base, name);
    if (uris) {
        printf ("'%s.xz' %s 0 \n", uri, al_file_name (uri));
        return;
    }
    if (njobs >= 4096)
        fail ("Too many index targets");
    jobs_to_fetch = xrealloc (jobs_to_fetch, (njobs + 1) * sizeof *jobs_to_fetch);
    jobs_to_fetch[njobs++] = (struct index_job) { s, base, name, pending (uri), optional };
}

static void
get_index (const struct index_job *job)
{
    const struct al_source *s = job->source;
    const char *base = job->base, *name = job->name;
    struct al_text release = release_text (s);
    struct index_digest plain = index_digest (release, name);
    int by_hash = release.at && al_yes (al_field_text (release, "Acquire-By-Hash"), 0)
        && ac_bool ("Acquire::By-Hash", 1);
    const char *suffixes[] = { ".xz", ".zst", ".gz", ".bz2", ".lz4", "", NULL };
    for (int i = 0; suffixes[i]; i++) {
        const char *suffix = suffixes[i];
        char *filename = dp_text ("%s%s", name, suffix);
        struct index_digest want = index_digest (release, filename);
        if (release.at && !want.hash)
            continue;
        if (want.size > 1073741824 || plain.size > 1073741824)
            fail ("Index is too large");
        const char *src = NULL;
        if (by_hash && want.hash) {
            const char *slash = strrchr (name, '/');
            char *uri = dp_text ("%s%.*sby-hash/SHA256/%s", base, slash ? (int) (slash + 1 - name) : 0,
                                name, want.hash);
            src = transfer (uri, suffix, NULL, want.size);
        }
        if (!src || access (src, R_OK))
            src = transfer (dp_text ("%s%s", base, filename), suffix, NULL, want.size);
        if (!src || access (src, R_OK))
            continue;
        struct stat st;
        size_t size;
        const char *data;
        if (stat (src, &st) || !S_ISREG (st.st_mode) || st.st_size > 1073741824)
            fail ("Invalid package index");
        if (want.hash && *suffix) {
            int fd = open (src, O_RDONLY | O_CLOEXEC);
            void *map = fd < 0 ? MAP_FAILED : mmap (NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (map == MAP_FAILED)
                fail ("Cannot read compressed package index");
            check_digest (want, map, st.st_size);
            munmap (map, st.st_size);
            close (fd);
        }
        if (!al_load (src, &data, &size, &st))
            fail (dp_text ("Unable to read %s", src));
        check_index (s, name, data, size);
        char *tmp;
        FILE *out = temporary (job->output, &tmp);
        fwrite (data, 1, size, out);
        publish (out, tmp, job->output);
        if (quiet < 2)
            printf ("Get:%zu %s %s %s [%zu B]\n", (size_t) (job - jobs_to_fetch) + 1, s->uri, s->dist, name, size);
        return;
    }
    if (!job->optional || plain.hash)
        fail (dp_text ("Failed to fetch %s%s", base, name));
}

/* Workers write only into the private directory. Reap the entire batch on
   a failed transfer. Nothing is published until every checksum passes. */
static void
fetch_indexes (void)
{
    for (size_t first = 0; first < njobs; ) {
        pid_t children[4];
        int n = 0, bad = 0;
        fflush (stdout);
        while (n < 4 && first < njobs) {
            pid_t child = fork ();
            if (!child) {
                get_index (&jobs_to_fetch[first]);
                ac_end (1);
            }
            if (child < 0) {
                bad = 1;
                break;
            }
            children[n++] = child;
            first++;
        }
        while (n) {
            int status;
            pid_t child = children[--n];
            bad |= waitpid (child, &status, 0) != child || status;
        }
        if (bad)
            fail ("Could not acquire all indexes. The previous lists were retained.");
    }
    for (size_t i = 0; i < pending_files.count; i++) {
        if (access (pending_files.at[i], F_OK) && errno == ENOENT)
            continue; /* optional binary-all */
        if (rename (pending_files.at[i], destinations.at[i]))
            fail ("Unable to publish verified package lists");
    }
    discard_transfers ();
}

static void
update (void)
{
    if (args.count > 1)
        fail ("The update command takes no arguments");
    if (!al_read_sources ())
        ac_end (0);
    if (!uris) {
        if (ac_list ("APT::Update::Pre-Invoke").count || ac_list ("APT::Update::Post-Invoke").count
            || ac_list ("APT::Update::Post-Invoke-Success").count)
            fail ("Configured update hooks require the system APT frontend");
        refreshing = 1;
        const char *dir = ac_dir ("Dir::State::lists");
        mkdir (dir, 0755);
        lock_dir (dir, "lock");
    }
    for (size_t i = 0; i < al_source_count; i++) {
        struct al_source *s = &al_sources[i];
        char *base = source_base (s);
        if (uris)
            printf ("'%sInRelease' %sInRelease 0 \n", base, al_file_name (base));
        else {
            release_text (s);
            struct release_info *r = &releases[i];
            queue_metadata (base, r->clear ? "InRelease" : "Release", r->path);
            queue_metadata (base, "Release.gpg", r->signature);
        }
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
    if (!uris)
        fetch_indexes ();
    if (!uris && quiet < 2)
        puts ("Reading package lists...");
}

/* Do not expose a partially verified set of downloads. */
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

static void
finish_downloads (const char *dir)
{
    for (size_t i = 0; i < staged.count; i++) {
        const char *name = strrchr (staged.at[i], '/');
        if (!name || rename (staged.at[i], dp_text ("%s%s", dir, name + 1)))
            fail ("Could not store verified archive");
    }
    clear_staging ();
}

static void
verified_download (const char *uri, const char *name, const char *hash, const char *size, int download)
{
    if (!staging) {
        staging = mkdtemp (dp_text ("%sapt.XXXXXX", download ? "./" : ac_dir ("Dir::Cache::archives")));
        if (!staging)
            fail ("Could not create archive staging directory");
    }
    char *dest = dp_text ("%s/%s", staging, name), *tmp;
    const char *path = transfer (uri, ".deb", NULL, strtoull (size, NULL, 10));
    FILE *in = path ? fopen (path, "rb") : NULL;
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
        bos_hex_text (sum, sizeof sum, hex);
    if (bad || total != strtoull (size, NULL, 10) || strcasecmp (hash, hex)) {
        fclose (out);
        unlink (tmp);
        fail (dp_text ("Failed to fetch %s  Hash Sum mismatch", uri));
    }
    publish (out, tmp, dest);
    ac_push_new (&staged, dest);
}

static void
source_package (char *spec)
{
    size_t len = strcspn (spec, "=/");
    char *name = strndup (spec, len);
    struct al_text best = { 0 };
    struct al_file *index = NULL;
    const char *version = NULL;
    for (size_t i = 0; i < al_file_count; i++) {
        struct al_file *f = &al_files[i];
        if (f->kind != AL_SOURCES)
            continue;
        size_t pos = 0;
        struct al_text text = { f->data, f->size }, record;
        while (al_paragraph (text, &pos, &record)) {
            if (!al_is (al_field (record, "Package"), name))
                continue;
            const char *v = al_field_text (record, "Version");
            if (!v || (spec[len] == '=' && strcmp (spec + len + 1, v))
                || (spec[len] == '/' && (!f->archive || strcmp (spec + len + 1, f->archive))))
                continue;
            if (!version || al_compare (v, version) > 0) {
                best = record;
                version = v;
                index = f;
            }
        }
    }
    if (!index)
        fail (dp_text ("Unable to find a source package for %s", spec));
    const struct al_source *s = index->source;
    char *directory = al_field_text (best, "Directory");
    struct ac_words files = al_words (al_field (best, "Checksums-Sha256"));
    if (!directory || *directory == '/' || strstr (directory, "..") || strpbrk (directory, "%?#\r\n")
        || !files.count || files.count % 3)
        fail ("Invalid source record or missing SHA256 checksums");
    if (!uris)
        check_index (s, index->flat ? "Sources" : dp_text ("%s/source/Sources", index->component),
                     index->data, index->size);
    for (size_t i = 0; i < files.count; i += 3) {
        char *hash = files.at[i], *size = files.at[i + 1], *file = files.at[i + 2];
        if (!isalnum ((unsigned char) *file) || strpbrk (file, "/%?#\\") || strlen (hash) != 64
            || strspn (size, "0123456789") != strlen (size))
            fail ("Invalid source package filename or checksum");
        char *uri = dp_text ("%s%s/%s", s->uri, directory, file);
        if (uris)
            printf ("'%s' %s %s SHA256:%s\n", uri, file, size, hash);
        else
            verified_download (uri, file, hash, size, 1);
    }
}

/* Only remove archive files from the configured cache. Never walk through
   a symlink to a directory, and retain any file autoclean cannot classify. */
static void
clean_archives (int automatic)
{
    const char *path = ac_dir ("Dir::Cache::archives");
    if (!strcmp (path, "/") || !*ac_find ("Dir::Cache::archives", ""))
        fail ("Invalid archive cache directory");
    if (!simulate)
        lock_dir (path, "lock");
    for (int partial = 0; partial <= 1; partial++) {
        char *dir = dp_text ("%s%s", path, partial ? "partial" : "");
        int fd = open (dir, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 && errno == ENOENT)
            continue;
        DIR *in = fd < 0 ? NULL : fdopendir (fd);
        if (!in)
            fail ("Cannot read archive cache");
        struct dirent *e;
        while ((e = readdir (in))) {
            const char *file = e->d_name;
            size_t n = strlen (file);
            struct stat st;
            if (n <= 4 || strcmp (file + n - 4, ".deb") || fstatat (fd, file, &st, AT_SYMLINK_NOFOLLOW)
                || !S_ISREG (st.st_mode))
                continue;
            if (automatic) {
                char *copy = strndup (file, n - 4), *name = strsep (&copy, "_");
                char *version = strsep (&copy, "_");
                if (!version || !copy || !*copy || dp_bad_name (name))
                    continue;
                struct al_pkg *p = lookup (dp_text ("%s:%s", name, copy));
                struct al_ver *v = p ? p->versions : NULL;
                for (; v; v = v->next)
                    if (!strcmp (v->version, al_unquote (version))
                        && (origin (v) || (v == p->current && !ac_bool ("APT::Clean-Installed", 1))))
                        break;
                if (v)
                    continue;
                printf ("Del %s %s [%s]\n", name, version, size_label (st.st_size));
            }
            if (!simulate && unlinkat (fd, file, 0))
                fail (dp_text ("Cannot remove cached archive %s", file));
        }
        closedir (in);
    }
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
    verified_download (uri, name, hash, size, download);
    uint64_t total = strtoull (size, NULL, 10);
    if (quiet < 2)
        printf ("Get:1 %.*s %s %s %s [%s]\n", (int) strlen (s->uri) - 1, s->uri, s->dist,
                al_name (v->pkg), v->version, size_label (total));
    return name;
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

static int essential (struct al_pkg *);

static struct al_ver *
available (struct al_pkg *p)
{
    if (ST (p).remove)
        return NULL;
    if (ST (p).want)
        return ST (p).want;
    return held (p) ? p->current : al_candidate (p);
}

/* A versioned dependency on a virtual package is matched against the
   version on Provides, not against the provider's package version. */
static struct al_ver *
provider (struct al_pkg *p, int op, const char *version)
{
    struct al_ver *best = NULL;
    for (struct al_provide *pr = p->provided; pr; pr = pr->next_reverse) {
        struct al_ver *v = pr->owner;
        if (available (v->pkg) != v || !al_op_holds (pr->version, op, version))
            continue;
        if (ST (v->pkg).requested)
            return v;
        if (!best || al_priority (v) > al_priority (best)
            || (al_priority (v) == al_priority (best) && strcmp (al_name (v->pkg), al_name (best->pkg)) < 0))
            best = v;
    }
    return best;
}

static void
drop_package (struct al_pkg *p)
{
    if (ST (p).remove)
        return;
    if (ST (p).install || ST (p).requested || held (p) || essential (p))
        fail ("Unable to correct problems, you have held broken packages.");
    if (p->current) {
        ST (p).remove = 1;
        order[count++] = p;
        removals++;
    }
}

static void schedule (struct al_ver *, unsigned);

static void
resolve_conflict (struct al_pkg *p, struct al_dep *d, unsigned depth)
{
    struct al_pkg *other = d->target;
    struct al_ver *v = planned (other);
    if (other != p && v && al_op_holds (v->version, d->op, d->version)) {
        struct al_ver *candidate = available (other);
        if (candidate && !al_op_holds (candidate->version, d->op, d->version))
            schedule (candidate, depth + 1);
        else if (ST (p).requested && ST (other).want && !d->version) {
            char *selected = dp_text ("%s:%s=%s", other->group->name, other->arch, ST (other).want->version);
            char *source = dp_text ("%s:%s", p->group->name, p->arch);
            ac_say ('E', "Unable to correct problems, you have held broken packages.");
            fail (dp_text ("The following information from --solver 3.0 may provide additional context:\n"
                           "Unable to satisfy dependencies. Reached two conflicting decisions:\n"
                           "1. %s is selected %s\n2. %s is not selected for install because:\n"
                           "   1. %s=%s is selected %s\n   2. %s %s %s\n      [selected %s]",
                           selected, other->current ? "as an upgrade" : "for install", selected,
                           source, d->owner->version, p->current ? "as an upgrade" : "for install",
                           source, al_dep_names[d->type], al_name (other), source));
        } else
            drop_package (other);
    }
    for (struct al_provide *pr = other->provided; pr; pr = pr->next_reverse)
        if (pr->owner->pkg != p && planned (pr->owner->pkg) == pr->owner
            && al_op_holds (pr->version, d->op, d->version))
            drop_package (pr->owner->pkg);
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
        if (d->type == AD_CONFLICTS || d->type == AD_BREAKS) {
            resolve_conflict (p, d, depth);
            continue;
        }
        int soft = (d->type == AD_RECOMMENDS && ac_bool ("APT::Install-Recommends", 1))
            || (d->type == AD_SUGGESTS && ac_bool ("APT::Install-Suggests", 0));
        if (!soft && d->type != AD_DEPENDS && d->type != AD_PREDEPENDS)
            continue;
        struct al_ver *choice = NULL;
        int ok = 0;
        for (;;) {
            ok |= satisfies (d);
            struct al_ver *candidate = available (d->target);
            if (!choice && candidate && al_op_holds (candidate->version, d->op, d->version))
                choice = candidate;
            if (!choice)
                choice = provider (d->target, d->op, d->version);
            if (!d->either || !d->next)
                break;
            d = d->next;
        }
        if (!ok) {
            if (!choice && soft)
                continue;
            if (!choice)
                fail ("Unable to correct problems, you have held broken packages.");
            schedule (choice, depth + 1);
        }
    }
    for (struct al_dep *d = p->reverse; d; d = d->next_reverse)
        if ((d->type == AD_CONFLICTS || d->type == AD_BREAKS) && d->owner->pkg != p
            && planned (d->owner->pkg) == d->owner && al_op_holds (v->version, d->op, d->version))
            drop_package (d->owner->pkg);
    if (!ST (p).requested && !p->current) {
        ST (p).automatic = 1;
        extras++;
    }
    if (p->current)
        upgrades++;
    else
        installs++;
    order[count++] = p;
}

/* Follow reverse dependencies until removing another package would not
   break a previously satisfied group of alternatives. */
static void
reverse_removals (void)
{
    for (size_t i = 0; i < count; i++) {
        struct al_pkg *p = order[i];
        if (!ST (p).remove)
            continue;
        for (struct al_dep *r = p->reverse; r; r = r->next_reverse) {
            struct al_pkg *owner = r->owner->pkg;
            if (planned (owner) != r->owner || (r->type != AD_DEPENDS && r->type != AD_PREDEPENDS))
                continue;
            int ok = 0, relevant = 0;
            for (struct al_dep *d = r->owner->deps; d; d = d->next) {
                relevant |= d == r;
                ok |= satisfies (d);
                if (!d->either) {
                    if (relevant && !ok)
                        drop_package (owner);
                    relevant = ok = 0;
                }
            }
        }
    }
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
            ST (p).remove = 1;
            order[count++] = p;
            removals++;
        }
        return;
    }
    struct al_ver *v = al_candidate (p);
    if (word[n]) {
        const char *want = word + n + 1;
        v = ap_version (p, word[n], want);
        if (!v && !IS ("download") && quiet < 2)
            printf ("Package %s is not available, but is referred to by another package.\n"
                    "This may mean that the package is missing, has been obsoleted, or\n"
                    "is only available from another source\n\n", name);
        if (!v)
            fail (dp_text ("Version '%s' for '%s' was not found", want, name));
    }
    if (!v && !word[n] && p->provided) {
        v = provider (p, AO_ANY, NULL);
        if (v)
            p = v->pkg;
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
    if (v == p->current && (IS ("reinstall") || GET ("ReInstall")) && !download_size (v)) {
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
        }
        return;
    }
    if (!p->current && GET ("Only-Upgrade")) {
        printf ("Skipping %s, it is not installed and only upgrades are requested.\n", name);
        return;
    }
    if (ST (p).want && ST (p).want != v)
        fail ("Conflicting versions requested");
    ST (p).want = v;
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

/* Install pre-dependencies before unpacking their consumers. Independent
   packages are visited in name order. A cycle of ordinary dependencies
   needs only one unpack and configure per member. */
static void
visit_plan (struct al_pkg *p, struct al_pkg **sorted, size_t *used, unsigned depth, int early)
{
    struct al_ver *v = ST (p).install;
    if (!v)
        return;
    ST (p).early |= early;
    if (ST (p).visited)
        return;
    if (depth > 512)
        fail ("Too many nested dependencies");
    ST (p).visited = 1;
    for (struct al_dep *d = v->deps; d; d = d->next) {
        if (d->type != AD_PREDEPENDS && d->type != AD_DEPENDS)
            continue;
        int before = early || d->type == AD_PREDEPENDS;
        if (ST (d->target).install)
            visit_plan (d->target, sorted, used, depth + 1, before);
        for (struct al_provide *pr = d->target->provided; pr; pr = pr->next_reverse)
            if (ST (pr->owner->pkg).install == pr->owner)
                visit_plan (pr->owner->pkg, sorted, used, depth + 1, before);
    }
    sorted[(*used)++] = p;
}

static void
sort_plan (void)
{
    struct al_pkg **sorted = xmalloc ((count + 1) * sizeof *sorted);
    size_t used = 0;
    for (size_t i = 0; i < al_pkg_count; i++)
        if (ST (packages[i]).install && essential (packages[i]))
            visit_plan (packages[i], sorted, &used, 0, 1);
    for (size_t i = 0; i < al_pkg_count; i++)
        if (ST (packages[i]).remove)
            sorted[used++] = packages[i];
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_ver *v = ST (packages[i]).install;
        for (struct al_dep *d = v ? v->deps : NULL; d; d = d->next)
            if (d->type == AD_PREDEPENDS && ST (d->target).install)
                visit_plan (packages[i], sorted, &used, 0, 0);
    }
    for (size_t i = 0; i < al_pkg_count; i++)
        visit_plan (packages[i], sorted, &used, 0, 0);
    if (used != count)
        fail ("Inconsistent package plan");
    order = sorted;
}

static void
simulate_order (void)
{
    sort_plan ();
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
            if (pass && ST (p).early)
                continue;
            struct al_place *r = origin (v);
            struct al_file *f = r ? &al_files[r->file] : NULL;
            printf ("%s %s", pass ? "Conf" : "Inst", al_name (p));
            if (!pass && p->current)
                printf (" [%s]", p->current->version);
            char *details = dp_text (" (%s %s%s%s [%s])", v->version, f && f->origin ? f->origin : "",
                                     f && f->archive ? ":" : "", f && f->archive ? f->archive : "localhost", v->arch);
            puts (details);
            if (!pass && ST (p).early)
                printf ("Conf %s%s\n", al_name (p), details);
        }
}

static int
essential (struct al_pkg *p)
{
    return p->current && (al_yes (field (p->current, "Essential"), 0)
                          || al_yes (field (p->current, "Protected"), 0));
}

static int
by_newest (const void *a, const void *b)
{
    const struct al_ver *x = *(struct al_ver *const *) a, *y = *(struct al_ver *const *) b;
    return al_compare (y->version, x->version);
}

/* Patterns for what belongs to a kernel that stays: the running one and the
   newest, until KernelCount versions are kept. Values below two protect
   all installed image versions. */
static void
spare_kernels (struct ac_words *names)
{
    static const char image[] = "linux-image-";
    static const char *const usual[] = { "linux-.*", "kfreebsd-.*", "gnumach-.*", ".*-modules", ".*-kernel" };
    struct ac_words kinds = ac_list ("APT::VersionedKernelPackages"), kept = { NULL, 0 };
    struct al_ver **found = xmalloc ((al_pkg_count + 1) * sizeof *found);
    const char *last = NULL, *own = NULL;
    struct utsname host;
    size_t count = 0;
    int versions = 0, limit = ac_number ("APT::NeverAutoRemove::KernelCount", 2);

    if (!kinds.count)
        for (size_t i = 0; i < sizeof usual / sizeof *usual; i++)
            ac_push (&kinds, usual[i]);
    if (uname (&host) < 0)
        fail ("Cannot determine the running kernel");
    ac_push (&kept, host.release);
    for (size_t i = 0; i < al_pkg_count; i++) {
        const char *name = packages[i]->group->name;
        size_t n = strlen (name);
        if (!packages[i]->current || strncmp (name, image, sizeof image - 1)
            || !isdigit ((unsigned char) name[sizeof image - 1]) || !strcmp (name + n - 4, "-dbg"))
            continue;
        found[count++] = packages[i]->current;
        if (!strcmp (name + sizeof image - 1, host.release))
            own = packages[i]->current->version, versions = 1;
    }
    qsort (found, count, sizeof *found, by_newest);
    for (size_t i = 0; i < count; i++) {
        int other = !own || al_compare (own, found[i]->version);
        if (other && (!last || al_compare (last, found[i]->version))) {
            if (limit >= 2 && versions == limit)
                continue;
            versions++;
            last = found[i]->version;
        }
        ac_push (&kept, found[i]->pkg->group->name + sizeof image - 1);
    }
    for (size_t i = 0; i < kept.count; i++) {
        char *quoted = xmalloc (2 * strlen (kept.at[i]) + 1), *out = quoted;
        for (const char *in = kept.at[i]; *in; in++) {
            if (!isalnum ((unsigned char) *in) && *in != '-')
                *out++ = '\\';
            *out++ = *in;
        }
        *out = 0;
        for (size_t k = 0; k < kinds.count; k++)
            ac_push (names, dp_text ("^%s-%s$", kinds.at[k], quoted));
        free (quoted);
    }
    free (found);
}

/* One that stays without being needed: asked for, essential, held, or spared
   by the settings. */
static int
stays (struct al_pkg *p, const regex_t *spared, size_t count)
{
    struct al_ver *v = p->current;
    if (!ST (p).automatic || held (p) || essential (p) || ST (p).install
        || (v && (v->importance == 1 || al_yes (field (v, "Important"), 0))))
        return 1;
    for (size_t i = 0; i < count; i++)
        if (!regexec (&spared[i], p->group->name, 0, NULL, 0))
            return 1;
    return 0;
}

static void
retain (struct al_pkg **queue, size_t *end, struct al_pkg *p)
{
    if (planned (p) && !ST (p).needed) {
        ST (p).needed = 1;
        queue[(*end)++] = p;
    }
}

/* Mark what stays and, in turn, every installed package that fulfils one of
   its relations, all alternatives and providers included. */
static void
mark_needed (void)
{
    struct al_pkg **queue = xmalloc ((al_pkg_count + 1) * sizeof *queue);
    struct ac_words names = ac_list ("APT::NeverAutoRemove");
    if (ac_bool ("APT::Protect-Kernels", 1))
        spare_kernels (&names);
    regex_t *spared = xmalloc ((names.count + 1) * sizeof *spared);
    int recommends = ac_bool ("APT::AutoRemove::RecommendsImportant", 1);
    int suggests = ac_bool ("APT::AutoRemove::SuggestsImportant", 1);
    size_t end = 0, count = 0;
    for (size_t i = 0; i < names.count; i++)
        count += !regcomp (&spared[count], names.at[i], REG_EXTENDED | REG_ICASE | REG_NOSUB);
    for (size_t i = 0; i < al_pkg_count; i++)
        if (stays (packages[i], spared, count))
            retain (queue, &end, packages[i]);
    for (size_t i = 0; i < end; i++)
        for (struct al_dep *d = planned (queue[i])->deps; d; d = d->next) {
            struct al_ver *v = planned (d->target);
            if (d->type != AD_DEPENDS && d->type != AD_PREDEPENDS && (d->type != AD_RECOMMENDS || !recommends)
                && (d->type != AD_SUGGESTS || !suggests))
                continue;
            if (v && al_op_holds (v->version, d->op, d->version))
                retain (queue, &end, d->target);
            for (struct al_provide *pr = d->target->provided; pr; pr = pr->next_reverse)
                if (planned (pr->owner->pkg) == pr->owner && al_op_holds (pr->version, d->op, d->version))
                    retain (queue, &end, pr->owner->pkg);
        }
    while (count)
        regfree (&spared[--count]);
    free (spared);
    free (queue);
}

static void
orphans (void)
{
    mark_needed ();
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

/* A local archive is an explicit input, never a trusted repository. Only
   expose its control record to the simulation that named it. */
static void
local_archives (void)
{
    extern int dpkg_deb_builtin (WORD_LIST *);
    for (size_t i = 1; i < args.count; i++) {
        char *path = args.at[i];
        if (*path != '/' && strncmp (path, "./", 2) && strncmp (path, "../", 3))
            continue;
        size_t len = strlen (path);
        struct stat st;
        if (len < 5 || strcmp (path + len - 4, ".deb") || stat (path, &st) || !S_ISREG (st.st_mode))
            fail (dp_text ("Unsupported file %s given on commandline", path));
        char *control = work_file (".control");
        fflush (stdout);
        pid_t child = fork ();
        if (!child) {
            if (!freopen (control, "w", stdout))
                _exit (1);
            WORD_LIST *arg = make_word_list (make_word (path), NULL);
            _exit (dpkg_deb_builtin (make_word_list (make_word ("--field"), arg)));
        }
        int status;
        if (child < 0 || waitpid (child, &status, 0) != child || status)
            fail (dp_text ("Unable to read package %s", path));
        struct al_file *f = al_file_new (AL_PACKAGES, control);
        if (!f || f->size > 16777216)
            fail ("Invalid local package control file");
        f->shown = path;
        f->site = "";
        f->flat = 1;
        struct al_text t = { f->data, f->size };
        char *name = al_field_text (t, "Package"), *version = al_field_text (t, "Version");
        char *arch = al_field_text (t, "Architecture");
        if (!name || dp_bad_name (name) || !version || !arch || strpbrk (version, "\r\n /")
            || !al_read_packages ((int) al_file_count - 1))
            fail ("Invalid local package");
        args.at[i] = dp_text ("%s:%s=%s", name, arch, version);
        if (quiet < 2)
            printf ("Note, selecting '%s' instead of '%s'\n", name, path);
    }
    discard_transfers ();
}

/* A later selection can invalidate an earlier dependency, including a
   versioned Provides. Check the final plan before fetching any archives. */
static void
check_dependencies (void)
{
    for (size_t i = 0; i < al_pkg_count; i++) {
        struct al_ver *v = planned (packages[i]);
        for (struct al_dep *d = v ? v->deps : NULL; d; d = d->next) {
            if (d->type != AD_DEPENDS && d->type != AD_PREDEPENDS)
                continue;
            int ok = satisfies (d);
            while (d->either && d->next) {
                d = d->next;
                ok |= satisfies (d);
            }
            if (!ok)
                fail (dp_text ("Unmet dependencies for %s. Cannot resolve this request without system APT.",
                               al_name (packages[i])));
        }
    }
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
    if (IS ("check")) {
        check_dependencies ();
        return;
    }
    for (size_t i = 1; i < args.count; i++) {
        char *word = args.at[i];
        size_t n = strlen (word);
        if (n > 1 && strchr ("+-", word[n - 1]) && !lookup (word))
            select_package (strndup (word, n - 1), word[n - 1] == '-');
        else
            select_package (word, remove);
    }
    if (ac_failed)
        ac_end (0);
    for (size_t i = 0; i < al_pkg_count; i++)
        if (ST (packages[i]).want)
            schedule (ST (packages[i]).want, 0);
    if (automatic)
        orphans ();
    if (upgrade)
        for (size_t i = 0; i < al_pkg_count; i++) {
            struct al_pkg *p = packages[i];
            struct al_ver *v = p->current ? al_candidate (p) : NULL;
            if (v && v != p->current && !held (p))
                schedule (v, 0);
        }
    if (removals)
        reverse_removals ();
    if (IS ("upgrade") && (removals || (installs && !apt_style && !GET ("Upgrade-Allow-New"))))
        fail ("This upgrade needs system APT to determine which packages to keep back.");
    check_dependencies ();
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
    if (quiet >= 2 || GET ("Assume-Yes"))
        for (size_t i = 0; i < count; i++) {
            struct al_pkg *p = order[i];
            if (held (p) && !GET ("allow-change-held-packages"))
                fail ("Held packages were changed and -y was used without --allow-change-held-packages.");
            if (ST (p).remove && essential (p) && !GET ("allow-remove-essential"))
                fail ("Essential packages were removed and -y was used without --allow-remove-essential.");
            if (ST (p).install && p->current && al_compare (ST (p).install->version, p->current->version) < 0
                && !GET ("allow-downgrades"))
                fail ("Packages were downgraded and -y was used without --allow-downgrades.");
        }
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
    /* Actual dpkg transactions are dispatched before opening the cache. */
    if (!GET ("Download-Only"))
        fail ("Package changes require system APT");
    if (installs || upgrades) {
        const char *dir = ac_dir ("Dir::Cache::archives");
        mkdir (dir, 0755);
        lock_dir (dir, "lock");
    }
    for (size_t i = 0; i < count; i++) {
        struct al_pkg *p = order[i];
        if (ST (p).install && !ac_bool ("APT::Get::Download", 1))
            fail ("Download is disabled");
        if (ST (p).install)
            fetch (ST (p).install, 0);
    }
    finish_downloads (ac_dir ("Dir::Cache::archives"));
    if (quiet < 2)
        puts ("Download complete and in download only mode");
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

/* Plan and execute with the same frontend. Do this in the isolated child,
   before parsing its configuration, taking locks, or producing output. */
static void
system_request (char **argv)
{
    const char *path = apt_style ? "/usr/bin/apt" : mark ? "/usr/bin/apt-mark"
        : cdrom ? "/usr/bin/apt-cdrom" : "/usr/bin/apt-get";
    if (!bos_program_behind (path)) {
        if (!apt_style || !bos_program_behind ("/usr/bin/apt-get"))
            return;
        path = "/usr/bin/apt-get";
    }
    bos_pipe_as_given ();
    execv (path, argv);
    fail (dp_text ("Cannot start %s: %s", path, strerror (errno)));
}

static void
apt_main (int argc, char **argv)
{
    const char *program = argv[0];
    apt_style = !strcmp (program, "apt");
    mark = !strcmp (program, "apt-mark");
    cdrom = !strcmp (program, "apt-cdrom");
    cmd = ac_command (argc, argv, commands);
    /* Debian's transaction engine owns its hooks, journals and recovery.
       Never try a second implementation after starting a transaction. */
    if (cmd && !IS ("help") && !IS ("moo") && !IS ("list") && !IS ("show") && !IS ("search")
        && !IS ("policy") && !IS ("depends") && !IS ("rdepends") && !IS ("showsrc")
        && !(mark && !strncmp (cmd, "show", 4)))
        system_request (argv);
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
    if (!mark && (IS ("build-dep") || IS ("satisfy") || IS ("changelog") || IS ("dselect-upgrade")
                  || IS ("modernize-sources") || IS ("edit-sources") || IS ("indextargets")
                  || (!simulate && (IS ("distclean") || IS ("dist-clean")))))
        fail (dp_text ("%s requires the system APT frontend, which is unavailable", cmd));
    if (IS ("source")) {
        if (!uris && !GET ("Download-Only"))
            fail ("Source extraction requires system APT. Use --download-only to acquire the files.");
        if (args.count < 2)
            fail ("Must specify at least one package to fetch source for");
        if (!al_open (1))
            ac_end (0);
        for (size_t i = 1; i < args.count; i++)
            source_package (args.at[i]);
        finish_downloads ("./");
        discard_transfers ();
        ac_end (1);
    }
    if (IS ("clean") && !simulate) {
        clean_archives (0);
        ac_end (1);
    }
    if (IS ("autoclean") || IS ("auto-clean")) {
        if (!al_open (0))
            ac_end (0);
        if (quiet < 2) {
            puts ("Reading package lists...\nBuilding dependency tree...");
            if (!access (ac_file ("Dir::State::extended_states"), F_OK))
                puts ("Reading state information...");
        }
        clean_archives (1);
        ac_end (1);
    }
    if (IS ("update")) {
        update ();
        ac_end (1);
    }
    ap_plain = apt_style;
    int query = apt_style && (IS ("list") || IS ("show") || IS ("search"));
    ac_records = query && IS ("show");
    if (!mark && simulate && (IS ("clean") || IS ("distclean") || IS ("dist-clean"))) {
        clean_preview ();
        ac_end (1);
    }
    if (!mark && !query && !IS ("download") && !IS ("install") && !IS ("reinstall") && !IS ("remove")
        && !IS ("autoremove") && !IS ("auto-remove") && !IS ("autopurge")
        && !IS ("purge") && !IS ("upgrade") && !IS ("dist-upgrade") && !IS ("full-upgrade") && !IS ("check"))
        fail (dp_text ("Invalid operation %s", cmd));
    if (!mark && !query && !IS ("download") && !IS ("check") && !simulate && !uris && !GET ("Download-Only"))
        fail ("This transaction requires system APT for dpkg ordering, hooks and recovery. No packages were changed.");
    if (!mark && !query && !IS ("download")) {
        if (apt_style && simulate)
            puts ("");
        if (quiet < 2)
            puts ("Reading package lists...");
    }
    if (mark && !simulate && (IS ("auto") || IS ("manual"))
        && !strcmp (ac_file ("Dir::State::extended_states"), "/var/lib/apt/extended_states"))
        lock_dir ("/var/lib/dpkg/", "lock-frontend");
    if (!al_open (0))
        ac_end (0);
    if (!mark && simulate && (IS ("install") || IS ("reinstall")))
        local_archives ();
    read_state ();
    if (mark)
        mark_packages ();
    else if (query) {
        if (!IS ("show"))
            mark_needed ();
        IS ("show") ? show () : IS ("list") ? list () : search ();
    } else if (IS ("download")) {
        if (args.count == 1)
            fail ("Handler silently failed");
        for (size_t i = 1; i < args.count; i++)
            select_package (args.at[i], 0);
        if (ac_failed)
            clear_staging ();
        else
            finish_downloads ("./");
    } else
        transaction ();
    discard_transfers ();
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
    "Use update and download with signed repositories. Package changes use system APT.",
    "Use -s to simulate changes and --print-uris to inspect downloads.",
    (char *) NULL
};
struct builtin apt_struct = {
    "apt", apt_builtin, BUILTIN_ENABLED, apt_doc, "apt [OPTION]... COMMAND [ARG]...", 0
};
