/* SPDX-License-Identifier: MIT */
/* apt-config.h: the configuration of apt: its defaults, the files of
   /etc/apt/apt.conf.d, the options of the command line and the messages, for
   the programs that read it. For programs in a process of their own.
   Written for bash-os from apt.conf(5), apt-config(8) and the observed
   behaviour of apt 3.0.4. */
#ifndef BASHOS_APT_CONFIG_H
#define BASHOS_APT_CONFIG_H

#include <ctype.h>
#include <dirent.h>
#include <locale.h>
#include <regex.h>
#include "dpkg-db.h"

/* ---- messages: they are kept and shown at the end ---- */

static struct { char kind, *text; } *ac_messages;
static size_t ac_message_count;
static int ac_failed;                   /* there was an error */
static int ac_records;                  /* what is written are records: a full disk is an error */
static int ac_at_work;                  /* before, only what went wrong is shown */

static void __attribute__ ((format (printf, 2, 3)))
ac_say (char kind, const char *format, ...)
{
    va_list args;
    char *text = NULL;

    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        _exit (100);
    va_end (args);
    ac_messages = xrealloc (ac_messages, (ac_message_count + 1) * sizeof *ac_messages);
    ac_messages[ac_message_count].kind = kind;
    ac_messages[ac_message_count++].text = text;
    ac_failed |= kind == 'E';
}

/* WHAT (the name of a call) failed for a file, as errno says. */
static void
ac_say_errno (char kind, const char *text, const char *what)
{
    int e = errno;
    ac_say (kind, "%s - %s (%d: %s)", text, what, e, strerror (e));
}

/* ---- the tree of settings ---- */

struct ac_item {
    char *tag, *value;
    struct ac_item *parent, *child, *next;
};

static struct ac_item ac_root = { "", "", NULL, NULL, NULL };

/* The item NAME, made when it is not there and MAKE is set. Its parts have ::
   between them; an empty part is always a new item, as in a list. Only
   the first part can be empty otherwise: in A::::B the second one is "::B". */
static struct ac_item *
ac_look (const char *name, int make)
{
    struct ac_item *from = &ac_root, **at;

    for (const char *start = name;; name += 2) {
        const char *end = strstr (name == start || !*name ? name : name + 1, "::");
        size_t n = end ? (size_t) (end - name) : strlen (name);
        for (at = &from->child; *at; at = &(*at)->next)
            if (n && strlen ((*at)->tag) == n && !strncasecmp ((*at)->tag, name, n))
                break;
        if (!*at) {
            if (!make)
                return NULL;
            *at = xmalloc (sizeof **at);
            **at = (struct ac_item) { strndup (name, n), "", from, NULL, NULL };
        }
        from = *at;
        if (!end)
            return from;
        name = end;
    }
}

static struct ac_item *
ac_item (const char *name)
{
    return ac_look (name, 0);
}

static void
ac_set (const char *name, const char *value)
{
    ac_look (name, 1)->value = strdup (value);
}

/* Set NAME when it has no value yet. */
static void
ac_default (const char *name, const char *value)
{
    struct ac_item *i = ac_look (name, 1);
    if (!*i->value)
        i->value = strdup (value);
}

static void
ac_clear (const char *name)
{
    struct ac_item *i = *name ? ac_item (name) : NULL;
    if (i) {
        i->value = "";
        i->child = NULL;
    }
}

static const char *
ac_find (const char *name, const char *other)
{
    struct ac_item *i = ac_item (name);
    return i && *i->value ? i->value : other;
}

/* What TEXT says as yes (1) or no (0); OTHER when it is neither. */
static int
ac_truth (const char *text, int other)
{
    static const char *const words[] = { "no", "yes", "false", "true", "without", "with", "off", "on", "disable", "enable" };
    char *end;
    long number = strtol (text, &end, 0);

    if (end != text && !*end && (number == 0 || number == 1))
        return number;
    for (size_t i = 0; i < sizeof words / sizeof *words; i++)
        if (!strcasecmp (text, words[i]))
            return i & 1;
    return other;
}

static int
ac_bool (const char *name, int other)
{
    return ac_truth (ac_find (name, ""), other);
}

static int
ac_number (const char *name, int other)
{
    const char *text = ac_find (name, "");
    char *end;
    long number = strtol (text, &end, 0);
    return end == text ? other : (int) number;
}

/* The path that NAME stands for: below those of the items above it. */
static char *
ac_file (const char *name)
{
    struct ac_item *i = ac_item (name);
    char *path, *to;

    if (!i || !*i->value)
        return strdup ("");
    path = strdup (i->value);
    while ((i = i->parent)) {
        const char *up = i->value;
        if (!*up)
            continue;
        if (*path == '/' || !strncmp (path, "~/", 2) || !strncmp (path, "./", 2) || !strncmp (path, "../", 3))
            break;
        if (!strcmp (up, "/dev/null"))
            path = strdup (up);
        else
            path = dp_text ("%s%s%s", up, up[strlen (up) - 1] == '/' ? "" : "/", path);
    }
    if (*path == '/' && *ac_find ("RootDir", ""))
        path = dp_text ("%s/%s", ac_find ("RootDir", ""), path);
    to = path;
    for (char *p = path; *p; p++)
        if (*p != '/' || to == path || to[-1] != '/')
            *to++ = *p;
    *to = 0;
    return path;
}

static char *
ac_dir (const char *name)
{
    char *path = ac_file (name);
    size_t n = strlen (path);
    return (n && path[n - 1] == '/') || !strcmp (path, "/dev/null") ? path : dp_text ("%s/", path);
}

struct ac_words { char **at; size_t count; };

static void
ac_push (struct ac_words *list, const char *word)
{
    list->at = xrealloc (list->at, (list->count + 2) * sizeof *list->at);
    list->at[list->count++] = strdup (word);
    list->at[list->count] = NULL;
}

static void
ac_push_new (struct ac_words *list, const char *word)
{
    for (size_t i = 0; i < list->count; i++)
        if (!strcmp (list->at[i], word))
            return;
    if (*word)
        ac_push (list, word);
}

/* The values of a list: "a,b" as the value of the item itself, or those below
   it. */
static struct ac_words
ac_list (const char *name)
{
    struct ac_words list = { NULL, 0 };
    struct ac_item *i = ac_item (name);

    if (i && *i->value) {
        char *copy = strdup (i->value), *w;
        while ((w = strsep (&copy, ",")))
            ac_push (&list, w);
        return list;
    }
    for (i = i ? i->child : NULL; i; i = i->next)
        ac_push (&list, i->value);
    return list;
}

/* The name of I with those above it, or below UP. */
static char *
ac_name (const struct ac_item *i, const struct ac_item *up)
{
    return !i->parent || i->parent == up || !i->parent->parent ? strdup (i->tag)
        : dp_text ("%s::%s", ac_name (i->parent, up), i->tag);
}

/* ---- reading files ---- */

static int ac_read (const char *, int);

static int
ac_syntax (const char *path, int line, const char *what)
{
    ac_say ('E', "Syntax error %s:%d: %s", path, line, what);
    return 0;
}

/* The files of the folder DIR (it ends in a slash) that count, in order.
   EXTENSION is the one that a name may have. */
static int
ac_folder (const char *dir, const char *extension, struct ac_words *files)
{
    struct ac_words quiet = ac_list ("Dir::Ignore-Files-Silently");
    struct dirent **names = NULL;
    struct stat st;
    int n;

    if (stat (dir, &st) < 0 || !S_ISDIR (st.st_mode)) {
        if (!errno || !stat (dir, &st))
            errno = ENOTDIR;
        ac_say_errno ('W', dp_text ("Unable to read %s", dir), "DirectoryExists");
        return 0;
    }
    if ((n = scandir (dir, &names, NULL, alphasort)) < 0) {
        ac_say_errno ('W', dp_text ("Unable to read %s", dir), "opendir");
        return 0;
    }
    for (int k = 0; k < n; k++) {
        const char *name = names[k]->d_name, *dot = strrchr (name, '.');
        char *path = dp_text ("%s%s", dir, name);
        int silent = 0;
        if (*name == '.')
            continue;
        if (stat (path, &st) < 0 || !S_ISREG (st.st_mode)) {
            /* folders are nothing to speak of unless they look like a file */
            if (stat (path, &st) < 0 || (dot && !strcmp (dot + 1, extension)))
                ac_say ('N', "Ignoring '%s' in directory '%s' as it is not a regular file", name, dir);
            continue;
        }
        if (dot && strcmp (dot + 1, extension)) {
            for (size_t i = 0; i < quiet.count && !silent; i++) {
                regex_t re;
                if (regcomp (&re, quiet.at[i], REG_EXTENDED | REG_ICASE | REG_NOSUB))
                    continue;
                silent = !regexec (&re, name, 0, NULL, 0);
                regfree (&re);
            }
            if (!silent)
                ac_say ('N', "Ignoring file '%s' in directory '%s' as it has an invalid filename extension", name, dir);
            continue;
        }
        if (name[strspn (name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")])
            continue;
        if (!access (path, R_OK))
            ac_push (files, path);
        else
            ac_say_errno ('W', dp_text ("Unable to read %s", path), "open");
    }
    /* in the order of the bytes */
    for (size_t i = 1; i < files->count; i++)
        for (size_t j = i; j && strcmp (files->at[j - 1], files->at[j]) > 0; j--) {
            char *t = files->at[j];
            files->at[j] = files->at[j - 1];
            files->at[j - 1] = t;
        }
    return 1;
}

static int
ac_read_folder (const char *dir, int depth)
{
    struct ac_words files = { NULL, 0 };

    if (!ac_folder (dir, "conf", &files))
        return 0;
    for (size_t i = 0; i < files.count; i++)
        if (!ac_read (files.at[i], depth))
            return 0;
    return 1;
}

/* One word of a name, with quotes taken off and %41 as A. NULL when a quote
   is not closed. */
static char *
ac_name_word (char **text)
{
    char *p = *text, *out = xmalloc (strlen (p) + 1), *o = out;
    int quoted = 0;

    for (; *p && (quoted || !isspace ((unsigned char) *p)); p++)
        if (*p == '"')
            quoted = !quoted;
        else if (*p == '%' && isxdigit ((unsigned char) p[1]) && isxdigit ((unsigned char) p[2])) {
            char two[3] = { p[1], p[2], 0 };
            *o++ = strtol (two, NULL, 16);
            p += 2;
        } else
            *o++ = *p;
    *o = 0;
    *text = p + strspn (p, " \t\n\v\f\r");
    return quoted ? NULL : out;
}

/* The value in TEXT: strings in a row are one, with a blank where there was
   one between them. NULL when there is more behind it. */
static char *
ac_value (const char *text)
{
    char *out = xmalloc (strlen (text) + 1), *o = out;
    const char *end;
    int bare = 0;

    for (const char *p = text; *p; p++)
        if (*p == '"') {
            if (!(end = strchr (p + 1, '"')))
                return NULL;
            o = mempcpy (o, p + 1, end - p - 1);
            p = end;
        } else if (isspace ((unsigned char) *p)) {
            int joined = p > text && p[-1] == '"';
            p += strspn (p, " \t\n\v\f\r");
            if (*p != '"' || !joined)
                return NULL;
            *o++ = ' ';
            p--;
        } else
            *o++ = *p, bare = 1;
    *o = 0;
    if (bare) {                         /* a word, not a text: %41 is A */
        unsigned int c;
        o = out;
        for (const char *p = out; *p; p++)
            if (*p == '%' && isxdigit ((unsigned char) p[1]) && isxdigit ((unsigned char) p[2])
                && sscanf (p + 1, "%2x", &c) == 1 && c)
                *o++ = c, p += 2;
            else
                *o++ = *p;
        *o = 0;
    }
    return out;
}

struct ac_reader {
    const char *path;
    int line, depth;
    char **in;                          /* the names of the open blocks */
    int level;
};

static const char *
ac_inside (struct ac_reader *r, const char *tag)
{
    return r->level ? dp_text ("%s::%s", r->in[r->level], tag) : tag;
}

/* The command TAG with what stands behind it. */
static int
ac_directive (struct ac_reader *r, const char *tag, const char *rest)
{
    char *value;
    struct stat st;

    if (!*rest)
        return ac_syntax (r->path, r->line, "clear directive requires an option tree as argument");
    if (!(value = ac_value (rest)))
        return ac_syntax (r->path, r->line, "Extra junk after value");
    if (r->level)
        return ac_syntax (r->path, r->line, "Directives can only be done at the top level");
    if (!strcmp (tag, "#clear")) {
        ac_clear (value);
        return 1;
    }
    if (!strcmp (tag, "#x-apt-configure-index")) {
        if (access (value, R_OK) == 0)
            return 1;
        ac_say_errno ('W', dp_text ("Unable to read %s", value), "open");
        ac_say ('W', "Loading the configure index %s in file %s:%d failed!", value, r->path, r->line);
        return 0;                       /* the rest of the file is not read */
    }
    if (strcmp (tag, "#include"))
        return ac_syntax (r->path, r->line, dp_text ("Unsupported directive '%s'", tag + 1));
    if (r->depth > 10)
        return ac_syntax (r->path, r->line, "Too many nested includes");
    size_t n = strlen (value);
    int folder = n > 2 && value[n - 1] == '/';
    if (folder && (stat (value, &st) < 0 || !S_ISDIR (st.st_mode)))
        ac_say ('E', "List of files can't be created as '%s' is not a directory", value);
    else if (folder ? ac_read_folder (value, r->depth + 1) : ac_read (value, r->depth + 1))
        return 1;
    return ac_syntax (r->path, r->line, "Included from here");
}

/* What stands between two of ; { and }: SIGN is the one behind it. */
static int
ac_statement (struct ac_reader *r, char *text, char sign)
{
    size_t n;
    char *tag, *value;

    text += strspn (text, " \t\n\v\f\r");
    for (n = strlen (text); n && isspace ((unsigned char) text[n - 1]);)
        text[--n] = 0;
    if (!*text) {
        if (sign == '{')
            return ac_syntax (r->path, r->line, "Block starts with no name.");
        return 1;
    }
    char *rest = text;
    if (!(tag = ac_name_word (&rest)))
        return ac_syntax (r->path, r->line, "Malformed tag");
    if (*tag == '#' && sign != '{' && (*rest || !strcmp (tag, "#clear")))
        return ac_directive (r, tag, rest);
    if (!*rest && sign != '{') {
        /* an entry of a list */
        ac_set (ac_inside (r, ""), tag);
        return 1;
    }
    if (!(value = ac_value (rest)))
        return ac_syntax (r->path, r->line, "Extra junk after value");
    if (sign != '{' || *rest)
        ac_set (ac_inside (r, tag), value);
    if (sign == '{') {
        /* a block that stays empty leaves nothing behind */
        tag = strdup (ac_inside (r, tag));
        r->in = xrealloc (r->in, (r->level + 2) * sizeof *r->in);
        r->in[++r->level] = tag;
    }
    return 1;
}

/* Read the file PATH; 0 when it was not in order. */
static int
ac_read (const char *path, int depth)
{
    struct ac_reader r = { path, 0, depth, NULL, 0 };
    char *line = NULL, *text = xmalloc (1);
    size_t room = 0, used = 0, space = 1;
    ssize_t n;
    int comment = 0, whole = 1, fd = open (path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    FILE *in;

    if (fd < 0) {
        ac_say_errno ('W', dp_text ("Unable to read %s", path), "open");
        return 0;
    }
    if (!fstat (fd, &st) && S_ISDIR (st.st_mode)) {
        errno = EISDIR;
        ac_say_errno ('E', "Read error", "read");
        return 1;
    }
    if (!(in = fdopen (fd, "r")))
        return 0;
    *text = 0;
    do {
        int quoted = 0;
        r.line += whole;
        if ((n = getline (&line, &room, in)) < 0)
            break;
        whole = line[n - 1] == '\n';
        /* only what stands before a zero byte is seen */
        for (char *p = line; *p; p++) {
            if (used + 10 > space)
                text = xrealloc (text, space = 2 * space + 64);
            if (comment) {
                if (*p == '*' && p[1] == '/')
                    comment = 0, p++;
                continue;
            }
            if (*p == '\n' && !p[1])
                *p = ' ';
            if (!quoted) {
                if (*p == '/' && p[1] == '/')
                    break;
                if (*p == '/' && p[1] == '*') {
                    comment = 1, p++;
                    continue;
                }
                /* a # begins a comment unless it is one of the commands */
                if (*p == '#' && strncmp (p, "#clear", 6) && strncmp (p, "#include", 8)
                    && strncmp (p, "#x-apt-configure-index", 22))
                    break;
                if (*p == ';' || *p == '{' || *p == '}') {
                    text[used] = 0;
                    if (!ac_statement (&r, text, *p)) {
                        fclose (in);
                        return 0;
                    }
                    used = 0;
                    if (*p == '}' && r.level)
                        r.level--;
                    continue;
                }
            }
            if (*p == '"')
                quoted = !quoted;
            if (*p == '\t')
                for (int k = 0; k < 8; k++)
                    text[used++] = ' ';
            else
                text[used++] = *p;
        }
        text[used] = 0;
        /* blanks at the start of a statement do not count */
        if (strspn (text, " \r\v\f") == used)
            used = 0;
        else if (used + 1 < space)
            text[used++] = ' ';
        text[used] = 0;
    } while (1);
    free (line);
    fclose (in);
    if (used)
        return ac_syntax (path, r.line, "Extra junk at end of file");
    return 1;
}

/* ---- what is there without any file ---- */

static const char *const ac_defaults[] = {
    "APT::Architecture", DP_NATIVE,
    "APT::Build-Essential::", "build-essential",
    "APT::Install-Recommends", "1",
    "APT::Install-Suggests", "0",
    "APT::Key::Assert-Pubkey-Algo",
        ">=rsa2048,ed25519,ed448,nistp256,nistp384,nistp512,brainpoolP256r1,brainpoolP320r1,brainpoolP384r1,brainpoolP512r1,secp256k1",
    "APT::Key::Assert-Pubkey-Algo::Next", ">=rsa2048,ed25519,ed448,nistp256,nistp384,nistp512",
    "APT::Key::Assert-Pubkey-Algo::Future", ">=rsa3072,ed25519,ed448",
    "APT::Sandbox::User", "_apt",
    "Dir", "/",
    "Dir::State", "var/lib/apt",
    "Dir::State::lists", "lists/",
    "Dir::State::cdroms", "cdroms.list",
    "Dir::Cache", "var/cache/apt",
    "Dir::Cache::archives", "archives/",
    "Dir::Cache::srcpkgcache", "srcpkgcache.bin",
    "Dir::Cache::pkgcache", "pkgcache.bin",
    "Dir::Etc", "etc/apt",
    "Dir::Etc::sourcelist", "sources.list",
    "Dir::Etc::sourceparts", "sources.list.d",
    "Dir::Etc::main", "apt.conf",
    "Dir::Etc::netrc", "auth.conf",
    "Dir::Etc::netrcparts", "auth.conf.d",
    "Dir::Etc::parts", "apt.conf.d",
    "Dir::Etc::preferences", "preferences",
    "Dir::Etc::preferencesparts", "preferences.d",
    "Dir::Etc::trustedparts", "trusted.gpg.d",
    "Dir::Boot", "boot",
    "Dir::Usr", "usr",
    "Dir::Bin::methods", "/usr/lib/apt/methods",
    "Dir::Bin::solvers::", "/usr/lib/apt/solvers",
    "Dir::Bin::planners::", "/usr/lib/apt/planners",
    "Dir::Bin::dpkg", "/usr/bin/dpkg",
    "Dir::Bin::gzip", "/bin/gzip",
    "Dir::Bin::bzip2", "/bin/bzip2",
    "Dir::Bin::xz", "/usr/bin/xz",
    "Dir::Bin::lz4", "/usr/bin/lz4",
    "Dir::Bin::zstd", "/usr/bin/zstd",
    "Dir::Bin::lzma", "/usr/bin/xz",
    "Dir::Media::MountPath", "/media/apt",
    "Dir::Log", "var/log/apt",
    "Dir::Log::Terminal", "term.log",
    "Dir::Log::History", "history.log",
    "Dir::Log::Planner", "eipp.log.xz",
    "Dir::Ignore-Files-Silently::", "~$",
    "Dir::Ignore-Files-Silently::", "\\.disabled$",
    "Dir::Ignore-Files-Silently::", "\\.bak$",
    "Dir::Ignore-Files-Silently::", "\\.dpkg-[a-z]+$",
    "Dir::Ignore-Files-Silently::", "\\.ucf-[a-z]+$",
    "Dir::Ignore-Files-Silently::", "\\.save$",
    "Dir::Ignore-Files-Silently::", "\\.orig$",
    "Dir::Ignore-Files-Silently::", "\\.distUpgrade$",
    "Acquire::AllowInsecureRepositories", "0",
    "Acquire::AllowWeakRepositories", "0",
    "Acquire::AllowDowngradeToInsecureRepositories", "0",
    "Acquire::cdrom::mount", "/media/cdrom/",
    "Acquire::IndexTargets::deb::Packages::MetaKey", "$(COMPONENT)/binary-$(ARCHITECTURE)/Packages",
    "Acquire::IndexTargets::deb::Packages::flatMetaKey", "Packages",
    "Acquire::IndexTargets::deb::Packages::ShortDescription", "Packages",
    "Acquire::IndexTargets::deb::Packages::Description", "$(RELEASE)/$(COMPONENT) $(ARCHITECTURE) Packages",
    "Acquire::IndexTargets::deb::Packages::flatDescription", "$(RELEASE) Packages",
    "Acquire::IndexTargets::deb::Packages::Optional", "0",
    "Acquire::IndexTargets::deb::Translations::MetaKey", "$(COMPONENT)/i18n/Translation-$(LANGUAGE)",
    "Acquire::IndexTargets::deb::Translations::flatMetaKey", "$(LANGUAGE)",
    "Acquire::IndexTargets::deb::Translations::ShortDescription", "Translation-$(LANGUAGE)",
    "Acquire::IndexTargets::deb::Translations::Description", "$(RELEASE)/$(COMPONENT) Translation-$(LANGUAGE)",
    "Acquire::IndexTargets::deb::Translations::flatDescription", "$(RELEASE) Translation-$(LANGUAGE)",
    "Acquire::IndexTargets::deb-src::Sources::MetaKey", "$(COMPONENT)/source/Sources",
    "Acquire::IndexTargets::deb-src::Sources::flatMetaKey", "Sources",
    "Acquire::IndexTargets::deb-src::Sources::ShortDescription", "Sources",
    "Acquire::IndexTargets::deb-src::Sources::Description", "$(RELEASE)/$(COMPONENT) Sources",
    "Acquire::IndexTargets::deb-src::Sources::flatDescription", "$(RELEASE) Sources",
    "Acquire::IndexTargets::deb-src::Sources::Optional", "0",
    "Acquire::Changelogs::URI::Origin::Debian",
        "https://metadata.ftp-master.debian.org/changelogs/@CHANGEPATH@_changelog",
    "Acquire::Changelogs::URI::Origin::Ubuntu",
        "https://changelogs.ubuntu.com/changelogs/pool/@CHANGEPATH@/changelog",
    "Acquire::Changelogs::AlwaysOnline::Origin::Ubuntu", "1",
    "Acquire::Snapshots::URI::Origin::Debian", "https://snapshot.debian.org/archive/debian/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Origin::Ubuntu", "https://snapshot.ubuntu.com/ubuntu/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Override::Label::Debian-Security",
        "https://snapshot.debian.org/archive/debian-security/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Host::archive.ubuntu.com", "https://snapshot.ubuntu.com/@PATH@/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Host::deb.debian.org", "https://snapshot.debian.org/archive/@PATH@/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Host::.archive.ubuntu.com", "https://snapshot.ubuntu.com/@PATH@/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Host::security.ubuntu.com", "https://snapshot.ubuntu.com/@PATH@/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Host::ppa.launchpadcontent.net",
        "https://snapshot.ppa.launchpadcontent.net/@PATH@/@SNAPSHOTID@/",
    "Acquire::Snapshots::URI::Host::ppa.launchpad.net",
        "https://snapshot.ppa.launchpadcontent.net/@PATH@/@SNAPSHOTID@/",
    "DPkg::Path", "/usr/sbin:/usr/bin:/sbin:/bin",
    NULL
};

/* These come behind what the files say. */
static const char *const ac_defaults_binary[] = {
    "Binary::apt-cdrom::APT::Internal::OpProgress::EraseLines", "0",
    "Binary::apt::APT::Color", "1",
    "Binary::apt::APT::Output-Version", "30",
    "Binary::apt::APT::Cache::Show::Version", "2",
    "Binary::apt::APT::Cache::AllVersions", "0",
    "Binary::apt::APT::Cache::ShowVirtuals", "1",
    "Binary::apt::APT::Cache::Search::Version", "2",
    "Binary::apt::APT::Cache::ShowDependencyType", "1",
    "Binary::apt::APT::Cache::ShowVersion", "1",
    "Binary::apt::APT::Get::Upgrade-Allow-New", "1",
    "Binary::apt::APT::Get::Update::InteractiveReleaseInfoChanges", "1",
    "Binary::apt::APT::Cmd::Show-Update-Stats", "1",
    "Binary::apt::APT::Cmd::Pattern-Only", "1",
    "Binary::apt::APT::Keep-Downloaded-Packages", "0",
    "Binary::apt::DPkg::Progress-Fancy", "1",
    "Binary::apt::DPkg::Lock::Timeout", "120",
    "Binary::apt::Pager", "1",
    NULL
};

static void
ac_defaults_set (const char *const *list)
{
    for (; *list; list += 2)
        if (*list[1] || !ac_item (list[0]))
            list[0][strlen (list[0]) - 1] == ':' ? ac_set (list[0], list[1]) : ac_default (list[0], list[1]);
}

/* Give the items below I the same place below TO. */
static void
ac_move (const struct ac_item *i, const struct ac_item *up)
{
    for (; i; i = i->next) {
        ac_look (ac_name (i, up), 1)->value = i->value;
        ac_move (i->child, up);
    }
}

/* Read the configuration for PROGRAM; 0 when that did not work. */
static int
ac_start (const char *program)
{
    const char *first = bos_exported ("APT_CONFIG");
    struct stat st;
    char *path, *own = dp_text ("Binary::%s", program);
    struct ac_item *i;

    ac_defaults_set (ac_defaults);
    if (first && *first) {
        errno = 0;
        if (stat (first, &st) < 0 || !S_ISREG (st.st_mode))
            ac_say_errno ('W', dp_text ("Unable to read %s", first), "RealFileExists");
        else
            ac_read (first, 0);         /* what is wrong is said, and the others are read */
    }
    path = ac_dir ("Dir::Etc::parts");
    if (*ac_find ("Dir::Etc::parts", "") && strcmp (path, "/dev/null")) {
        struct ac_words files = { NULL, 0 };
        ac_folder (path, "conf", &files);
        for (size_t k = 0; k < files.count; k++)
            ac_read (files.at[k], 0);
    }
    path = ac_file ("Dir::Etc::main");
    if (!stat (path, &st) && S_ISREG (st.st_mode))
        ac_read (path, 0);
    ac_set ("Binary", program);
    ac_defaults_set (ac_defaults_binary);
    if ((i = ac_item (own)) && i->child) {
        struct ac_item *child = i->child;
        ac_clear (own);
        ac_move (child, i);
    }
    return !ac_failed;
}

/* ---- the command line ---- */

enum { AO_YES, AO_LEVEL, AO_VALUE, AO_FILE, AO_ITEM, AO_NO };

struct ac_option {
    int letter;
    const char *name, *item;
    int kind;
    const char *commands;               /* " a b " that know it, or NULL: all */
};

static const struct ac_option ac_common_options[] = {
    { 'h', "help", "help", AO_YES, NULL },
    { 'v', "version", "version", AO_YES, NULL },
    { 'q', "quiet", "quiet", AO_LEVEL, NULL },
    { 'q', "silent", "quiet", AO_LEVEL, NULL },
    { 'c', "config-file", "", AO_FILE, NULL },
    { 'o', "option", "", AO_ITEM, NULL },
    { 0, "audit", "APT::Audit", AO_YES, NULL },
    { 0, NULL, NULL, 0, NULL }
};

static const struct ac_option *
ac_option_find (const struct ac_option *own, const char *command, int letter, const char *name, size_t n)
{
    const struct ac_option *lists[] = { own, ac_common_options };   /* list has a -v of its own */

    for (int k = 0; k < 2; k++)
        for (const struct ac_option *o = lists[k]; o->name; o++) {
            if (letter ? o->letter != letter : strlen (o->name) != n || strncasecmp (o->name, name, n))
                continue;
            if (!o->commands || (command && strstr (o->commands, dp_text (" %s ", command))))
                return o;
        }
    return NULL;
}

static int
ac_option_take (const struct ac_option *o, const char *shown, const char *value, int sense)
{
    switch (o->kind) {
    case AO_YES:
    case AO_NO:
        if (value && (sense = ac_truth (value, -1)) < 0) {
            ac_say ('E', "Sense %s is not understood, try true or false.", value);
            return 0;
        }
        ac_set (o->item, (o->kind == AO_NO) != (sense != 0) ? "1" : "0");
        return 1;
    case AO_LEVEL: {
        char *end;
        long level = value ? strtol (value, &end, 10) : ac_number (o->item, 0) + 1;
        if (value && (end == value || *end)) {
            ac_say ('E', "Option %s requires an integer argument, not '%s'", shown, value);
            return 0;
        }
        ac_set (o->item, dp_text ("%d", (int) level));
        return 1;
    }
    case AO_VALUE:
        ac_set (o->item, value);
        return 1;
    case AO_FILE:
        return ac_read (value, 0);
    }
    const char *equals = strchr (value, '=');
    if (!equals || !*value) {
        ac_say ('E', "Option %s: Configuration item specification must have an =<val>.", shown);
        return 0;
    }
    ac_set (dp_text ("%.*s", (int) (equals - value), value), equals + 1);
    return 1;
}

/* Take the options for COMMAND out of ARGV; the operands stay in REST. */
static int
ac_options (int argc, char **argv, const struct ac_option *own, const char *command, struct ac_words *rest)
{
    int only = 0;

    for (int i = 1; i < argc; i++) {
        char *word = argv[i], *equals = strchr (word, '=');
        const struct ac_option *o;

        if (only || *word != '-') {
            ac_push (rest, word);
            continue;
        }
        if (!strcmp (word, "--")) {
            only = 1;
            continue;
        }
        if (word[1] == '-') {
            const char *name = word + 2, *value = equals ? equals + 1 : NULL, *dash;
            size_t n = equals ? (size_t) (equals - name) : strlen (name);
            int sense = 1;
            if (!(o = ac_option_find (own, command, 0, name, n))) {
                dash = memchr (name, '-', n);
                if (!dash || !(o = ac_option_find (own, command, 0, dash + 1, n - (dash + 1 - name)))) {
                    ac_say ('E', "Command line option %s is not understood in combination with the other options", word);
                    return 0;
                }
                if (o->kind != AO_YES && o->kind != AO_NO) {
                    ac_say ('E', "Command line option %s is not boolean", word);
                    return 0;
                }
                if (!value && dash > name && (sense = ac_truth (dp_text ("%.*s", (int) (dash - name), name), -1)) < 0) {
                    ac_say ('E', "Sense %.*s is not understood, try true or false.", (int) (dash - name), name);
                    return 0;
                }
            }
            if (!value && o->kind >= AO_VALUE && o->kind != AO_NO) {
                if (i + 1 >= argc || argv[i + 1][0] == '-') {
                    ac_say ('E', "Option %s requires an argument.", word);
                    return 0;
                }
                word = argv[++i];
                value = word;
            }
            if (!ac_option_take (o, word, value, sense))
                return 0;
            continue;
        }
        for (char *p = word + 1; *p; p++) {
            const char *value = NULL, *shown = word;
            if (!(o = ac_option_find (own, command, *p, NULL, 0))) {
                ac_say ('E', "Command line option '%c' [from %s] is not understood in combination with the other options.",
                        *p, word);
                return 0;
            }
            int takes = o->kind >= AO_VALUE && o->kind != AO_NO;
            if (p[1] == '=' && (takes || p + 1 == equals)) {
                value = p + 2;
                if (o->kind == AO_LEVEL && isdigit ((unsigned char) *value) && value[strspn (value, "0123456789")]) {
                    p++;
                    ac_say ('E', "Command line option '%c' [from %s] is not understood in combination with the other options.",
                            *p, word);
                    return 0;
                }
            } else if (takes && p[1])
                value = p + 1;
            else if (takes) {
                if (i + 1 >= argc || argv[i + 1][0] == '-') {
                    ac_say ('E', "Option %s requires an argument.", word);
                    return 0;
                }
                shown = value = argv[++i];
            }
            if (!ac_option_take (o, shown, value, 1))
                return 0;
            if (value)
                break;
        }
    }
    return 1;
}

/* The first word that is no option: the command, or NULL. */
static const char *
ac_command (int argc, char **argv, const char *const *known)
{
    for (int i = 1; i < argc; i++) {
        if (!strcmp (argv[i], "--"))
            i++;
        else if (*argv[i] == '-')
            continue;
        for (const char *const *k = known; i < argc && *k; k++)
            if (!strcmp (argv[i], *k))
                return *k;
    }
    return NULL;
}

/* The words of the command line as one, as the log of apt has them. */
static void __attribute__ ((unused))
ac_keep_line (int argc, char **argv)
{
    char *text = strdup (argv[0]), *o;

    for (int i = 1; i < argc; i++) {
        const char *p = argv[i];
        int quote = 0;
        text = xrealloc (text, strlen (text) + strlen (p) + 4);
        o = stpcpy (text + strlen (text), " ");
        for (; *p; p++) {
            if (*p == '\'' || *p == '"')
                continue;
            *o++ = *p;
            if (*p == '=' && !quote && strchr (p, ' '))
                *o++ = '\'', quote = 1;
        }
        if (quote)
            *o++ = '\'';
        *o = 0;
    }
    ac_set ("CommandLine::AsString", text);
}

/* ---- what is worked out at the end ---- */

/* The architectures of this system, its own first. */
static struct ac_words
ac_architectures (void)
{
    struct ac_words list = ac_list ("APT::Architectures"), out = { NULL, 0 };
    const char *own = ac_find ("APT::Architecture", DP_NATIVE);
    int there = 0;

    for (size_t i = 0; i < list.count; i++)
        there |= !strcmp (list.at[i], own);
    if (!there)
        ac_push_new (&out, own);
    for (size_t i = 0; i < list.count; i++)
        ac_push_new (&out, list.at[i]);
    if (!list.count) {
        /* dpkg keeps the others next to its status */
        char *path = ac_file ("Dir::State::status"), *slash = strrchr (path, '/'), *line = NULL;
        size_t room = 0;
        FILE *in = fopen (dp_text ("%.*s/arch", slash ? (int) (slash - path) : 1, slash ? path : "."), "re");
        while (in && getline (&line, &room, in) > 0) {
            line[strcspn (line, "\n")] = 0;
            ac_push_new (&out, line);
        }
        if (in)
            fclose (in);
    }
    return out;
}

/* The languages of descriptions, the best one first. Behind "none" come those
   that there are only lists for. */
static struct ac_words
ac_languages (void)
{
    struct ac_words list = ac_list ("Acquire::Languages"), out = { NULL, 0 };
    const char *names[] = { "LC_ALL", "LC_MESSAGES", "LANG" }, *where = NULL;
    char code[32] = "";

    for (int i = 0; i < 3 && !where; i++)
        if ((where = bos_exported (names[i])) && !*where)
            where = NULL;
    if (where && setlocale (LC_MESSAGES, where) && strcmp (where, "C") && strncmp (where, "C.", 2) && strcmp (where, "POSIX"))
        snprintf (code, sizeof code, "%.*s", (int) strcspn (where, ".@"), where);
    if (!list.count) {
        ac_push (&list, "environment");
        ac_push (&list, "en");
    }
    for (size_t i = 0; i < list.count; i++)
        if (strcmp (list.at[i], "environment")) {
            int there = !strcmp (list.at[i], "none");
            for (size_t k = 0; k < out.count; k++)
                there |= !strcmp (out.at[k], list.at[i]);
            if (!there)
                ac_push (&out, list.at[i]);
        } else {
            ac_push_new (&out, *code ? code : "en");
            ac_push_new (&out, *code ? dp_text ("%.*s", (int) strcspn (code, "_"), code) : "en");
        }
    if (!out.count) {
        ac_push (&out, "none");
        return out;
    }
    DIR *lists = opendir (ac_dir ("Dir::State::lists"));
    if (!lists)
        return out;
    ac_push (&out, "none");
    for (struct dirent *e; (e = readdir (lists));) {
        /* ..._Translation-pt%5fBR: only letters and _ are taken for a language */
        char *name = e->d_name, *o = name, *dash;
        for (const char *p = name; *p; p++)
            if (!strncasecmp (p, "%5f", 3))
                *o++ = '_', p += 2;
            else
                *o++ = *p;
        *o = 0;
        dash = strrchr (name, '-');
        if (!dash || dash - name < 12 || memcmp (dash - 12, "_Translation", 12) || !dash[1] || !strcmp (dash + 1, "en")
            || dash[1 + strspn (dash + 1, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")])
            continue;
        ac_push_new (&out, dash + 1);
    }
    closedir (lists);
    return out;
}

static void
ac_set_list (const char *name, struct ac_words list)
{
    ac_look (name, 1);
    ac_clear (name);
    for (size_t i = 0; i < list.count; i++)
        ac_set (dp_text ("%s::", name), list.at[i]);
}

/* The programs that pack and unpack, those of the configuration too. */
static void
ac_compressors (void)
{
    static const struct { const char *name, *extension, *cost, *pack[3], *unpack[3]; } known[] = {
        { ".", "", "0", { NULL }, { NULL } },
        { "zstd", ".zst", "60", { "-6", NULL }, { "-d", NULL } },
        { "lz4", ".lz4", "50", { "-1", NULL }, { "-d", NULL } },
        { "gzip", ".gz", "100", { "-6n", NULL }, { "-d", NULL } },
        { "xz", ".xz", "200", { "-6", NULL }, { "-d", NULL } },
        { "bzip2", ".bz2", "300", { "-6", NULL }, { "-d", NULL } },
        { "lzma", ".lzma", "400", { "--format=lzma", "-6", NULL }, { "--format=lzma", "-d", NULL } },
    };
    const size_t count = sizeof known / sizeof *known;
    const char *base = "APT::Compressor";
    struct ac_words all = { NULL, 0 }, *lists;
    struct ac_item *top = ac_item (base);
    char **texts;

    for (size_t i = 0; i < count; i++)
        ac_push (&all, known[i].name);
    for (struct ac_item *i = top ? top->child : NULL; i; i = i->next)
        ac_push_new (&all, i->tag);
    texts = xmalloc (all.count * 4 * sizeof *texts);
    lists = xmalloc (all.count * 2 * sizeof *lists);
    for (size_t i = 0; i < all.count; i++) {
        const char *name = all.at[i];
        const char *program = ac_find (dp_text ("Dir::Bin::%s", name), "");
        int lacks = i && i < count && *program && access (ac_file (dp_text ("Dir::Bin::%s", name)), F_OK);
        texts[4 * i] = strdup (ac_find (dp_text ("%s::%s::Name", base, name), name));
        texts[4 * i + 1] = strdup (ac_find (dp_text ("%s::%s::Extension", base, name), i < count ? known[i].extension
                                            : dp_text (".%s", name)));
        texts[4 * i + 2] = strdup (ac_find (dp_text ("%s::%s::Binary", base, name), !i ? "" : lacks ? "false"
                                            : i == count - 1 && i ? "xz" : name));
        texts[4 * i + 3] = strdup (ac_find (dp_text ("%s::%s::Cost", base, name), i < count ? known[i].cost : "1000"));
        lists[2 * i] = ac_list (dp_text ("%s::%s::CompressArg", base, name));
        lists[2 * i + 1] = ac_list (dp_text ("%s::%s::UncompressArg", base, name));
        for (int k = 0; k < 2 && i < count && !lacks; k++)
            if (!lists[2 * i + k].count)
                for (const char *const *a = k ? known[i].unpack : known[i].pack; *a; a++)
                    ac_push (&lists[2 * i + k], *a);
    }
    ac_look (base, 1);
    ac_clear (base);
    for (size_t i = 0; i < all.count; i++) {
        static const char *const parts[] = { "Name", "Extension", "Binary", "Cost" };
        for (int k = 0; k < 4; k++)
            ac_set (dp_text ("%s::%s::%s", base, all.at[i], parts[k]), texts[4 * i + k]);
        if (lists[2 * i].count)
            ac_set_list (dp_text ("%s::%s::CompressArg", base, all.at[i]), lists[2 * i]);
        if (lists[2 * i + 1].count)
            ac_set_list (dp_text ("%s::%s::UncompressArg", base, all.at[i]), lists[2 * i + 1]);
    }
}

static void
ac_finish (void)
{
    static const char *const types[] = { "xz", "xz", "bz2", "bzip2", "lzma", "lzma", "gz", "gzip", "lz4", "lz4", "zst", "zstd" };

    ac_default ("Dir::State::extended_states", "extended_states");
    if (!ac_item ("Dir::State::status"))
        ac_set ("Dir::State::status", dp_text ("%svar/lib/dpkg/status", ac_dir ("Dir")));
    ac_set_list ("APT::Architectures", ac_architectures ());
    ac_compressors ();
    ac_set_list ("Acquire::Languages", ac_languages ());
    for (size_t i = 0; i < sizeof types / sizeof *types; i += 2)
        ac_default (dp_text ("Acquire::CompressionTypes::%s", types[i]), types[i + 1]);
}

/* Show the messages and end the program, with 100 unless all went well. */
static void __attribute__ ((noreturn))
ac_end (int ok)
{
    int quiet = ac_number ("quiet", 0), audit = ac_bool ("APT::Audit", 0);

    /* an earlier write may have failed: another one says why */
    if ((fflush (stdout) || ferror (stdout)) && ac_records && write (1, "\n", 1) < 0 && errno != EBADF)
        ac_say_errno ('E', "Write error", "write");
    for (size_t i = 0; i < ac_message_count; i++)
        if (ac_messages[i].kind != 'N' || (ac_at_work && (audit || quiet < 1))) {
            if (ac_number ("APT::Output-Version", 0) >= 30)
                fprintf (stderr, "%s: ", ac_messages[i].kind == 'E' ? "Error" : ac_messages[i].kind == 'W' ? "Warning" : "Notice");
            else
                fprintf (stderr, "%c: ", ac_messages[i].kind);
            for (const char *t = ac_messages[i].text; *t; t++)
                fprintf (stderr, *t == '\n' ? "%c   " : "%c", *t);
            putc ('\n', stderr);
        }
    _exit (ok && !ac_failed ? 0 : 100);
}

#endif
