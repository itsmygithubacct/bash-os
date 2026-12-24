/* SPDX-License-Identifier: MIT */
/* git-convert.h - what happens to a file's content between the working tree
   and the repository.

   Included by git.c behind the reader of attributes.

   Into the repository: the filter's clean command, the encoding to UTF-8, CRLF
   to LF, and $Id: ...$ to $Id$. Out of it the same backwards. The functions of
   _git/ that read or write a file of the working tree come here by the
   pointers in _git/worktree.h, which git_convert_use sets.

   --- LICENSE ---
   MIT License - same boilerplate as binhex.c.  */

#ifndef BASH_OS_GIT_CONVERT_H
#define BASH_OS_GIT_CONVERT_H

#include <iconv.h>
#include <poll.h>

enum { GIT_EOL_LF, GIT_EOL_CRLF };
enum { GIT_AUTOCRLF_NO, GIT_AUTOCRLF_YES, GIT_AUTOCRLF_INPUT };
enum { GIT_SAFECRLF_NO, GIT_SAFECRLF_WARN, GIT_SAFECRLF_DIE };

/* A filter that stays, spoken to in packets. */
struct git_filter_process {
    struct git_filter_process *next;
    char *command;
    pid_t pid;
    int in, out;
    int can_clean, can_smudge;
};
static struct git_filter_process *git_filter_processes;

/* What a checkout is of; a filter is told. */
/* git_convert_ref and git_convert_treeish: in git.c, before their users. */


/* The files of attributes that an index has. */
struct git_convert_sources {
    struct { char *path; char sha[41]; } *files;
    size_t n;
    int known;
};

static struct git_convert {
    const bgit_repo *repo;
    bgit_odb *odb;
    const bgit_config *cfg;
    const char *prefix;
    int autocrlf, eol, safecrlf;
    char tree[4096];                        /* the top the paths are under */
    /* The rules that hold in one directory, kept for its next file. */
    struct git_attr_state rules;
    char *dir;
    int out;                                /* which side those were read for */
    struct git_convert_sources in_index, in_result;
    /* The index as it is on disk, read when it is first asked for. */
    bgit_index_entry *index;
    size_t n_index;
    int index_read;
    unsigned spaces;             /* what core.whitespace says, once it was read */
    int spaces_read;
} git_convert;

/* What the attributes of one path ask for. */
struct git_convert_how {
    int text;                   /* 1 text, -1 not, 0 look at the content */
    int crlf;                   /* write CRLF into the working tree */
    int ident;
    char *filter, *encoding;
};

static void git_convert_finish (void);

static void
git_convert_die (void)
{
    git_index_drop ();
    fflush (stdout);
    bgit_lock_release_all ();
    git_convert_finish ();
    fflush (stderr);
    _exit (git_convert_status);
}

/* Content that was not converted must not be taken for the result. */
static void
git_convert_short (void)
{
    fflush (stdout);
    fprintf (stderr, "fatal: Out of memory, malloc failed\n");
    git_convert_die ();
}

/* Memory for a conversion: OLD grown to SIZE, or all ends here. */
static void *
git_convert_memory (void *old, size_t size)
{
    void *made = realloc (old, size ? size : 1);
    if (!made) git_convert_short ();
    return made;
}

static void
git_convert_sources_free (struct git_convert_sources *sources)
{
    for (size_t i = 0; i < sources->n; i++) free (sources->files[i].path);
    free (sources->files);
    memset (sources, 0, sizeof *sources);
}

static void
git_convert_sources_from (struct git_convert_sources *sources,
                          const bgit_index_entry *index, size_t n)
{
    git_convert_sources_free (sources);
    sources->known = 1;
    for (size_t i = 0; i < n; i++) {
        size_t len = strlen (index[i].path);
        if (len < 14 || strcmp (index[i].path + len - 14, ".gitattributes") ||
            (len > 14 && index[i].path[len - 15] != '/') ||
            (index[i].mode & 0170000) != 0100000)
            continue;
        void *grown = realloc (sources->files, (sources->n + 1) * sizeof *sources->files);
        if (!grown) return;
        sources->files = grown;
        sources->files[sources->n].path = savestring (index[i].path);
        bgit_sha_to_hex (index[i].sha, sources->files[sources->n++].sha);
    }
}

static void
git_convert_forget_rules (void)
{
    git_attr_release (&git_convert.rules);
    memset (&git_convert.rules, 0, sizeof git_convert.rules);
    free (git_convert.dir);
    git_convert.dir = NULL;
}

/* The index on disk is another one now. */
static void
git_convert_forget_index (void)
{
    if (git_convert.index_read) bgit_index_free_entries (git_convert.index, git_convert.n_index);
    git_convert.index = NULL;
    git_convert.n_index = 0;
    git_convert.index_read = 0;
    git_convert_sources_free (&git_convert.in_index);
    git_convert_forget_rules ();
}

static void
git_convert_read_index (void)
{
    if (git_convert.index_read) return;
    git_convert.index_read = 1;
    const char *named = getenv ("GIT_INDEX_FILE");
    char path[4096];
    if (named && *named) snprintf (path, sizeof path, "%s", named);
    else snprintf (path, sizeof path, "%s/index", git_convert.repo->git_dir);
    if (access (path, F_OK) == 0 &&
        bgit_index_read (path, &git_convert.index, &git_convert.n_index) < 0) {
        git_convert.index = NULL;
        git_convert.n_index = 0;
    }
    git_convert_sources_from (&git_convert.in_index, git_convert.index, git_convert.n_index);
}

/* A blob of attributes as a file. */
static FILE *
git_convert_blob_file (const struct git_convert_sources *sources, const char *path)
{
    for (size_t i = 0; i < sources->n; i++) {
        if (strcmp (sources->files[i].path, path)) continue;
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t n = 0;
        if (bgit_odb_read (git_convert.odb, sources->files[i].sha, &type, &data, &n) < 0)
            return NULL;
        FILE *file = type == BGIT_BLOB ? tmpfile () : NULL;
        if (file && fwrite (data, 1, n, file) != n) {
            fclose (file);
            file = NULL;
        }
        if (file) rewind (file);
        free (data);
        return file;
    }
    return NULL;
}

/* From where attributes are taken: on the way in the file of the working tree
   is asked first, then the index; on the way out the one that is being checked
   out. A merge looks at the working tree alone. */
enum { GIT_ATTR_IN, GIT_ATTR_OUT, GIT_ATTR_TREE };
/* Content goes out, but nothing is checked out: as on the way in. */
static int git_convert_shown;

static FILE *
git_convert_source (const char *path, int out)
{
    char full[8192];
    struct stat st;
    FILE *file = NULL;
    const struct git_convert_sources *sources = &git_convert.in_result;
    if (out != GIT_ATTR_TREE && (out == GIT_ATTR_IN || !sources->known)) {
        git_convert_read_index ();
        sources = &git_convert.in_index;
    }
    if (out == GIT_ATTR_OUT && (file = git_convert_blob_file (sources, path))) return file;
    if ((size_t) snprintf (full, sizeof full, "%s/%s", git_convert.tree, path) <
        sizeof full && lstat (full, &st) == 0 && S_ISREG (st.st_mode) &&
        (file = bgit_attr_fopen (full)))
        return file;
    return out ? NULL : git_convert_blob_file (sources, path);
}

/* Read the rules that hold in PATH's directory, unless they are at hand. */
static void
git_convert_load_rules (const char *path, int out)
{
    const char *slash = strrchr (path, '/');
    size_t len = slash ? (size_t) (slash - path) : 0;
    if (git_convert.dir && git_convert.out == out && strlen (git_convert.dir) == len &&
        !strncmp (git_convert.dir, path, len))
        return;
    git_convert_forget_rules ();
    git_convert.dir = strndup (path, len);
    git_convert.out = out;
    struct git_attr_state *rules = &git_convert.rules;
    char source[8192], base[8192];
    git_attr_global (git_convert.repo, git_convert.cfg, source, sizeof source);
    git_attr_read (rules, bgit_attr_fopen (source), "", source);
    git_attr_read (rules, git_convert_source (".gitattributes", out), "", ".gitattributes");
    for (size_t at = 0; at < len; at++) {
        while (at < len && path[at] != '/') at++;
        if (at + 16 >= sizeof source) break;
        memcpy (base, path, at);
        base[at] = '\0';
        snprintf (source, sizeof source, "%.*s/.gitattributes", (int) at, path);
        git_attr_read (rules, git_convert_source (source, out), base, source);
    }
    snprintf (source, sizeof source, "%s/info/attributes",
              *git_convert.repo->common_dir ? git_convert.repo->common_dir
                                            : git_convert.repo->git_dir);
    git_attr_read (rules, bgit_attr_fopen (source), "", source);
}

static void
git_convert_how_release (struct git_convert_how *how)
{
    free (how->filter);
    free (how->encoding);
}

/* What the attribute text says, or OLD, as it used to be called, where text
   says nothing that is known. */
static const char *
git_convert_text_word (const char *text, const char *old)
{
    static const char *const known[] = { "set", "unset", "auto", "input" };
    for (int pass = 0; pass < 2; pass++) {
        const char *word = pass ? old : text;
        for (int i = 0; word && i < 4; i++)
            if (!strcmp (word, known[i])) return word;
    }
    return NULL;
}

static int
git_convert_ask (const char *path, int out, struct git_convert_how *how)
{
    memset (how, 0, sizeof *how);
    git_convert_load_rules (path, out);
    struct git_attr_state *rules = &git_convert.rules;
    const char *text = NULL, *old = NULL, *eol = NULL;
    for (size_t i = rules->n_rules; i--;)
        if (git_attr_match (&rules->rules[i], path))
            git_attr_words (rules, rules->rules[i].words, 0);
    for (size_t i = 0; i < rules->n_values; i++) {
        const char *name = rules->values[i].name, *value = rules->values[i].value;
        /* As words of their own these two mean nothing but the name of a filter. */
        int word = value && rules->values[i].given && (!strcmp (value, "set") || !strcmp (value, "unset"));
        if (!value || (word && strcmp (name, "filter"))) continue;
        if (!strcmp (name, "text")) text = value;
        else if (!strcmp (name, "crlf")) old = value;
        else if (!strcmp (name, "eol")) eol = value;
        else if (!strcmp (name, "ident")) how->ident = !strcmp (value, "set");
        else if (!strcmp (name, "filter")) {
            if (word || (strcmp (value, "set") && strcmp (value, "unset") && *value))
                how->filter = savestring (value);
        } else if (!strcmp (name, "working-tree-encoding") && strcmp (value, "unset") &&
                   *value)
            how->encoding = savestring (value);
    }
    text = git_convert_text_word (text, old);
    int decided = text != NULL, ends = -1;
    how->text = !text ? 0 : !strcmp (text, "unset") ? -1 : strcmp (text, "auto") != 0;
    if (how->text >= 0 && eol && !strcmp (eol, "lf")) ends = GIT_EOL_LF;
    else if (how->text >= 0 && eol && !strcmp (eol, "crlf")) ends = GIT_EOL_CRLF;
    else if (text && !strcmp (text, "input")) ends = GIT_EOL_LF;
    if (ends >= 0 && !decided) {            /* only text has line ends */
        how->text = 1;
        decided = 1;
    }
    if (!decided && git_convert.autocrlf == GIT_AUTOCRLF_NO) how->text = -1;
    if (ends < 0)
        ends = git_convert.autocrlf == GIT_AUTOCRLF_YES ? GIT_EOL_CRLF
             : git_convert.autocrlf == GIT_AUTOCRLF_INPUT ? GIT_EOL_LF
             : git_convert.eol;
    how->crlf = ends == GIT_EOL_CRLF;
    for (size_t i = 0; i < rules->n_values; i++) {
        free (rules->values[i].name);
        free (rules->values[i].value);
    }
    rules->n_values = 0;
    return how->filter || how->encoding || how->ident || how->text >= 0;
}

/* RULE as the words in TEXT have it, which must not contradict each other. */
static unsigned
git_space_rule_read (const char *text, unsigned rule)
{
    if (text && bgit_space_rule (text, &rule) < 0) {
        git_fatal ("cannot enforce both tab-in-indent and indent-with-non-tab");
        git_convert_die ();
    }
    return rule;
}

/* What whitespace is a mistake in the file PATH: its attribute says it, or
   core.whitespace. */
static unsigned
git_space_rule_of (const char *path)
{
    if (!git_convert.spaces_read)
        git_convert.spaces = git_space_rule_read (bgit_config_get (git_convert.cfg, "core.whitespace"),
                                                  BGIT_SPACE_USUAL);
    git_convert.spaces_read = 1;
    unsigned rule = git_convert.spaces;
    git_convert_load_rules (path, 0);
    struct git_attr_state *rules = &git_convert.rules;
    for (size_t i = rules->n_rules; i--;)
        if (git_attr_match (&rules->rules[i], path))
            git_attr_words (rules, rules->rules[i].words, 0);
    for (size_t i = 0; i < rules->n_values; i++) {
        const char *value = rules->values[i].value;
        if (value && !strcmp (rules->values[i].name, "whitespace")) {
            if (!rules->values[i].given && !strcmp (value, "set"))
                rule = (rule & BGIT_SPACE_WIDTH) | BGIT_SPACE_END | BGIT_SPACE_EOF |
                       BGIT_SPACE_BEFORE_TAB | BGIT_SPACE_NO_TAB;
            else if (!rules->values[i].given && !strcmp (value, "unset")) rule &= BGIT_SPACE_WIDTH;
            else rule = git_space_rule_read (value, rule);
        }
        free (rules->values[i].name);
        free (rules->values[i].value);
    }
    rules->n_values = 0;
    return rule;
}

/* ---- line ends ---------------------------------------------------------- */

struct git_eol_count {
    size_t cr, lf, crlf;        /* alone, alone, together */
    int binary;
};

static void
git_eol_count (const unsigned char *data, size_t len, struct git_eol_count *count)
{
    size_t odd = 0, plain = 0, zero = 0;
    memset (count, 0, sizeof *count);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = data[i];
        if (c == '\r') {
            if (i + 1 < len && data[i + 1] == '\n') { count->crlf++; i++; }
            else count->cr++;
        } else if (c == '\n') count->lf++;
        else if (c >= ' ' && c != 127) plain++;
        else if (c == '\b' || c == '\t' || c == '\f' || c == 27) plain++;
        else { odd++; zero += !c; }
    }
    /* The mark DOS ends a text with is none against it. */
    if (len && data[len - 1] == 26) odd--;
    count->binary = count->cr || zero || plain / 128 < odd;
}

/* From here on nothing that is in the index counts, as for hash-object. */
static void
git_convert_without_index (void)
{
    git_convert.index_read = 1;
}

/* Whether the index has PATH with CRLF, so that it is meant to have it. */
static int
git_convert_index_crlf (const char *path)
{
    git_convert_read_index ();
    size_t low = 0, high = git_convert.n_index;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        int order = strcmp (git_convert.index[mid].path, path);
        if (order < 0) low = mid + 1;
        else if (order > 0) high = mid;
        else {
            char hex[41];
            enum bgit_type type;
            unsigned char *data = NULL;
            size_t len = 0;
            bgit_sha_to_hex (git_convert.index[mid].sha, hex);
            if ((git_convert.index[mid].mode & 0170000) != 0100000 ||
                bgit_odb_read (git_convert.odb, hex, &type, &data, &len) < 0)
                return 0;
            struct git_eol_count count;
            git_eol_count (data, len, &count);
            free (data);
            return count.crlf && !count.binary;
        }
    }
    return 0;
}

/* Say it, or stop, when what was added comes back with other line ends. */
static void
git_convert_safe (const char *path, const struct git_convert_how *how, int flags,
                  struct git_eol_count before, int strip)
{
    int wish = git_convert.safecrlf;
    if (wish == GIT_SAFECRLF_NO || git_convert_hushed || !(flags & BGIT_CONVERT_TELL) ||
        (flags & BGIT_CONVERT_AGAIN))
        return;
    struct git_eol_count after = before;
    if (strip) { after.lf += after.crlf; after.crlf = 0; }
    if (how->crlf && after.lf &&
        (how->text > 0 || (!after.cr && !after.crlf && !after.binary))) {
        after.crlf += after.lf;
        after.lf = 0;
    }
    const char *from = before.crlf && !after.crlf ? "CRLF"
                       : before.lf && !after.lf ? "LF" : NULL;
    if (!from) return;
    const char *into = *from == 'C' ? "LF" : "CRLF";
    fflush (stdout);
    if (wish == GIT_SAFECRLF_DIE && (flags & BGIT_CONVERT_WRITE)) {
        fprintf (stderr, "fatal: %s would be replaced by %s in %s\n", from, into, path);
        git_convert_die ();
    }
    fprintf (stderr, "warning: in the working copy of '%s', %s will be replaced by %s the "
                     "next time Git touches it\n", path, from, into);
}

static void
git_convert_strip_cr (const char *path, const struct git_convert_how *how, int flags,
                      unsigned char *data, size_t *len)
{
    if (how->text < 0 || !*len || flags & BGIT_CONVERT_CRLF) return;
    struct git_eol_count count;
    git_eol_count (data, *len, &count);
    int strip = count.crlf > 0;
    if (!how->text) {
        if (count.binary) return;
        if (strip && !(flags & BGIT_CONVERT_AGAIN) && git_convert_index_crlf (path))
            strip = 0;
    }
    git_convert_safe (path, how, flags, count, strip);
    if (!strip) return;
    size_t to = 0;
    for (size_t i = 0; i < *len; i++)
        if (data[i] != '\r' || i + 1 == *len || data[i + 1] != '\n') data[to++] = data[i];
    *len = to;
}

static void
git_convert_add_cr (const struct git_convert_how *how, unsigned char **data, size_t *len)
{
    if (how->text < 0 || !how->crlf || !*len) return;
    struct git_eol_count count;
    git_eol_count (*data, *len, &count);
    if (!count.lf || (!how->text && (count.crlf || count.binary))) return;
    unsigned char *out = git_convert_memory (NULL, *len + count.lf);
    size_t to = 0;
    for (size_t i = 0; i < *len; i++) {
        if ((*data)[i] == '\n' && (!i || (*data)[i - 1] != '\r')) out[to++] = '\r';
        out[to++] = (*data)[i];
    }
    free (*data);
    *data = out;
    *len = to;
}

/* ---- $Id$ --------------------------------------------------------------- */

/* The end of the "$Id$" or "$Id: ...$" that begins at DATA + AT, or 0. */
static size_t
git_ident_end (const unsigned char *data, size_t len, size_t at)
{
    if (len - at < 4 || memcmp (data + at, "$Id", 3)) return 0;
    if (data[at + 3] == '$') return at + 4;
    if (data[at + 3] != ':') return 0;
    for (size_t i = at + 4; i < len && data[i] != '\n'; i++)
        if (data[i] == '$') return i + 1;
    return 0;
}

/* STREAM is how a checkout reads a file it does nothing else with: a dollar
   sign that breaks off a mark begins none itself, so "$$Id$" stays. */
static int
git_convert_ident (const char *sha, int stream, unsigned char **data, size_t *len)
{
    struct git_text out = { NULL, 0, 0 };
    size_t kept = 0;
    char named[60];
    snprintf (named, sizeof named, "$Id: %s $", sha ? sha : "");
    for (size_t i = 0; i < *len; i++) {
        if ((*data)[i] != '$') continue;
        size_t end = git_ident_end (*data, *len, i);
        if (!end) {
            if (!stream) continue;
            size_t at = i + 1, same = 0;
            while (at < *len && same < 2 && (*data)[at] == "Id"[same]) { at++; same++; }
            if (same == 2 && at < *len && (*data)[at] == ':')
                while (at < *len && (*data)[at] != '\n') at++;
            i = at;
            continue;
        }
        if (sha) {
            /* Another program's, with words in it, is left as it is. */
            size_t from = i + 5 < end ? i + 5 : end;
            const unsigned char *space = memchr (*data + from, ' ', end - from);
            if (space && space < *data + end - 2) {
                if (stream) i = end - 1;
                continue;
            }
        }
        git_text_add (&out, (const char *) *data + kept, i - kept);
        git_text_put (&out, sha ? named : "$Id$");
        kept = end;
        i = end - 1;
    }
    if (!kept) { free (out.s); return 0; }
    git_text_add (&out, (const char *) *data + kept, *len - kept);
    free (*data);
    *data = (unsigned char *) out.s;
    *len = out.n;
    return 0;
}

/* ---- encodings ---------------------------------------------------------- */

/* The width of a UTF encoding in bytes, or 0 for any other name. ORDER is
   'L' or 'B', or 0 for the mark to say; MARK is set where one is written. */
static int
git_utf_name (const char *name, int *order, int *mark)
{
    *order = *mark = 0;
    if (strncasecmp (name, "utf", 3)) return 0;
    name += 3;
    if (*name == '-') name++;
    int width = !strncmp (name, "16", 2) ? 2 : !strncmp (name, "32", 2) ? 4
                : *name == '8' ? 1 : 0;
    if (!width) return 0;
    name += width == 1 ? 1 : 2;
    if (width > 1 && (!strncasecmp (name, "le", 2) || !strncasecmp (name, "be", 2))) {
        *order = *name == 'l' || *name == 'L' ? 'L' : 'B';
        name += 2;
        if (width == 2 && !strcasecmp (name, "-bom")) { *mark = 1; name += 4; }
    } else if (width > 1) *mark = 1;
    return *name ? 0 : width;
}

/* The order a byte order mark at the start of DATA gives, or 0. */
static int
git_utf_mark (const unsigned char *data, size_t len, int width)
{
    if (len < (size_t) width) return 0;
    if (width == 2)
        return data[0] == 0xff && data[1] == 0xfe ? 'L'
             : data[0] == 0xfe && data[1] == 0xff ? 'B' : 0;
    return !memcmp (data, "\xff\xfe\0\0", 4) ? 'L' : !memcmp (data, "\0\0\xfe\xff", 4) ? 'B' : 0;
}

static unsigned long
git_utf_unit (const unsigned char *p, int width, int order)
{
    unsigned long c = 0;
    for (int i = 0; i < width; i++)
        c = c << 8 | p[order == 'L' ? width - 1 - i : i];
    return c;
}

static size_t
git_utf_put_unit (unsigned char *p, unsigned long c, int width, int order)
{
    for (int i = 0; i < width; i++)
        p[order == 'L' ? i : width - 1 - i] = (unsigned char) (c >> 8 * i);
    return (size_t) width;
}

/* One character of UTF-8, its length returned, 0 for none. */
static size_t
git_utf8_get (const unsigned char *p, size_t len, unsigned long *out)
{
    static const unsigned long least[] = { 0, 0, 0x80, 0x800, 0x10000 };
    size_t n = *p < 0x80 ? 1 : *p >= 0xc2 && *p < 0xe0 ? 2 : (*p & 0xf0) == 0xe0 ? 3
               : *p >= 0xf0 && *p < 0xf5 ? 4 : 0;
    if (!n || n > len) return 0;
    unsigned long c = n == 1 ? *p : *p & (0x7f >> n);
    for (size_t i = 1; i < n; i++) {
        if ((p[i] & 0xc0) != 0x80) return 0;
        c = c << 6 | (p[i] & 0x3f);
    }
    if (c < least[n] || c > 0x10ffff || (c >= 0xd800 && c < 0xe000)) return 0;
    *out = c;
    return n;
}

static size_t
git_utf8_put (unsigned char *p, unsigned long c)
{
    if (c < 0x80) { p[0] = (unsigned char) c; return 1; }
    size_t n = c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    for (size_t i = n; i-- > 1; c >>= 6) p[i] = (unsigned char) (0x80 | (c & 0x3f));
    p[0] = (unsigned char) ((0xf00 >> n & 0xff) | c);
    return n;
}

/* Convert LEN bytes between ENCODING and UTF-8 into *OUT. */
static int
git_reencode (const char *encoding, int to_utf8, const unsigned char *data, size_t len,
              unsigned char **out, size_t *out_len)
{
    int order, mark, width = git_utf_name (encoding, &order, &mark);
    if (len > SIZE_MAX / 8 - 16) return -1;
    if (width > 1) {
        unsigned char *made = git_convert_memory (NULL, len * 4 + 8);
        size_t n = 0, i = 0;
        if (to_utf8) {
            int found = mark ? git_utf_mark (data, len, width) : 0;
            if (found) { i = (size_t) width; if (!order) order = found; }
            if (!order) order = 'B';
            for (; i < len; i += (size_t) width) {
                if (len - i < (size_t) width) goto bad;
                unsigned long c = git_utf_unit (data + i, width, order);
                if (width == 2 && c >= 0xd800 && c < 0xdc00) {
                    if (len - i < 4) goto bad;
                    unsigned long low = git_utf_unit (data + i + 2, 2, order);
                    if (low < 0xdc00 || low > 0xdfff) goto bad;
                    c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
                    i += 2;
                } else if (c > 0x10ffff || (c >= 0xd800 && c < 0xe000)) goto bad;
                n += git_utf8_put (made + n, c);
            }
        } else {
            if (!order) order = 'L';
            if (mark) n += git_utf_put_unit (made + n, 0xfeff, width, order);
            while (i < len) {
                unsigned long c;
                size_t used = git_utf8_get (data + i, len - i, &c);
                if (!used) goto bad;
                i += used;
                if (width == 2 && c > 0xffff) {
                    c -= 0x10000;
                    n += git_utf_put_unit (made + n, 0xd800 + (c >> 10), 2, order);
                    c = 0xdc00 + (c & 0x3ff);
                }
                n += git_utf_put_unit (made + n, c, width, order);
            }
        }
        *out = made;
        *out_len = n;
        return 0;
    bad:
        free (made);
        return -1;
    }
    iconv_t handle = iconv_open (to_utf8 ? "UTF-8" : encoding, to_utf8 ? encoding : "UTF-8");
    if (handle == (iconv_t) -1) return -1;
    size_t cap = len * 2 + 32, n = 0;
    unsigned char *made = git_convert_memory (NULL, cap);
    char *in = (char *) data;
    size_t left = len;
    int flush = 0, rc = 0;
    while (!rc) {
        char *to = (char *) made + n;
        size_t room = cap - n;
        size_t got = iconv (handle, flush ? NULL : &in, flush ? NULL : &left, &to, &room);
        n = cap - room;
        if (got == (size_t) -1) {
            if (errno != E2BIG) { rc = -1; break; }
            made = git_convert_memory (made, cap * 2);
            cap *= 2;
        } else if (got) rc = -1;            /* a character it only came near to */
        else if (flush) break;
        else flush = 1;
    }
    iconv_close (handle);
    if (rc) { free (made); return -1; }
    *out = made;
    *out_len = n;
    return 0;
}

/* Whether ENCODING is held against its way back, by core.checkRoundtripEncoding. */
static int
git_encoding_checked (const char *encoding)
{
    const char *list = bgit_config_get (git_convert.cfg, "core.checkroundtripencoding");
    if (!list) list = "SHIFT-JIS";
    size_t len = strlen (encoding);
    for (const char *at = list; *at; ) {
        size_t n = strcspn (at, ", ");
        if (n == len && !strncasecmp (at, encoding, n)) return 1;
        at += n;
        at += strspn (at, ", ");
    }
    return 0;
}

static void
git_encoding_failed (int flags, const char *path, const char *from, const char *into)
{
    /* A file that is only compared has changed; adding it is what says why. */
    if (!flags) return;
    fflush (stdout);
    fprintf (stderr, "%s: failed to encode '%s' from %s to %s\n",
             flags & BGIT_CONVERT_WRITE ? "fatal" : "error", path, from, into);
    if (flags & BGIT_CONVERT_WRITE) git_convert_die ();
}

static int
git_encoding_none (const char *encoding)
{
    int order, mark;
    return git_utf_name (encoding, &order, &mark) == 1;
}

static void
git_convert_encoding_known (const char *encoding)
{
    if (!encoding || strcmp (encoding, "set")) return;
    fflush (stdout);
    fprintf (stderr, "fatal: true/false are no valid working-tree-encodings\n");
    git_convert_die ();
}

static void
git_convert_decode (const char *path, const char *encoding, int flags,
                    unsigned char **data, size_t *len)
{
    git_convert_encoding_known (encoding);
    if (!*len || git_encoding_none (encoding)) return;
    int order, mark, width = git_utf_name (encoding, &order, &mark);
    int found = width > 1 ? git_utf_mark (*data, *len, width) : 0;
    if (width > 1 && ((order && !mark && found) || (!order && !found))) {
        if (!flags) return;
        fflush (stdout);
        if (order)
            fprintf (stderr, "hint: The file '%s' contains a byte order mark (BOM). Please "
                             "use UTF-%d as working-tree-encoding.\n", path, width * 8);
        else
            fprintf (stderr, "hint: The file '%s' is missing a byte order mark (BOM). Please "
                             "use UTF-%dBE or UTF-%dLE (depending on the byte order) as "
                             "working-tree-encoding.\n", path, width * 8, width * 8);
        fprintf (stderr, "%s: BOM is %s in '%s' if encoded as %s\n",
                 flags & BGIT_CONVERT_WRITE ? "fatal" : "error",
                 order ? "prohibited" : "required", path, encoding);
        if (flags & BGIT_CONVERT_WRITE) git_convert_die ();
        return;
    }
    unsigned char *out = NULL, *back = NULL;
    size_t out_len = 0, back_len = 0;
    if (git_reencode (encoding, 1, *data, *len, &out, &out_len) < 0) {
        git_encoding_failed (flags, path, encoding, "UTF-8");
        return;
    }
    if ((flags & BGIT_CONVERT_WRITE) && git_encoding_checked (encoding)) {
        int same = git_reencode (encoding, 0, out, out_len, &back, &back_len) == 0 &&
                   back_len == *len && !memcmp (back, *data, back_len);
        free (back);
        if (!same) {
            fflush (stdout);
            fprintf (stderr, "fatal: encoding '%s' from %s to UTF-8 and back is not the "
                             "same\n", path, encoding);
            git_convert_die ();
        }
    }
    free (*data);
    *data = out;
    *len = out_len;
}

static void
git_convert_encode (const char *path, const char *encoding, unsigned char **data, size_t *len)
{
    git_convert_encoding_known (encoding);
    if (!*len || git_encoding_none (encoding)) return;
    unsigned char *out = NULL;
    size_t out_len = 0;
    if (git_reencode (encoding, 0, *data, *len, &out, &out_len) < 0) {
        git_encoding_failed (BGIT_CONVERT_TELL, path, "UTF-8", encoding);
        return;
    }
    free (*data);
    *data = out;
    *len = out_len;
}

/* ---- filters: a command for one file ------------------------------------ */

/* COMMAND with each %f replaced by PATH in quotes, and %% by a percent sign. */
static char *
git_filter_words (const char *command, const char *path)
{
    struct git_text text = { NULL, 0, 0 };
    for (const char *p = command; *p; p++) {
        if (p[0] == '%' && p[1] == 'f') {
            git_text_put (&text, "'");
            for (const char *q = path; *q; q++)
                if (*q == '\'' || *q == '!') git_text_printf (&text, "'\\%c'", *q);
                else git_text_add (&text, q, 1);
            git_text_put (&text, "'");
            p++;
        } else {
            if (p[0] == '%' && p[1] == '%') p++;
            git_text_add (&text, p, 1);
        }
    }
    return text.s ? text.s : savestring ("");
}

/* Whether COMMAND is one word that names nothing. */
static int
git_filter_missing (const char *command)
{
    if (!*command || strpbrk (command, "|&;<>()$`\\\"' \t\n*?[#~=%")) return 0;
    if (strchr (command, '/')) return access (command, X_OK) < 0;
    if (find_shell_builtin ((char *) command)) return 0;
    char *found = find_user_command (command);
    int missing = !found || access (found, X_OK) < 0;
    free (found);
    return missing;
}

/* Run COMMAND in the working tree with a pipe on both sides. */
static pid_t
git_filter_start (const char *command, int *in, int *out)
{
    int to[2], from[2];
    if (pipe2 (to, O_CLOEXEC) < 0) return -1;
    if (pipe2 (from, O_CLOEXEC) < 0) { close (to[0]); close (to[1]); return -1; }
    fflush (stdout);
    fflush (stderr);
    pid_t child = fork ();
    if (!child) {
        git_restore_caller_pipe ();
        if (dup2 (to[0], 0) < 0 || dup2 (from[1], 1) < 0 || chdir (git_convert.tree) < 0)
            _exit (127);
        git_child_variable ("GIT_PREFIX", git_convert.prefix ? git_convert.prefix : "");
        array_needs_making = 1;
        maybe_make_export_env ();
        char *argv[] = { "bash", "--noprofile", "--norc", "-c", (char *) command, NULL };
        execve ("/proc/self/exe", argv, export_env);
        _exit (127);
    }
    close (to[0]);
    close (from[1]);
    if (child < 0) { close (to[1]); close (from[0]); return -1; }
    *in = to[1];
    *out = from[0];
    return child;
}

static int
git_filter_command (const char *command, const char *path, unsigned char **data, size_t *len)
{
    fflush (stdout);
    if (git_filter_missing (command)) {
        fprintf (stderr, "error: cannot run %s: No such file or directory\n"
                         "error: cannot fork to run external filter '%s'\n"
                         "error: external filter '%s' failed\n", command, command, command);
        return -1;
    }
    char *words = git_filter_words (command, path);
    int in, out;
    pid_t child = git_filter_start (words, &in, &out);
    free (words);
    if (child < 0) {
        fprintf (stderr, "error: cannot fork to run external filter '%s'\n"
                         "error: external filter '%s' failed\n", command, command);
        return -1;
    }
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before;
    sigaction (SIGPIPE, &ignore, &before);
    fcntl (in, F_SETFL, fcntl (in, F_GETFL) | O_NONBLOCK);
    size_t sent = 0, got = 0, cap = *len + 4096;
    unsigned char *made = git_convert_memory (NULL, cap);
    int failed = 0;
    if (!*len) { close (in); in = -1; }
    while (!failed) {
        struct pollfd wait[2] = { { out, POLLIN, 0 }, { in, POLLOUT, 0 } };
        if (poll (wait, in < 0 ? 1 : 2, -1) < 0) {
            if (errno == EINTR) continue;
            failed = 1;
            break;
        }
        if (in >= 0 && wait[1].revents) {
            ssize_t n = write (in, *data + sent, *len - sent);
            if (n > 0) sent += (size_t) n;
            /* One that does not read all of it has had enough. */
            if ((n < 0 && errno != EAGAIN && errno != EINTR) || sent == *len) {
                close (in);
                in = -1;
            }
        }
        if (wait[0].revents) {
            if (got == cap) {
                made = git_convert_memory (made, cap * 2);
                cap *= 2;
            }
            ssize_t n = read (out, made + got, cap - got);
            if (n < 0 && errno != EINTR) failed = 1;
            if (n == 0) break;
            if (n > 0) got += (size_t) n;
        }
    }
    if (in >= 0) close (in);
    close (out);
    int status = 0;
    while (waitpid (child, &status, 0) < 0 && errno == EINTR) ;
    sigaction (SIGPIPE, &before, NULL);
    status = WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
    if (status || failed) {
        if (status)
            fprintf (stderr, "error: external filter '%s' failed %d\n", command, status);
        fprintf (stderr, "error: external filter '%s' failed\n", command);
        free (made);
        return -1;
    }
    free (*data);
    *data = made;
    *len = got;
    return 0;
}

/* ---- filters: a program for all files ----------------------------------- */

static int
git_filter_write (int fd, const void *data, size_t len)
{
    for (size_t at = 0; at < len; ) {
        ssize_t n = write (fd, (const char *) data + at, len - at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        at += (size_t) n;
    }
    return 0;
}

static int
git_packet_write (int fd, const void *data, size_t len)
{
    char head[5];
    snprintf (head, sizeof head, "%04x", (unsigned) (len + 4));
    if (git_filter_write (fd, head, 4) < 0) return -1;
    return git_filter_write (fd, data, len);
}

static int
git_packet_line (int fd, const char *name, const char *value)
{
    char *line = NULL;
    int n = asprintf (&line, "%s%s\n", name, value);
    if (n < 0) git_convert_short ();
    int rc = git_packet_write (fd, line, (size_t) n);
    free (line);
    return rc;
}

/* Read one packet into BUF of 65520 bytes and a zero: its length, -1 for the
   one that ends a list, -2 at the end of all, -3 for what is none. */
static int
git_packet_read (int fd, char *buf)
{
    char head[5] = "";
    for (int have = 0; have < 4; ) {
        ssize_t n = read (fd, head + have, (size_t) (4 - have));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -2;
        have += (int) n;
    }
    char *end;
    unsigned long size = strtoul (head, &end, 16);
    if (*end || strspn (head, "0123456789abcdefABCDEF") != 4 || (size && size < 4) ||
        size > 65520) {
        fflush (stdout);
        fprintf (stderr, "fatal: protocol error: bad line length %s%s\n",
                 *end ? "character: " : "", head);
        return -3;
    }
    if (!size) return -1;
    size -= 4;
    for (size_t have = 0; have < size; ) {
        ssize_t n = read (fd, buf + have, size - have);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -2;
        have += (size_t) n;
    }
    buf[size] = '\0';
    return (int) size;
}

static void
git_filter_stop (struct git_filter_process *process)
{
    struct git_filter_process **link = &git_filter_processes;
    while (*link && *link != process) link = &(*link)->next;
    if (*link) *link = process->next;
    close (process->in);
    close (process->out);
    while (waitpid (process->pid, NULL, 0) < 0 && errno == EINTR) ;
    free (process->command);
    free (process);
}

/* The filters that stayed see the end of their input, and are waited for. */
static void
git_convert_finish (void)
{
    while (git_filter_processes) git_filter_stop (git_filter_processes);
}

/* One that has been started but does not speak as it should. */
static void
git_filter_no_protocol (int got)
{
    fflush (stdout);
    if (got == -2) fprintf (stderr, "fatal: the remote end hung up unexpectedly\n");
    git_convert_die ();
}

static struct git_filter_process *
git_filter_begin (const char *command, char *buf)
{
    for (struct git_filter_process *p = git_filter_processes; p; p = p->next)
        if (!strcmp (p->command, command)) return p;
    fflush (stdout);
    if (git_filter_missing (command)) {
        fprintf (stderr, "error: cannot run %s: No such file or directory\n"
                         "error: cannot fork to run subprocess '%s'\n", command, command);
        return NULL;
    }
    struct git_filter_process *process = xmalloc (sizeof *process);
    memset (process, 0, sizeof *process);
    process->pid = git_filter_start (command, &process->in, &process->out);
    if (process->pid < 0) {
        fprintf (stderr, "error: cannot fork to run subprocess '%s'\n", command);
        free (process);
        return NULL;
    }
    process->command = savestring (command);
    process->next = git_filter_processes;
    git_filter_processes = process;
    int fd = process->in, got;
    if (git_packet_line (fd, "git-filter-client", "") < 0 ||
        git_packet_line (fd, "version=", "2") < 0 || git_filter_write (fd, "0000", 4) < 0)
        git_filter_no_protocol (-2);
    if ((got = git_packet_read (process->out, buf)) < -1) git_filter_no_protocol (got);
    if (got < 0 || strcmp (buf, "git-filter-server\n")) {
        fprintf (stderr, "error: Unexpected line '%s', expected git-filter-server\n",
                 got < 0 ? "<flush packet>" : (buf[strcspn (buf, "\n")] = '\0', buf));
        goto no;
    }
    if ((got = git_packet_read (process->out, buf)) < -1) git_filter_no_protocol (got);
    if (got < 0 || strcmp (buf, "version=2\n")) {
        fprintf (stderr, "error: Unexpected line '%s', expected version\n",
                 got < 0 ? "<flush packet>" : (buf[strcspn (buf, "\n")] = '\0', buf));
        goto no;
    }
    if ((got = git_packet_read (process->out, buf)) < -1) git_filter_no_protocol (got);
    if (got >= 0) {
        fprintf (stderr, "error: Unexpected line '%s', expected flush\n",
                 (buf[strcspn (buf, "\n")] = '\0', buf));
        goto no;
    }
    /* That it may be asked to come back later for a file is not offered. */
    if (git_packet_line (fd, "capability=", "clean") < 0 ||
        git_packet_line (fd, "capability=", "smudge") < 0 || git_filter_write (fd, "0000", 4) < 0)
        git_filter_no_protocol (-2);
    while ((got = git_packet_read (process->out, buf)) >= 0) {
        buf[strcspn (buf, "\n")] = '\0';
        if (!strcmp (buf, "capability=clean")) process->can_clean = 1;
        else if (!strcmp (buf, "capability=smudge")) process->can_smudge = 1;
    }
    if (got < -1) git_filter_no_protocol (got);
    return process;
no:
    fprintf (stderr, "error: initialization for subprocess '%s' failed\n", command);
    git_filter_stop (process);
    return NULL;
}

/* Read a list with a status in it: 0 for none or success, 1 for another,
   negative at the end. */
static int
git_filter_status (int fd, char *buf, char *status, size_t size)
{
    int got;
    while ((got = git_packet_read (fd, buf)) >= 0)
        if (!strncmp (buf, "status=", 7)) {
            buf[strcspn (buf, "\n")] = '\0';
            snprintf (status, size, "%s", buf + 7);
        }
    return got == -1 ? 0 : -1;
}

static int
git_filter_talk (const char *command, const char *path, const char *sha,
                 unsigned char **data, size_t *len)
{
    char buf[65521], status[32] = "";
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before;
    sigaction (SIGPIPE, &ignore, &before);
    struct git_filter_process *process = git_filter_begin (command, buf);
    int rc = -1;
    struct git_text made = { NULL, 0, 0 };
    if (!process || !(sha ? process->can_smudge : process->can_clean)) goto out;
    int fd = process->in, got, bad;
    bad = git_packet_line (fd, "command=", sha ? "smudge" : "clean") < 0 ||
          git_packet_line (fd, "pathname=", path) < 0;
    if (!bad && sha && *git_convert_ref) bad = git_packet_line (fd, "ref=", git_convert_ref) < 0;
    if (!bad && sha && *git_convert_treeish)
        bad = git_packet_line (fd, "treeish=", git_convert_treeish) < 0;
    if (!bad && sha) bad = git_packet_line (fd, "blob=", sha) < 0;
    if (!bad) bad = git_filter_write (fd, "0000", 4) < 0;
    for (size_t at = 0; !bad && at < *len; at += 65516)
        bad = git_packet_write (fd, *data + at, *len - at < 65516 ? *len - at : 65516) < 0;
    if (!bad) bad = git_filter_write (fd, "0000", 4) < 0;
    if (!bad) bad = git_filter_status (process->out, buf, status, sizeof status) < 0;
    if (!bad && !strcmp (status, "success")) {
        while ((got = git_packet_read (process->out, buf)) >= 0)
            git_text_add (&made, buf, (size_t) got);
        bad = got != -1 ||
              git_filter_status (process->out, buf, status, sizeof status) < 0;
        if (!bad && !strcmp (status, "success")) rc = 0;
    }
    if (rc) {
        if (!bad && !strcmp (status, "abort")) {
            if (sha) process->can_smudge = 0;
            else process->can_clean = 0;
        } else if (bad || strcmp (status, "error")) {
            fflush (stdout);
            fprintf (stderr, "error: external filter '%s' failed\n", command);
            git_filter_stop (process);
        }
    }
out:
    sigaction (SIGPIPE, &before, NULL);
    if (rc) { free (made.s); return -1; }
    free (*data);
    *data = made.s ? (unsigned char *) made.s : git_convert_memory (NULL, 1);
    *len = made.n;
    return 0;
}

/* Send the content through the filter NAME, if the settings know one. */
static void
git_convert_filter (const char *name, const char *path, const char *sha,
                    unsigned char **data, size_t *len)
{
    char *key = NULL;
    const char *process, *command;
    size_t size = strlen (name) + 24;
    key = xmalloc (size);
    snprintf (key, size, "filter.%s.process", name);
    process = bgit_config_get (git_convert.cfg, key);
    snprintf (key, size, "filter.%s.%s", name, sha ? "smudge" : "clean");
    command = bgit_config_get (git_convert.cfg, key);
    snprintf (key, size, "filter.%s.required", name);
    int required = bgit_config_bool (git_convert.cfg, key, 0), rc = -1;
    free (key);
    if (process && *process) rc = git_filter_talk (process, path, sha, data, len);
    else if (command && *command) rc = git_filter_command (command, path, data, len);
    if (!rc || !required) return;
    fflush (stdout);
    fprintf (stderr, sha ? "fatal: %s: smudge filter %s failed\n"
                         : "fatal: %s: clean filter '%s' failed\n", path, name);
    git_convert_die ();
}

/* ---- both ways ---------------------------------------------------------- */

/* The path under the top that FULL is, or NULL. */
static const char *
git_convert_path (const char *full)
{
    size_t len = strlen (git_convert.tree);
    if (!git_convert.repo || !len) return NULL;
    return !strncmp (full, git_convert.tree, len) && full[len] == '/' ? full + len + 1 : NULL;
}

static void
git_convert_in (const char *full, int flags, unsigned char **data, size_t *len)
{
    const char *path = flags & BGIT_CONVERT_NAMED ? full : git_convert_path (full);
    struct git_convert_how how;
    if (!path || !git_convert.repo) return;
    if (git_convert_ask (path, 0, &how)) {
        if (how.filter) git_convert_filter (how.filter, path, NULL, data, len);
        if (how.encoding) git_convert_decode (path, how.encoding, flags, data, len);
        git_convert_strip_cr (path, &how, flags, *data, len);
        if (how.ident) git_convert_ident (NULL, 0, data, len);
    }
    git_convert_how_release (&how);
}

static void
git_convert_out (const char *full, const char *sha, int flags, unsigned char **data, size_t *len)
{
    const char *path = flags & BGIT_CONVERT_NAMED ? full : git_convert_path (full);
    struct git_convert_how how;
    if (!path || !git_convert.repo) return;
    if (git_convert_ask (path, git_convert_shown ? GIT_ATTR_IN : GIT_ATTR_OUT, &how)) {
        char hex[41];
        if (!sha && (how.ident || how.filter)) {
            bgit_write_object (NULL, "blob", *data, *len, 0, hex);
            sha = hex;
        }
        if (how.ident) git_convert_ident (sha, !(flags & BGIT_CONVERT_NAMED) && !how.filter &&
                                               !how.encoding && how.text, data, len);
        git_convert_add_cr (&how, data, len);
        if (how.encoding) git_convert_encode (path, how.encoding, data, len);
        if (how.filter) git_convert_filter (how.filter, path, sha, data, len);
    }
    git_convert_how_release (&how);
}

/* INDEX is what will be checked out into REPO, with the attributes it has. */
static void
git_convert_result (const bgit_repo *repo, const bgit_index_entry *index, size_t n)
{
    if (!git_convert.repo) return;
    git_convert_sources_from (&git_convert.in_result, index, n);
    if (repo->work_tree)
        snprintf (git_convert.tree, sizeof git_convert.tree, "%s", repo->work_tree);
    git_convert_forget_rules ();
}

static void
git_convert_set (const bgit_repo *repo, bgit_odb *odb, const bgit_config *cfg)
{
    memset (&git_convert, 0, sizeof git_convert);
    git_convert.repo = repo;
    git_convert.odb = odb;
    git_convert.cfg = cfg;
    if (repo->work_tree)
        snprintf (git_convert.tree, sizeof git_convert.tree, "%s", repo->work_tree);
    const char *value = bgit_config_get (cfg, "core.autocrlf");
    if (value)
        git_convert.autocrlf = !strcasecmp (value, "input") ? GIT_AUTOCRLF_INPUT
                               : bgit_config_bool (cfg, "core.autocrlf", 0);
    value = bgit_config_get (cfg, "core.eol");
    git_convert.eol = value && !strcasecmp (value, "crlf") ? GIT_EOL_CRLF : GIT_EOL_LF;
    value = bgit_config_get (cfg, "core.safecrlf");
    git_convert.safecrlf = !value || !strcasecmp (value, "warn") ? GIT_SAFECRLF_WARN
                           : bgit_config_bool (cfg, "core.safecrlf", 0) ? GIT_SAFECRLF_DIE
                           : GIT_SAFECRLF_NO;
    bgit_no_filemode = !bgit_config_bool (cfg, "core.filemode", 1);
    bgit_no_symlinks = !bgit_config_bool (cfg, "core.symlinks", 1);
}

/* Go into another repository, a submodule, and come back with what it gave. */
static void *
git_convert_enter (const bgit_repo *repo, bgit_odb *odb, const bgit_config *cfg)
{
    struct git_convert *before = xmalloc (sizeof *before);
    *before = git_convert;
    git_convert_set (repo, odb, cfg);
    return before;
}

static void
git_convert_leave (void *kept)
{
    struct git_convert *before = kept;
    git_convert_forget_index ();
    git_convert_sources_free (&git_convert.in_result);
    const bgit_config *cfg = before->cfg;
    git_convert = *before;
    free (before);
    if (!cfg) return;
    bgit_no_filemode = !bgit_config_bool (cfg, "core.filemode", 1);
    bgit_no_symlinks = !bgit_config_bool (cfg, "core.symlinks", 1);
}

static void git_merge_attr_use (void);
static void git_diff_attr_use (void);

/* From here on files of CTX's working tree are converted, and its attributes
   are asked for a merge. */
static void
git_convert_use (git_context *ctx)
{
    git_convert_set (&ctx->repo, &ctx->odb, &ctx->cfg);
    git_convert.prefix = ctx->prefix;
    git_convert.spaces_read = 0;
    bgit_convert_in = git_convert_in;
    bgit_convert_out = git_convert_out;
    bgit_convert_result = git_convert_result;
    bgit_convert_enter = git_convert_enter;
    bgit_convert_leave = git_convert_leave;
    git_merge_attr_use ();
    git_diff_attr_use ();
    bgit_space_rule_for = git_space_rule_of;
}

/* ---- the messages of commits -------------------------------------------- */

static int
git_is_utf8 (const char *encoding)
{
    int order, mark;
    return !encoding || !*encoding || git_utf_name (encoding, &order, &mark) == 1;
}

/* The end of a commit's line of a header NAME, or NULL. */
static const char *
git_commit_line (const char *body, size_t len, const char *name, const char **from)
{
    size_t size = strlen (name);
    for (const char *at = body, *end = body + len; at < end && *at != '\n'; ) {
        const char *stop = memchr (at, '\n', (size_t) (end - at));
        if (!stop) return NULL;
        if ((size_t) (stop - at) > size && !memcmp (at, name, size) && at[size] == ' ') {
            *from = at + size + 1;
            return stop;
        }
        at = stop + 1;
    }
    return NULL;
}

/* Give the commit in *BODY the header that tells its encoding, or see to it
   that it is the UTF-8 it says by having none: any other byte is taken for one
   of ISO-8859-1, and that is said. Returns -1 where it cannot be a commit. */
static int
git_commit_encoded (git_context *ctx, char **body, size_t *len)
{
    const char *encoding = bgit_config_get (&ctx->cfg, "i18n.commitencoding"), *from;
    if (memchr (*body, '\0', *len)) {
        fflush (stdout);
        fprintf (stderr, "error: a NUL byte in commit log message not allowed.\n"
                         "fatal: failed to write commit object\n");
        return -1;
    }
    if (git_commit_line (*body, *len, "encoding", &from)) return 0;
    struct git_text out = { NULL, 0, 0 };
    if (!git_is_utf8 (encoding)) {
        const char *stop = git_commit_line (*body, *len, "committer", &from);
        if (!stop) return 0;
        git_text_add (&out, *body, (size_t) (stop + 1 - *body));
        git_text_printf (&out, "encoding %s\n", encoding);
        git_text_add (&out, stop + 1, *len - (size_t) (stop + 1 - *body));
    } else {
        int odd = 0;
        for (size_t i = 0; i < *len; ) {
            const unsigned char *at = (const unsigned char *) *body + i;
            unsigned long value;
            size_t n = git_utf8_get (at, *len - i, &value);
            if (n && ((value & 0xfffe) == 0xfffe || (value >= 0xfdd0 && value <= 0xfdef))) n = 0;
            if (n) {
                if (odd) git_text_add (&out, *body + i, n);
                i += n;
                continue;
            }
            if (!odd++) git_text_add (&out, *body, i);
            char two[2] = { (char) (0xc0 | *at >> 6), (char) (0x80 | (*at & 0x3f)) };
            git_text_add (&out, two, 2);
            i++;
        }
        if (!odd) return 0;
        fflush (stdout);
        fprintf (stderr, "Warning: commit message did not conform to UTF-8.\n"
                         "You may want to amend it after fixing the message, or set the "
                         "config\nvariable i18n.commitEncoding to the encoding your project "
                         "uses.\n");
    }
    free (*body);
    *body = out.s;
    *len = out.n;
    return 0;
}

static int
git_write_commit (git_context *ctx, const char *body, size_t len, char out[41])
{
    char *copy = malloc (len + 1);
    if (!copy) return -1;
    memcpy (copy, body, len);
    copy[len] = '\0';
    int rc = git_commit_encoded (ctx, &copy, &len);
    if (!rc)
        rc = bgit_write_object (ctx->odb.object_dirs[0], "commit",
                                (const unsigned char *) copy, len, 1, out);
    free (copy);
    return rc;
}

/* Turn a commit as it was read into the encoding it is wanted in. */
static void
git_commit_shown (git_context *ctx, unsigned char **data, size_t *len, char *encoding,
                  size_t size)
{
    const char *from, *wanted = git_encoding_wanted;
    const char *stop = git_commit_line ((const char *) *data, *len, "encoding", &from);
    if (stop) snprintf (encoding, size, "%.*s", (int) (stop - from), from);
    if (!wanted && git_encoding_shown)
        wanted = bgit_config_get (&ctx->cfg, "i18n.logoutputencoding");
    if (!wanted) wanted = bgit_config_get (&ctx->cfg, "i18n.commitencoding");
    if (wanted && !strcmp (wanted, "none")) wanted = "";
    if (git_is_utf8 (wanted) ? git_is_utf8 (encoding)
                             : *encoding && !strcasecmp (wanted, encoding))
        return;
    /* By way of UTF-8; what does not fit is shown as it is. */
    unsigned char *middle = *data, *out = NULL;
    size_t middle_len = *len, out_len = 0;
    if (!git_is_utf8 (encoding) &&
        git_reencode (encoding, 1, *data, *len, &middle, &middle_len) < 0)
        return;
    if (git_is_utf8 (wanted)) {
        free (*data);
        *data = middle;
        *len = middle_len;
        return;
    }
    if (git_reencode (wanted, 0, middle, middle_len, &out, &out_len) == 0) {
        free (*data);
        *data = out;
        *len = out_len;
        if (middle != *data && !git_is_utf8 (encoding)) free (middle);
    } else if (!git_is_utf8 (encoding)) free (middle);
}

#endif /* BASH_OS_GIT_CONVERT_H */
