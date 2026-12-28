/* SPDX-License-Identifier: MIT */
#include <pwd.h>

/* Convert between per-section rows and man-db's single and multiple keys. */
struct mc_row {
    char *name, *key, *section, *value;
    char kind;
    int old;
    size_t order;
};
struct mc_rows {
    struct mc_row *v;
    size_t n, cap;
};

static char *
mc_format (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    int n = vsnprintf (NULL, 0, fmt, ap);
    va_end (ap);
    if (n < 0) return savestring ("");
    char *s = xmalloc ((size_t) n + 1);
    va_start (ap, fmt);
    vsnprintf (s, (size_t) n + 1, fmt, ap);
    va_end (ap);
    return s;
}

static void
mc_add (struct mc_rows *rows, const char *name, const char *section, char kind, char *value, int old)
{
    if (rows->n == rows->cap) {
        rows->cap = rows->cap ? rows->cap * 2 : 128;
        rows->v = xrealloc (rows->v, rows->cap * sizeof *rows->v);
    }
    struct mc_row *r = rows->v + rows->n++;
    r->name = savestring (name);
    r->section = savestring (section);
    r->key = savestring (name);
    for (char *p = r->key; *p; p++) *p = tolower ((unsigned char) *p);
    r->kind = kind;
    r->old = old;
    r->order = rows->n;
    r->value = value;
}

static int
mc_order (const void *a, const void *b)
{
    const struct mc_row *x = a, *y = b;
    int cmp = strcmp (x->key, y->key);
    if (!cmp) cmp = strcmp (x->name, y->name);
    if (!cmp) cmp = strcmp (x->section, y->section);
    /* Prefer real pages over aliases, fresh data over cached data, then
       the first file in directory order for duplicate aliases. */
    if (!cmp) cmp = x->kind - y->kind;
    if (!cmp) cmp = x->old - y->old;
    return cmp ? cmp : (x->order > y->order) - (x->order < y->order);
}

static int
mc_save (struct mc_rows *rows, const char *path)
{
    struct mg_table t = { 0 };
    mg_add (&t, "$version$", "2.5.0");
    if (rows->n) qsort (rows->v, rows->n, sizeof *rows->v, mc_order);
    for (size_t i = 0; i < rows->n;) {
        struct mc_row *first = rows->v + i;
        size_t end = i + 1;
        while (end < rows->n && !strcmp (first->key, rows->v[end].key)) end++;
        struct rf_text keys = { 0 };
        int multiple = strcmp (first->name, rows->v[end - 1].name) ||
                       strcmp (first->section, rows->v[end - 1].section);
        for (size_t j = i; j < end; j++) {
            struct mc_row *r = rows->v + j;
            if (j > i && !strcmp (r->section, r[-1].section) && !strcmp (r->name, r[-1].name)) continue;
            char *key;
            if (multiple) {
                rf_puts (&keys, "\t"); rf_puts (&keys, r->name);
                rf_puts (&keys, "\t"); rf_puts (&keys, r->section);
                key = mc_format ("%s\t%s", r->name, r->section);
            } else key = savestring (r->key);
            mg_add (&t, key, mc_format ("%s\t%s\t%s", !multiple && strcmp (r->name, r->key) ?
                                       r->name : "-", r->section, r->value));
        }
        if (multiple) mg_add (&t, savestring (first->key), keys.s);
        i = end;
    }
    char *tmp = mc_format ("%s.XXXXXX", path);
    int fd = mkstemp (tmp), failed = 1;
    if (fd >= 0) {
        FILE *f = fdopen (fd, "wb");
        if (f) {
            failed = mg_write (f, &t) || fchmod (fd, 0644);
            if (fclose (f)) failed = 1;
            if (!failed) failed = rename (tmp, path);
        } else close (fd);
        if (failed) unlink (tmp);
    }
    if (failed) fprintf (stderr, "mandb: can't update index cache %s: %s\n", path, strerror (errno));
    free (tmp);
    for (size_t i = 1; i < t.used; i++) {
        free (t.items[i].key);
        free (t.items[i].value);
    }
    free (t.items);
    return failed;
}

static int
mc_safe (const char *s)
{
    return *s && !strpbrk (s, "/\t\n") && strcmp (s, ".") && strcmp (s, "..");
}

/* During purge Debian looks for other suffixes of every indexed page,
   including when the chapter directory is older than the index. Sort
   the stems once so this only needs one directory scan per chapter. */
static int
mc_by_path (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static void
mc_check_suffixes (char **paths, size_t n)
{
    if (!n) return;
    qsort (paths, n, sizeof *paths, mc_by_path);
    for (size_t first = 0; first < n;) {
        size_t len = strrchr (paths[first], '/') - paths[first] + 1;
        char *folder = mi_copy (paths[first], len);
        size_t end = first + 1;
        while (end < n && !strncmp (folder, paths[end], len)) end++;
        /* Each stem has the form ROOT/manCHAPTER/NAME.SECTION. */
        const char *chapter = folder + len - 1;
        while (chapter > folder && chapter[-1] != '/') chapter--;
        chapter += 3;
        size_t width = folder + len - 1 - chapter;
        struct dirent **list;
        int count = scandir (folder, &list, NULL, alphasort);
        for (int i = 0; i < count; i++) {
            char *name = list[i]->d_name;
            char *dot = strrchr (name, '.');
            if (dot && !*mlex_extension (name) && strncmp (dot + 1, chapter, width)) {
                char *test = mc_format ("%s%s", folder, name);
                for (char *p = test + (dot - name) + len; p; p = strrchr (test + len, '.')) {
                    *p = 0;
                    if (bsearch (&test, paths + first, end - first, sizeof *paths, mc_by_path)) {
                        fflush (stdout);
                        fprintf (stderr, "mandb: warning: %s%s: ignoring bogus filename\n", folder, name);
                        break;
                    }
                }
                free (test);
            }
            free (list[i]);
        }
        if (count >= 0) free (list);
        free (folder);
        first = end;
    }
}

static void
mc_old (struct mc_rows *rows, struct mg_table *t, const char *root)
{
    char **paths = !mm.no_purge && !mm.quiet && t->used ? xmalloc (t->used * sizeof *paths) : NULL;
    size_t npaths = 0;
    for (size_t i = 0; i < t->used; i++) {
        struct mg_item *item = t->items + i;
        if (*item->key == '$' || *item->value == '\t') continue;
        char *v = item->value, *fields[10];
        int n = 0;
        while (n < 10 && v) fields[n++] = strsep (&v, "\t");
        if (n != 10) continue;
        item->key[strcspn (item->key, "\t")] = 0;
        char *name = !strcmp (fields[0], "-") ? item->key : fields[0];
        char *file = *fields[5] == 'C' ? fields[6] : name;
        if (!mc_safe (file) || !mc_safe (fields[1]) || !mc_safe (fields[2]) || !mc_safe (fields[8])) continue;
        char *path = mc_format ("%s/%s%s/%s.%s%s%s", root, *fields[5] == 'D' ? "cat" : "man",
                                fields[2], file, fields[1], strcmp (fields[8], "-") ? "." : "",
                                strcmp (fields[8], "-") ? fields[8] : "");
        if (paths && (*fields[5] == 'A' || *fields[5] == 'B'))
            paths[npaths++] = mc_format ("%s/man%s/%s.%s", root, fields[2], file, fields[1]);
        int gone = !mm.no_purge && access (path, F_OK);
        if (gone) mm.purged++;
        if (!gone && (!mm.filename || strcmp (path, mm.filename)))
            mc_add (rows, name, fields[1], *fields[5], mc_format ("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s",
                    fields[2], fields[3], fields[4], fields[5], fields[6], fields[7], fields[8], fields[9]), 1);
        free (path);
    }
    mc_check_suffixes (paths, npaths);
    for (size_t i = 0; i < npaths; i++) free (paths[i]);
    free (paths);
}

struct mc_inode { dev_t dev; ino_t ino; };

static void
mc_page (struct mc_rows *rows, const char *path, const char *file, const char *chapter, int cat,
         struct mc_inode *links, size_t *nlinks)
{
    const char *ext = mlex_extension (file);
    char *name = mi_copy (file, ext - file), *sec = strrchr (name, '.');
    struct stat st;
    fflush (stdout);
    if (lstat (path, &st) || !(S_ISREG (st.st_mode) || S_ISLNK (st.st_mode))) goto finish;
    if (S_ISLNK (st.st_mode)) {
        struct stat target;
        if (stat (path, &target) || !S_ISREG (target.st_mode)) goto finish;
    }
    if (!sec || sec == name || strncmp (sec + 1, chapter, strlen (chapter)) || strpbrk (name, "\t\n")) {
        if ((!mm.quiet || mm.test) && !cat) fprintf (stderr, "mandb: warning: %s: ignoring bogus filename\n", path);
        goto finish;
    }
    *sec++ = 0;
    if (mm.debug) fprintf (stderr, "\ntest_manfile: considering %s\n", path);
    if (cat) {
        for (size_t i = 0; i < rows->n; i++)
            if (!strcmp (name, rows->v[i].name) && !strcmp (sec, rows->v[i].section)) goto finish;
        mm.strays++;
    } else mm.pages++;
    struct mlex_names d = { .link = S_ISLNK (st.st_mode) };
    int other_section = 0;
    char linked_name[NAME_MAX + 1] = "";
    if (d.link) {
        char target[PATH_MAX];
        if (realpath (path, target)) {
            char *base = strrchr (target, '/') + 1;
            /* man-db compares the uncompressed link name as a prefix.
               A versioned target like tool.13.1 can match tool.1. */
            if (!strncmp (base, file, ext - file)) d.link = 0;
            size_t stem = mlex_extension (base) - base;
            base[stem] = 0;
            char *suffix = strrchr (base, '.');
            other_section = suffix && strcmp (suffix + 1, sec);
            if (suffix) *suffix = 0;
            if (strlen (base) <= NAME_MAX) strcpy (linked_name, base);
        }
    }
    if (!d.link && st.st_nlink > 1) {
        for (size_t i = 0; i < *nlinks; i++)
            if (links[i].ino == st.st_ino && links[i].dev == st.st_dev) { d.link = 1; break; }
        if (!d.link) links[(*nlinks)++] = (struct mc_inode) { st.st_dev, st.st_ino };
    }
    char *storage = mlex_read (&d, path, cat);
    if (d.unresolved && !cat) mm.pages--;
    if (mm.debug) {
        for (int j = 0; j < d.n; j++)
            fprintf (stderr, "record = '%s - %s'\n", d.name[j], d.description[j]);
        fprintf (stderr, "trace: '%s'\n", path);
    }
    if (!d.n && !d.heading) {
        if (!mm.quiet || mm.test) {
            if (d.unresolved) fprintf (stderr, "mandb: warning: %s: bad symlink or ROFF `.so' request\n", path);
            else {
                char target[PATH_MAX];
                const char *source = S_ISLNK (st.st_mode) && realpath (path, target) ? target : path;
                fprintf (stderr, "mandb: warning: %s: whatis parse for %s(%s) failed\n", source, name, sec);
            }
        }
    } else if (!mm.test) {
        if (cat) mm.strays++;
        const char *text = d.n ? d.description[0] : "";
        for (int i = 0; i < d.n; i++) if (!strcmp (name, d.name[i])) text = d.description[i];
        int aliases = (d.link || S_ISLNK (st.st_mode)) && !other_section ? 0 : d.n;
        for (int i = -1; i < aliases; i++) {
            if (i >= 0 && (!strcmp (name, d.name[i]) || !strcmp (linked_name, d.name[i]))) continue;
            char kind = i >= 0 ? 'C' : cat ? 'D' : d.link ? 'B' : 'A';
            char *value = mc_format ("%s\t%lld\t%ld\t%c\t%s\t%s\t%s\t%s", chapter,
                       cat ? 0LL : (long long) st.st_mtime, cat ? 0L : st.st_mtim.tv_nsec,
                       kind, i >= 0 ? name : "-", d.filters, *ext ? ext + 1 : "-", i >= 0 ? "" : text);
            if (mm.debug)
                fprintf (stderr, "name = '%s', ext = '%s', id = %c\n", i < 0 ? name : d.name[i], sec, kind);
            mc_add (rows, i < 0 ? name : d.name[i], sec, kind, value, 0);
        }
    }
    free (storage);
    for (int j = 0; j < d.blocks; j++) free (d.block[j]);
finish:
    free (name);
}

static void
mc_scan (struct mc_rows *rows, const char *dir, const char *chapter, int cat)
{
    struct dirent **entries;
    int count = scandir (dir, &entries, NULL, cat ? NULL : alphasort);
    if (count < 0) {
        if (!cat && (!mm.quiet || mm.test))
            fprintf (stderr, "mandb: can't search directory %s/: %s\n", dir, strerror (errno));
        return;
    }
    struct mc_inode *links = xmalloc (((size_t) count + 1) * sizeof *links);
    size_t nlinks = 0;
    for (int i = 0; i < count; i++) {
        struct dirent *e = entries[i];
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, "..")) { free (e); continue; }
        char *path = mc_format ("%s/%s", dir, e->d_name);
        if (!mm.filename || !strcmp (path, mm.filename)) mc_page (rows, path, e->d_name, chapter, cat, links, &nlinks);
        free (path);
        free (e);
    }
    free (entries);
    free (links);
}

static void
mc_info (const char *message, const char *path)
{
    if (!mm.quiet) printf ("%s %s...\n", message, path);
}

static int
mc_tree (const char *root, const char *cache)
{
    struct mc_rows rows = { 0 };
    struct mg_table old = { 0 };
    struct stat db;
    char *path = mc_format ("%s/index.db", cache);
    int exists = (!mm.create || mm.filename) && !stat (path, &db) && !mi_visit_gdbm (&old, path, mg_collect);
    if (exists && !mm.no_purge) mc_info ("Purging old database entries in", root);
    if (mm.debug) fprintf (stderr, "Testing %s for new files\n", root);
    int before = mm.purged;
    mc_old (&rows, &old, root);
    int changes = mm.purged != before, updated = 0, have = 0;
    mc_info ("Processing manual pages under", root);
    DIR *stream = opendir (root);
    struct dirent *e;
    if (!mm.test && !mm.filename && strcmp (cache, root)) {
        int present = mi_is_folder (cache);
        if (!present) mkdir (cache, 0755);
        if (present) {
            char *tag = mc_format ("%s/CACHEDIR.TAG", cache);
            FILE *out = fopen (tag, "wx");
            if (out) {
                fputs ("Signature: 8a477f597d28d172789f06886806bc55\n", out);
                fclose (out);
            }
            free (tag);
        }
    }
    while (stream && (e = readdir (stream))) {
        if (strncmp (e->d_name, "man", 3) || !e->d_name[3]) continue;
        const char *chapter = e->d_name + 3;
        char *dir = mc_format ("%s/%s", root, e->d_name);
        if (mm.filename && (strncmp (dir, mm.filename, strlen (dir)) ||
                            mm.filename[strlen (dir)] != '/')) {
            free (dir);
            continue;
        }
        struct stat st;
        if (!lstat (dir, &st) && S_ISDIR (st.st_mode)) {
            if (mm.debug) fprintf (stderr, "Examining %s\n", e->d_name);
            have++;
            if (!mm.test && !mm.filename) {
                char *cat = mc_format ("%s/cat%s", cache, chapter);
                mkdir (cat, 0755);
                free (cat);
            }
            if (!exists || mm.filename || st.st_mtim.tv_sec > db.st_mtim.tv_sec ||
                (st.st_mtim.tv_sec == db.st_mtim.tv_sec && st.st_mtim.tv_nsec > db.st_mtim.tv_nsec)) {
                if (mm.debug) fprintf (stderr, "\tsubdirectory %s has been 'modified'\n", e->d_name);
                if (!mm.quiet && !mm.filename) {
                    int tty = isatty (STDERR_FILENO);
                    fprintf (stderr, "%sUpdating index cache for path `%s'. Wait...%s",
                             tty ? "\r" : "", dir, tty ? "" : "\n");
                }
                mm.dirs++;
                updated++;
                if (!mm.filename || exists) mc_scan (&rows, dir, chapter, 0);
            }
        }
        free (dir);
    }
    if (stream) closedir (stream);
    if (updated && !mm.quiet && !mm.filename) fputs ("done.\n", stderr);
    if (!mm.no_stray && (have || exists)) {
        mc_info ("Checking for stray cats under", root);
        if (strcmp (cache, root)) mc_info ("Checking for stray cats under", cache);
        int cats = mm.strays;
        stream = opendir (cache);
        while (stream && (e = readdir (stream))) {
            if (strncmp (e->d_name, "cat", 3) || !e->d_name[3]) continue;
            char *dir = mc_format ("%s/%s", cache, e->d_name);
            mc_scan (&rows, dir, e->d_name + 3, 1);
            free (dir);
        }
        if (stream) closedir (stream);
        changes |= cats != mm.strays;
    }
    int failed = 0;
    if (mm.filename && updated && exists && !mm.quiet && access (mm.filename, F_OK)) {
        fprintf (stderr, "mandb: can't open %s: %s\n", mm.filename, strerror (errno));
        fprintf (stderr, "mandb: warning: %s: bad symlink or ROFF `.so' request\n", mm.filename);
    }
    if (mm.filename && updated && !exists && !mm.quiet)
        fprintf (stderr, "mandb: can't chmod %s: No such file or directory\n", path);
    if (!mm.test && (!mm.filename || exists) && (changes || updated)) failed = mc_save (&rows, path);
    for (size_t i = 0; i < rows.n; i++) {
        free (rows.v[i].name); free (rows.v[i].section);
        free (rows.v[i].key); free (rows.v[i].value);
    }
    for (size_t i = 0; i < old.used; i++) { free (old.items[i].key); free (old.items[i].value); }
    free (old.items); free (rows.v); free (path);
    return failed;
}

/* Write formatted output beside the index. Never follow an existing cat
   file while replacing it. */
static void
mc_cat (const char *root, const char *cache, char **fields, const char *name)
{
    if (!mc_safe (name) || !mc_safe (fields[1]) || !mc_safe (fields[2]) || !mc_safe (fields[8])) return;
    char *file = mc_format ("%s/man%s/%s.%s%s%s", root, fields[2], name, fields[1],
                            strcmp (fields[8], "-") ? "." : "", strcmp (fields[8], "-") ? fields[8] : "");
    char *dest = mc_format ("%s/cat%s/%s.%s.gz", cache, fields[2], name, fields[1]);
    struct stat st, cat;
    if (stat (file, &st) || !S_ISREG (st.st_mode) ||
        (!stat (dest, &cat) && cat.st_mtime >= st.st_mtime)) goto finish;
    char *input = NULL, *output = NULL;
    size_t size = 0;
    FILE *in = bm_stream (file, &input);
    FILE *out = open_memstream (&output, &size);
    bm.root = root;
    bm.page = file;
    int ok = in && out && !rf_page (in, out, 0, RF_OVERSTRIKE, 79, file, bm_include);
    if (in) fclose (in);
    if (out && fclose (out)) ok = 0;
    if (ok && size <= BM_MOST) {
        char *tmp = mc_format ("%s.XXXXXX", dest);
        int fd = mkstemp (tmp);
        if (fd >= 0) {
            fchmod (fd, 0644);
            gzFile gz = gzdopen (fd, "wb");
            if (gz) {
                ok = gzwrite (gz, output, size) == (int) size;
                if (gzclose (gz) != Z_OK) ok = 0;
            } else { close (fd); ok = 0; }
            if (!ok || rename (tmp, dest)) unlink (tmp);
        }
        free (tmp);
    }
    free (input); free (output);
finish:
    free (file); free (dest);
}

static void
mc_catman (const char *root, const char *cache, const char *sections)
{
    struct mg_table t = { 0 };
    char *path = mc_format ("%s/index.db", cache);
    errno = 0;
    if (mi_visit_gdbm (&t, path, mg_collect)) {
        int e = errno;
        fprintf (stderr, "catman: cannot read database %s%s%s\n", path, e ? ": " : "", e ? strerror (e) : "");
        return;
    }
    if (t.used) qsort (t.items, t.used, sizeof *t.items, mg_compare);
    char *save;
    for (char *sec = strtok_r (savestring (sections), ": ", &save); sec; sec = strtok_r (NULL, ": ", &save)) {
        int shown = 0;
        if (mm.debug) fprintf (stderr, "sections: %s\n", sec);
        for (size_t i = 0; i < t.used; i++) {
            struct mg_item *item = t.items + i;
            if (*item->key == '$' || *item->value == '\t') continue;
            char *s = strchr (item->value, '\t');
            if (s) s = strchr (s + 1, '\t');
            if (!s || strncmp (s + 1, sec, strlen (sec)) || s[1 + strlen (sec)] != '\t') continue;
            char *v = item->value, *fields[10];
            int n = 0;
            while (v && n < 10) fields[n++] = strsep (&v, "\t");
            if (n < 10 || *fields[5] != 'A') continue;
            item->key[strcspn (item->key, "\t")] = 0;
            if (!shown++) printf ("\nUpdating cat files for section %s of man hierarchy %s\n", sec, root);
            if (mm.debug) {
                fprintf (stderr, "key: '%s' (%zu), len: %zu\n", item->key, strlen (item->key) + 1, strlen (item->key));
                continue;
            }
            if (shown > 1) fputs (", ", stdout);
            fputs (item->key, stdout);
            mc_cat (root, cache, fields, strcmp (fields[0], "-") ? fields[0] : item->key);
        }
        if (shown && !mm.debug) puts (".");
    }
}

static int
mc_run (char *path, int catman, const char *sections)
{
    if (!catman && !mm.user && geteuid ()) {
        struct passwd *owner = getpwnam ("man");
        if (owner && owner->pw_uid != geteuid ()) {
            if (!mm.quiet)
                fputs ("Only the 'man' user can create or update system-wide databases; acting as if the --user-db option was used.\n", stderr);
            mm.user = 1;
        }
    }
    mi.trace = mm.debug && !catman;
    mi.warn = !mm.quiet && !catman;
    mi_read_config ();
    if (mm.filename && !path && *mm.filename == '/') {
        char *root = savestring (mm.filename), *slash = strrchr (root, '/');
        *slash = 0;
        slash = strrchr (root, '/');
        if (slash && !strncmp (slash, "/man", 4)) {
            *slash = 0;
            path = root;
            mi.warn = 0;
        }
    }
    /* The default system hierarchies are the MANDB_MAP entries. An
       explicit path replaces that set. Only mandb also visits user trees. */
    if (!path && !mm.user && !mm.filename) {
        for (int i = 0; i < mi.dbs; i++) {
            char real[PATH_MAX];
            if (realpath (mi.db[i][0], real) && (catman || !geteuid () || !access (mi.db[i][1], W_OK)))
                mi_take (real, mi.db[i][1]);
        }
    }
    char *paths = path ? savestring (path) : catman ? savestring ("") : mi_path (), *save;
    if (path && mi.warn && (mi.trace || bos_exported ("MANPATH"))) (void) mi_path ();
    int rc = 0;
    for (char *p = strtok_r (paths, ":", &save); p; p = strtok_r (NULL, ":", &save)) {
        char real[PATH_MAX];
        if (!realpath (p, real) || !mi_is_folder (real)) continue;
        const char *cache = mi_cat_path (real);
        if (!path && cache) continue;
        if (mm.debug) fprintf (stderr, "adding %s to manpathlist\n", real);
        mi_take (real, cache);
    }
    if (mm.debug) {
        fputs ("final search path = ", stderr);
        for (int i = 0; i < mi.dirs; i++) fprintf (stderr, "%s%s", i ? ":" : "", mi.dir[i]);
        fputc ('\n', stderr);
    }
    int roots = mi.dirs;
    for (int i = 0; i < mi.dirs; i++) {
        const char *dir = mi.dir[i], *cache = mi.cache[i] ? mi.cache[i] : dir;
        if (catman) {
            mc_catman (dir, cache, sections);
            continue;
        }
        if (mm.filename) {
            if (strncmp (dir, mm.filename, strlen (dir)) || mm.filename[strlen (dir)] != '/') continue;
        }
        if (mc_tree (dir, cache)) rc = 2;
        if (i >= roots || mm.filename) continue;
        DIR *stream = opendir (dir);
        struct dirent *e;
        while (stream && (e = readdir (stream))) {
            const char *name = e->d_name;
            size_t n = strspn (name, "abcdefghijklmnopqrstuvwxyz");
            if (n != 2 && strncmp (name, "cat", 3)) continue;
            if (n == 2 && name[2] && !strchr ("_.@", name[2])) continue;
            char *sub = mc_format ("%s/%s", dir, name);
            char *other = mc_format ("%s/%s", cache, name);
            struct stat st;
            if (!lstat (sub, &st) && S_ISDIR (st.st_mode)) mi_take (sub, other);
            free (sub); free (other);
        }
        if (stream) closedir (stream);
    }
    if (!mm.quiet && !catman) {
        printf ("%d man subdirector%s contained newer manual pages.\n", mm.dirs, mm.dirs == 1 ? "y" : "ies");
        printf ("%d manual page%s added.\n", mm.pages, mm.pages == 1 ? " was" : "s were");
        if (!mm.no_stray) printf ("%d stray cat%s added.\n", mm.strays, mm.strays == 1 ? " was" : "s were");
        if (!mm.no_purge) printf ("%d old database entr%s purged.\n", mm.purged, mm.purged == 1 ? "y was" : "ies were");
    }
    return rc;
}
