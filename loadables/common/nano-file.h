/* SPDX-License-Identifier: MIT */
/* nano's files: several texts at a time, line ends of other systems, lock
   files, backups, and what is remembered from one session to the next. */
#ifndef BASHOS_NANO_FILE_H
#define BASHOS_NANO_FILE_H

static void nk_language (const char *name);

/* What belongs to one text besides its lines; that of the current one is in
   the variables of the editor. */
struct nb_state {
    bn_buf b;
    long cy, cx, top, chunk, mark_cy, mark_cx;
    int mark, soft_mark, format, have_stat;
    size_t shift_from, shift_delta;
    const char *lang;
    struct stat st;
    char *lock;
};
static struct nb_state *nb_all;
static int bn_format;                   /* line ends: 0 Unix, 1 DOS, 2 Mac */
static int nb_have_stat;
static struct stat nb_stat;             /* the file as it was read or written last */
static char *nb_lock;
static int bn_soft_mark;                /* the mark ends when Shift is let go */

static void
nb_store (void)
{
    if (!nb_all) return;
    nb_all[bn_buffer] = (struct nb_state) { bn_b, bn_cy, bn_cx, bn_view_top, nv_chunk, bn_mark_cy, bn_mark_cx, bn_mark_active,
        bn_soft_mark, bn_format, nb_have_stat, bn_shift_from, bn_shift_delta, bn_lang, nb_stat, nb_lock };
}

static void
nb_fetch (int which)
{
    const struct nb_state *s = &nb_all[which];
    bn_highlight_release ();
    bn_text_rev++;
    bn_edit_joins = 0;
    bn_buffer = which;
    bn_b = s->b;
    bn_cy = s->cy; bn_cx = s->cx; bn_view_top = s->top; nv_chunk = s->chunk;
    bn_mark_cy = s->mark_cy; bn_mark_cx = s->mark_cx; bn_mark_active = s->mark; bn_soft_mark = s->soft_mark;
    bn_format = s->format; nb_have_stat = s->have_stat; nb_stat = s->st; nb_lock = s->lock;
    bn_shift_from = s->shift_from; bn_shift_delta = s->shift_delta;
    bn_lang = s->lang;
    bn_want_col = -1;
    nv_spot_lo = nv_spot_hi = 0;
}

/* Make an empty text the current one, after the one that was. */
static int
nb_new (void)
{
    int there = nb_all ? bn_nbuffers : 0;
    struct nb_state *v = realloc (nb_all, (size_t) (there + 1) * sizeof *v);
    if (!v) return -1;
    nb_all = v;
    if (there) nb_store ();
    int at = there ? bn_buffer + 1 : 0;
    memmove (v + at + 1, v + at, (size_t) (there - at) * sizeof *v);
    memset (&v[at], 0, sizeof v[at]);
    bn_nbuffers = there + 1;
    nb_fetch (at);
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    nb_store ();
    return 0;
}

static void
nb_unlock (void)
{
    if (nb_lock) unlink (nb_lock);
    free (nb_lock);
    nb_lock = NULL;
}

static void
nb_free_text (void)
{
    bn_highlight_release ();
    bn_free_lines ();
    free (bn_b.path);
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);
    bn_cy = bn_cx = bn_view_top = nv_chunk = 0;
    bn_mark_active = bn_soft_mark = 0;
    bn_format = nb_have_stat = 0;
}

/* Tell which text of several this is. */
static void
nb_announce (void)
{
    long n = (long) bn_b.n_lines - (bn_b.had_trailing_nl || !bn_b.pt.total_len);
    if (n < 0) n = 0;
    nv_first_frame = 1;
    nq_quiet ("%s -- %ld line%s", bn_b.path && *bn_b.path ? bn_b.path : "New Buffer", n, n == 1 ? "" : "s");
}

/* ---- locks ---- */

/* The lock file of NAME: .NAME.swp beside it. */
static char *
nb_lock_name (const char *name)
{
    const char *slash = strrchr (name, '/');
    char *lock = NULL;
    int n = slash ? asprintf (&lock, "%.*s/.%s.swp", (int) (slash - name), name, slash + 1) : asprintf (&lock, "./.%s.swp", name);
    return n < 0 ? NULL : lock;
}

/* Take the lock of a file that is to be opened. Returns 0 when the user
   leaves it to somebody else. The first kilobyte of a swap file of Vim is
   what both editors read and write: who edits which file, and where. */
static int
nb_take_lock (const char *name)
{
    char *lock = nb_lock_name (name);
    unsigned char block[1024];
    if (!lock) return 1;
    int fd = open (lock, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        ssize_t n = read (fd, block, sizeof block);
        close (fd);
        if (n < 68 + 40 || block[0] != 'b' || block[1] != '0') {
            nq_alert ("Bad lock file is ignored: %s", lock);
            free (lock);
            return 1;
        }
        char program[11], user[17];
        unsigned pid = block[24] | (unsigned) block[25] << 8 | (unsigned) block[26] << 16 | (unsigned) block[27] << 24;
        snprintf (program, sizeof program, "%.10s", (char *) block + 2);
        snprintf (user, sizeof user, "%.16s", (char *) block + 28);
        nv_ask.tight = 1;
        int yes = nq_yes_no (0, "File %s is being edited by %s (with %s, PID %u); open anyway?", name, user, program, pid);
        nv_ask.tight = 0;
        if (yes != 'Y') { free (lock); nq_clear (); return 0; }
    }
    memset (block, 0, sizeof block);
    memcpy (block, "b0nano 8.4", 10);
    unsigned pid = (unsigned) getpid ();
    for (int i = 0; i < 4; i++) block[24 + i] = (unsigned char) (pid >> 8 * i);
    struct passwd *pw = getpwuid (geteuid ());
    char host[33] = "";
    if (pw) snprintf ((char *) block + 28, 16, "%s", pw->pw_name);
    (void) gethostname (host, sizeof host - 1);
    snprintf ((char *) block + 68, 32, "%s", host);
    snprintf ((char *) block + 108, 768, "%s", name);
    if (fd >= 0) unlink (lock);
    fd = open (lock, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0666);
    if (fd < 0) {
        nq_alert ("Error writing lock file %s: %s", lock, strerror (errno));
        free (lock);
        return 1;
    }
    int bad = write (fd, block, sizeof block) != sizeof block;
    if (close (fd) < 0 || bad) { unlink (lock); free (lock); return 1; }
    nb_lock = lock;
    return 1;
}

/* Tell others through the lock whether there are changes. */
static void
nb_mark_lock (void)
{
    static int told_dirty;
    static const char *told;
    if (!nb_lock || (told == nb_lock && told_dirty == bn_b.dirty)) return;
    told = nb_lock;
    told_dirty = bn_b.dirty;
    int fd = open (nb_lock, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return;
    if (pwrite (fd, bn_b.dirty ? "U" : "", 1, 1007) != 1) { }
    close (fd);
}

/* ---- reading ---- */

/* Turn the line ends of DOS or a Mac into newlines, in place. The first line
   tells which they are. */
static int
nb_convert (char *text, size_t *size)
{
    size_t n = *size, i = 0, to = 0;
    while (i < n && text[i] != '\n' && text[i] != '\r') i++;
    if (i == n || text[i] == '\n' || nc_on[NF_NOCONVERT]) return 0;
    int format = i + 1 < n && text[i + 1] == '\n' ? 1 : 2;
    for (i = 0; i < n; i++) {
        if (text[i] == '\r' && (format == 2 || (i + 1 < n && text[i + 1] == '\n'))) { if (format == 2) text[to++] = '\n'; }
        else text[to++] = text[i];
    }
    *size = to;
    return format;
}

/* All that FD has, or NULL with errno set. */
static char *
nb_slurp (int fd, size_t *size)
{
    size_t room = 65536, n = 0;
    char *text = malloc (room + 1);
    while (text) {
        if (n == room) {
            char *more = realloc (text, 2 * room + 1);
            if (!more) { free (text); errno = ENOMEM; return NULL; }
            text = more;
            room *= 2;
        }
        ssize_t r = read (fd, text + n, room - n);
        if (r < 0 && errno == EINTR) { if (bn_term_signal) { free (text); return NULL; } continue; }
        if (r < 0) { int e = errno; free (text); errno = e; return NULL; }
        if (!r) break;
        n += (size_t) r;
    }
    if (text) text[n] = 0;
    *size = n;
    return text;
}

static void
nb_tell_read (long lines, int format)
{
    bn_set_status ("Read %ld line%s%s", lines, lines == 1 ? "" : "s",
                   format == 1 ? " (converted from DOS format)" : format == 2 ? " (converted from Mac format)" : "");
}

static long
nb_count_lines (const char *text, size_t n)
{
    long lines = (long) bn_pt_count_nl (text, n);
    return lines + (n && text[n - 1] != '\n');
}

/* Whether NAME is outside of the folder to stay in. */
static int
nb_outside (const char *name)
{
    if (!nc.operatingdir) return 0;
    char *copy = strdup (name), *slash = copy ? strrchr (copy, '/') : NULL, *where = NULL;
    if (slash) slash[1] = 0;
    where = realpath (name, NULL);
    if (!where) where = realpath (slash ? copy : ".", NULL);
    free (copy);
    char *inside = realpath (nc.operatingdir, NULL);
    size_t n = inside ? strlen (inside) : 0;
    int outside = !where || !inside || strncmp (where, inside, n) || (n > 1 && where[n] && where[n] != '/');
    free (where);
    free (inside);
    return outside;
}

/* The text of the file NAME, or NULL after a message. A file that is not
   there gives NULL too, with *MISSING set. */
static char *
nb_read_file (const char *name, size_t *size, int *missing)
{
    struct stat st;
    *missing = 0;
    if (nb_outside (name)) { nq_alert ("Can't read file from outside of %s", nc.operatingdir); return NULL; }
    if (stat (name, &st) < 0) {
        if (errno == ENOENT || errno == ENOTDIR) *missing = 1;
        else nq_alert ("Error reading %s: %s", name, strerror (errno));
        return NULL;
    }
    if (S_ISDIR (st.st_mode)) { nq_alert ("\"%s\" is a directory", name); return NULL; }
    if (S_ISCHR (st.st_mode) || S_ISBLK (st.st_mode)) { nq_alert ("\"%s\" is a device file", name); return NULL; }
    int fd = open (name, O_RDONLY | O_CLOEXEC);
    char *text = fd < 0 ? NULL : nb_slurp (fd, size);
    if (!text) nq_alert ("Error reading %s: %s", name, strerror (errno));
    if (fd >= 0) close (fd);
    return text;
}

static void
nb_set_text (const char *text, size_t n)
{
    bn_pt_free (&bn_b.pt);
    bn_pt_init_text (&bn_b.pt, text, n);
    bn_sync_lines_from_pt ();
    (void) bn_keep_newline ();
    bn_b.dirty = bn_b.pt.dirty = 0;
}

/* Open NAME in a new buffer. Returns 0 when there was none made. */
static int
nb_open (const char *name)
{
    size_t size = 0;
    int missing = 0, format = 0;
    char *text = NULL;
    struct stat st;
    if (*name && !nc_on[NF_NOREAD]) {
        if (stat (name, &st) == 0 && (S_ISDIR (st.st_mode) || S_ISCHR (st.st_mode) || S_ISBLK (st.st_mode))) { (void) nb_read_file (name, &size, &missing); return 0; }
    }
    char *lock = nb_lock;
    if (*name && nc_on[NF_LOCKING] && !nc_on[NF_VIEW]) {
        char *slash = strrchr (name, '/'), *folder = slash ? strndup (name, (size_t) (slash - name) + 1) : strdup (".");
        int there = folder && access (folder, F_OK) == 0;
        nb_lock = NULL;
        if (there) nv_ask.menu = 0;
        int go = !there || nb_take_lock (name);
        char *mine = nb_lock;
        nb_lock = lock;
        lock = mine;
        free (folder);
        if (!go) return 0;
    } else lock = NULL;
    if (*name && !nc_on[NF_NOREAD]) {
        text = nb_read_file (name, &size, &missing);
        if (!text && !missing) { if (lock) unlink (lock); free (lock); return 0; }
    }
    if (nb_new () < 0) { free (text); return 0; }
    nb_lock = lock;
    bn_b.path = strdup (name);
    if (nc.syntax) nk_language (nc.syntax);
    else bn_detect_language (name);
    if (text) {
        format = nb_convert (text, &size);
        nb_set_text (text, size);
        bn_format = nc_on[NF_UNIX] ? 0 : format;
        nb_have_stat = stat (name, &nb_stat) == 0;
        nb_tell_read (nb_count_lines (text, size), format);
        if (!bn_status_error) bn_status_low = 1;
        nv_first_frame = 1;
        if (geteuid () != 0 && !nc_on[NF_VIEW] && access (name, W_OK) < 0) nq_alert ("File '%s' is unwritable", name);
    } else if (*name && !nc_on[NF_NOREAD]) {
        const char *slash = strrchr (name, '/');
        char *folder = slash ? strndup (name, slash == name ? 1 : (size_t) (slash - name)) : NULL;
        if (folder && stat (folder, &st) < 0) nq_alert ("Directory '%s' does not exist", folder);
        else if (folder && !S_ISDIR (st.st_mode)) nq_alert ("Path '%s' is not a directory", folder);
        else if (folder && geteuid () != 0 && access (folder, X_OK) < 0) nq_alert ("Path '%s' is not accessible", folder);
        else bn_set_status ("New File");
        free (folder);
    }
    free (text);
    nb_store ();
    return 1;
}

/* ---- writing ---- */

/* Copy the old text of NAME to a backup, before it is written over. */
static int
nb_backup (const char *name)
{
    char *to = NULL;
    struct stat st;
    if (stat (name, &st) < 0 || !S_ISREG (st.st_mode)) return 0;
    if (nc.backupdir) {
        char *whole = realpath (name, NULL);
        if (!whole) return -1;
        for (char *p = whole; *p; p++) if (*p == '/') *p = '!';
        for (int i = 0; i < 100000; i++) {
            free (to);
            if ((i ? asprintf (&to, "%s/%s~.%d", nc.backupdir, whole, i) : asprintf (&to, "%s/%s~", nc.backupdir, whole)) < 0) { free (whole); return -1; }
            struct stat old;
            if (lstat (to, &old) < 0) break;
        }
        free (whole);
    } else if (asprintf (&to, "%s~", name) < 0) return -1;
    int in = open (name, O_RDONLY | O_CLOEXEC), bad = in < 0;
    if (!bad) {
        if (unlink (to) < 0 && errno != ENOENT) { }
        int out = open (to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        size_t size;
        char *text = out < 0 ? NULL : nb_slurp (in, &size);
        bad = !text;
        for (size_t off = 0; !bad && off < size; ) {
            ssize_t w = write (out, text + off, size - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) bad = 1;
            else off += (size_t) w;
        }
        if (!bad) {
            struct timespec times[2] = { st.st_atim, st.st_mtim };
            if (geteuid () == 0 && fchown (out, st.st_uid, st.st_gid) < 0) { }
            (void) !fchmod (out, st.st_mode & 0777);
            (void) !futimens (out, times);
        }
        int e = errno;
        free (text);
        if (out >= 0) close (out);
        close (in);
        errno = e;
    }
    if (bad) nq_alert ("Cannot make a backup: %s", strerror (errno));
    free (to);
    return bad ? -1 : 0;
}

/* The marked part, or all of the text, with the line ends it is to have. */
static char *
nb_text_to_write (int marked, size_t *size, long *lines)
{
    size_t from = 0, to = bn_b.pt.total_len, n = 0;
    if (marked) {
        from = bn_abs_from_lc (bn_mark_cy, bn_mark_cx);
        to = bn_abs_from_lc (bn_cy, bn_cx);
        if (from > to) { size_t t = from; from = to; to = t; }
    }
    char *text = bn_pt_flatten_range (&bn_b.pt, from, to, &n);
    if (!text) { errno = ENOMEM; return NULL; }
    *lines = nb_count_lines (text, n);
    int newline = marked && !bn_nonewlines && n && text[n - 1] != '\n';
    if (!bn_format && !newline) { *size = n; return text; }
    size_t more = bn_pt_count_nl (text, n), k = 0;
    char *out = malloc (n + more + 3);
    for (size_t i = 0; out && i < n + (size_t) newline; i++) {
        char c = i < n ? text[i] : '\n';
        if (c != '\n') out[k++] = c;
        else { if (bn_format) out[k++] = '\r'; if (bn_format != 2) out[k++] = '\n'; }
    }
    free (text);
    if (out) *size = k; else errno = ENOMEM;
    return out;
}

enum { NB_WRITE, NB_APPEND, NB_PREPEND };

/* Write to NAME. Returns 0 on success; what happened is told. */
static int
nb_write (const char *name, int how, int marked)
{
    size_t size = 0;
    long lines = 0;
    int bad;
    if (nb_outside (name)) { nq_alert ("Can't write outside of %s", nc.operatingdir); return -1; }
    if (nc_on[NF_BACKUP] && how != NB_APPEND && nb_backup (name) < 0) return -1;
    if (how == NB_WRITE && !marked && !bn_format) {
        lines = (long) bn_b.n_lines - (bn_b.had_trailing_nl || !bn_b.pt.total_len);
        bad = bn_pt_save_file (name) < 0;
    } else {
        char *text = nb_text_to_write (marked, &size, &lines), *old = NULL;
        size_t old_size = 0;
        bad = !text;
        if (!bad && how == NB_PREPEND) {
            int fd = open (name, O_RDONLY | O_CLOEXEC);
            old = fd < 0 ? NULL : nb_slurp (fd, &old_size);
            if (!old) { nq_alert ("Error reading %s: %s", name, strerror (errno)); if (fd >= 0) close (fd); free (text); return -1; }
            close (fd);
        }
        if (!bad && how == NB_APPEND) {
            int fd = open (name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
            bad = fd < 0;
            for (size_t off = 0; !bad && off < size; ) {
                ssize_t w = write (fd, text + off, size - off);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) bad = 1; else off += (size_t) w;
            }
            int e = errno;
            if (fd >= 0 && close (fd) < 0 && !bad) { bad = 1; e = errno; }
            errno = e;
        } else if (!bad) {
            /* The safe way to save works on the current text: lend it this one. */
            bn_pt_buffer real = bn_b.pt;
            int keep = bn_nonewlines;
            bn_strbuf whole = { 0 };
            bn_sb_add (&whole, text, size);
            bn_sb_add (&whole, old, old_size);
            memset (&bn_b.pt, 0, sizeof bn_b.pt);
            bn_nonewlines = 1;
            bad = (size + old_size && whole.failed) || bn_pt_init_text (&bn_b.pt, whole.v ? whole.v : "", whole.n) < 0 || bn_pt_save_file (name) < 0;
            int e = errno;
            bn_pt_free (&bn_b.pt);
            bn_b.pt = real;
            bn_nonewlines = keep;
            free (whole.v);
            errno = e;
        }
        int e = errno;
        free (text);
        free (old);
        errno = e;
    }
    if (bad) { nq_alert ("Error writing %s: %s", name, strerror (errno)); return -1; }
    if (how == NB_WRITE && !marked) {
        if (!bn_b.path || strcmp (bn_b.path, name)) {
            char *path = strdup (name);
            if (path) { free (bn_b.path); bn_b.path = path; }
            if (!nc.syntax) bn_detect_language (name);
            if (nb_lock) { nb_unlock (); (void) nb_take_lock (name); }
        }
        bn_all_saved ();
        bn_edit_joins = 0;
        nb_have_stat = stat (name, &nb_stat) == 0;
    }
    if (nc_on[NF_MINIBAR]) { nq_clear (); nv_first_frame = 1; }
    else bn_set_status ("Wrote %ld line%s", lines, lines == 1 ? "" : "s");
    return 0;
}

/* ---- what is remembered ---- */

/* The folder for it, made when MAKE is set. */
static char *
nb_state_file (const char *name, int make)
{
    const char *home = nc_env ("HOME"), *xdg = nc_env ("XDG_DATA_HOME");
    char *folder = NULL, *file = NULL;
    struct stat st;
    if (home && asprintf (&folder, "%s/.nano", home) >= 0) {
        if (stat (folder, &st) < 0 || !S_ISDIR (st.st_mode)) { free (folder); folder = NULL; }
    }
    if (!folder) {
        if (!xdg && !home) return NULL;
        if ((xdg ? asprintf (&folder, "%s/nano", xdg) : asprintf (&folder, "%s/.local/share/nano", home)) < 0) return NULL;
        if (make && stat (folder, &st) < 0)
            for (char *p = folder + (home && !strncmp (folder, home, strlen (home)) ? strlen (home) : 0) + 1; ; p++) {
                char c = *p;
                if (c && c != '/') continue;
                *p = 0;
                (void) !mkdir (folder, 0700);
                *p = c;
                if (!c) break;
            }
    }
    if (asprintf (&file, "%s/%s", folder, name) < 0) file = NULL;
    free (folder);
    return file;
}

/* Three lists, each ended by an empty line. */
static void
nb_load_history (void)
{
    struct nq_history *lists[] = { &nq_searched, &nq_replaced, &nq_executed };
    char *name = nb_state_file ("search_history", 0), *line = NULL;
    FILE *f = name ? fopen (name, "r") : NULL;
    size_t room = 0;
    ssize_t n;
    int which = 0;
    while (f && which < 3 && (n = getline (&line, &room, f)) > 0) {
        if (line[n - 1] == '\n') line[--n] = 0;
        for (ssize_t i = 0; i < n; i++) if (!line[i]) line[i] = '\n';
        if (n) nq_remember (lists[which], line);
        else which++;
    }
    free (line);
    if (f) fclose (f);
    free (name);
}

static int nb_history_changed;

static void
nb_save_history (void)
{
    const struct nq_history *lists[] = { &nq_searched, &nq_replaced, &nq_executed };
    if (!nb_history_changed) return;
    char *name = nb_state_file ("search_history", 1);
    int fd = name ? open (name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600) : -1;
    FILE *f = fd >= 0 ? fdopen (fd, "w") : NULL;
    for (int i = 0; f && i < 3; i++) {
        for (int k = 0; k < lists[i]->n; k++) fprintf (f, "%s\n", lists[i]->v[k]);
        fputc ('\n', f);
    }
    if (f) { (void) !fchmod (fd, 0600); fclose (f); }
    free (name);
}

static void
nb_free_history (void)
{
    struct nq_history *lists[] = { &nq_searched, &nq_replaced, &nq_executed };
    for (int i = 0; i < 3; i++) {
        for (int k = 0; k < lists[i]->n; k++) free (lists[i]->v[k]);
        free (lists[i]->v);
        lists[i]->v = NULL;
        lists[i]->n = 0;
    }
}

/* Lines of "FILE LINE COLUMN", the newest last. Finds the place in NAME, or
   keeps this one when LINE is given. */
static int
nb_position (const char *name, long *line, long *col, int keep)
{
    char *whole = realpath (name, NULL), *file = nb_state_file ("filepos_history", keep), *text = NULL, *out = NULL;
    size_t room = 0, size = 0;
    ssize_t n;
    int found = 0, count = 0;
    FILE *f = whole && file ? fopen (file, "r") : NULL, *mem = keep ? open_memstream (&out, &size) : NULL;
    while (f && (n = getline (&text, &room, f)) > 0) {
        char *b = strrchr (text, ' ');
        if (!b) continue;
        *b = 0;
        char *a = strrchr (text, ' ');
        if (!a) continue;
        *a = 0;
        if (!strcmp (text, whole)) { if (!keep) { *line = atol (a + 1); *col = atol (b + 1); found = 1; } }
        else if (mem && count++ < 200) fprintf (mem, "%s %ld %ld\n", text, atol (a + 1), atol (b + 1));
    }
    if (f) fclose (f);
    if (mem) {
        if (whole && (*line != 1 || *col != 1)) fprintf (mem, "%s %ld %ld\n", whole, *line, *col);
        fclose (mem);
        int fd = file ? open (file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600) : -1;
        if (fd >= 0) { if (size && write (fd, out, size) < 0) { } close (fd); }
        free (out);
    }
    free (text); free (whole); free (file);
    return found;
}
#endif
