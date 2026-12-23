/* SPDX-License-Identifier: MIT */
/* _git/refs-change.h — several changes of refs that are made together or not
 * at all. A part of refs.c, which includes it at its end.
 *
 * First every ref is locked and looked at, and what it is to hold is written
 * into its lock file; packed-refs without the refs that go is written as well.
 * Only then the logs get their entries and the files take their places.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

/* What stands in the way of SET. */
static int __attribute__ ((format (printf, 2, 3)))
bgit_change_bad (const bgit_changes *set, const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fputs (set->says, stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    return -1;
}

bgit_change *
bgit_changes_add (bgit_changes *set, const char *name)
{
    if (set->n == set->cap) {
        size_t next = set->cap ? set->cap * 2 : 16;
        bgit_change **grown = realloc (set->all, next * sizeof *grown);
        if (!grown) return NULL;
        set->all = grown;
        set->cap = next;
    }
    bgit_change *one = calloc (1, sizeof *one);
    if (one) one->lock.fd = -1;
    if (!one || !(one->name = strdup (name))) { free (one); return NULL; }
    return set->all[set->n++] = one;
}

static int
bgit_change_way (bgit_change *one, const char *name)
{
    char **grown = realloc (one->way, (one->n_way + 1) * sizeof *grown);
    if (!grown) return -1;
    one->way = grown;
    return (grown[one->n_way] = strdup (name)) ? (one->n_way++, 0) : -1;
}

/* Keep a copy of NAME for as long as SET lasts. */
static int
bgit_change_note (bgit_changes *set, const char *name)
{
    if (!(set->n_notes & (set->n_notes + 1))) {
        char **grown = realloc (set->notes, (set->n_notes + 1) * 2 * sizeof *grown);
        if (!grown) return -1;
        set->notes = grown;
    }
    return (set->notes[set->n_notes] = strdup (name)) ? (set->n_notes++, 0) : -1;
}

static int
bgit_change_compare (const void *a, const void *b)
{
    return strcmp ((*(bgit_change *const *) a)->to, (*(bgit_change *const *) b)->to);
}

/* No ref may hold something inside of another one. */
static int
bgit_changes_apart (const bgit_changes *set)
{
    bgit_change **by = malloc ((set->n + 1) * sizeof *by);
    if (!by) return bgit_change_bad (set, "out of memory");
    if (set->n) memcpy (by, set->all, set->n * sizeof *by);
    qsort (by, set->n, sizeof *by, bgit_change_compare);
    int rc = 0;
    for (size_t i = 0; i < set->n && !rc; i++) {
        char above[4096];
        const char *name = by[i]->to;
        if (snprintf (above, sizeof above, "%s", name) >= (int) sizeof above) continue;
        for (char *slash; !rc && (slash = strrchr (above, '/')); ) {
            *slash = '\0';
            bgit_change key = { .to = above }, *want = &key,
                        **other = bsearch (&want, by, set->n, sizeof *by, bgit_change_compare);
            if (!other) continue;
            rc = (*other)->what == BGIT_CHANGE_DELETE
                 ? bgit_change_bad (set, "cannot lock ref '%s': '%s' exists; cannot create '%s'", name, above, name)
                 : bgit_change_bad (set, "cannot lock ref '%s': cannot process '%s' and '%s' at the same time",
                                    (*other)->name, above, name);
        }
    }
    free (by);
    return rc;
}

static int
bgit_change_order (const void *a, const void *b)
{
    return strcmp (a, b);
}

static void bgit_change_keep (void *name) { (void) name; }

/* Follow each name to the ref that changes. Every ref on the way counts, and
   HEAD where it is on one of them, for its log goes along; none may come up
   twice. HEAD_AT is what HEAD names, or NULL. */
static int
bgit_changes_follow (bgit_changes *set, const char *head_at)
{
    void *seen = NULL;
    int rc = -1;
    for (size_t i = 0; i < set->n; i++) {
        char *name = set->all[i]->name;
        char **found = tsearch (name, &seen, bgit_change_order);
        if (!found) goto no_room;
        if (*found == name) continue;
        bgit_change_bad (set, "multiple updates for ref '%s' not allowed", name);
        goto done;
    }
    for (size_t i = 0; i < set->n; i++) {
        bgit_change *one = set->all[i];
        int from_head = 0;
        if (!(one->to = strdup (one->name))) goto no_room;
        for (;;) {
            char *target = NULL;
            if (head_at && !from_head && !strcmp (one->to, head_at)) {
                if (tfind ("HEAD", &seen, bgit_change_order)) {
                    bgit_change_bad (set, "multiple updates for 'HEAD' (including one via its referent '%s') "
                                     "are not allowed", one->to);
                    goto done;
                }
                if (bgit_change_way (one, "HEAD") < 0 ||
                    !tsearch (one->way[one->n_way - 1], &seen, bgit_change_order)) goto no_room;
            }
            if (one->itself || bgit_symref_read (set->repo, one->to, &target) != 0) break;
            if (one->n_way > BGIT_SYMREF_DEPTH) {
                free (target);
                bgit_change_bad (set, "cannot lock ref '%s': unable to resolve reference '%s': reference broken",
                                 one->name, one->name);
                goto done;
            }
            from_head = !strcmp (one->to, "HEAD");
            if (tfind (target, &seen, bgit_change_order)) {
                bgit_change_bad (set, "multiple updates for '%s' (including one via symref '%s') are not allowed",
                                 target, one->to);
                free (target);
                goto done;
            }
            if (bgit_change_way (one, one->to) < 0) { free (target); goto no_room; }
            free (one->to);
            one->to = target;
            /* The list goes on holding it: TO may move on. */
            if (bgit_change_note (set, target) < 0 ||
                !tsearch (set->notes[set->n_notes - 1], &seen, bgit_change_order)) goto no_room;
        }
        if (one->what == BGIT_CHANGE_VERIFY ? bgit_ref_name_ok (one->to)
            : bgit_ref_writable (one->to) && (one->what == BGIT_CHANGE_DELETE || bgit_ref_name_ok (one->to)))
            continue;
        if (strcmp (one->name, one->to))
            bgit_change_bad (set, "cannot lock ref '%s': unable to resolve reference '%s': reference broken",
                             one->name, one->to);
        else bgit_change_bad (set, "refusing to update ref with bad name '%s'", one->to);
        goto done;
    }
    rc = 0;
    goto done;
no_room:
    bgit_change_bad (set, "out of memory");
done:
    tdestroy (seen, bgit_change_keep);
    return rc;
}

/* Lock the ref NAME for as long as SET lasts. */
static int
bgit_change_lock (const bgit_changes *set, const char *name, bgit_lock *lock)
{
    char path[4096], before[8400], lock_path[4200], part[4096], none[41];
    if (bgit_ref_path (set->repo, name, path, sizeof path) < 0)
        return bgit_change_bad (set, "cannot lock ref '%s': %s", name, strerror (ENAMETOOLONG));
    int why = bgit_ref_own (lock, path);
    if (!why) return 0;
    lock->fd = -1;
    /* A folder of the name may be a ref. */
    snprintf (part, sizeof part, "%s", name);
    for (char *slash; why == ENOTDIR && (slash = strrchr (part, '/')); ) {
        *slash = '\0';
        if (bgit_ref_read (set->repo, part, none) != 0) continue;
        return bgit_change_bad (set, "cannot lock ref '%s': '%s' exists; cannot create '%s'", name, part, name);
    }
    fflush (stdout);
    snprintf (before, sizeof before, "%scannot lock ref '%s': ", set->says, name);
    snprintf (lock_path, sizeof lock_path, "%s.lock", path);
    bgit_lock_complain (before, lock_path, why);
    return -1;
}

/* What ONE holds now, and whether that is what was expected. */
static int
bgit_change_look (const bgit_changes *set, bgit_change *one)
{
    char *target = NULL;
    const char *name = one->name;
    int rc;
    if (bgit_symref_read (set->repo, one->to, &target) == 0) {
        one->was_target = target;
        rc = bgit_ref_resolve (set->repo, target, one->was, NULL);
        one->had = rc == 0;
        if (rc < 0 && one->old)
            return bgit_change_bad (set, "cannot lock ref '%s': unable to resolve reference '%s': reference broken",
                                    name, one->to);
    } else {
        rc = bgit_ref_read (set->repo, one->to, one->was);
        if (rc < 0 && set->mend && bgit_ref_is_ref (one->to)) rc = 1, *one->was = '\0';
        if (rc < 0)
            return bgit_change_bad (set, "cannot lock ref '%s': unable to resolve reference '%s': reference broken",
                                    name, one->to);
        one->had = rc == 0;
    }
    if (one->old_target) {
        if (one->was_target && !strcmp (one->was_target, one->old_target)) return 0;
        if (one->was_target)
            return bgit_change_bad (set, "verifying symref target: '%s': is at %s but expected %s", name,
                                    one->was_target, one->old_target);
        if (!one->had)
            return bgit_change_bad (set, "cannot lock ref '%s': unable to resolve reference '%s'", name, one->to);
        return bgit_change_bad (set, "cannot lock ref '%s': expected symref with target '%s': but is a regular ref",
                                name, one->old_target);
    }
    if (!one->old) return 0;
    if (!*one->old_sha)
        return one->had
               ? bgit_change_bad (set, "cannot lock ref '%s': reference already exists", name) : 0;
    if (!one->had && one->was_target)
        return bgit_change_bad (set, "cannot lock ref '%s': reference is missing but expected %s", name,
                                one->old_sha);
    if (!one->had)
        return bgit_change_bad (set, "cannot lock ref '%s': unable to resolve reference '%s'", name, one->to);
    if (strcasecmp (one->was, one->old_sha))
        return bgit_change_bad (set, "cannot lock ref '%s': is at %s but expected %s", name, one->was, one->old_sha);
    return 0;
}

/* Lock ONE and what leads to it, and write what it is to hold. */
static int
bgit_change_prepare (bgit_changes *set, bgit_change *one)
{
    one->ways = calloc (one->n_way + 1, sizeof *one->ways);
    if (!one->ways) return bgit_change_bad (set, "out of memory");
    for (size_t i = 0; i < one->n_way; i++) {
        one->ways[i].fd = -1;
        /* HEAD can lead to a ref that is reached in another way too. */
        if (bgit_change_lock (set, one->way[i], &one->ways[i]) < 0) return -1;
        close (one->ways[i].fd);
        one->ways[i].fd = -1;
    }
    if (bgit_change_lock (set, one->to, &one->lock) < 0 || bgit_change_look (set, one) < 0) return -1;
    int rc = 0, len = 0;
    char line[4200];
    /* Without HEAD the folder is no repository any more. */
    if (one->what == BGIT_CHANGE_DELETE && !strcmp (one->to, "HEAD"))
        return bgit_change_bad (set, "cannot delete 'HEAD' itself");
    if (!one->had && !one->was_target) {
        const char *before = bgit_room_says;
        bgit_room_says = set->says;
        rc = bgit_ref_no_room (set->repo, one->to) ? -1 : 0;
        bgit_room_says = before;
    }
    if (one->what == BGIT_CHANGE_SET) {
        if (!rc && set->check) rc = set->check (set, one->to, one->new_sha);
        one->writes = one->was_target || !one->had || strcmp (one->was, one->new_sha);
        len = snprintf (line, sizeof line, "%s\n", one->new_sha);
    } else if (one->what == BGIT_CHANGE_SYMREF) {
        if (bgit_ref_resolve (set->repo, one->new_target, one->new_sha, NULL) != 0) *one->new_sha = '\0';
        one->writes = 1;
        len = snprintf (line, sizeof line, "ref: %s\n", one->new_target);
        if (len >= (int) sizeof line) rc = bgit_change_bad (set, "invalid ref format: %s", one->new_target);
    }
    if (!rc && one->writes) rc = bgit_lock_write (&one->lock, line, (size_t) len);
    /* On the disk before it takes its place, where core.fsync asks for that. */
    if (!rc && one->writes && bgit_sync (one->lock.fd, BGIT_SYNC_REF) < 0)
        rc = bgit_change_bad (set, "cannot update ref '%s': %s", one->to, strerror (errno));
    /* There can be more of them than files that may be open. */
    if (one->lock.fd >= 0 && close (one->lock.fd) < 0 && !rc)
        rc = bgit_change_bad (set, "cannot update ref '%s': %s", one->to, strerror (errno));
    one->lock.fd = -1;
    return rc;
}

/* packed-refs without the refs that go, ready to take its place. */
static int
bgit_changes_unpack (bgit_changes *set)
{
    char packed[4096], lock_path[4200];
    struct bgit_packed_list list = { NULL, 0, 0 };
    int peeled = 1, rc;
    size_t kept = 0, had, goes = 0;
    for (size_t i = 0; i < set->n; i++)
        goes += set->all[i]->what == BGIT_CHANGE_DELETE && (set->all[i]->had || set->all[i]->was_target);
    if (!goes) return 0;
    if (bgit_packed_file (set->repo, packed, sizeof packed) < 0) return -1;
    if (bgit_lock_try (&set->packed, packed, bgit_wait_packed) < 0) {
        int why = errno;
        snprintf (lock_path, sizeof lock_path, "%s.lock", packed);
        fflush (stdout);
        bgit_lock_complain (set->says, lock_path, why);
        return -1;
    }
    if ((rc = bgit_packed_read (packed, &list, &peeled)) < 0) goto done;
    had = list.n;
    for (size_t i = 0; had && i < set->n; i++) {
        struct bgit_packed key = { .name = set->all[i]->to }, *one;
        if (set->all[i]->what != BGIT_CHANGE_DELETE) continue;
        if ((one = bsearch (&key, list.at, had, sizeof key, bgit_packed_compare))) one->loose = 1;
    }
    for (size_t i = 0; i < had; i++)
        if (list.at[i].loose) free (list.at[i].name);
        else list.at[kept++] = list.at[i];
    list.n = kept;
    if (kept < had && (rc = bgit_packed_put (&list, &set->packed, peeled)) == 0) set->repack = 1;
done:
    bgit_packed_release (&list);
    return rc;
}

int
bgit_changes_prepare (bgit_changes *set)
{
    char *head = NULL;
    if (!set->says) set->says = "fatal: ";
    set->packed.fd = -1;
    /* A ref that is lost in a damaged file would count as none. */
    if (set->n && !bgit_packed_whole (set->repo)) return -1;
    if (bgit_symref_read (set->repo, "HEAD", &head) != 0) head = NULL;
    int rc = bgit_changes_follow (set, head);
    free (head);
    if (rc < 0 || bgit_changes_apart (set) < 0) return -1;
    for (size_t i = 0; i < set->n; i++)
        if (bgit_change_prepare (set, set->all[i]) < 0) return -1;
    return bgit_changes_unpack (set) < 0 ? -1 : 0;
}

/* The file of the log of NAME is there from now on. */
static void
bgit_change_new_log (const bgit_repo *repo, const char *name)
{
    char path[4096];
    if (bgit_reflog_path (repo, name, path, sizeof path) < 0 || bgit_mkdir_parents (path) < 0) return;
    int fd = open (path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (fd >= 0) { close (fd); bgit_share (path); }
}

static int
bgit_change_log (const bgit_changes *set, const bgit_change *one)
{
    const char *from = one->had ? one->was : NULL, *to = NULL;
    if (one->what == BGIT_CHANGE_VERIFY) return 0;
    if (one->what == BGIT_CHANGE_DELETE && !one->had) return 0;
    if (one->what != BGIT_CHANGE_DELETE) {
        if (!*one->new_sha) return 0;
        to = one->new_sha;
        if (one->writes && set->logs) bgit_change_new_log (set->repo, one->to);
        if (one->writes && bgit_reflog_append (set->repo, one->to, from, to, set->message) < 0) return -1;
    }
    for (size_t i = 0; i < one->n_way; i++) {
        bgit_head_logged.is = 0;
        if (bgit_reflog_append (set->repo, one->way[i], from, to, set->message) < 0) return -1;
    }
    return 0;
}

/* Put the file of LOCK, which is closed, in its place. */
static int
bgit_change_place (bgit_lock *lock)
{
    char *from = lock->lock_path;
    if (rename (from, lock->path) < 0) return -1;
    lock->lock_path = NULL;     /* that name may be another's now */
    free (from);
    return 0;
}

int
bgit_changes_commit (bgit_changes *set)
{
    const char *before = bgit_ref_says;
    char path[4096];
    struct stat st;
    sigset_t all, was;
    int rc = bgit_loose_settle () < 0 ? -1 : 0;
    /* A move that cannot be noted is not made, nor any other one. */
    bgit_ref_says = set->says;
    for (size_t i = 0; i < set->n && !rc; i++) rc = bgit_change_log (set, set->all[i]);
    bgit_ref_says = before;
    if (rc) return -1;
    /* From here on no signal comes in between. */
    sigfillset (&all);
    sigprocmask (SIG_BLOCK, &all, &was);
    /* What is new comes before anything goes, so that a commit which changes its
       name has one at every moment. */
    for (size_t i = 0; i < set->n && !rc; i++) {
        bgit_change *one = set->all[i];
        if (one->writes && bgit_change_place (&one->lock) < 0)
            rc = bgit_change_bad (set, "cannot update ref '%s': %s", one->to, strerror (errno));
    }
    if (!rc && set->repack && (rc = bgit_lock_commit_part (&set->packed, BGIT_SYNC_REF)) == 0) bgit_packed_forget ();
    for (size_t i = 0; i < set->n && !rc; i++) {
        bgit_change *one = set->all[i];
        if (one->what != BGIT_CHANGE_DELETE || (!one->had && !one->was_target) ||
            bgit_ref_path (set->repo, one->to, path, sizeof path) < 0) continue;
        if (unlink (path) < 0 && errno != ENOENT && !(lstat (path, &st) == 0 && S_ISDIR (st.st_mode)))
            rc = bgit_change_bad (set, "cannot remove '%s': %s", path, strerror (errno));
        else if (bgit_reflog_path (set->repo, one->to, path, sizeof path) == 0) unlink (path);
    }
    sigprocmask (SIG_SETMASK, &was, NULL);
    return rc;
}

void
bgit_changes_free (bgit_changes *set)
{
    if (set->packed.lock_path) bgit_lock_rollback (&set->packed);
    for (size_t i = set->n; i-- > 0; ) {
        bgit_change *one = set->all[i];
        if (one->lock.path) bgit_lock_rollback (&one->lock);
        for (size_t j = one->n_way; one->ways && j-- > 0; )
            if (one->ways[j].path) bgit_lock_rollback (&one->ways[j]);
    }
    for (size_t i = 0; i < set->n; i++) {
        bgit_change *one = set->all[i];
        if (one->to && !strncmp (one->to, "refs/", 5) && one->ways) bgit_ref_leave_dirs (set->repo, one->to);
        for (size_t j = 0; j < one->n_way; j++) free (one->way[j]);
        free (one->way); free (one->ways); free (one->to); free (one->name); free (one->was_target);
        free (one->new_target); free (one->old_target);
        free (one);
    }
    for (size_t i = 0; i < set->n_notes; i++) free (set->notes[i]);
    free (set->notes);
    free (set->all);
    set->all = NULL;
    set->notes = NULL;
    set->n_notes = 0;
    set->n = set->cap = 0;
    set->repack = 0;
}
