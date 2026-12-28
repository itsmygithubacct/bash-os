/* SPDX-License-Identifier: MIT */
/* Keep received objects separate through connectivity and pre-receive.
   Only the Git child and that hook can see both object directories. */
int git_empty_directory (const char *);

struct git_incoming {
    char dir[PATH_MAX], objects[PATH_MAX];
};

static int
git_incoming_open (struct git_incoming *q, bgit_odb *odb)
{
    const char *objects = odb->object_dirs[0];
    if (snprintf (q->objects, sizeof q->objects, "%s", objects) >= (int) sizeof q->objects ||
        snprintf (q->dir, sizeof q->dir, "%s/incoming-XXXXXX", objects) >= (int) sizeof q->dir ||
        !mkdtemp (q->dir)) {
        *q->dir = 0;
        return -1;
    }
    return 0;
}

static int
git_incoming_view (struct git_incoming *q, bgit_odb *odb)
{
    if (!strcmp (odb->object_dirs[0], q->dir)) return 0;
    size_t count = odb->n_object_dirs;
    char **dirs = realloc (odb->object_dirs, (count + 1) * sizeof *dirs);
    if (!dirs) return -1;
    odb->object_dirs = dirs;
    memmove (dirs + 1, dirs, count * sizeof *dirs);
    dirs[0] = savestring (q->dir);
    odb->n_object_dirs++;
    return 0;
}

/* Hard links never replace an existing object. Pack indexes are published
   last, so another reader cannot find an index before its pack. */
static int
git_incoming_publish (const struct git_incoming *q)
{
    for (int k = 0; k <= 256; k++) {
        char part[8], src[PATH_MAX], dst[PATH_MAX];
        if (k < 256) snprintf (part, sizeof part, "%02x", k);
        else strcpy (part, "pack");
        if (snprintf (src, sizeof src, "%s/%s", q->dir, part) >= (int) sizeof src ||
            snprintf (dst, sizeof dst, "%s/%s", q->objects, part) >= (int) sizeof dst) return -1;
        DIR *dir = opendir (src);
        if (!dir) {
            if (errno == ENOENT) continue;
            return -1;
        }
        int bad = bgit_mkdir (dst) < 0 && errno != EEXIST;
        for (int pass = 0; !bad && pass <= (k == 256); pass++) {
            if (pass) rewinddir (dir);
            struct dirent *entry;
            while ((entry = bgit_readdir (dir))) {
                const char *name = entry->d_name;
                if (*name == '.' || (strstr (name, ".idx") != NULL) != pass) continue;
                char from[PATH_MAX], to[PATH_MAX];
                struct stat st;
                if (snprintf (from, sizeof from, "%s/%s", src, name) >= (int) sizeof from ||
                    snprintf (to, sizeof to, "%s/%s", dst, name) >= (int) sizeof to ||
                    lstat (from, &st) || !S_ISREG (st.st_mode) ||
                    (link (from, to) && errno != EEXIST)) {
                    bad = 1;
                    break;
                }
            }
        }
        closedir (dir);
        if (bad) return -1;
    }
    return 0;
}
