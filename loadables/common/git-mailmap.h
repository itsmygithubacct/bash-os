/* SPDX-License-Identifier: MIT */
/* git-mailmap.h — .mailmap: the names and addresses that people go by now.

   A line is "Name <address>" for all that was written from the address, or
   "Name <address> <old address>", or with an old name before the old address,
   for that name alone. Later lines win. */

#ifndef BASH_OS_GIT_MAILMAP_H
#define BASH_OS_GIT_MAILMAP_H

struct git_mailmap {
    struct git_mail_line { char *old_mail, *old_name, *name, *mail; } *lines;
    size_t n;
};

/* The next "name <address>" of a line. 1 when there is an address. */
static int
git_mailmap_word (char **at, char **name, char **mail)
{
    char *start = *at, *open = strchr (start, '<'), *shut = open ? strchr (open, '>') : NULL;
    *name = *mail = NULL;
    if (!shut) return 0;
    while (isspace ((unsigned char) *start)) start++;
    char *end = open;
    while (end > start && isspace ((unsigned char) end[-1])) end--;
    *end = *shut = '\0';
    if (end > start) *name = start;
    *mail = open + 1;
    *at = shut + 1;
    return 1;
}

static void
git_mailmap_read (struct git_mailmap *map, const char *data, size_t len)
{
    for (const char *line = data, *end = data + len; line < end; ) {
        const char *nl = memchr (line, '\n', (size_t) (end - line));
        size_t size = (size_t) ((nl ? nl : end) - line);
        if (size && *line != '#') {
            char *held = strndup (line, size), *at = held;
            char *name, *mail, *old_name, *old_mail;
            if (held && git_mailmap_word (&at, &name, &mail)) {
                /* With one address that is the old one, and it stays. */
                if (!git_mailmap_word (&at, &old_name, &old_mail)) { old_mail = mail; mail = NULL; }
                if (!(map->n & 63))
                    map->lines = xrealloc (map->lines, (map->n + 64) * sizeof *map->lines);
                map->lines[map->n++] = (struct git_mail_line) {
                    savestring (old_mail), old_name ? savestring (old_name) : NULL,
                    name ? savestring (name) : NULL, mail ? savestring (mail) : NULL };
            }
            free (held);
        }
        line += size + 1;
    }
}

static void
git_mailmap_blob (git_context *ctx, struct git_mailmap *map, const char *name)
{
    char id[41];
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    if (bgit_rev_parse (&ctx->repo, &ctx->odb, name, id, NULL) < 0) return;
    if (bgit_odb_read (&ctx->odb, id, &type, &data, &len) == 0 && type == BGIT_BLOB)
        git_mailmap_read (map, (const char *) data, len);
    free (data);
}

/* .mailmap at the top of the working tree, in a repository without one that of
   HEAD, then what mailmap.blob and mailmap.file name. */
static struct git_mailmap *
git_mailmap_load (git_context *ctx)
{
    struct git_mailmap *map = xmalloc (sizeof *map);
    const char *blob = bgit_config_get (&ctx->cfg, "mailmap.blob");
    const char *file = bgit_config_get (&ctx->cfg, "mailmap.file");
    unsigned char *data = NULL;
    size_t len = 0;
    char path[4200];
    struct stat st;
    memset (map, 0, sizeof *map);
    if (ctx->repo.work_tree) {
        snprintf (path, sizeof path, "%s/.mailmap", ctx->repo.work_tree);
        int there = lstat (path, &st) == 0;
        if (there && S_ISLNK (st.st_mode)) {
            fflush (stdout);
            fprintf (stderr, "error: unable to open mailmap at .mailmap: %s\n", strerror (ELOOP));
        }
        if (there && S_ISREG (st.st_mode) &&
            bgit_state_slurp (path, &data, &len) == 0)
            git_mailmap_read (map, (const char *) data, len);
        free (data);
        data = NULL;
    } else if (!blob) blob = "HEAD:.mailmap";
    if (blob) git_mailmap_blob (ctx, map, blob);
    if (file) {
        char *whole = bgit_config_home (file);
        if (stat (whole ? whole : file, &st) == 0 && S_ISREG (st.st_mode) &&
            bgit_state_slurp (whole ? whole : file, &data, &len) == 0)
            git_mailmap_read (map, (const char *) data, len);
        free (whole);
        free (data);
    }
    return map;
}

static void
git_mailmap_release (struct git_mailmap *map)
{
    if (!map) return;
    for (size_t i = 0; i < map->n; i++) {
        free (map->lines[i].old_mail);
        free (map->lines[i].old_name);
        free (map->lines[i].name);
        free (map->lines[i].mail);
    }
    free (map->lines);
    free (map);
}

/* Put the name and the address in place of those that are there. Lines for the
   name as well as the address go before those for the address alone. */
static void
git_mailmap_apply (const struct git_mailmap *map, char *name, size_t name_size, char *mail,
                   size_t mail_size)
{
    const char *new_name = NULL, *new_mail = NULL;
    int named = 0;
    for (size_t i = 0; map && i < map->n; i++) {
        const struct git_mail_line *line = &map->lines[i];
        if (strcasecmp (line->old_mail, mail)) continue;
        int this_name = line->old_name != NULL;
        if (this_name ? strcasecmp (line->old_name, name) != 0 : named) continue;
        if (this_name && !named) { named = 1; new_name = new_mail = NULL; }
        if (this_name || line->name) new_name = line->name;
        if (this_name || line->mail) new_mail = line->mail;
    }
    if (new_name) snprintf (name, name_size, "%s", new_name);
    if (new_mail) snprintf (mail, mail_size, "%s", new_mail);
}

#endif /* BASH_OS_GIT_MAILMAP_H */
