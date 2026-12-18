/* SPDX-License-Identifier: MIT */
/* Inspect each pathname component, including the expansion of symlinks. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "file-mode-string.h"

struct ni_opts {
    int modes, owners, vertical, nofollow, mounts, context;
};

struct ni_row {
    char *name, *target, *user, *group, *context;
    char mode[11];
    int depth, error;
    struct ni_row *next;
};

struct ni_path {
    struct ni_row *first, *last;
    int user_width, group_width, links;
};

static char *ni_join(const char *dir, const char *name)
{
    size_t n = strlen(dir);
    char *path = xmalloc(n + strlen(name) + 2);
    strcpy(path, dir);
    if (n && dir[n-1] != '/') path[n++] = '/';
    strcpy(path + n, name);
    return path;
}

static char *ni_readlink(const char *path)
{
    for (size_t size = 128; size <= 65536; size *= 2) {
        char *buf = xmalloc(size + 1);
        ssize_t n = readlink(path, buf, size);
        if (n < 0) { free(buf); return NULL; }
        if ((size_t)n < size) { buf[n] = 0; return buf; }
        free(buf);
    }
    errno = ENAMETOOLONG;
    return NULL;
}

static void ni_details(struct ni_path *path, struct ni_row *row, const char *file,
                       struct stat *st, const struct ni_opts *opt)
{
    bos_file_mode_string(st->st_mode, row->mode);
    if (!opt->modes) row->mode[1] = 0;
    if (opt->mounts && S_ISDIR(st->st_mode)) {
        struct stat parent;
        char *up = ni_join(file, "..");
        if (!stat(up, &parent) && (parent.st_dev != st->st_dev || parent.st_ino == st->st_ino))
            row->mode[0] = 'D';
        free(up);
    }
    if (opt->owners) {
        char id[32];
        struct passwd *pw = getpwuid(st->st_uid);
        snprintf(id, sizeof id, "%lu", (unsigned long)st->st_uid);
        row->user = savestring(pw ? pw->pw_name : id);
        struct group *gr = getgrgid(st->st_gid);
        snprintf(id, sizeof id, "%lu", (unsigned long)st->st_gid);
        row->group = savestring(gr ? gr->gr_name : id);
        int u = strlen(row->user), g = strlen(row->group);
        if (u > path->user_width) path->user_width = u;
        if (g > path->group_width) path->group_width = g;
    }
    if (opt->context) {
        char label[4097];
        ssize_t n = lgetxattr(file, "security.selinux", label, sizeof label - 1);
        if (n > 0) label[n] = 0;
        row->context = savestring(n > 0 ? label : "?");
    }
}

/* Keep the original prefix for subsequent components. A relative symlink
   starts its own walk at the directory containing the link. */
static int ni_walk(struct ni_path *path, const struct ni_opts *opt,
                   const char *base, const char *input, int depth)
{
    char *prefix = savestring(input[0] == '/' ? "" : base);
    int rc = 0;
    while (*input) {
        size_t len = *input == '/' ? 1 : strcspn(input, "/");
        struct ni_row *r = xmalloc(sizeof *r);
        memset(r, 0, sizeof *r);
        if (path->last) path->last->next = r;
        else path->first = r;
        path->last = r;
        r->depth = depth;
        r->name = xmalloc(len + 1);
        memcpy(r->name, input, len);
        r->name[len] = 0;
        input += len;
        while (*input == '/') input++;
        char *file = ni_join(prefix, r->name);
        struct stat st;
        if (lstat(file, &st) < 0) r->error = errno;
        else {
            ni_details(path, r, file, &st, opt);
            if (S_ISLNK(st.st_mode)) {
                r->target = ni_readlink(file);
                if (!r->target) r->error = errno;
                else if (!opt->nofollow) {
                    if (++path->links > 20) rc = 2;
                    else rc = ni_walk(path, opt, prefix, r->target, depth + 1);
                }
            }
        }
        free(prefix);
        prefix = file;
        if (r->error) rc = 1;
        if (rc) break;
    }
    free(prefix);
    return rc;
}

static int ni_print(const char *file, const struct ni_opts *opt)
{
    if (!*file) return 1;
    struct ni_path path = {0};
    int rc = ni_walk(&path, opt, "", file, 0);
    printf("f: %s\n", file);
    while (path.first) {
        struct ni_row *r = path.first;
        path.first = r->next;
        int indent = 2 * r->depth;
        if (!opt->vertical) printf("%*s", indent + 1, "");
        if (r->error) {
            int width = opt->modes ? 12 : 3;
            if (opt->owners) width += path.user_width + path.group_width + 2;
            printf("%*s%s - %s\n", width + (opt->vertical ? indent : 0),
                   "", r->name, strerror(r->error));
        } else {
            printf("%s ", r->mode);
            if (opt->owners)
                printf("%-*s %-*s ", path.user_width, r->user, path.group_width, r->group);
            if (opt->context) printf("%s ", r->context);
            if (opt->vertical) printf("%*s", indent, "");
            fputs(r->name, stdout);
            if (r->target) printf(" -> %s", r->target);
            putchar('\n');
        }
        free(r->name); free(r->target); free(r->user); free(r->group); free(r->context);
        free(r);
    }
    if (rc == 2) builtin_error("%s: exceeded limit of symlinks", file);
    return rc != 0;
}

int namei_builtin(WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        {"mountpoints", BOS_NO_ARG, 'x'}, {"modes", BOS_NO_ARG, 'm'},
        {"owners", BOS_NO_ARG, 'o'}, {"long", BOS_NO_ARG, 'l'},
        {"nosymlinks", BOS_NO_ARG, 'n'}, {"vertical", BOS_NO_ARG, 'v'},
        {"context", BOS_NO_ARG, 'Z'}, {"help", BOS_NO_ARG, 'h'},
        {"version", BOS_NO_ARG, 'V'}, {NULL, 0, 0}
    };
    struct ni_opts opt = {0};
    bos_getopt g;
    int c, rc = 0;
    bos_getopt_init(&g, "namei", "xlmonvZhV", options, list);
    while ((c = bos_getopt_next(&g)) != -1) {
        switch (c) {
        case 'x': opt.mounts = 1; break;
        case 'm': opt.modes = 1; break;
        case 'o': opt.owners = 1; break;
        case 'n': opt.nofollow = 1; break;
        case 'v': opt.vertical = 1; break;
        case 'Z': opt.context = 1; break;
        case 'l': opt.vertical = opt.owners = opt.modes = 1; break;
        case 'V': puts("namei (bash-os)"); goto done;
        case 'h': puts("Usage: namei [-lmnoxvZ] PATH...\nList each component. Use -l for modes and owners, -n to omit link expansion."); goto done;
        default: rc = 1; goto done;
        }
    }
    if (!g.noperands) {
        builtin_error("pathname argument is missing");
        bos_shim_try_help("namei");
        rc = 1;
    }
    for (size_t i = 0; i < g.noperands; i++) rc |= ni_print(g.operands[i], &opt);
done:
    bos_getopt_free(&g);
    if (fflush(stdout) || ferror(stdout)) { clearerr(stdout); rc = 1; }
    return rc;
}

char *namei_doc[] = {
    "Inspect path components and expand symbolic links.",
    "Use -m for modes, -o for owners, -v for aligned columns or -l for all three.",
    "Use -x for mount points, -n to skip link expansion and -Z for security labels.", NULL
};
struct builtin namei_struct = {
    "namei", namei_builtin, BUILTIN_ENABLED, namei_doc, "namei [-lmnoxvZ] PATH...", 0
};
