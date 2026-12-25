/* SPDX-License-Identifier: MIT */
/* getfattr: show the extended attributes of files. Written for bash-os from
   the manual page and the observed behaviour of attr 2.5.2. */
#include <config.h>
#include "loadables.h"
#include <dirent.h>
#include <regex.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include "gnu-longopt.h"
#include "attr-text.h"

enum gfa_form { GFA_AUTO, GFA_TEXT, GFA_HEX, GFA_BASE64 };

/* The folders above the one that is read, to see a loop of links. */
struct gfa_above { const struct gfa_above *up; dev_t dev; ino_t ino; };

typedef struct {
    const char *name;           /* -n: this attribute only */
    regex_t match;
    int any;                    /* -m -: all names */
    int dump, only_values, link_itself, one_fs, absolute;
    int recursive, logical, physical;
    enum gfa_form form;
    int told, failed;
    dev_t start;
} gfa_state;

static ssize_t
gfa_get (const gfa_state *s, const char *path, const char *name, void *to, size_t size)
{
    return s->link_itself ? lgetxattr (path, name, to, size) : getxattr (path, name, to, size);
}

static ssize_t
gfa_names (const gfa_state *s, const char *path, char *to, size_t size)
{
    return s->link_itself ? llistxattr (path, to, size) : listxattr (path, to, size);
}

/* The value of NAME, or with NULL the list of names. It can grow between the
   question for its size and the answer. *LEN is -1 for an error. */
static char *
gfa_read (const gfa_state *s, const char *path, const char *name, ssize_t *len)
{
    char *buf = NULL;
    for (int i = 0; i < 16; i++) {
        *len = name ? gfa_get (s, path, name, NULL, 0) : gfa_names (s, path, NULL, 0);
        if (*len < 0) break;
        size_t room = (size_t) *len + 64;
        buf = xrealloc (buf, room + 1);
        *len = name ? gfa_get (s, path, name, buf, room) : gfa_names (s, path, buf, room);
        if (*len >= 0) { buf[*len] = 0; return buf; }
        if (errno != ERANGE) break;
    }
    int err = errno;
    free (buf);
    errno = err;
    *len = -1;
    return NULL;
}

static void
gfa_say (gfa_state *s, const char *path, const char *name, int err)
{
    char *q = attr_quote (path, strlen (path), "");
    if (name) {
        char *n = attr_quote (name, strlen (name), "=");
        fprintf (stderr, "%s: %s: %s\n", q, n, attr_strerror (err));
        free (n);
    } else
        fprintf (stderr, "getfattr: %s: %s\n", q, attr_strerror (err));
    free (q);
    s->failed = 1;
}

static void
gfa_value (const gfa_state *s, const char *v, size_t len)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    enum gfa_form form = s->form;
    if (form == GFA_AUTO) {
        form = GFA_TEXT;
        for (size_t i = 0; i < len; i++)
            if (v[i] < 0x20 || v[i] > 0x7e) { form = GFA_BASE64; break; }
    }
    if (form == GFA_HEX) {
        fputs ("0x", stdout);
        for (size_t i = 0; i < len; i++) printf ("%02x", (unsigned char) v[i]);
    } else if (form == GFA_BASE64) {
        fputs ("0s", stdout);
        for (size_t i = 0; i < len; i += 3) {
            unsigned b = (unsigned) (unsigned char) v[i] << 16;
            if (i + 1 < len) b |= (unsigned) (unsigned char) v[i + 1] << 8;
            if (i + 2 < len) b |= (unsigned char) v[i + 2];
            putchar (digits[b >> 18]);
            putchar (digits[b >> 12 & 63]);
            putchar (i + 1 < len ? digits[b >> 6 & 63] : '=');
            putchar (i + 2 < len ? digits[b & 63] : '=');
        }
    } else {
        putchar ('"');
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char) v[i];
            if (c == '"' || c == '\\') { putchar ('\\'); putchar (c); }
            else if (!c || c == '\n' || c == '\r') printf ("\\%03o", c);
            else putchar (c);
        }
        putchar ('"');
    }
}

/* One attribute of PATH. *SHOWN tells whether the name of the file is out. */
static void
gfa_attribute (gfa_state *s, const char *path, const char *name, int *shown)
{
    char *value = NULL;
    ssize_t len = 0;
    int with_value = s->dump || s->name || s->only_values;
    if (with_value && !(value = gfa_read (s, path, name, &len))) {
        gfa_say (s, path, name, errno);
        return;
    }
    if (s->only_values) {
        fwrite (value, 1, (size_t) len, stdout);
        free (value);
        return;
    }
    if (!*shown) {
        const char *p = path;
        if (!s->absolute && *p == '/') {
            while (*p == '/') p++;
            if (!s->told) {
                fputs ("getfattr: Removing leading '/' from absolute path names\n", stderr);
                s->told = 1;
            }
            if (!*p) p = ".";
        }
        char *q = attr_quote (p, strlen (p), "");
        printf ("# file: %s\n", q);
        free (q);
        *shown = 1;
    }
    char *n = attr_quote (name, strlen (name), "=");
    fputs (n, stdout);
    free (n);
    if (with_value) {
        putchar ('=');
        gfa_value (s, value, (size_t) len);
    }
    putchar ('\n');
    free (value);
}

static int
gfa_by_name (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static void
gfa_file (gfa_state *s, const char *path)
{
    int shown = 0;
    if (s->name)
        gfa_attribute (s, path, s->name, &shown);
    else {
        ssize_t len;
        char *list = gfa_read (s, path, NULL, &len);
        if (!list) {
            /* A filesystem without attributes has none to show. */
            if (errno != ENOTSUP && errno != ENOSYS) gfa_say (s, path, NULL, errno);
            return;
        }
        size_t n = 0, room = 0;
        char **names = NULL;
        for (char *p = list; p < list + len; p += strlen (p) + 1) {
            if (!s->any && regexec (&s->match, p, 0, NULL, 0) != 0) continue;
            if (n == room) names = xrealloc (names, (room = room ? 2 * room : 16) * sizeof *names);
            names[n++] = p;
        }
        if (n > 1) qsort (names, n, sizeof *names, gfa_by_name);
        for (size_t i = 0; i < n; i++) gfa_attribute (s, path, names[i], &shown);
        free (names);
        free (list);
    }
    if (shown) putchar ('\n');
}

static void
gfa_walk (gfa_state *s, const char *path, const struct gfa_above *above)
{
    struct stat st;
    QUIT;
    /* A link given by name is followed unless -P or -h is given, others with -L. */
    int follow = s->logical || (!above && !s->physical && !s->link_itself);
    if (lstat (path, &st) < 0 || (S_ISLNK (st.st_mode) && !s->link_itself && access (path, F_OK) < 0 && errno == ENOENT)) {
        gfa_say (s, path, NULL, errno);
        return;
    }
    if (!above) s->start = st.st_dev;
    else if (s->one_fs && st.st_dev != s->start) return;
    gfa_file (s, path);
    if (!s->recursive) return;
    if (S_ISLNK (st.st_mode) && (!follow || stat (path, &st) < 0)) return;
    if (!S_ISDIR (st.st_mode)) return;
    if (!above) s->start = st.st_dev;
    for (const struct gfa_above *a = above; a; a = a->up)
        if (a->dev == st.st_dev && a->ino == st.st_ino) return;
    struct gfa_above here = { above, st.st_dev, st.st_ino };
    DIR *d = opendir (path);
    if (!d) {
        gfa_say (s, path, NULL, errno);
        return;
    }
    size_t base = strlen (path);
    const char *slash = base && path[base - 1] == '/' ? "" : "/";
    struct dirent *e;
    while (!interrupt_state && (e = readdir (d))) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, "..")) continue;
        size_t need = base + strlen (e->d_name) + 2;
        char *sub = xmalloc (need);
        snprintf (sub, need, "%s%s%s", path, slash, e->d_name);
        gfa_walk (s, sub, &here);
        free (sub);
    }
    closedir (d);
}

int
getfattr_builtin (WORD_LIST *list)
{
    enum { ONLY_VALUES = BOS_OPT_FIRST, ONE_FS, ABSOLUTE, VERSION, HELP };
    static const struct bos_longopt longopts[] = {
        { "name", BOS_REQ_ARG, 'n' }, { "dump", BOS_NO_ARG, 'd' }, { "encoding", BOS_REQ_ARG, 'e' },
        { "match", BOS_REQ_ARG, 'm' }, { "only-values", BOS_NO_ARG, ONLY_VALUES },
        { "no-dereference", BOS_NO_ARG, 'h' }, { "one-file-system", BOS_NO_ARG, ONE_FS },
        { "absolute-names", BOS_NO_ARG, ABSOLUTE }, { "recursive", BOS_NO_ARG, 'R' },
        { "logical", BOS_NO_ARG, 'L' }, { "physical", BOS_NO_ARG, 'P' },
        { "version", BOS_NO_ARG, VERSION }, { "help", BOS_NO_ARG, HELP }, { NULL, 0, 0 } };
    gfa_state s;
    bos_getopt g;
    const char *pattern = "^user\\.";
    int c, rc = -1;
    memset (&s, 0, sizeof s);
    bos_getopt_init (&g, "getfattr", "n:de:m:hRLP", longopts, list);
    g.no_hint = 1;
    while (rc < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'n': s.name = g.optarg; break;
            case 'd': s.dump = 1; break;
            case 'e':
                if (!strcmp (g.optarg, "text")) s.form = GFA_TEXT;
                else if (!strcmp (g.optarg, "hex")) s.form = GFA_HEX;
                else if (!strcmp (g.optarg, "base64")) s.form = GFA_BASE64;
                else rc = 2;
                break;
            case 'm': pattern = g.optarg; break;
            case 'h': s.link_itself = 1; break;
            case 'R': s.recursive = 1; break;
            case 'L': s.logical = 1; s.physical = 0; break;
            case 'P': s.physical = 1; s.logical = 0; break;
            case ONLY_VALUES: s.only_values = 1; break;
            case ONE_FS: s.one_fs = 1; break;
            case ABSOLUTE: s.absolute = 1; break;
            case VERSION: puts ("getfattr (bash-os)"); rc = 0; break;
            case HELP:
                puts ("Usage: getfattr [-hRLP] [-n name|-d] [-e en] [-m pattern] path...\n"
                      "Show the extended attributes of files.\n\n"
                      "  -n, --name=NAME        only this attribute, with its value\n"
                      "  -d, --dump             the values, too\n"
                      "  -e, --encoding=CODE    write values as text, hex or base64\n"
                      "  -m, --match=PATTERN    names that match this regular expression (- for all;\n"
                      "                         without it those that begin with user.)\n"
                      "      --only-values      nothing but the values, as they are\n"
                      "  -h, --no-dereference   the attributes of a symbolic link itself\n"
                      "      --one-file-system  stay on the filesystem of each PATH\n"
                      "      --absolute-names   keep the / at the start of names\n"
                      "  -R, --recursive        go through folders\n"
                      "  -L, --logical          follow every link to a folder\n"
                      "  -P, --physical         follow no link to a folder\n"
                      "      --version\n"
                      "      --help");
                rc = 0;
                break;
            default: rc = 2; break;
        }
    if (rc < 0 && !g.noperands) rc = 2;
    if (rc == 2)
        fputs ("Usage: getfattr [-hRLP] [-n name|-d] [-e en] [-m pattern] path...\n"
               "Try `getfattr --help' for more information.\n", stderr);
    if (rc < 0) {
        s.any = !strcmp (pattern, "-");
        if (!s.any && regcomp (&s.match, pattern, REG_EXTENDED | REG_NOSUB) != 0) {
            fprintf (stderr, "getfattr: invalid regular expression \"%s\"\n", pattern);
            rc = 1;
        } else {
            for (int i = 0; i < g.noperands && !interrupt_state; i++) gfa_walk (&s, g.operands[i], NULL);
            if (!s.any) regfree (&s.match);
            rc = s.failed;
        }
    }
    bos_getopt_free (&g);
    return sh_chkwrite (rc);
}

char *getfattr_doc[] = {
    "Show the extended attributes of files.",
    "",
    "  -n NAME     only this attribute, with its value",
    "  -d          the values, too",
    "  -e CODE     write values as text, hex or base64",
    "  -m PATTERN  names that match this regular expression, or - for all",
    "  -h          the attributes of a symbolic link itself",
    "  -R, -L, -P  go through folders; follow every link, or none",
    "",
    "Without -m, only names that begin with user. are shown. setfattr --restore",
    "reads what getfattr -d writes.",
    "",
    "Exit status: 0, 1 when a file or an attribute could not be read, 2 for",
    "wrong use.",
    (char *) NULL
};

struct builtin getfattr_struct = {
    "getfattr", getfattr_builtin, BUILTIN_ENABLED, getfattr_doc,
    "getfattr [-hRLP] [-n NAME | -d] [-e CODE] [-m PATTERN] PATH...", 0
};
