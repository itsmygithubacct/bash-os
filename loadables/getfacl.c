/* SPDX-License-Identifier: MIT */
/* getfacl.c — display POSIX.1e file access control lists, as a bash builtin.
 *
 *   getfacl [-adcpRnesE] [--omit-header] file...
 *
 *   -a            access ACL only (default shows access and default ACLs)
 *   -d            show the default ACL (directories)
 *   --omit-header suppress the "# file/owner/group" comment header
 *
 * Reads the system.posix_acl_access xattr; if the file has no extended ACL
 * the three base entries are synthesised from the mode bits, exactly like
 * getfacl(1).
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <stdint.h>
#include <dirent.h>

#include "loadables.h"
#include "gnu-longopt.h"

#define ACL_USER_OBJ  0x01
#define ACL_USER      0x02
#define ACL_GROUP_OBJ 0x04
#define ACL_GROUP     0x08
#define ACL_MASK      0x10
#define ACL_OTHER     0x20
#define ACL_UNDEFINED_ID  ((uint32_t) -1)

static uint16_t rd16 (const unsigned char *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd32 (const unsigned char *p) { return (uint32_t)(p[0] | (p[1]<<8) | (p[2]<<16) | ((uint32_t)p[3]<<24)); }

static void
perm_str (unsigned p, char out[4])
{
    out[0] = (p & 4) ? 'r' : '-';
    out[1] = (p & 2) ? 'w' : '-';
    out[2] = (p & 1) ? 'x' : '-';
    out[3] = '\0';
}

/* -n numeric ids; -e/-E effective-rights comments always/never (0: only
   when the mask removes a permission). */
static int gf_numeric, gf_effective, gf_tabular;
static void
print_entry (uint16_t tag, uint16_t perm, uint32_t id, int mask, int prefix)
{
    char ps[4]; perm_str (perm, ps);
    if (prefix) fputs ("default:", stdout);
    switch (tag) {
        case ACL_USER_OBJ:  printf ("user::%s", ps); break;
        case ACL_GROUP_OBJ: printf ("group::%s", ps); break;
        case ACL_MASK:      printf ("mask::%s", ps); break;
        case ACL_OTHER:     printf ("other::%s", ps); break;
        case ACL_USER: {
            struct passwd *pw = gf_numeric ? NULL : getpwuid ((uid_t) id);
            if (pw) printf ("user:%s:%s", pw->pw_name, ps);
            else    printf ("user:%u:%s", id, ps);
            break;
        }
        case ACL_GROUP: {
            struct group *gr = gf_numeric ? NULL : getgrgid ((gid_t) id);
            if (gr) printf ("group:%s:%s", gr->gr_name, ps);
            else    printf ("group:%u:%s", id, ps);
            break;
        }
    }
    if (mask >= 0 && gf_effective >= 0
        && (tag == ACL_USER || tag == ACL_GROUP || tag == ACL_GROUP_OBJ)
        && (gf_effective > 0 || (perm & mask) != perm)) {
        perm_str (perm & mask, ps);
        printf ("\t#effective:%s", ps);
    }
    putchar ('\n');
}

static int gf_absolute, gf_warned, gf_skip_base;

static void
tab_perms (const unsigned char *entry, int mask, char ps[4])
{
    if (!entry) { strcpy (ps, ""); return; }
    unsigned tag = rd16 (entry);
    perm_str (rd16 (entry + 2), ps);
    if (mask >= 0 && (tag == ACL_USER || tag == ACL_GROUP || tag == ACL_GROUP_OBJ))
        for (int i = 0; i < 3; i++)
            if (!(mask & (4 >> i))) ps[i] = toupper ((unsigned char) ps[i]);
}

static void
show_table (const char *path, const struct stat *st, int selection)
{
    unsigned char acl[2][8192];
    ssize_t count[2] = {0, 0}, offset[2] = {4, 4};
    int mask[2] = {-1, -1};
    const char *names[] = {"system.posix_acl_access", "system.posix_acl_default"};
    for (int i = 0; i < 2; i++) {
        if (!(selection & (1 << i))) continue;
        count[i] = getxattr (path, names[i], acl[i], sizeof acl[i]);
        if (count[i] >= 8 && rd32 (acl[i]) != 2) count[i] = 0;
        if (!i && count[i] < 8) {
            static const unsigned char tags[] = {ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_OTHER};
            memset (acl[i], 0, 28);
            for (int j = 0; j < 3; j++) {
                acl[i][4 + 8 * j] = tags[j];
                acl[i][6 + 8 * j] = (st->st_mode >> (6 - 3 * j)) & 7;
            }
            count[i] = 28;
        }
        for (ssize_t j = 4; j + 8 <= count[i]; j += 8)
            if (rd16 (acl[i] + j) == ACL_MASK) mask[i] = rd16 (acl[i] + j + 2);
    }
    while (offset[0] + 8 <= count[0] || offset[1] + 8 <= count[1]) {
        const unsigned char *a = offset[0] + 8 <= count[0] ? acl[0] + offset[0] : NULL;
        const unsigned char *d = offset[1] + 8 <= count[1] ? acl[1] + offset[1] : NULL;
        if (a && d) {
            if (rd16 (a) < rd16 (d) || (rd16 (a) == rd16 (d) && rd32 (a + 4) < rd32 (d + 4))) d = NULL;
            else if (rd16 (a) != rd16 (d) || rd32 (a + 4) != rd32 (d + 4)) a = NULL;
        }
        const unsigned char *entry = a ? a : d;
        unsigned tag = rd16 (entry), id = rd32 (entry + 4);
        const char *label = "other", *who = "";
        char idbuf[32], access[4], def[4];
        if (tag == ACL_USER_OBJ || tag == ACL_USER) {
            if (tag == ACL_USER_OBJ) id = st->st_uid;
            label = tag == ACL_USER_OBJ ? "USER" : "user";
            struct passwd *pw = gf_numeric ? NULL : getpwuid (id);
            if (pw) who = pw->pw_name;
            else { snprintf (idbuf, sizeof idbuf, "%u", id); who = idbuf; }
        } else if (tag == ACL_GROUP_OBJ || tag == ACL_GROUP) {
            if (tag == ACL_GROUP_OBJ) id = st->st_gid;
            label = tag == ACL_GROUP_OBJ ? "GROUP" : "group";
            struct group *gr = gf_numeric ? NULL : getgrgid (id);
            if (gr) who = gr->gr_name;
            else { snprintf (idbuf, sizeof idbuf, "%u", id); who = idbuf; }
        } else if (tag == ACL_MASK) label = "mask";
        tab_perms (a, mask[0], access);
        tab_perms (d, mask[1], def);
        printf ("%-7s%-10s%-5s%-3s\n", label, who, access, def);
        if (a) offset[0] += 8;
        if (d) offset[1] += 8;
    }
    putchar ('\n');
}

static int
show_file (const char *path, int omit_header, int selection)
{
    struct stat st;
    if (stat (path, &st) < 0) { builtin_error ("%s: %s", path, strerror (errno)); return -1; }

    /* -s: skip files whose ACL is only the three base entries. */
    if (gf_skip_base) {
        unsigned char probe[8192];
        ssize_t an = getxattr (path, "system.posix_acl_access", probe, sizeof probe);
        ssize_t dn = getxattr (path, "system.posix_acl_default", probe, sizeof probe);
        if (an <= 4 + 3 * 8 && dn <= 4) return 0;
    }

    if (!omit_header || gf_tabular) {
        struct passwd *pw = gf_numeric ? NULL : getpwuid (st.st_uid);
        struct group  *gr = gf_numeric ? NULL : getgrgid (st.st_gid);
        const char *shown = path;
        /* GNU: absolute names lose their leading '/' unless -p. */
        if (!gf_absolute && shown[0] == '/') {
            while (shown[0] == '/') shown++;
            if (!*shown) shown = "/";
            if (!gf_warned) {
                fflush (stdout);
                fputs ("getfacl: Removing leading '/' from absolute path names\n", stderr);
                gf_warned = 1;
            }
        }
        printf ("# file: %s\n", shown);
        if (!gf_tabular) {
            if (pw) printf ("# owner: %s\n", pw->pw_name); else printf ("# owner: %u\n", st.st_uid);
            if (gr) printf ("# group: %s\n", gr->gr_name); else printf ("# group: %u\n", st.st_gid);
        }
        if (!gf_tabular && (st.st_mode & 07000))
            printf ("# flags: %c%c%c\n", st.st_mode & S_ISUID ? 's' : '-',
                    st.st_mode & S_ISGID ? 's' : '-', st.st_mode & S_ISVTX ? 't' : '-');
    }

    if (gf_tabular) { show_table (path, &st, selection); return 0; }
    int shown_any = !omit_header;
    for (int want_default = 0; want_default <= 1; want_default++) {
        if (!(selection & (want_default ? 2 : 1))) continue;
        const char *xname = want_default ? "system.posix_acl_default" : "system.posix_acl_access";
        unsigned char buf[8192];
        ssize_t n = getxattr (path, xname, buf, sizeof buf);

        if (n >= 8 && rd32 (buf) == 2) {
            shown_any = 1;
            int mask = -1;
            for (ssize_t off = 4; off + 8 <= n; off += 8)
                if (rd16 (buf + off) == ACL_MASK) mask = rd16 (buf + off + 2);
            /* decode binary entries (8 bytes each after the 4-byte version) */
            for (ssize_t off = 4; off + 8 <= n; off += 8)
                print_entry (rd16 (buf + off), rd16 (buf + off + 2), rd32 (buf + off + 4),
                             mask, want_default && selection == 3);
        } else if (!want_default) {
            shown_any = 1;
            /* no extended ACL → synthesise the three base entries from the mode */
            char ps[4];
            perm_str ((st.st_mode >> 6) & 7, ps); printf ("user::%s\n", ps);
            perm_str ((st.st_mode >> 3) & 7, ps); printf ("group::%s\n", ps);
            perm_str ( st.st_mode       & 7, ps); printf ("other::%s\n", ps);
        }
    }
    if (shown_any) putchar ('\n');
    return 0;
}

/* -R: the operand, then everything below it; symbolic links below the
   operand are skipped (GNU's default walk). */
static int
show_tree (const char *path, int omit_header, int selection, int recursive, int top)
{
    struct stat st;
    if (!top && lstat (path, &st) == 0 && S_ISLNK (st.st_mode)) return 0;
    int rc = show_file (path, omit_header, selection) < 0 ? -1 : 0;
    if (!recursive || stat (path, &st) < 0 || !S_ISDIR (st.st_mode)) return rc;
    DIR *d = opendir (path);
    if (!d) { builtin_error ("%s: %s", path, strerror (errno)); return -1; }
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        if (!strcmp (de->d_name, ".") || !strcmp (de->d_name, "..")) continue;
        size_t len = strlen (path) + strlen (de->d_name) + 2;
        char *child = malloc (len);
        if (!child) { closedir (d); builtin_error ("out of memory"); return -1; }
        snprintf (child, len, "%s%s%s", path, path[strlen (path) - 1] == '/' ? "" : "/", de->d_name);
        if (show_tree (child, omit_header, selection, recursive, 0) < 0) rc = -1;
        free (child);
    }
    closedir (d);
    return rc;
}

int
getfacl_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "access", BOS_NO_ARG, 'a' }, { "default", BOS_NO_ARG, 'd' }, { "omit-header", BOS_NO_ARG, 'c' },
        { "all-effective", BOS_NO_ARG, 'e' }, { "no-effective", BOS_NO_ARG, 'E' }, { "skip-base", BOS_NO_ARG, 's' },
        { "recursive", BOS_NO_ARG, 'R' }, { "logical", BOS_NO_ARG, 'L' }, { "physical", BOS_NO_ARG, 'P' },
        { "tabular", BOS_NO_ARG, 't' }, { "numeric", BOS_NO_ARG, 'n' }, { "absolute-names", BOS_NO_ARG, 'p' },
        { "version", BOS_NO_ARG, 'v' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 } };
    extern char *getfacl_doc[];
    int omit_header = 0, selection = 0, recursive = 0, c, rc = EXECUTION_SUCCESS;
    bos_getopt g;

    gf_absolute = 0; gf_warned = 0; gf_numeric = 0; gf_effective = 0; gf_skip_base = 0; gf_tabular = 0;
    bos_getopt_init (&g, "getfacl", "aceEsRLPpndtvh", longopts, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 't': gf_tabular = 1; break;
        case 'a': selection |= 1; break;
        case 'd': selection |= 2; break;
        case 'c': omit_header = 1; break;
        /* -p controls the leading '/' in the "# file:" name, not the header. */
        case 'p': gf_absolute = 1; break;
        case 'R': recursive = 1; break;
        case 'L': case 'P': break;
        case 'n': gf_numeric = 1; break;
        case 'e': gf_effective = 1; break;
        case 'E': gf_effective = -1; break;
        case 's': gf_skip_base = 1; break;
        case 'v': puts ("getfacl (bash-os) 0.1.5"); goto done;
        case 'h': for (char **lp = getfacl_doc; *lp; lp++) puts (*lp); goto done;
        default: goto usage;
        }
    if (!g.noperands) goto usage;
    if (!selection) selection = 3;
    for (int i = 0; i < g.noperands; i++)
        if (show_tree (g.operands[i], omit_header, selection, recursive, 1) < 0) rc = EXECUTION_FAILURE;
    goto done;
usage:
    fputs ("Usage: getfacl [-aceEsRLPpndvh] file ...\nTry `getfacl --help' for more information.\n", stderr);
    rc = EX_USAGE;
done:
    bos_getopt_free (&g);
    return rc;
}

char *getfacl_doc[] = {
    "Display POSIX.1e file access control lists.",
    "",
    "    getfacl [-adcpRnesE] [--omit-header] file...",
    "",
    "    -a  access ACL only   -d  default ACL only (directories)",
    "    Without -a/-d, show both ACLs; default entries have default: prefixes.",
    "    -c, --omit-header  suppress the # file/owner/group header",
    "    -R, --recursive    list directories' contents too",
    "    -p, --absolute-names  keep a leading '/' in the # file: name",
    "    -t, --tabular      display access and default ACLs in columns",
    "    -n, --numeric      numeric user and group ids",
    "    -e, --all-effective  #effective comment on every masked entry",
    "    -E, --no-effective   no #effective comments",
    "    -s, --skip-base    skip files that have only the base ACL entries",
    "",
    "Files with no extended ACL show base entries derived from the mode.",
    (char *) NULL
};

struct builtin getfacl_struct = {
    "getfacl",
    getfacl_builtin,
    BUILTIN_ENABLED,
    getfacl_doc,
    "getfacl [-adcpRnesE] [--omit-header] file...",
    0
};
