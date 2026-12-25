/* SPDX-License-Identifier: MIT */
/* setfattr: set and remove extended attributes of files. Written for bash-os
   from the manual page and the observed behaviour of attr 2.5.2. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include <sys/xattr.h>
#include "gnu-longopt.h"
#include "attr-text.h"

static int
sfa_say (const char *path, int err)
{
    char *q = attr_quote (path, strlen (path), "");
    fprintf (stderr, "setfattr: %s: %s\n", q, attr_strerror (err));
    free (q);
    return 1;
}

/* Gives PATH the attribute NAME. VALUE is encoded unless RAW is set; NULL is
   an empty value. 0, or 1 having said what is wrong. */
static int
sfa_set (const char *path, const char *name, const char *value, int raw, int link_itself)
{
    char *v = savestring (value ? value : "");
    ssize_t len = raw ? (ssize_t) strlen (v) : attr_decode (v);
    int rc = 0;
    if (len < 0) {
        fputs ("bad input encoding\n", stderr);
        rc = 1;
    } else if ((link_itself ? lsetxattr (path, name, v, (size_t) len, 0)
                            : setxattr (path, name, v, (size_t) len, 0)) < 0)
        rc = sfa_say (path, errno);
    free (v);
    return rc;
}

/* Sets what the output of getfattr -d in FILE says. */
static int
sfa_restore (const char *file, int link_itself)
{
    int std = !strcmp (file, "-"), rc = 0, c;
    FILE *in = std ? stdin : fopen (file, "r");
    char *line = NULL, *path = NULL;
    size_t size = 0;
    ssize_t len;
    unsigned long number = 0;
    if (!in) return sfa_say (file, errno);
    errno = 0;
    while (!interrupt_state && (len = getline (&line, &size, in)) > 0) {
        if (line[len - 1] == '\n') line[--len] = 0;
        if (!len) {             /* ends the attributes of a file */
            free (path);
            path = NULL;
        } else if (!path) {
            if (strncmp (line, "# file: ", 8)) {
                fprintf (stderr, "setfattr: %s%sNo filename found in line %lu%s, aborting\n",
                         std ? "" : file, std ? "" : ": ", number, std ? " of standard input" : "");
                rc = 1;
                break;
            }
            path = savestring (line + 8);
            attr_unquote (path, strlen (path), 0);
        } else {
            char *value = strchr (line, '=');
            if (value) *value++ = 0;
            attr_unquote (line, strlen (line), 0);
            rc |= sfa_set (path, line, value, 0, link_itself);
        }
        number++;
        errno = 0;
    }
    if (ferror (in)) rc = sfa_say (file, errno ? errno : EIO);
    free (path);
    free (line);
    if (!std) fclose (in);
    else {
        /* Leave nothing for the next command to trip over. */
        while (!ferror (in) && !feof (in) && (c = getc (in)) != EOF) ;
        clearerr (in);
    }
    return rc;
}

int
setfattr_builtin (WORD_LIST *list)
{
    enum { RESTORE = BOS_OPT_FIRST, RAW, VERSION, HELP };
    static const struct bos_longopt longopts[] = {
        { "name", BOS_REQ_ARG, 'n' }, { "remove", BOS_REQ_ARG, 'x' }, { "value", BOS_REQ_ARG, 'v' },
        { "no-dereference", BOS_NO_ARG, 'h' }, { "restore", BOS_REQ_ARG, RESTORE },
        { "raw", BOS_NO_ARG, RAW }, { "version", BOS_NO_ARG, VERSION }, { "help", BOS_NO_ARG, HELP },
        { NULL, 0, 0 } };
    bos_getopt g;
    const char *name = NULL, *value = NULL, *restore = NULL;
    int c, rc = -1, removes = 0, link_itself = 0, raw = 0;
    bos_getopt_init (&g, "setfattr", "n:x:v:h", longopts, list);
    g.no_hint = 1;
    while (rc < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'n': case 'x':
                if (name) rc = 2;
                name = g.optarg;
                removes = c == 'x';
                break;
            case 'v': if (value) rc = 2; value = g.optarg; break;
            case 'h': link_itself = 1; break;
            case RESTORE: restore = g.optarg; break;
            case RAW: raw = 1; break;
            case VERSION: puts ("setfattr (bash-os)"); rc = 0; break;
            case HELP:
                puts ("Usage: setfattr {-n name} [-v value] [-h] file...\n"
                      "       setfattr {-x name} [-h] file...\n"
                      "Set or remove an extended attribute of files.\n\n"
                      "  -n, --name=NAME       set this attribute\n"
                      "  -x, --remove=NAME     remove this attribute\n"
                      "  -v, --value=VALUE     its value: text, 0x and hex digits, or 0s and base64;\n"
                      "                        empty without it\n"
                      "      --raw             take VALUE as it is\n"
                      "  -h, --no-dereference  a symbolic link itself, not what it leads to\n"
                      "      --restore=FILE    set what the output of getfattr -d in FILE says\n"
                      "      --version\n"
                      "      --help");
                rc = 0;
                break;
            default: rc = 2; break;
        }
    if (rc < 0 && !restore && (!name || !g.noperands)) rc = 2;
    if (rc < 0 && value && (!name || removes)) rc = 2;
    if (rc == 2)
        fputs ("Usage: setfattr {-n name} [-v value] [-h] file...\n"
               "       setfattr {-x name} [-h] file...\n"
               "Try `setfattr --help' for more information.\n", stderr);
    if (rc < 0) {
        rc = restore ? sfa_restore (restore, link_itself) : 0;
        for (int i = 0; i < g.noperands && !interrupt_state; i++) {
            const char *path = g.operands[i];
            if (!name) rc = sfa_say (path, EFAULT);
            else if (!removes) rc |= sfa_set (path, name, value, raw, link_itself);
            else if ((link_itself ? lremovexattr (path, name) : removexattr (path, name)) < 0)
                rc = sfa_say (path, errno);
        }
    }
    bos_getopt_free (&g);
    return sh_chkwrite (rc);
}

char *setfattr_doc[] = {
    "Set or remove an extended attribute of files.",
    "",
    "  -n NAME         set this attribute, such as user.comment",
    "  -v VALUE        its value; empty without it",
    "  -x NAME         remove this attribute",
    "  -h              a symbolic link itself, not what it leads to",
    "  --raw           take VALUE as it is",
    "  --restore=FILE  set what the output of getfattr -d in FILE says",
    "",
    "A VALUE is text, in which a backslash and up to three octal digits stand",
    "for a byte, or 0x and hex digits, or 0s and base64.",
    "",
    "Exit status: 0, 1 when an attribute could not be set, 2 for wrong use.",
    (char *) NULL
};

struct builtin setfattr_struct = {
    "setfattr", setfattr_builtin, BUILTIN_ENABLED, setfattr_doc,
    "setfattr {-n NAME [-v VALUE] | -x NAME} [-h] FILE... | setfattr --restore=FILE", 0
};
