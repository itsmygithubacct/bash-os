/* SPDX-License-Identifier: MIT */
/* uuencode.c - uuencode/base64 encoder. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include "loadables.h"
#include "gnu-longopt.h"

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* base64 body (-m): like sbase/sharutils, wrap every 45 input bytes
   (60 output chars) on its own line. */
static int enc_b64(FILE *in) {
    unsigned char buf[45];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        size_t i;
        for (i = 0; i + 3 <= n; i += 3) {
            unsigned v = ((unsigned)buf[i] << 16) | ((unsigned)buf[i+1] << 8) | buf[i+2];
            putchar(b64[(v >> 18) & 63]); putchar(b64[(v >> 12) & 63]);
            putchar(b64[(v >> 6) & 63]);  putchar(b64[v & 63]);
        }
        if (i < n) {                       /* 1 or 2 trailing bytes */
            size_t rem = n - i;
            unsigned v = ((unsigned)buf[i] << 16) | (rem > 1 ? (unsigned)buf[i+1] << 8 : 0);
            putchar(b64[(v >> 18) & 63]);
            putchar(b64[(v >> 12) & 63]);
            putchar(rem > 1 ? b64[(v >> 6) & 63] : '=');
            putchar('=');
        }
        putchar('\n');
    }
    return ferror(in) ? 1 : 0;
}

/* classic uu body: traditional 3-byte→4-char encoding, length-prefixed
   45-byte lines, value 0 mapped to backtick (sbase/sharutils variant),
   terminated by a backtick line and "end". */
static int enc_classic(FILE *in) {
    unsigned char buf[45], *p;
    size_t n;
    int ch;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        ch = ' ' + (int)(n & 0x3f);
        putchar(ch == ' ' ? '`' : ch);
        ssize_t r = (ssize_t) n;
        for (p = buf; r > 0; r -= 3, p += 3) {
            unsigned char b0 = p[0];
            unsigned char b1 = (r < 2) ? 0 : p[1];
            unsigned char b2 = (r < 3) ? 0 : p[2];
            ch = ' ' + ((b0 >> 2) & 0x3f);                      putchar(ch == ' ' ? '`' : ch);
            ch = ' ' + (((b0 << 4) | ((b1 >> 4) & 0xf)) & 0x3f); putchar(ch == ' ' ? '`' : ch);
            ch = ' ' + (((b1 << 2) | ((b2 >> 6) & 0x3)) & 0x3f); putchar(ch == ' ' ? '`' : ch);
            ch = ' ' + (b2 & 0x3f);                              putchar(ch == ' ' ? '`' : ch);
        }
        putchar('\n');
    }
    if (ferror(in)) return 1;
    printf("`\nend\n");
    return 0;
}

static void usage(FILE *out) {
    fputs("Usage:  uuencode [ -<flag> | --<name> ]... [<in-file>] <output-name>\n", out);
}

/* NAME in base64, for -e. */
static void put_encoded_name(const char *name) {
    size_t n = strlen(name);
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)(unsigned char)name[i] << 16;
        if (i + 1 < n) v |= (unsigned)(unsigned char)name[i+1] << 8;
        if (i + 2 < n) v |= (unsigned char)name[i+2];
        putchar(b64[v >> 18 & 63]); putchar(b64[v >> 12 & 63]);
        putchar(i + 1 < n ? b64[v >> 6 & 63] : '=');
        putchar(i + 2 < n ? b64[v & 63] : '=');
    }
}

int uuencode_builtin(WORD_LIST *list) {
    static const struct bos_longopt longopts[] = {
        { "base64", BOS_NO_ARG, 'm' }, { "encode-file-name", BOS_NO_ARG, 'e' },
        { "version", BOS_NO_ARG, 'v' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    int base64_mode = 0, encode_name = 0, c, mode = 0644;
    const char *src = NULL, *name = NULL; FILE *f = stdin; struct stat st;
    bos_getopt g;
    bos_getopt_init(&g, "uuencode", "mevh", longopts, list);
    g.posix = 1;
    g.no_hint = 1;
    while ((c = bos_getopt_next(&g)) != -1) {
        if (c == 'm') { base64_mode = 1; continue; }
        if (c == 'e') { encode_name = 1; continue; }
        bos_getopt_free(&g);
        if (c == 'v') { puts("uuencode (bash-os) 4.15.2"); return EXECUTION_SUCCESS; }
        if (c != 'h') { usage(stderr); bos_try_help("uuencode"); return EXECUTION_FAILURE; }
        usage(stdout);
        fputs("Encode a file into email friendly text.\n\n"
              "  -m, --base64               convert using base64\n"
              "  -e, --encode-file-name     write the output name in base64 as well\n"
              "  -h, --help                 display usage information and exit\n"
              "  -v, --version              output version information and exit\n\n"
              "With no <in-file>, or when it is -, read standard input.\n", stdout);
        return EXECUTION_SUCCESS;
    }
    if (g.noperands != 1 && g.noperands != 2) {
        bos_getopt_free(&g); usage(stderr); bos_try_help("uuencode"); return 64;
    }
    name = g.operands[g.noperands - 1];
    if (g.noperands == 2) src = g.operands[0];
    bos_getopt_free(&g);        /* the words stay */
    if (src && strcmp(src, "-")) {
        f = fopen(src, "rb");
        if (!f) { builtin_error("%s: %s", src, strerror(errno)); return EXECUTION_FAILURE; }
    }
    /* A named FILE operand reports its real perms; stdin uses the default file
       creation mode 0666 & ~umask (matches GNU sharutils uuencode, which does
       NOT fstat a pipe — fstat'ing a pipe would wrongly yield 0600). */
    if (f != stdin) {
        if (fstat(fileno(f), &st) == 0) mode = st.st_mode & 0777;
    } else {
        mode_t um = umask(0); umask(um);
        mode = 0666 & ~um;
    }
    printf("begin%s%s %o ", base64_mode ? "-base64" : "", encode_name ? "-encoded" : "", mode);
    if (encode_name) put_encoded_name(name);
    else fputs(name, stdout);
    putchar('\n');
    /* stdin's FILE persists between builtin calls; a stale EOF flag would
       encode an empty body and still report success. */
    clearerr(f);
    int rc = base64_mode ? enc_b64(f) : enc_classic(f);
    if (base64_mode) printf("====\n");   /* classic trailer is emitted by enc_classic */
    if (ferror(f)) builtin_error("%s: %s", src ? src : "standard input", strerror(errno));
    if (f != stdin) fclose(f);
    return rc ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

char *uuencode_doc[] = {"Encode FILE or stdin in uuencode format (classic uu, or base64 with -m).", "    uuencode [-em] [FILE] NAME", (char *)NULL};
struct builtin uuencode_struct = {"uuencode", uuencode_builtin, BUILTIN_ENABLED, uuencode_doc, "uuencode [-em] [FILE] NAME", 0};
