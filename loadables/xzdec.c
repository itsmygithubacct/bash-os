/* SPDX-License-Identifier: MIT AND 0BSD */
/* Decoder loop and diagnostics adapted from XZ Utils 5.8.1,
   src/xzdec/xzdec.c by Lasse Collin (0BSD).

Permission to use, copy, modify, and/or distribute this
software for any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL
THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
*/
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <lzma.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "utility-signal.h"
#include "write-all.h"
#include "xz-name.h"

static int xd_decode(int fd, const char *name, int quiet)
{
    lzma_stream s = LZMA_STREAM_INIT;
    /* A stream header must not be able to reserve all shell memory. */
    uint64_t limit = lzma_physmem() / 4;
    if (!limit)
        limit = UINT64_C(128) << 20;
    lzma_ret ret = lzma_stream_decoder(&s, limit, LZMA_CONCATENATED);
    unsigned char in[8192], out[8192];
    lzma_action action = LZMA_RUN;
    const char *error;
    int rc = 1;

    s.next_out = out;
    s.avail_out = sizeof out;
    while (ret == LZMA_OK && !bos_stopped()) {
        if (!s.avail_in && action == LZMA_RUN) {
            ssize_t n = read(fd, in, sizeof in);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                if (!quiet && !bos_stopped())
                    fprintf(stderr, "xzdec: %s: Error reading input file: %s\n", xz_shown(name), strerror(errno));
                goto done;
            }
            s.next_in = in;
            s.avail_in = (size_t)n;
            if (!n)
                action = LZMA_FINISH;
        }
        ret = lzma_code(&s, action);
        if (!s.avail_out || ret != LZMA_OK) {
            size_t n = sizeof out - s.avail_out;
            if (n && bos_write_until(STDOUT_FILENO, out, n, bos_stopped) != n) {
                if (!quiet && !bos_stopped())
                    fprintf(stderr, "xzdec: Cannot write to standard output: %s\n", strerror(errno));
                goto done;
            }
            s.next_out = out;
            s.avail_out = sizeof out;
        }
    }
    switch (ret) {
    case LZMA_STREAM_END: rc = 0; goto done;
    case LZMA_FORMAT_ERROR: error = "File format not recognized"; break;
    case LZMA_OPTIONS_ERROR: error = "Unsupported compression options"; break;
    case LZMA_DATA_ERROR: error = "File is corrupt"; break;
    case LZMA_BUF_ERROR: error = "Unexpected end of input"; break;
    case LZMA_MEMLIMIT_ERROR: error = "Memory usage limit reached"; break;
    case LZMA_MEM_ERROR: error = strerror(ENOMEM); break;
    default: error = "Internal error (bug)"; break;
    }
    if (!quiet && !bos_stopped())
        fprintf(stderr, "xzdec: %s: %s\n", xz_shown(name), error);
done:
    lzma_end(&s);
    return rc;
}

int xzdec_builtin(WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "stdout", BOS_NO_ARG, 'c' }, { "to-stdout", BOS_NO_ARG, 'c' },
        { "decompress", BOS_NO_ARG, 'd' }, { "uncompress", BOS_NO_ARG, 'd' },
        { "keep", BOS_NO_ARG, 'k' }, { "quiet", BOS_NO_ARG, 'q' },
        { "no-warn", BOS_NO_ARG, 'Q' }, { "help", BOS_NO_ARG, 'h' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, quiet = 0, rc = 0;
    bos_getopt_init(&g, "xzdec", "cdkhqQV", options, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next(&g)) != -1) {
        if (c == 'q')
            quiet++;
        else if (c == 'h' || c == 'V') {
            if (c == 'h')
                puts("Usage: xzdec [OPTION]... [FILE]...\n"
                     "Decompress .xz files to standard output. With no FILE, or for -, read standard input.\n"
                     "  -d, -c, -k, -Q  accepted for compatibility\n"
                     "  -q, --quiet     twice suppresses errors\n"
                     "  -h, --help      show help\n"
                     "  -V, --version   show version");
            else
                printf("xzdec (bash-os) %s\nliblzma %s\n", LZMA_VERSION_STRING, lzma_version_string());
            rc = sh_chkwrite(0);
            goto done;
        } else if (c == BOS_OPT_ERROR) {
            rc = 1;
            goto done;
        }
    }
    for (int i = 0; i < (g.noperands ? g.noperands : 1) && !rc; i++) {
        const char *name = g.noperands ? g.operands[i] : "-";
        int standard = !strcmp(name, "-");
        int fd = standard ? STDIN_FILENO : open(name, O_RDONLY | O_CLOEXEC | O_NOCTTY);
        if (fd < 0) {
            if (quiet < 2 && !bos_stopped())
                fprintf(stderr, "xzdec: %s: %s\n", xz_shown(name), strerror(errno));
            rc = 1;
            break;
        }
        rc = xd_decode(fd, standard ? "(stdin)" : name, quiet >= 2);
        if (!standard)
            close(fd);
    }
done:
    bos_getopt_free(&g);
    return rc;
}

char *xzdec_doc[] = {
    "Decompress .xz files to standard output. Stop at the first error.",
    "With no FILE, or for -, read standard input. -qq suppresses errors.",
    (char *)NULL
};

struct builtin xzdec_struct = {
    "xzdec", xzdec_builtin, BUILTIN_ENABLED, xzdec_doc,
    "xzdec [OPTION]... [FILE]...", 0
};
