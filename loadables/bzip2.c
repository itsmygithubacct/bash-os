/* SPDX-License-Identifier: MIT AND bzip2-1.0.6 */
/* Option handling, help text, file checks and diagnostics
   adapted from bzip2.c in bzip2 1.0.8 and changed for Bash OS.
   Copyright (C) 1996-2019 Julian Seward

   This program, "bzip2", the associated library "libbzip2", and all
   documentation, are copyright (C) 1996-2019 Julian R Seward.  All
   rights reserved.

   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions
   are met:

   1. Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.

   2. The origin of this software must not be misrepresented; you must
      not claim that you wrote the original software.  If you use this
      software in a product, an acknowledgment in the product
      documentation would be appreciated but is not required.

   3. Altered source versions must be plainly marked as such, and must
      not be misrepresented as being the original software.

   4. The name of the author may not be used to endorse or promote
      products derived from this software without specific prior written
      permission.

   THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
   OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
   WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
   ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
   DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
   DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
   GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
   INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
   NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
   SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* bzip2 compresses a file or a stream with libbz2 and decompresses with -d.
   bunzip2 is bzip2 -d and bzcat is bzip2 -dc. A file name gains .bz2, and
   loses .bz2, .bz, .tbz2 or .tbz (the last two become .tar) with -d.
   The stream loops use the low-level libbz2 interface. */
#include <config.h>
#include <bzlib.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "rename-noreplace.h"
#include "temp-files.h"
#include "utility-signal.h"

extern char *this_command_name;
#define BZ_NAME_LIMIT 1024

enum { BZ_PACK, BZ_UNPACK, BZ_TEST };

struct bz_opt {
    const char *target;         /* the file being written, for messages */
    int mode, to_stdout, keep, force, small, level, verbose, quiet, width;
    int work_factor, last_error; /* errno reported on unexpected EOF */
    int stop;           /* a fatal error ends the whole run */
    int trailing;       /* output from complete streams followed by junk */
    int damaged;        /* -t found one */
};

/* The largest amount that is written at once. A read that fails partway
   through one of these drops it, as bzip2 does. */
#define BZ_PIECE 5000

static int bz_write_all(int fd, const char *buf, size_t n)
{
    while (n) {
        if (bos_stopped ()) return -1;
        ssize_t w = write(fd, buf, n);
        if (w <= 0) {
            if (w < 0 && errno == EINTR && !bos_stopped ()) continue;
            return -1;
        }
        buf += w;
        n -= (size_t)w;
    }
    return 0;
}

static ssize_t bz_read(int fd, char *buf, size_t n)
{
    ssize_t got;
    do got = bos_stopped () ? -1 : read(fd, buf, n);
    while (got < 0 && errno == EINTR && !bos_stopped ());
    return got;
}

static void bz_recover_note(void)
{
    fputs("\nYou can use the `bzip2recover' program to attempt to recover\n"
          "data from undamaged sections of corrupted files.\n\n", stderr);
}

static int bz_failure(struct bz_opt *o, const char *name, int memory)
{
    int error = errno;
    o->stop = 1;
    if (bos_stopped ()) return 1;
    if (memory)
        fprintf(stderr, "\n%s: couldn't allocate enough memory\n", this_command_name);
    else
        fprintf(stderr, "\n%s: I/O or other error, bailing out.  Possible reason follows.\n%s: %s\n",
                this_command_name, this_command_name, strerror(error));
    if (!o->quiet)
        fprintf(stderr, "\tInput file = %s, output file = %s\n", name, o->target);
    return 1;
}

static int bz_io_error(struct bz_opt *o, const char *name)
{
    return bz_failure(o, name, 0);
}

static int bz_pack(int in_fd, int out_fd, struct bz_opt *o, const char *name)
{
    char in[65536], out[65536];
    unsigned long long total_in = 0, total_out = 0;
    bz_stream s = { 0 };
    int action = BZ_RUN, ret, rc = 0;
    if (BZ2_bzCompressInit(&s, o->level, o->verbose, o->work_factor) != BZ_OK)
        return bz_failure(o, name, 1);
    if (o->verbose >= 2) fputc('\n', stderr);
    do {
        if (!s.avail_in && action == BZ_RUN) {
            ssize_t n = bz_read(in_fd, in, sizeof in);
            if (n < 0 || bos_stopped ()) { rc = bz_io_error(o, name); break; }
            s.next_in = in;
            s.avail_in = (unsigned)n;
            total_in += (unsigned long long)n;
            if (!n) action = BZ_FINISH;
        }
        s.next_out = out;
        s.avail_out = sizeof out;
        ret = BZ2_bzCompress(&s, action);
        if (ret < 0 || bos_stopped ()) {
            rc = bz_failure(o, name, ret == BZ_MEM_ERROR);
            break;
        }
        size_t n = sizeof out - s.avail_out;
        total_out += n;
        if (n && bz_write_all(out_fd, out, n) < 0) { rc = bz_io_error(o, name); break; }
    } while (ret != BZ_STREAM_END);
    BZ2_bzCompressEnd(&s);
    if (rc || !o->verbose) return rc;
    if (!total_in) fputs(" no data compressed.\n", stderr);
    else
        fprintf(stderr, "%6.3f:1, %6.3f bits/byte, %5.2f%% saved, %llu in, %llu out.\n",
                (double)total_in / (double)total_out, 8.0 * (double)total_out / (double)total_in,
                100.0 * (1.0 - (double)total_out / (double)total_in), total_in, total_out);
    return 0;
}

/* The damage report of -d, which also ends the run. */
static int bz_damaged(struct bz_opt *o, const char *name, int ret)
{
    int short_input = ret == BZ_UNEXPECTED_EOF;
    o->stop = 1;
    if (o->quiet) {
        if (!short_input)
            fprintf(stderr, "\n%s: Data integrity error when decompressing.\n", this_command_name);
        return 2;
    }
    if (short_input)
        fprintf(stderr, "\n%s: Compressed file ends unexpectedly;\n\tperhaps it is corrupted?  *Possible* reason follows.\n"
                "%s: %s\n", this_command_name, this_command_name,
                /* what the program's errno still held */
                strerror(o->last_error));
    else
        fprintf(stderr, "\n%s: Data integrity error when decompressing.\n", this_command_name);
    fprintf(stderr, "\tInput file = %s, output file = %s\n\n"
            "It is possible that the compressed file(s) have become corrupted.\n"
            "You can use the -tvv option to test integrity of such files.\n", name, o->target);
    bz_recover_note();
    return 2;
}

/* Decompress, or test, every stream of IN_FD. */
static int bz_unpack(int in_fd, int out_fd, struct bz_opt *o, const char *name)
{
    char in[65536], out[BZ_PIECE];
    size_t have = 0, used = 0;
    unsigned long streams = 0;
    int eof = 0, ret = BZ_OK;
    size_t held = 0;
    for (;;) {
        /* Keep enough bytes to see a whole stream signature. */
        while (have - used < 4 && !eof) {
            memmove(in, in + used, have - used);
            have -= used;
            used = 0;
            ssize_t n = bz_read(in_fd, in + have, sizeof in - have);
            if (n < 0 || bos_stopped ()) return bz_io_error(o, name);
            if (!n) eof = 1;
            have += (size_t)n;
        }
        size_t left = have - used;
        if (streams && !left) break;
        const char *p = in + used;
        size_t probe = left < 4 ? left : 4;
        int magic = !memcmp(p, "BZh", probe < 3 ? probe : 3) && (probe < 4 || (p[3] >= '1' && p[3] <= '9'));
        if (!magic) {
            if (streams) {
                o->trailing = o->mode == BZ_TEST || !o->force;
                if (o->mode == BZ_TEST && !o->verbose)
                    fprintf(stderr, "%s: %s: ", this_command_name, name);
                if (!o->quiet && o->mode == BZ_TEST)
                    fputs("trailing garbage after EOF ignored\n", stderr);
                if (!o->quiet && o->mode == BZ_UNPACK && !o->force)
                    fprintf(stderr, "\n%s: %s: trailing garbage after EOF ignored\n", this_command_name, name);
                break;
            }
            if (o->mode == BZ_UNPACK && o->force) {
                /* A pipe cannot rewind. Include the bytes already read. */
                for (;;) {
                    if (left && bz_write_all(out_fd, in + used, left) < 0) return bz_io_error(o, name);
                    ssize_t n = bz_read(in_fd, in, sizeof in);
                    if (n < 0 || bos_stopped ()) return bz_io_error(o, name);
                    if (!n) goto finished;
                    used = 0;
                    left = (size_t)n;
                }
            }
            if (o->mode == BZ_TEST) {
                o->damaged = 1;
                if (!o->verbose) fprintf(stderr, "%s: %s: ", this_command_name, name);
                fputs("bad magic number (file not created by bzip2)\n", stderr);
            } else if (o->verbose)
                fputs("not a bzip2 file.\n", stderr);
            else
                fprintf(stderr, "%s: %s is not a bzip2 file.\n", this_command_name, name);
            return 2;
        }
        bz_stream s = { 0 };
        if (BZ2_bzDecompressInit(&s, o->verbose, o->small) != BZ_OK)
            return bz_failure(o, name, 1);
        s.next_in = in + used;
        s.avail_in = (unsigned)left;
        held = 0;
        do {
            if (bos_stopped ()) { BZ2_bzDecompressEnd(&s); return 1; }
            if (!s.avail_in && !eof) {
                ssize_t n = bz_read(in_fd, in, sizeof in);
                if (n < 0 || bos_stopped ()) { BZ2_bzDecompressEnd(&s); return bz_io_error(o, name); }
                if (!n) eof = 1;
                s.next_in = in;
                s.avail_in = (unsigned)n;
                have = (size_t)n;
            }
            s.next_out = out + held;
            s.avail_out = (unsigned)(sizeof out - held);
            ret = BZ2_bzDecompress(&s);
            size_t now = sizeof out - s.avail_out;
            if (ret == BZ_OK && eof && !s.avail_in && now == held) ret = BZ_UNEXPECTED_EOF;
            held = now;
            if ((ret == BZ_STREAM_END || (ret == BZ_OK && held == sizeof out)) && held) {
                if (o->mode != BZ_TEST && bz_write_all(out_fd, out, held) < 0) {
                    BZ2_bzDecompressEnd(&s);
                    return bz_io_error(o, name);
                }
                held = 0;
            }
        } while (ret == BZ_OK);
        used = have - s.avail_in;
        BZ2_bzDecompressEnd(&s);
        if (ret == BZ_STREAM_END) {
            streams++;
            continue;
        }
        if (ret == BZ_MEM_ERROR) return bz_failure(o, name, 1);
        if (o->mode != BZ_TEST) return bz_damaged(o, name, ret);
        o->damaged = 1;
        if (!o->verbose) fprintf(stderr, "%s: %s: ", this_command_name, name);
        fputs(ret == BZ_UNEXPECTED_EOF ? "file ends unexpectedly\n" : "data integrity (CRC) error in data\n", stderr);
        return 2;
    }
finished:
    if (o->verbose >= 2 && !o->trailing) fputs("\n    ", stderr);
    if (o->verbose) fputs(o->mode == BZ_TEST ? "ok\n" : "done\n", stderr);
    return 0;
}

static int bz_ends(const char *name, const char *suffix)
{
    size_t n = strlen(name), m = strlen(suffix);
    return n >= m && !strcmp(name + n - m, suffix);
}

static int bz_one(const char *file, struct bz_opt *o)
{
    static const struct { const char *from, *to; } known[] = {
        { ".bz2", "" }, { ".bz", "" }, { ".tbz2", ".tar" }, { ".tbz", ".tar" }
    };
    const char *name = file ? file : "(stdin)";
    int replace = file && !o->to_stdout && o->mode != BZ_TEST;
    char *dest = NULL, *temp = NULL;
    struct stat st, old;
    int in = STDIN_FILENO, out = STDOUT_FILENO, rc = 1;

    o->target = o->mode == BZ_TEST ? "(none)" : "(stdout)";
    if (!file) o->last_error = ENOTTY;
    if (file) {
        if (strlen(file) > BZ_NAME_LIMIT) {
            fprintf(stderr, "bzip2: file name\n`%s'\nis suspiciously (more than %d chars) long.\n"
                    "Try using a reasonable file name instead.  Sorry! :-)\n", file, BZ_NAME_LIMIT);
            o->stop = 1;
            return 1;
        }
        /* A named pipe used as a stream must wait for its writer. */
        int flags = replace && !o->force ? O_NONBLOCK : 0;
        do in = open(file, O_RDONLY | O_CLOEXEC | O_NOCTTY | flags);
        while (in < 0 && errno == EINTR && !bos_stopped ());
        if (in < 0) {
            if (bos_stopped ()) return 1;
            o->last_error = errno;
            builtin_error("Can't open input %s%s: %s.", o->mode == BZ_TEST ? "" : "file ", file, strerror(errno));
            return 1;
        }
        if (fstat(in, &st) < 0) { rc = bz_io_error(o, name); goto out; }
        if (o->mode == BZ_PACK)
            for (size_t i = 0; i < 4; i++)
                if (bz_ends(file, known[i].from)) {
                    if (!o->quiet) builtin_error("Input file %s already has %s suffix.", file, known[i].from);
                    goto out;
                }
        if (S_ISDIR(st.st_mode)) {
            builtin_error("Input file %s is a directory.", file);
            goto out;
        }
        if (replace && !o->force && (lstat(file, &old) < 0 || !S_ISREG(old.st_mode))) {
            if (!o->quiet) builtin_error("Input file %s is not a normal file.", file);
            goto out;
        }
    }
    if (o->mode == BZ_PACK && !replace && isatty(STDOUT_FILENO)) {
        builtin_error("I won't write compressed data to a terminal.");
        fprintf(stderr, "%s: For help, type: `%s --help'.\n", this_command_name, this_command_name);
        goto out;
    }
    if (o->mode != BZ_PACK && !file && isatty(STDIN_FILENO)) {
        builtin_error("I won't read compressed data from a terminal.");
        fprintf(stderr, "%s: For help, type: `%s --help'.\n", this_command_name, this_command_name);
        goto out;
    }
    if (replace) {
        size_t n = strlen(file), cut = 0;
        const char *add = o->mode == BZ_PACK ? ".bz2" : ".out";
        if (o->mode == BZ_UNPACK)
            for (size_t i = 0; i < 4 && !cut; i++)
                if (bz_ends(file, known[i].from)) {
                    cut = strlen(known[i].from);
                    add = known[i].to;
                }
        if (!(dest = malloc(n + 5)) || !(temp = malloc(n + 13))) {
            builtin_error("couldn't allocate enough memory");
            goto out;
        }
        sprintf(dest, "%.*s%s", (int)(n - cut), file, add);
        if (o->mode == BZ_UNPACK && !cut && !o->quiet)
            builtin_error("Can't guess original name for %s -- using %s", file, dest);
        if (!*dest) {
            builtin_error("Can't create output file %s: %s.", dest, strerror(ENOENT));
            goto out;
        }
        if (lstat(dest, &old) == 0) {
            if (S_ISLNK(old.st_mode) && stat(dest, &old) < 0) {
                builtin_error("Can't create output file %s: %s.", dest, strerror(EEXIST));
                goto out;
            }
            if (o->force && S_ISDIR(old.st_mode)) {
                builtin_error("Can't create output file %s: %s.", dest, strerror(EISDIR));
                goto out;
            }
            if (!o->force) {
                builtin_error("Output file %s already exists.", dest);
                goto out;
            }
        } else {
            o->last_error = errno;
            if (errno != ENOENT) {
                builtin_error("Can't create output file %s: %s.", dest, strerror(errno));
                goto out;
            }
        }
        if (!o->force && st.st_nlink > 1) {
            unsigned long others = (unsigned long)st.st_nlink - 1;
            builtin_error("Input file %s has %lu other link%s.", file, others, others == 1 ? "" : "s");
            goto out;
        }
        /* Written beside the target and renamed, so a failed run leaves an
           existing file as it was. */
        const char *slash = strrchr(file, '/');
        sprintf(temp, "%.*s.bzXXXXXX", slash ? (int)(slash + 1 - file) : 0, file);
        if ((out = bos_temp_open(temp)) < 0) {
            builtin_error("Can't create output file %s: %s.", dest, strerror(errno));
            free(temp);
            temp = NULL;
            goto out;
        }
        fcntl(out, F_SETFD, FD_CLOEXEC);
    }
    if (o->verbose) fprintf(stderr, "  %s: %*s", name, o->width - (int)strlen(name), "");
    if (dest) o->target = dest;
    o->trailing = 0;
    rc = o->mode == BZ_PACK ? bz_pack(in, out, o, name)
                            : bz_unpack(in, out, o, name);
    if (temp) {
        if (bos_stopped ()) rc = 1;
        if (!rc) {
            struct timespec times[2] = { st.st_atim, st.st_mtim };
            times[0].tv_nsec = times[1].tv_nsec = 0;
            if (!o->trailing) {
                int chowned = fchown(out, st.st_uid, st.st_gid);
                (void)chowned;
                if (fchmod(out, st.st_mode & 01777) < 0) rc = bz_io_error(o, name);
            }
            if (!rc && futimens(out, times) < 0) rc = bz_io_error(o, name);
        }
        if (close(out) < 0 && !rc) rc = bz_io_error(o, name);
        if (!rc && (o->force ? rename(temp, dest) : bos_rename_noreplace(temp, dest)) < 0) {
            builtin_error("Can't create output file %s: %s.", dest, strerror(errno));
            rc = 1;
        }
        if (rc) unlink(temp);
        bos_temp_done(temp);
        if (rc) {
            if (o->stop && !o->quiet && !bos_stopped ())
                fprintf(stderr, "%s: Deleting output file %s, if it exists.\n", this_command_name, dest);
        } else if (!o->keep && !bos_stopped ()) {
            struct stat now;
            if (stat(file, &now) || now.st_dev != st.st_dev || now.st_ino != st.st_ino) {
                builtin_error("Input file %s has changed, not removing it.", file);
                rc = 1;
            } else if (unlink(file) < 0)
                rc = bz_io_error(o, file);
        }
    }
out:
    if (file && in >= 0) close(in);
    free(temp);
    free(dest);
    return rc;
}

static void bz_help(FILE *to)
{
    fprintf(to, "bzip2 (Bash OS), a block-sorting file compressor.  libbz2 %s.\n"
      "\n   usage: %s [flags and input files in any order]\n"
      "\n"
      "   -h --help           print this message\n"
      "   -d --decompress     force decompression\n"
      "   -z --compress       force compression\n"
      "   -k --keep           keep (don't delete) input files\n"
      "   -f --force          overwrite existing output files\n"
      "   -t --test           test compressed file integrity\n"
      "   -c --stdout         output to standard out\n"
      "   -q --quiet          suppress noncritical error messages\n"
      "   -v --verbose        be verbose (a 2nd -v gives more)\n"
      "   -L --license        display software version & license\n"
      "   -V --version        display software version & license\n"
      "   -s --small          use less memory (at most 2500k)\n"
      "   -1 .. -9            set block size to 100k .. 900k\n"
      "   --fast              alias for -1\n"
      "   --best              alias for -9\n"
      "\n"
      "   If invoked as `bzip2', default action is to compress.\n"
      "              as `bunzip2',  default action is to decompress.\n"
      "              as `bzcat', default action is to decompress to stdout.\n"
      "\n"
      "   If no file names are given, bzip2 compresses or decompresses\n"
      "   from standard input to standard output.  You can combine\n"
      "   short flags, so `-v -4' means the same as -v4 or -4v, &c.\n"
      "\n", BZ2_bzlibVersion(), this_command_name);
}

/* 0 taken, 2 help, 3 version, -1 after a message. */
static int bz_take_flag(struct bz_opt *o, const char *word)
{
    static const struct { const char *name; char letter; } names[] = {
        { "--stdout", 'c' }, { "--decompress", 'd' }, { "--compress", 'z' }, { "--force", 'f' },
        { "--test", 't' }, { "--keep", 'k' }, { "--small", 's' }, { "--quiet", 'q' }, { "--verbose", 'v' },
        { "--version", 'V' }, { "--license", 'L' }, { "--fast", '1' },
        { "--best", '9' }, { "--help", 'h' }, { NULL, 0 }
    };
    char one[2] = { 0, 0 };
    const char *p = word + 1;
    if (word[1] == '-') {
        if (!strcmp(word, "--exponential")) {
            o->work_factor = 1;
            return 0;
        }
        if (!strcmp(word, "--repetitive-fast") || !strcmp(word, "--repetitive-best")) {
            builtin_error("%s is redundant in versions 0.9.5 and above", word);
            return 0;
        }
        for (int i = 0; names[i].name && !one[0]; i++)
            if (!strcmp(word, names[i].name)) one[0] = names[i].letter;
        if (!one[0]) goto bad;
        p = one;
    }
    for (; *p; p++)
        switch (*p) {
        case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
            o->level = *p - '0'; break;
        case 'c': o->to_stdout = 1; break;
        case 'd': o->mode = BZ_UNPACK; break;
        case 'z': o->mode = BZ_PACK; break;
        case 't': o->mode = BZ_TEST; break;
        case 'f': o->force = 1; break;
        case 'k': o->keep = 1; break;
        case 's': o->small = 1; break;
        case 'q': o->quiet = 1; break;
        case 'v': if (o->verbose < 4) o->verbose++; break;
        case 'V': case 'L': return 3;
        case 'h': return 2;
        default: goto bad;
        }
    return 0;
bad:
    builtin_error("Bad flag `%s'", word);
    bz_help(stderr);
    return -1;
}

static WORD_LIST *bz_env_words(WORD_LIST *list, const char *name)
{
    SHELL_VAR *env = find_variable(name);
    const char *p = env && exported_p(env) ? get_variable_value(env) : NULL;
    while (p && *p) {
        size_t n = strcspn(p, " \t\n\v\f\r");
        if (n) {
            char *w = strndup(p, n > BZ_NAME_LIMIT ? BZ_NAME_LIMIT : n);
            if (!w) break;
            list = make_word_list(make_word(w), list);
            free(w);
        }
        p += n;
        p += strspn(p, " \t\n\v\f\r");
    }
    return list;
}

int bzip2_builtin(WORD_LIST *list)
{
    struct bz_opt o = { .level = 9, .width = 7 };
    WORD_LIST *env = bz_env_words(bz_env_words(NULL, "BZIP2"), "BZIP");
    size_t count = 0, nfiles = 0;
    int rc = 0, end = 0;
    env = REVERSE_LIST(env, WORD_LIST *);
    for (WORD_LIST *w = env; w; w = w->next) count++;
    for (WORD_LIST *w = list; w; w = w->next) count++;
    const char **files = calloc(count + 1, sizeof *files);
    if (!files) {
        builtin_error("couldn't allocate enough memory");
        dispose_words(env);
        return 1;
    }
    if (!strcmp(this_command_name, "bunzip2")) o.mode = BZ_UNPACK;
    int cat = !strcmp(this_command_name, "bzcat");
    if (cat) o.mode = BZ_UNPACK;
    /* Debian processes all short flags before the long options. A
       bare dash is ignored before --, even among named inputs. */
    for (int pass = 0; pass < 2; pass++) {
        end = 0;
        for (int from = 0; from < 2; from++)
            for (WORD_LIST *l = from ? list : env; l; l = l->next) {
                const char *w = l->word->word;
                if (!strcmp(w, "--")) {
                    end = 1;
                    continue;
                }
                if (end || w[0] != '-') {
                    if (!pass) files[nfiles++] = w;
                    continue;
                }
                if (!w[1] || (w[1] == '-') != pass)
                    continue;
                int took = bz_take_flag(&o, w);
                if (took == 2) { bz_help(stderr); goto out; }
                else if (took == 3) {
                    fprintf(stderr, "bzip2 (Bash OS), libbz2 version %s.\n"
                            "Bash OS changes are distributed under the MIT license.\n"
                            "bzip2 and libbz2 copyright (C) 1996-2019 Julian Seward.\n"
                            "See the bzip2 license for redistribution terms and warranty disclaimer.\n",
                            BZ2_bzlibVersion());
                    goto out;
                } else if (took < 0) { rc = 1; goto out; }
            }
    }
    if (cat && nfiles) o.to_stdout = 1;
    if (o.to_stdout && o.mode == BZ_TEST) {
        builtin_error("-c and -t cannot be used together.");
        rc = 1;
        goto out;
    }
    for (size_t i = 0; i < nfiles; i++)
        if ((int)strlen(files[i]) > o.width) o.width = (int)strlen(files[i]);
    if (o.small && o.level > 2) o.level = 2;
    if (!nfiles) rc = bz_one(NULL, &o);
    for (size_t i = 0; i < nfiles && !o.stop && !bos_stopped (); i++) {
        int one = bz_one(files[i], &o);
        if (one > rc) rc = one;
        if (o.stop && !o.quiet && !bos_stopped () && i + 1 < nfiles && strlen(files[i]) <= BZ_NAME_LIMIT)
            fprintf(stderr, "%s: WARNING: some files have not been processed:\n"
                    "%s:    %zu specified on command line, %zu not processed yet.\n\n",
                    this_command_name, this_command_name, nfiles, nfiles - i - 1);
    }
    if (o.damaged && !o.quiet) bz_recover_note();
out:
    if (fflush(stdout) && !rc) rc = 1;
    free(files);
    dispose_words(env);
    QUIT;
    return rc;
}

char *bzip2_doc[] = {
    "Compress or decompress files with bzip2.",
    "",
    "With no named input, read standard input and write standard output.",
    "Otherwise FILE becomes FILE.bz2, and -d turns FILE.bz2 back into",
    "FILE and FILE.tbz2 into FILE.tar.",
    "-c writes to standard output and keeps the input; -k only keeps it.",
    "-f replaces an existing output; with -d it copies files that are not",
    "compressed. -t tests, -v reports each file, -q leaves out warnings, -s",
    "uses less memory. -1 to -9 set the block size (9).",
    "",
    "Exit status: 0, 1 for a file that cannot be read or written, 2 for",
    "damaged data.",
    (char *)NULL
};

struct builtin bzip2_struct = {
    "bzip2", bzip2_builtin, BUILTIN_ENABLED, bzip2_doc,
    "bzip2 [-cdfkLqstvVz123456789] [FILE...]", 0
};
