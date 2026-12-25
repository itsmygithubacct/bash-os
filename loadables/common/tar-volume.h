/* SPDX-License-Identifier: MIT
   Copyright (c) 2026 itsmygithubacct and bash-os contributors

   tar -M: an archive spread over several files. Included by tar.c only.
   The rest of tar sees one stream; this layer cuts it at the tape length
   and joins it again. Written from the GNU tar manual and archives made by
   GNU tar. */
#ifndef BASHOS_TAR_VOLUME_H
#define BASHOS_TAR_VOLUME_H

#include "utility-signal.h"

struct tar_volume {
    int on, writing, posix, failed;
    const char **names; size_t nnames, cursor;
    char *typed;                        /* a name given at the prompt */
    int looped;                         /* every -f name was used once */
    unsigned long long length;          /* of a volume in bytes, 0: no limit */
    const char *script, *number_file, *label;
    int number, first;                  /* this volume; what counting began at */
    int home;                           /* where relative archive names start */
    int backup, compressed;
    const char *format; size_t record; char mode;
    FILE **stream;                      /* the volume that is open */
    unsigned long long at;              /* bytes in this volume */
    off_t pos;                          /* bytes of the whole archive */
    /* the member that the stream is in */
    unsigned long long left, size;      /* data to come, in all */
    int plain;                          /* left is a member's own data */
    int extensions, zeros, ended;
    char name[4096], next_name[4096];
    unsigned long long next_size; int have_size;
    char special; char *text; size_t text_used, text_size;
    unsigned char block[512]; size_t filled;
    unsigned char rest[512]; size_t rest_left;   /* read, and not yet handed on */
    char buffer[512];
};

static unsigned long long tar_volume_number(const unsigned char *p, size_t n)
{
    unsigned long long v = 0;
    if (*p & 0x80) {
        v = *p & 0x3f;
        for (size_t i = 1; i < n; i++) v = v << 8 | p[i];
        return v;
    }
    size_t i = 0;
    while (i < n && p[i] == ' ') i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) v = v * 8 + (unsigned) (p[i] - '0');
    return v;
}
static int tar_volume_sum_ok(const unsigned char *h)
{
    unsigned long sum = 0;
    for (int i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? ' ' : h[i];
    return sum == tar_volume_number(h + 148, 8);
}
/* Look for "KEY=" among the records of an extended header. */
static const char *tar_volume_record(const char *text, size_t n, const char *key, size_t *len)
{
    size_t k = strlen(key);
    for (size_t i = 0; i < n; ) {
        char *end;
        unsigned long size = strtoul(text + i, &end, 10);
        size_t head = (size_t) (end - (text + i)) + 1;
        if (*end != ' ' || size <= head || size > n - i) return NULL;
        if (size - head > k + 1 && !strncmp(end + 1, key, k) && end[1 + k] == '=') {
            *len = size - head - k - 2;
            return end + 2 + k;
        }
        i += size;
    }
    return NULL;
}
/* Follow the archive block by block, to know what a cut goes through. */
static void tar_volume_follow(struct tar_volume *v, const unsigned char *h)
{
    if (v->ended) return;
    if (v->left) {
        size_t n = v->left < 512 ? (size_t) v->left : 512;
        if (v->special && v->text && v->text_used + n <= v->text_size) {
            memcpy(v->text + v->text_used, h, n); v->text_used += n; v->text[v->text_used] = 0;
        }
        v->left -= n;
        if (!v->left && v->special) {
            size_t len;
            if (v->special == 'L') snprintf(v->next_name, sizeof v->next_name, "%s", v->text ? v->text : "");
            else if (v->special == 'x' && v->text) {
                const char *s = tar_volume_record(v->text, v->text_used, "path", &len);
                if (s) snprintf(v->next_name, sizeof v->next_name, "%.*s", len < 4095 ? (int) len : 4095, s);
                if ((s = tar_volume_record(v->text, v->text_used, "size", &len))) { v->next_size = strtoull(s, NULL, 10); v->have_size = 1; }
            }
            free(v->text); v->text = NULL; v->special = 0;
        }
        return;
    }
    if (v->extensions) { v->extensions = h[504] != 0; if (!v->extensions) v->left = v->size; return; }
    int blank = 1;
    for (int i = 0; i < 512 && blank; i++) blank = !h[i];
    if (blank) { if (++v->zeros == 2) v->ended = 1; return; }
    v->zeros = 0;
    if (!tar_volume_sum_ok(h)) { v->ended = 1; return; }
    char type = (char) h[156];
    v->size = tar_volume_number(h + 124, 12);
    v->plain = 0;
    if (type == 'L' || type == 'K' || type == 'x' || type == 'g' || type == 'X') {
        v->special = type; v->left = v->size; v->text_used = 0;
        v->text_size = v->size < (1u << 20) ? (size_t) v->size : 0;
        v->text = v->text_size ? calloc(1, v->text_size + 1) : NULL;
        if (!v->left) v->special = 0;
        return;
    }
    if (v->have_size) v->size = v->next_size;
    if (*v->next_name) strcpy(v->name, v->next_name);
    else {
        char part[101], prefix[156] = "";
        snprintf(part, sizeof part, "%.100s", (const char *) h);
        if (!memcmp(h + 257, "ustar", 6)) snprintf(prefix, sizeof prefix, "%.155s", (const char *) h + 345);
        snprintf(v->name, sizeof v->name, "%s%s%s", prefix, *prefix ? "/" : "", part);
    }
    *v->next_name = 0; v->have_size = 0;
    if (type == '1' && !v->posix && !memcmp(h + 257, "ustar  ", 7)) v->size = 0;
    if ((type >= '2' && type <= '6') || type == 'V') v->size = 0;
    v->plain = 1;
    if (type == 'S' && h[482]) v->extensions = 1; else v->left = v->size;
}

static const char *tar_volume_name(const struct tar_volume *v) { return v->typed ? v->typed : v->names[v->cursor]; }
static int tar_volume_fatal(struct tar_volume *v)
{
    if (v->writing) builtin_error("WARNING: Archive is incomplete");
    builtin_error("Error is not recoverable: exiting now");
    v->failed = 1; errno = ECANCELED;
    if (bashos_pax_style) bashos_pax_style->aborted = bashos_pax_style->fatal = 1;
    return -1;
}
/* -F: a command that changes the volume; it may write another name to the
   descriptor TAR_FD. */
static int tar_volume_run(struct tar_volume *v)
{
    int ends[2], status = -1;
    if (pipe(ends) < 0) { builtin_error("pipe: %s", strerror(errno)); return -1; }
    char fd[16], volume[16], blocks[32], mode[4] = { '-', v->mode, 0 };
    snprintf(fd, sizeof fd, "%d", ends[1]); snprintf(volume, sizeof volume, "%d", v->number);
    snprintf(blocks, sizeof blocks, "%zu", v->record / 512);
    fcntl(ends[0], F_SETFD, FD_CLOEXEC);
    bos_child_wait guard;
    pid_t pid = -1;
    if (bos_child_wait_begin(&guard) < 0) { close(ends[0]); close(ends[1]); return -1; }
    fflush(stdout); fflush(stderr);
    if (!(pid = fork())) {
        bos_child_wait_child(&guard);
        const char *const names[] = { "TAR_VERSION", "TAR_ARCHIVE", "TAR_VOLUME", "TAR_BLOCKING_FACTOR", "TAR_SUBCOMMAND", "TAR_FORMAT", "TAR_FD" };
        const char *const values[] = { "1.35", tar_volume_name(v), volume, blocks, mode, v->format, fd };
        tar_shell_with(v->script, names, values, sizeof names / sizeof *names);
    }
    close(ends[1]);
    char given[4096]; size_t n = 0; ssize_t got = 0;
    while (pid > 0 && n < sizeof given - 1 && ((got = read(ends[0], given + n, sizeof given - 1 - n)) > 0 || (got < 0 && errno == EINTR)))
        if (got > 0) n += (size_t) got;
    close(ends[0]);
    if (pid > 0) while (bos_waitpid(pid, &status, 0) < 0 && errno == EINTR) ;
    bos_child_wait_end(&guard);
    if (status) {
        const char *q = bashos_pax_tar_name(v->script, BASHOS_QUOTE_LOCALE);
        builtin_error("%s command failed", q);
        builtin_error("Error is not recoverable: exiting now");
        v->failed = 1; errno = ECANCELED;
        if (bashos_pax_style) bashos_pax_style->aborted = bashos_pax_style->fatal = 1;
        return -1;
    }
    given[n] = 0; given[strcspn(given, "\n")] = 0;
    if (*given) { char *copy = strdup(given); if (copy) { free(v->typed); v->typed = copy; } }
    return 0;
}
/* Ask for the next volume. */
static int tar_volume_ask(struct tar_volume *v)
{
    int in = !strcmp(tar_volume_name(v), "-") && !v->writing ? open("/dev/tty", O_RDONLY | O_CLOEXEC) : 0;
    if (bashos_pax_style && bashos_pax_style->out) fflush(bashos_pax_style->out);
    fflush(stdout);
    for (;;) {
        char line[4096], c = 0; size_t n = 0; ssize_t got = 0;
        const char *q = bashos_pax_tar_name(tar_volume_name(v), BASHOS_QUOTE_LOCALE);
        fprintf(stderr, "\aPrepare volume #%d for %s and hit return: ", v->first + v->number - 1, q);
        fflush(stderr);
        while (in >= 0 && ((got = read(in, &c, 1)) > 0 || (got < 0 && errno == EINTR))) {
            if (got < 0) { QUIT; if (bos_program_is_dead ()) break; continue; }
            if (c == '\n') break;
            if (n < sizeof line - 1) line[n++] = c;
        }
        line[n] = 0;
        if (got <= 0 && !n) {
            builtin_error("EOF where user reply was expected");
            if (in > 0) close(in);
            return tar_volume_fatal(v);
        }
        if (!n || *line == 'y' || *line == 'Y') break;
        if (*line == 'n') {
            char *name = line + 1 + strspn(line + 1, " \t");
            name[strcspn(name, " \t")] = 0;
            char *copy = *name ? strdup(name) : NULL;
            if (copy) { free(v->typed); v->typed = copy; break; }
            fputs("File name not specified. Try again.\n", stderr);
        } else if (*line == 'q') {
            builtin_error("No new volume; exiting.\n");
            if (in > 0) close(in);
            return tar_volume_fatal(v);
        } else if (*line == '!') {
            const char *shell = getenv("SHELL");
            char *own = strdup(shell && *shell ? shell : "/bin/sh");
            bos_child_wait guard;
            if (own && bos_child_wait_begin(&guard) == 0) {
                pid_t pid = fork();
                if (!pid) {
                    extern char **environ;
                    bos_child_wait_child(&guard);
                    char *argv[] = { own, "-i", NULL };
                    execve(own, argv, environ); _exit(127);
                }
                if (pid > 0) while (bos_waitpid(pid, &(int){0}, 0) < 0 && errno == EINTR) ;
                bos_child_wait_end(&guard);
            }
            free(own);
        } else if (*line == '?')
            fputs(" n name        Give a new file name for the next (and subsequent) volume(s)\n q             Abort tar\n"
                  " y or newline  Continue operation\n !             Spawn a subshell\n ?             Print this list\n", stderr);
        else fputs("Invalid input. Type ? for help.\n", stderr);
    }
    if (in > 0) close(in);
    return 0;
}
/* Open the next volume. AGAIN: the last one was not right, try another. */
static int tar_volume_open(struct tar_volume *v, int again)
{
    if (!again) v->number++;
    if (*v->stream) {
        int bad = v->writing && (fflush(*v->stream) || ferror(*v->stream));
        fclose(*v->stream); *v->stream = NULL;
        if (bad) return -1;
    }
    if (v->typed) { v->nnames = 1; v->cursor = 0; }         /* it stays the only one */
    if (++v->cursor >= v->nnames) { v->cursor = 0; v->looped = 1; }
    for (again = 0;; again = 1) {
        if (v->looped || again) {
            if (v->script ? tar_volume_run(v) < 0 : tar_volume_ask(v) < 0) return -1;
        }
        const char *name = tar_volume_name(v);
        if (!strcmp(name, "-")) {
            int fd = dup(v->writing);
            *v->stream = fd < 0 ? NULL : fdopen(fd, v->writing ? "wb" : "rb");
        } else {
            struct stat st;
            if (v->writing && v->backup && fstatat(v->home, name, &st, 0) == 0 && S_ISREG(st.st_mode)) {
                int here = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (here >= 0 && fchdir(v->home) == 0) {
                    int bad = bashos_pax_backup(name, 0) < 0;
                    if (fchdir(here) < 0) bad = 1;
                    close(here);
                    if (bad) return tar_volume_fatal(v);
                }
            }
            int fd = openat(v->home, name, (v->writing ? O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY) | O_CLOEXEC, 0666);
            *v->stream = fd < 0 ? NULL : fdopen(fd, v->writing ? "wb" : "rb");
        }
        if (*v->stream) break;
        builtin_error("%s: Warning: Cannot open: %s", name, strerror(errno));
    }
    v->at = 0;
    return 0;
}

static int tar_volume_put(struct tar_volume *v, const void *block)
{
    if (fwrite(block, 1, 512, *v->stream) != 512) return -1;
    v->at += 512;
    if (tar_meter_now && v->at % v->record == 0) {
        if (fflush(*v->stream)) return -1;
        tar_meter_records(1, 1, 0);
    }
    return 0;
}
static void tar_volume_seal(unsigned char *h)
{
    unsigned sum = 0;
    memset(h + 148, ' ', 8);
    for (int i = 0; i < 512; i++) sum += h[i];
    snprintf((char *) h + 148, 8, "%06o", sum);
}
/* A member goes on in this volume: say which and where. */
static int tar_volume_continue(struct tar_volume *v)
{
    unsigned char h[512] = {0};
    unsigned long long offset = v->size - v->left;
    if (!v->posix) {
        if (strlen(v->name) > 100)
            builtin_error("%s: file name too long to be stored in a GNU multivolume header, truncated",
                          bashos_pax_tar_name(v->name, BASHOS_QUOTE_ESCAPE));
        memcpy(h, v->name, strnlen(v->name, 100));
        if (v->left >> 33) {
            h[124] = 0x80;
            for (int i = 0; i < 8; i++) h[135 - i] = (unsigned char) (v->left >> (8 * i));
        } else snprintf((char *) h + 124, 12, "%011llo", v->left);
        h[156] = 'M';
        if (offset >> 33) {
            h[369] = 0x80;
            for (int i = 0; i < 8; i++) h[380 - i] = (unsigned char) (offset >> (8 * i));
        } else snprintf((char *) h + 369, 12, "%011llo", offset);
        tar_volume_seal(h);
        return tar_volume_put(v, h);
    }
    char body[4608] = "", record[4400];
    const char *const keys[] = { "GNU.volume.filename", "GNU.volume.size", "GNU.volume.offset" };
    char values[3][4096];
    snprintf(values[0], sizeof values[0], "%s", v->name);
    snprintf(values[1], sizeof values[1], "%llu", v->left);
    snprintf(values[2], sizeof values[2], "%llu", offset);
    for (int i = 0; i < 3; i++) {
        int n = (int) (strlen(keys[i]) + strlen(values[i]) + 3), digits = 1;
        for (int all; snprintf(NULL, 0, "%d", all = n + digits) != digits; ) digits++;
        snprintf(record, sizeof record, "%d %s=%s\n", n + digits, keys[i], values[i]);
        strcat(body, record);
    }
    for (int part = 0; part < 2; part++) {
        memset(h, 0, sizeof h);
        if (part) snprintf((char *) h, 100, "./GNUFileParts/%.70s.%d", strrchr(v->name, '/') ? strrchr(v->name, '/') + 1 : v->name, v->number);
        else snprintf((char *) h, 100, "/tmp/GlobalHead.%d", v->number);
        unsigned long long size = part ? v->left : strlen(body);
        strcpy((char *) h + 100, "0000644"); strcpy((char *) h + 108, "0000000"); strcpy((char *) h + 116, "0000000");
        if (size >> 33) {
            h[124] = 0x80;
            for (int i = 0; i < 8; i++) h[135 - i] = (unsigned char) (size >> (8 * i));
        } else snprintf((char *) h + 124, 12, "%011llo", size);
        snprintf((char *) h + 136, 12, "%011llo", (unsigned long long) time(NULL));
        h[156] = part ? '0' : 'g';
        memcpy(h + 257, "ustar\0" "00", 8);
        tar_volume_seal(h);
        if (tar_volume_put(v, h) < 0) return -1;
        for (size_t i = 0; !part && i < size; i += 512) {
            unsigned char data[512] = {0};
            memcpy(data, body + i, size - i < 512 ? (size_t) (size - i) : 512);
            if (tar_volume_put(v, data) < 0) return -1;
        }
    }
    return 0;
}
static ssize_t tar_volume_write(void *cookie, const char *buf, size_t n)
{
    struct tar_volume *v = cookie;
    size_t done = 0;
    if (v->failed) { errno = ECANCELED; return -1; }
    while (done < n) {
        size_t take = 512 - v->filled < n - done ? 512 - v->filled : n - done;
        memcpy(v->block + v->filled, buf + done, take); v->filled += take; done += take;
        if (v->filled < 512) break;
        v->filled = 0;
        if (v->length && v->at >= v->length) {
            if (tar_volume_open(v, 0) < 0) return -1;
            if (v->label) {
                struct bashos_pax_write_context own = { .format = v->posix ? BASHOS_PAX_FMT_DEFAULT : BASHOS_PAX_FMT_GNU };
                char *label;
                if (asprintf(&label, "%s Volume %d", v->label, v->number) < 0) return -1;
                int bad = bashos_pax_write_label(*v->stream, label, &own) < 0;
                free(label);
                if (bad || fflush(*v->stream)) return -1;
                off_t used = ftello(*v->stream);
                v->at = used > 0 ? (unsigned long long) used : 512;
            }
            if (v->plain && v->left && tar_volume_continue(v) < 0) return -1;
        }
        if (tar_volume_put(v, v->block) < 0) return -1;
        tar_volume_follow(v, v->block);
    }
    return (ssize_t) n;
}
/* Fill the last record. */
static int tar_volume_finish(struct tar_volume *v)
{
    static const unsigned char zero[512];
    while (v->at % v->record) if (tar_volume_put(v, zero) < 0) return -1;
    return fflush(*v->stream) || ferror(*v->stream) ? -1 : 0;
}

/* One block of the volume that is open: 1, or 0 at its end, or -1. */
static int tar_volume_get(struct tar_volume *v, unsigned char *block)
{
    size_t n = fread(block, 1, 512, *v->stream);
    if (n < 512) return ferror(*v->stream) ? -1 : 0;
    if (tar_meter_now && v->at % v->record == 0) tar_meter_records(1, 0, 0);
    v->at += 512;
    return 1;
}
/* Is the volume just opened the next one? A label is passed over, and so
   is the header that says which member goes on. Its first block is left in
   v->block. 1 yes, 0 no (reported), -1 error. */
static int tar_volume_check(struct tar_volume *v)
{
    unsigned char h[512]; char *text = NULL; size_t used = 0;
    unsigned long long size = 0, offset = 0;
    char name[4096] = "";
    int got, found = 0;
    while ((got = tar_volume_get(v, h)) > 0) {
        if (!tar_volume_sum_ok(h)) break;
        char type = (char) h[156];
        if (type == 'V') continue;
        if (type == 'M') {
            snprintf(name, sizeof name, "%.100s", (const char *) h);
            size = tar_volume_number(h + 124, 12); offset = tar_volume_number(h + 369, 12);
            found = 1; got = -2; break;
        }
        if (type != 'g' && (type != 'x' || !found)) { if (found) got = -2; break; }
        unsigned long long n = tar_volume_number(h + 124, 12);
        if (n > 65536 || !(text = calloc(1, (size_t) n + 513))) break;
        for (used = 0; used < n; used += 512) if (tar_volume_get(v, (unsigned char *) text + used) <= 0) break;
        if (type == 'g' && used >= n) {
            size_t len; const char *s;
            if ((s = tar_volume_record(text, (size_t) n, "GNU.volume.filename", &len))) {
                snprintf(name, sizeof name, "%.*s", len < 4095 ? (int) len : 4095, s); found = 1;
            }
            if ((s = tar_volume_record(text, (size_t) n, "GNU.volume.size", &len))) size = strtoull(s, NULL, 10);
            if ((s = tar_volume_record(text, (size_t) n, "GNU.volume.offset", &len))) offset = strtoull(s, NULL, 10);
        }
        free(text); text = NULL;
    }
    if (got == -1) return -1;
    int inside = v->plain && v->left;
    if (!inside) {
        /* GNU tar writes that header also between a long name and its
           member, with nothing of the member stored yet. */
        if (found && !offset) return 1;
        if (found || got == 0) { builtin_error("This does not look like the next volume"); return 0; }
        memcpy(v->block, h, 512); v->filled = 512;
        return 1;
    }
    const char *q = bashos_pax_tar_name(v->name, BASHOS_QUOTE_LOCALE);
    int right = 0;
    int cut = found && strlen(v->name) > 100 && strlen(name) == 100 && !strncmp(name, v->name, 100);
    if (cut) builtin_error("%s is possibly continued on this volume: header contains truncated name", q);
    if (!found || (!cut && strcmp(name, v->name))) builtin_error("%s is not continued on this volume", q);
    else if (size + offset != v->size)
        builtin_error("%s is the wrong size (%llu != %llu + %llu)", q, v->size, size, offset);
    else if (size != v->left)
        builtin_error("This volume is out of sequence (%llu - %llu != %llu)", v->size, v->left, offset);
    else right = 1;
    v->filled = 0;
    return right;
}
static ssize_t tar_volume_read(void *cookie, char *buf, size_t n)
{
    struct tar_volume *v = cookie;
    size_t done = 0;
    if (v->failed) { errno = ECANCELED; return -1; }
    while (done < n) {
        if (v->rest_left) {             /* musl asks for 511 bytes, then for more */
            size_t take = v->rest_left < n - done ? v->rest_left : n - done;
            memcpy(buf + done, v->rest + 512 - v->rest_left, take);
            v->rest_left -= take; done += take;
            continue;
        }
        unsigned char *to = n - done >= 512 ? (unsigned char *) buf + done : v->rest;
        int got;
        if (v->filled) { memcpy(to, v->block, 512); v->filled = 0; got = 1; }
        else got = tar_volume_get(v, to);
        if (got < 0) return done ? (ssize_t) done : -1;
        if (!got) {
            if (done || v->ended || !v->pos) break;     /* what is read first */
            int next = 0;
            for (int again = 0; !next; again = 1) {
                if (tar_volume_open(v, again) < 0 || (next = tar_volume_check(v)) < 0) return -1;
                if (!next) { fclose(*v->stream); *v->stream = NULL; }
            }
            continue;
        }
        tar_volume_follow(v, to);
        v->pos += 512;
        if (to == v->rest) v->rest_left = 512; else done += 512;
    }
    return (ssize_t) done;
}

static int tar_volume_tell(void *cookie, tar_cookie_off *off, int whence)
{
    struct tar_volume *v = cookie;
    if (whence != SEEK_CUR || *off) { errno = ESPIPE; return -1; }
    *off = v->pos;
    return 0;
}

/* N[SUFFIX], in units of 1024 bytes without one. */
static int tar_volume_length(struct tar_volume *v, const char *value)
{
    static const char letters[] = "cwbBkKMGTPE";
    static const unsigned long long units[] = { 1, 2, 512, 1024, 1024, 1024, 1ULL << 20, 1ULL << 30, 1ULL << 40, 1ULL << 50, 1ULL << 60 };
    char *end; errno = 0;
    unsigned long long n = strtoull(value, &end, 10), unit = 1024;
    const char *at = *end ? strchr(letters, *end) : NULL;
    if (at) { unit = units[at - letters]; end++; }
    if (*value < '0' || *value > '9' || *end || errno || n > ULLONG_MAX / 2 / unit) {
        builtin_error("%s: Invalid tape length", value); return -1;
    }
    v->length = n * unit; v->on = 1;
    return 0;
}
/* --volno-file: what the first volume is called at the prompt. */
static int tar_volume_load(struct tar_volume *v)
{
    FILE *f = v->number_file ? fopen(v->number_file, "r") : NULL;
    if (!f) return 0;
    int ok = fscanf(f, "%d", &v->first) == 1 && v->first >= 0;
    fclose(f);
    if (ok) return 0;
    builtin_error("%s: contains invalid volume number", v->number_file);
    builtin_error("Error is not recoverable: exiting now");
    return -1;
}
static int tar_volume_save(struct tar_volume *v)
{
    FILE *f = fopen(v->number_file, "w");
    if (!f) { builtin_error("%s: Cannot open: %s", v->number_file, strerror(errno)); return -1; }
    fprintf(f, "%d\n", v->first + v->number - 1);
    if (fclose(f)) { builtin_error("%s: Cannot write: %s", v->number_file, strerror(errno)); return -1; }
    return 0;
}
static int tar_add_archive(struct tar_volume *v, const char *name)
{
    const char **more = realloc(v->names, (v->nnames + 1) * sizeof *more);
    if (!more) { builtin_error("out of memory"); return -1; }
    v->names = more; v->names[v->nnames++] = name;
    return 0;
}
static void tar_volume_clear(struct tar_volume *v)
{
    free(v->names); free(v->typed); free(v->text);
    v->names = NULL; v->typed = v->text = NULL;
}
#endif
