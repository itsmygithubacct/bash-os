/* SPDX-License-Identifier: MIT */
/* zipcloak: encrypt or decrypt the entries of a zip archive. Written for bash-os from zipcloak(1), APPNOTE.TXT and the
   observed behaviour of the one of Zip 3.0 as in Debian 13. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include <sys/random.h>
#include "finish-output.h"
#include "zip-tool.h"
#include "zip-ask.h"

static int zc_open;
static const char *zc_temp, *zc_output;
static struct zw_archive zc_old;
static struct zw_out zc_new;

static void
zc_help (void)
{
    puts ("Usage: zipcloak [-d] [-b path] zipfile\n\n"
          "Encrypt the entries of ZIPFILE that are not encrypted. The password is asked for on\n"
          "the terminal.\n\n"
          "  -d  --decrypt      decrypt the entries that the password opens\n"
          "  -b  --temp-path    folder for the unfinished archive\n"
          "  -O  --output-file  write another archive\n"
          "  -h  --help         this help\n"
          "  -v  --version      the version\n"
          "  -L  --license      the licence");
}

static void
zc_take (char letter, const char *value)
{
    if (letter == 'd') zc_open = 1;
    if (letter == 'b') {
        if (zc_temp) zw_die (ZW_USAGE, 0, "more than one temp_path");
        zc_temp = value;
    }
    if (letter == 'O') zc_output = value;
}

/* Write M with its data through the cipher. 0; 1: the password does not open it; -1: it is not there. */
static int
zc_change (struct zw_member *m, const char *password)
{
    static unsigned char piece[1 << 16];
    struct zip_entry local, new = m->e;
    struct zip_keys keys;
    unsigned char head[12];
    size_t n;
    uint64_t data = zw_local (&zc_old.file, m->at, &local), at, left = m->e.packed;
    if (!data || left > zc_old.file.size - data) return -1;
    int big = zip_field (local.more, local.more_size, 1, &n) != NULL || m->e.size >= 0xffffffff || left >= 0xfffffff0;
    zw_drop_64 (local.more, &local.more_size);
    if (zc_open) {
        if (left < 12 || zip_read (&zc_old.file, data, head, 12) != 12 || !zip_password_fits (&m->e, head, password, &keys)) return 1;
        data += 12;
        left -= 12;
        new.packed -= 12;
        new.flags &= ~(unsigned) (ZIP_FLAG_SECRET | ZIP_FLAG_LATER);
    } else {
        new.packed += 12;
        new.flags |= ZIP_FLAG_SECRET | ZIP_FLAG_LATER;
    }
    new.need_version = local.need_version;
    new.need_host = local.need_host;
    at = zw_put_local (&zc_new, &new, local.more, local.more_size, big, 0, 0);
    if (!zc_open) {
        if (getrandom (head, sizeof head, 0) != sizeof head) zw_die (ZW_TEMP, errno, "random numbers");
        head[11] = (unsigned char) (new.time >> 8);
        zip_keys_start (&keys, password);
        for (int i = 0; i < 12; i++) {
            unsigned char c = head[i];
            head[i] ^= zip_keys_byte (&keys);
            zip_keys_add (&keys, c);
        }
        zw_put (&zc_new, head, 12);
    }
    while (left) {
        n = left < sizeof piece ? (size_t) left : sizeof piece;
        if (zip_read (&zc_old.file, data, piece, n) != n) return -1;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = piece[i];
            piece[i] ^= zip_keys_byte (&keys);
            zip_keys_add (&keys, zc_open ? piece[i] : c);
        }
        zw_put (&zc_new, piece, n);
        data += n;
        left -= n;
    }
    if (new.flags & ZIP_FLAG_LATER) zw_put_later (&zc_new, &new, big);
    zip_entry_free (&local);
    m->e.flags = new.flags;
    m->e.packed = new.packed;
    zw_list (&zc_new, &m->e, at, 0);
    return 0;
}

static void
zc_main (int argc, char **argv)
{
    static const struct zt_long names[] = {
        { "decrypt", 'd' }, { "temp-path", 'b' }, { "output-file", 'O' }, { "help", 'h' }, { "version", 'v' },
        { "license", 'L' }, { NULL, 0 }
    };
    char password[256], again[256];
    size_t todo = 0;
    zw_start ("zipcloak", stdout);
    char *path = zt_words (argc, argv, "db:O:hvL", names, zc_take, zc_help);
    zt_load (&zc_old, path, zc_output != NULL);
    if (zc_old.file.n_parts && !zc_output) {
        zw_warn ("cannot update a split archive (use --out option)");
        zw_die (ZW_USAGE, 0, "%s", path);
    }
    for (size_t i = 0; i < zc_old.n; i++) todo += !(zc_old.members[i].e.flags & ZIP_FLAG_SECRET) == !zc_open;
    if (!todo) zw_die (ZW_NOTHING, 0, zc_open ? "no encrypted files" : "all files encrypted already");
    zw_create (&zc_new, zc_output ? zc_output : path, zc_temp);
    if (!isatty (STDERR_FILENO))
        zw_die (ZW_USAGE, 0, "stderr is not a tty (you may never see this message!)");
    if (zip_ask_password ("Enter password: ", password, sizeof password) < 0)
        zw_die (ZW_USAGE, 0, "no terminal to ask for the password");
    if (!*password) zw_die (ZW_USAGE, 0, "zero length password not allowed");
    if (!zc_open) {
        zip_ask_password ("Verify password: ", again, sizeof again);
        if (strcmp (password, again)) zw_die (ZW_USAGE, 0, "password verification failed");
    }
    zt_front (&zc_new, &zc_old);
    for (size_t i = 0; i < zc_old.n; i++) {
        struct zw_member *m = &zc_old.members[i];
        int rc = 1;
        if (!(m->e.flags & ZIP_FLAG_SECRET) == !zc_open) {
            zw_say ("%s: %s", zc_open ? "decrypting" : "encrypting", m->e.name);
            rc = zc_change (m, password);
            if (rc == 1) zw_say (" (wrong password--just copying)");
            zw_say ("\n");
        } else
            zw_say ("   copying: %s\n", m->e.name);
        if (rc == 1) rc = zw_copy_member (&zc_new, &zc_old, m);
        if (rc) zw_die (ZW_FORMAT, 0, "%s", path);
    }
    zw_finish (&zc_new, zc_old.end.comment, zc_old.end.comment_size);
    zw_place (&zc_new, zc_output ? NULL : &zc_old.st);
    zw_leave (0);
}

int
zipcloak_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list, zc_main);
}

char *zipcloak_doc[] = {
    "Encrypt or decrypt the entries of a zip archive.",
    "",
    "Encrypts all entries of ZIPFILE that are not encrypted, with the old cipher of",
    "zip, which is weak. The password is asked for on the terminal.",
    "",
    "Options:",
    "  -d\t\tdecrypt; an entry that the password does not open is copied",
    "  -O FILE\twrite the result to FILE",
    "  -b FOLDER\tput the unfinished archive there",
    "  -h\t\tshow a help text",
    "",
    "Exit Status:",
    "0; 12 when there was nothing to do, or another number as zip(1) has them.",
    (char *) NULL
};

struct builtin zipcloak_struct = {
    "zipcloak", zipcloak_builtin, BUILTIN_ENABLED, zipcloak_doc, "zipcloak [-dhvL] [-b FOLDER] [-O FILE] ZIPFILE", 0
};
