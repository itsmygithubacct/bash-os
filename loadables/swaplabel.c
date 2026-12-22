/* SPDX-License-Identifier: MIT */
/* swaplabel [-L LABEL] [-U UUID] DEVICE: show or change the label and the
   UUID of a swap area, without making it anew.

   Written for bash-os from swaplabel(8), the layout of the swap header
   (linux/swap.h) and the behaviour of util-linux 2.41. */
#include <config.h>

#include <blkid/blkid.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

/* Both lie behind 1024 bytes for a boot loader and three numbers. */
enum { SL_UUID = 1024 + 12, SL_LABEL = SL_UUID + 16, SL_LABEL_SIZE = 16 };

static WORD_LIST *sl_words;
static const char *sl_prog;

/* A probe that has found a swap area on PATH, or NULL after a message. */
static blkid_probe
sl_probe (const char *path)
{
    static char *types[] = { "swap", NULL };
    const char *version = NULL;
    errno = 0;
    blkid_probe probe = blkid_new_probe_from_filename (path);
    if (!probe) {
        builtin_error ("%s: unable to probe device%s%s", path, errno ? ": " : "", errno ? strerror (errno) : "");
        return NULL;
    }
    blkid_probe_enable_superblocks (probe, 1);
    blkid_probe_set_superblocks_flags (probe, BLKID_SUBLKS_LABEL | BLKID_SUBLKS_UUID | BLKID_SUBLKS_VERSION);
    blkid_probe_filter_superblocks_type (probe, BLKID_FLTR_ONLYIN, types);
    int rc = blkid_do_safeprobe (probe);
    if (rc == -1)
        builtin_error ("%s: unable to probe device", path);
    else if (rc == -2)
        builtin_error ("%s: ambiguous probing result; use wipefs(8)", path);
    else if (rc == 1)
        builtin_error ("%s: not a valid swap partition", path);
    else if (blkid_probe_lookup_value (probe, "VERSION", &version, NULL) || strcmp (version, "1"))
        builtin_error ("%s: unsupported swap version '%s'", path, version ? version : "");
    else
        return probe;
    blkid_free_probe (probe);
    return NULL;
}

/* Read a UUID of 36 characters. */
static int
sl_uuid (const char *text, unsigned char *out)
{
    int n = 0;
    if (strlen (text) != 36)
        return -1;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (text[i] != '-')
                return -1;
            continue;
        }
        if (!isxdigit ((unsigned char) text[i]))
            return -1;
        int c = tolower ((unsigned char) text[i]);
        c = c <= '9' ? c - '0' : c - 'a' + 10;
        out[n / 2] = (unsigned char) (n % 2 ? out[n / 2] | c : c << 4);
        n++;
    }
    return 0;
}

static int
sl_write (int fd, const char *path, const void *data, off_t place, const char *what)
{
    ssize_t n = pwrite (fd, data, 16, place);
    if (n == 16)
        return 0;
    builtin_error ("%s: failed to write %s: %s", path, what, n < 0 ? strerror (errno) : "short write");
    return -1;
}

static int
sl_change (const char *path, const char *label, const char *uuid)
{
    int fd = open (path, O_RDWR | O_CLOEXEC), rc = 0;
    if (fd < 0) {
        builtin_error ("cannot open %s: %s", path, strerror (errno));
        return -1;
    }
    if (uuid) {
        unsigned char id[16];
        if (sl_uuid (uuid, id))
            builtin_error ("failed to parse UUID: %s", uuid);
        else
            rc = sl_write (fd, path, id, SL_UUID, "UUID");
    }
    if (!rc && label) {
        char text[SL_LABEL_SIZE] = "";
        size_t n = strlen (label);
        if (n >= sizeof text)
            n = sizeof text - 1;
        memcpy (text, label, n);
        if (label[n])
            builtin_error ("label is too long. Truncating it to '%s'", text);
        rc = sl_write (fd, path, text, SL_LABEL, "label");
    }
    if (close (fd) && !rc) {
        builtin_error ("write failed: %s", strerror (errno));
        rc = -1;
    }
    return rc;
}

static void
sl_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "label", BOS_REQ_ARG, 'L' }, { "uuid", BOS_REQ_ARG, 'U' },
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    const char *label = NULL, *uuid = NULL, *value;
    int option;
    (void) argc;
    (void) argv;
    bos_getopt_init (&g, sl_prog, "hVL:U:", longs, sl_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'L': label = g.optarg; break;
        case 'U': uuid = g.optarg; break;
        case 'h':
            if (!bos_gnu_help ("swaplabel"))
                builtin_help ();
            return;
        case 'V':
            puts ("swaplabel from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (!g.noperands) {
        builtin_error ("no device specified");
        bos_try_help (sl_prog);
        _exit (EXECUTION_FAILURE);
    }
    const char *path = g.operands[0];
    blkid_probe probe = sl_probe (path);
    if (!probe)
        _exit (EXECUTION_FAILURE);
    if (!label && !uuid) {
        if (!blkid_probe_lookup_value (probe, "LABEL", &value, NULL))
            printf ("LABEL: %s\n", value);
        if (!blkid_probe_lookup_value (probe, "UUID", &value, NULL))
            printf ("UUID:  %s\n", value);
    }
    blkid_free_probe (probe);
    if ((label || uuid) && sl_change (path, label, uuid))
        _exit (EXECUTION_FAILURE);
}

int
swaplabel_builtin (WORD_LIST *list)
{
    sl_prog = bos_shim_prog_name ("swaplabel");
    sl_words = list;
    return bos_run_apart_output (list, sl_main);
}

char *swaplabel_doc[] = {
    "Show or change the label and the UUID of a swap area.",
    "",
    "DEVICE is a partition or a file that mkswap has prepared.",
    "",
    "Options:",
    "  -L, --label LABEL  set the label, 15 bytes at most",
    "  -U, --uuid UUID    set the UUID",
    "  -h, --help         show this help",
    "  -V, --version      show the version",
    "",
    "Exit Status:",
    "0, also when UUID is not one and nothing was changed, or 1 after an error.",
    (char *) NULL
};

struct builtin swaplabel_struct = {
    "swaplabel", swaplabel_builtin, BUILTIN_ENABLED, swaplabel_doc,
    "swaplabel [-L LABEL] [-U UUID] DEVICE", 0
};
