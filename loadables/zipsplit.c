/* SPDX-License-Identifier: MIT */
/* zipsplit: share the entries of a zip archive out over smaller archives. Written for bash-os from zipsplit(1) and the
   observed behaviour of the one of Zip 3.0 as in Debian 13. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include "finish-output.h"
#include "zip-tool.h"

static struct { int only_count, index, in_order, pause; uint64_t size, room; const char *folder; } zs = { .size = 36000 };
static struct zw_archive zs_old;
static struct zw_out zs_new;

static void
zs_help (void)
{
    puts ("Usage: zipsplit [-tipqs] [-n size] [-r room] [-b path] zipfile\n\n"
          "Share the entries of ZIPFILE out over archives of a limited size, each of which can\n"
          "be read alone. They are called after ZIPFILE, with a number.\n\n"
          "  -n  largest size of an archive in bytes, 36000 when not given\n"
          "  -r  leave this many bytes free beside the first archive\n"
          "  -t  only tell how many archives it would be\n"
          "  -i  write the list zipsplit.idx, which takes from the room of the first archive\n"
          "  -s  keep the entries in order, even when that takes more archives\n"
          "  -b  folder for the new archives\n"
          "  -p  wait for a line of input before each archive\n"
          "  -q  fewer messages\n"
          "  -h  this help      -v  the version      -L  the licence");
}

static uint64_t
zs_number (const char *s, uint64_t least)
{
    char *end;
    errno = 0;
    unsigned long long n = strtoull (s, &end, 10);
    if (errno || *end || *s < '0' || *s > '9' || n < least) zw_die (ZW_USAGE, 0, "invalid size given. Use option -h for help.");
    return n;
}

static void
zs_take (char letter, const char *value)
{
    switch (letter) {
        case 't': zs.only_count = 1; break;
        case 'i': zs.index = 1; break;
        case 's': zs.in_order = 1; break;
        case 'q': break;
        case 'n': zs.size = zs_number (value, 100); break;
        case 'r': zs.room = strtoull (value, NULL, 10); break;
        case 'b': zs.folder = value; break;
        case 'p': zs.pause = 1; break;
    }
}

struct zs_item { size_t which; uint64_t size; };

static int
zs_larger (const void *a, const void *b)
{
    const struct zs_item *x = a, *y = b;
    if (x->size != y->size) return x->size < y->size ? 1 : -1;
    return (x->which > y->which) - (x->which < y->which);
}

static void
zs_main (int argc, char **argv)
{
    static const struct zt_long names[] = { { NULL, 0 } };
    zw_start ("zipsplit", stdout);
    char *path = zt_words (argc, argv, "tipqsn:r:b:hvL", names, zs_take, zs_help);
    zt_load (&zs_old, path, 0);
    size_t n = zs_old.n, bins = 0;
    struct zs_item *items = xmalloc (n * sizeof *items);
    uint64_t *left = xmalloc (n * sizeof *left), all = 0, index = 0;
    for (size_t i = 0; i < n; i++) {
        struct zip_entry *e = &zs_old.members[i].e, local;
        size_t size;
        uint64_t data = zw_local (&zs_old.file, zs_old.members[i].at, &local);
        if (!data) zw_die (ZW_FORMAT, 0, "%s", path);
        int big = zip_field (local.more, local.more_size, 1, &size) != NULL;
        items[i].which = i;
        items[i].size = data - zs_old.members[i].at + e->packed + ZIP_CENTRAL_SIZE + e->name_size + e->more_size + e->comment_size;
        if (e->flags & ZIP_FLAG_SECRET && e->flags & ZIP_FLAG_LATER) items[i].size += big ? 24 : 16;
        zip_entry_free (&local);
        all += items[i].size;
        index += 7 + e->name_size;
        if (items[i].size > zs.size - ZIP_END_SIZE) {
            zw_new_line ();
            printf ("zipsplit warning: Entry is larger than max split size of: %llu\nzipsplit warning: use -n to set split size\n",
                    (unsigned long long) (zs.size - ZIP_END_SIZE));
            zw_die (ZW_TOO_BIG, 0, "%s", e->name);
        }
    }
    if (!zs.in_order) qsort (items, n, sizeof *items, zs_larger);
    uint64_t taken = zs.room + (zs.index ? index : 0);
    for (size_t i = 0; i < n; i++) {
        size_t best = bins;
        if (zs.in_order) {
            if (bins && left[bins - 1] >= items[i].size) best = bins - 1;
        } else
            /* The archive that is left with the least room. */
            for (size_t b = 0; b < bins; b++)
                if (left[b] >= items[i].size && (best == bins || left[b] < left[best])) best = b;
        while (best == bins) {
            left[bins] = zs.size - ZIP_END_SIZE;
            if (!bins) left[0] = taken < left[0] ? left[0] - taken : 0;
            /* What does not fit beside the reserved room starts the second one. */
            if (left[bins++] >= items[i].size) break;
            if (bins == n) left = xrealloc (left, (n + 2) * sizeof *left);
            best = bins;
        }
        if (best == bins) best--;
        left[best] -= items[i].size;
        zs_old.members[items[i].which].marked = (int) best + 1;
    }
    uint64_t fewest = (all + (zs.size - ZIP_END_SIZE) - 1) / (zs.size - ZIP_END_SIZE);
    printf ("%zu zip files %s be made (%llu%% efficiency)\n", bins, zs.only_count ? "would" : "will",
            (unsigned long long) ((fewest * 200 + bins) / (2 * bins)));
    if (zs.only_count) zw_leave (0);
    const char *folder = zs.folder ? zs.folder : "", *slash = *folder && folder[strlen (folder) - 1] != '/' ? "/" : "";
    const char *base = zs.folder && strrchr (path, '/') ? strrchr (path, '/') + 1 : path;
    size_t stem = (size_t) (strrchr (base, '.') - base);
    if (zs.index) {
        char *name = zw_text ("%s%szipsplit.idx", folder, slash);
        printf ("creating: %s\n", name);
        FILE *f = fopen (name, "w");
        if (!f) zw_die (ZW_CREATE, errno, "%s", name);
        for (size_t i = 0; i < n; i++) fprintf (f, "%5d %s\n", zs_old.members[i].marked, zs_old.members[i].e.name);
        if (fclose (f)) zw_die (ZW_WRITE, errno, "%s", name);
    }
    int width = 1;
    for (size_t b = bins; b >= 10; b /= 10) width++;
    for (size_t b = 1; b <= bins; b++) {
        char *name = zw_text ("%s%s%.*s%0*zu.zip", folder, slash, (int) stem, base, width, b);
        if (zs.pause) {
            printf ("Insert disk #%zu of %zu and hit return: ", b, bins);
            fflush (stdout);
            int c;
            do c = getchar (); while (c != '\n' && c != EOF);
        }
        printf ("creating: %s\n", name);
        zw_create (&zs_new, name, NULL);
        for (size_t i = 0; i < n; i++)
            if (zs_old.members[i].marked == (int) b && zw_copy_member (&zs_new, &zs_old, &zs_old.members[i]))
                zw_die (ZW_FORMAT, 0, "%s", path);
        zw_finish (&zs_new, "", 0);
        zw_place (&zs_new, NULL);
        close (zs_new.fd);
        free (zs_new.directory);
        free (name);
    }
    if (zs.pause) puts ("Done.");
    zw_leave (0);
}

int
zipsplit_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list, zs_main);
}

char *zipsplit_doc[] = {
    "Share the entries of a zip archive out over smaller ones.",
    "",
    "Writes archives of at most SIZE bytes, called after ZIPFILE with a number. Each",
    "of them can be read alone.",
    "",
    "Options:",
    "  -p\t\twait for a line of input before each archive",
    "  -n SIZE\tlargest size in bytes, 36000 when not given",
    "  -r SIZE\tleave this much free beside the first archive",
    "  -t\t\tonly tell how many archives it would be",
    "  -i\t\talso write a list of where the files are, zipsplit.idx",
    "  -s\t\tkeep the entries in order",
    "  -b FOLDER\tput the archives there",
    "  -q\t\tfewer messages",
    "  -h\t\tshow a help text",
    "",
    "Exit Status:",
    "0, or a number for the kind of failure as zip(1) has them.",
    (char *) NULL
};

struct builtin zipsplit_struct = {
    "zipsplit", zipsplit_builtin, BUILTIN_ENABLED, zipsplit_doc, "zipsplit [-tipqshvL] [-n SIZE] [-r SIZE] [-b FOLDER] ZIPFILE", 0
};
