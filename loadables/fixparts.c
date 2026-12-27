/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "gdisk-core.h"

#include "gdisk-mbr.h"

static void
stale_gpt (void)
{
    if (disk.sectors < 3)
        return;
    unsigned char sig[8];
    uint64_t at[2] = { 1, disk.sectors - 1 };
    int present[2];
    for (int i = 0; i < 2; i++)
        present[i] = !dl_read (&disk, at[i], sig, 8) && !memcmp (sig, "EFI PART", 8);
    if (!present[0] && !present[1])
        return;
    if (!confirm ("\nNOTICE: GPT signatures detected on the disk, but no 0xEE protective partition!\n"
                  "The GPT signatures are probably left over from a previous partition table.\n"
                  "Do you want to delete them (if you answer 'Y', this will happen\nimmediately)? (Y/N): "))
        return;
    if (!writable ())
        finish (1);
    puts ("Erasing GPT data!");
    unsigned char *zero = calloc (1, disk.sector);
    if (!zero)
        finish (1);
    for (int i = 0; i < 2; i++)
        if (present[i] && dl_write (&disk, at[i], zero, disk.sector))
            finish (1);
    free (zero);
    if (fsync (disk.fd))
        finish (1);
}

static void
fixparts_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    puts ("FixParts 1.0.10");
    if (argc > 2) {
        fflush (stdout);
        fprintf (stderr, "Usage: fixparts device_filename\n");
        finish (1);
    }
    const char *path = argc == 2 ? argv[1] : device_prompt ();
    printf ("\nLoading MBR data from %s\n", path);
    fflush (stdout);
    dl_only = DL_DOS;
    int err = dl_open (&disk, path, 0, 0);
    struct stat st;
    if (!stat (path, &st) && S_ISREG (st.st_mode)) {
        if (st.st_size % 512)
            short_sector_warning (2);
        if (err == EINVAL) {
            err = 0;
            if (!st.st_size) {
                fputs ("Problem reading disk in BasicMBRData::ReadMBRData()!\n", stderr);
                ask ("\nMBR command (? for help): ");
            }
        }
    }
    if (err || disk.label != DL_DOS) {
        if (err) open_error (path, err);
        fprintf (stderr, "\nUnable to read MBR data from '%s'! Exiting!\n\n", path);
        finish (1);
    }
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part + i;
        if (p->type == 0xee) {
            fprintf (stderr, "\nThis disk appears to be a GPT disk. Use GNU Parted or GPT fdisk on it!\nExiting!\n\n");
            finish (1);
        }
        if (dl_is_extended (p->type))
            p->used = 0;
        else if (p->used && i >= 4)
            p->used = LOGICAL;
    }
    if (disk.ext >= 0 && !disk.logicals) {
        /* An empty extended entry may end immediately before data that
           became a primary when the logical chain was lost. */
        const struct dl_part *container = disk.part + disk.ext;
        for (int i = 0; i < 4; i++)
            if (disk.part[i].used && disk.part[i].start == container->start + container->size && can_logical (i))
                disk.part[i].used = LOGICAL;
    }
    stale_gpt ();
    edit_mbr (0);
}

int
fixparts_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, fixparts_main);
}

char *fixparts_doc[] = { "Review and repair MBR partition entries.", NULL };
struct builtin fixparts_struct = {
    "fixparts", fixparts_builtin, BUILTIN_ENABLED, fixparts_doc, "fixparts device_filename", 0
};
