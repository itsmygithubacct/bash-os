/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"

static void
run (int argc, char **argv)
{
    (void) argv;
    fputs ("mklost+found " XF_VERSION "\n",stderr);
    if (argc != 1) { fputs ("Usage: mklost+found\n",stderr); _exit (1); }
    if (mkdir ("lost+found",0700)) { perror ("mkdir"); _exit (1); }
    int dir = open ("lost+found",O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_RDONLY);
    if (dir < 0) { perror ("lost+found"); _exit (1); }
    /* Leave empty directory blocks available to the filesystem checker. */
    unsigned n = 0;
    char name[256];
    int status = 0;
    while (n < 512)
    {
        struct stat st;
        if (fstat (dir,&st) || (st.st_blksize && st.st_size >= 12*st.st_blksize)) break;
        snprintf (name,sizeof name,"%0255u",n);
        int fd = openat (dir,name,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
        if (fd < 0) { perror ("open"); status = 1; break; }
        close (fd);
        n++;
    }
    while (n)
    {
        snprintf (name,sizeof name,"%0255u",--n);
        if (unlinkat (dir,name,0)) { perror ("unlink"); status = 1; }
    }
    _exit (status);
}

int mklost_found_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *mklost_found_doc[] = { "Create and reserve directory space for recovered files.", NULL };
struct builtin mklost_found_struct = {
    "mklost+found", mklost_found_builtin, BUILTIN_ENABLED, mklost_found_doc,
    "mklost+found", 0
};
