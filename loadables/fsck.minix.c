/* SPDX-License-Identifier: MIT */
/* fsck.minix [-larvsmf] DEVICE: look for mistakes in a Minix file system
   and repair them.

   Written for bash-os from fsck.minix(8), the layout of the file system and
   the behaviour of util-linux 2.41. The layout is in common/minix-fs.h.

   All directories are walked from the root. What was found on the way, how
   often each inode has a name and each zone a user, is compared with the
   inodes and the two bitmaps at the end. */
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "minix-fs.h"
#include "shim-prog-name.h"

enum { FM_CORRECTED = 3, FM_LEFT = 4, FM_FAILED = 8, FM_USAGE = 16, FM_DEPTH = 50, FM_NAME = 65 };

static WORD_LIST *fm_words;
static const char *fm_prog;

static struct {
    struct mx_super super;
    const char *path;
    int fd;
    int repair, automatic, verbose, list, show, force, warn_mode;
    int changed, left;                  /* the tables, and mistakes that stay */
    unsigned char block[MX_BLOCK], *imap, *zmap, *table;
    unsigned char *names, *users;       /* of each inode, of each zone */
    int depth;
    char name[FM_DEPTH + 1][FM_NAME];
    unsigned long regular, directories, characters, blocks, links, symbolic, total;
} fm;

static struct termios fm_terminal;
static volatile sig_atomic_t fm_raw;

static void
fm_terminal_back (void)
{
    if (fm_raw)
        tcsetattr (STDIN_FILENO, TCSANOW, &fm_terminal);
    fm_raw = 0;
}

static void
fm_signal (int number)
{
    fm_terminal_back ();
    signal (number, SIG_DFL);
    raise (number);
}

static void fm_die (const char *, ...) __attribute__ ((format (printf, 1, 2), noreturn));
static void
fm_die (const char *format, ...)
{
    va_list ap;
    fm_terminal_back ();
    fputs ("fsck.minix from util-linux 2.41 (bash-os)\n", stderr);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
    fflush (stderr);
    fflush (stdout);
    _exit (FM_FAILED);
}

/* Where the walk is: /a/b. */
static void
fm_print_name (void)
{
    if (!fm.depth)
        putchar ('/');
    for (int i = 0; i < fm.depth; i++)
        printf ("/%s", fm.name[i]);
}

static void
fm_push (const char *name)
{
    if (fm.depth < FM_DEPTH)
        snprintf (fm.name[fm.depth], sizeof fm.name[0], "%s", name);
    fm.depth++;
}

/* Whether to repair what was just reported. */
static int
fm_ask (const char *question)
{
    int answer = 0, c;
    if (!fm.repair) {
        putchar ('\n');
        fm.left = 1;
        return 0;
    }
    if (fm.automatic) {
        putchar ('\n');
        return 1;
    }
    printf ("%s (y/n)? ", question);
    fflush (stdout);
    /* The first character counts, up to the end of the line. */
    while ((c = getchar ()) != EOF && c != '\n')
        if (!answer && (c == 'n' || c == 'N' || c == 'y' || c == 'Y'))
            answer = c;
    if (answer == 'n' || answer == 'N') {
        puts ("n");
        fm.left = 1;
        return 0;
    }
    puts ("y");
    return 1;
}

static unsigned char *
fm_inode (uint32_t number)
{
    return fm.table + (size_t) (number - 1) * mx_inode_size (&fm.super);
}

static int fm_zone_marked (uint32_t zone) { return mx_bit (fm.zmap, zone - fm.super.first + 1); }

/* The zone number at P when there is such a one, or 0. */
static uint32_t
fm_zone_number (unsigned char *p, int *changed)
{
    uint32_t zone = mx_get (p, mx_zone_size (&fm.super));
    if (!zone)
        return 0;
    if (zone >= fm.super.first && zone < fm.super.zones)
        return zone;
    printf (zone < fm.super.first ? "Zone nr < FIRSTZONE in file `" : "Zone nr >= ZONES in file `");
    fm_print_name ();
    printf ("'.");
    if (fm_ask ("Remove block")) {
        mx_put (p, mx_zone_size (&fm.super), 0);
        *changed = 1;
    }
    return 0;
}

static void
fm_read_block (uint32_t zone, unsigned char *data)
{
    memset (data, 0, MX_BLOCK);
    if (!zone)
        return;
    if (pread (fm.fd, data, MX_BLOCK, (off_t) zone * MX_BLOCK) != MX_BLOCK) {
        printf ("Read error: bad block in file '");
        fm_print_name ();
        printf ("'\n");
        fm.left = 1;
    }
}

static void
fm_write_block (uint32_t zone, const unsigned char *data)
{
    if (!zone)
        return;
    if (zone < fm.super.first || zone >= fm.super.zones) {
        printf ("Internal error: trying to write bad block\nWrite request ignored\n");
        fm.left = 1;
    } else if (pwrite (fm.fd, data, MX_BLOCK, (off_t) zone * MX_BLOCK) != MX_BLOCK) {
        printf ("Write error: bad block in file '");
        fm_print_name ();
        printf ("'\n");
        fm.left = 1;
    }
}

/* The zone that has block N of the file with the inode data P. */
static uint32_t
fm_map (unsigned char *p, uint64_t n)
{
    const struct mx_super *s = &fm.super;
    unsigned size = mx_zone_size (s), per = MX_BLOCK / size, levels = 0;
    uint64_t span = 1;
    int changed = 0;
    if (n < 7) {
        uint32_t zone = fm_zone_number (mx_zone (s, p, (unsigned) n), &changed);
        fm.changed |= changed;
        return zone;
    }
    n -= 7;
    while (n >= span * per) {
        span *= per;
        n -= span;
        if (++levels >= mx_levels (s))
            return 0;
    }
    uint32_t zone = fm_zone_number (mx_zone (s, p, 7 + levels), &changed);
    fm.changed |= changed;
    for (;; span /= per) {
        unsigned char data[MX_BLOCK];
        if (!zone)
            return 0;
        changed = 0;
        fm_read_block (zone, data);
        uint32_t next = fm_zone_number (data + n / span % per * size, &changed);
        if (changed)
            fm_write_block (zone, data);
        zone = next;
        if (span == 1)
            return zone;
    }
}

/* Count the use of the zone whose number is at P. */
static uint32_t
fm_use_zone (unsigned char *p, int *changed)
{
    uint32_t zone = fm_zone_number (p, changed);
    if (!zone)
        return 0;
    if (fm.users[zone]) {
        printf ("Block has been used before. Now in file `");
        fm_print_name ();
        printf ("'.");
        if (fm_ask ("Clear")) {
            mx_put (p, mx_zone_size (&fm.super), 0);
            *changed = 1;
            return 0;
        }
    }
    if (!fm_zone_marked (zone)) {
        printf ("Block %" PRIu32 " in file `", zone);
        fm_print_name ();
        printf ("' is marked not in use.");
        if (fm_ask ("Correct")) {
            mx_set (fm.zmap, zone - fm.super.first + 1);
            fm.changed = 1;
        }
    }
    if (fm.users[zone] < 255)
        fm.users[zone]++;
    return zone;
}

/* The zone at P lists others, LEVEL times removed from the data. */
static void
fm_use_list (unsigned char *p, int *changed, unsigned level)
{
    unsigned char data[MX_BLOCK];
    unsigned size = mx_zone_size (&fm.super);
    int here = 0;
    uint32_t zone = fm_use_zone (p, changed);
    if (!zone)
        return;
    fm_read_block (zone, data);
    for (unsigned i = 0; i < MX_BLOCK / size; i++)
        if (level)
            fm_use_list (data + i * size, &here, level - 1);
        else
            fm_use_zone (data + i * size, &here);
    if (here)
        fm_write_block (zone, data);
}

static void
fm_use_zones (uint32_t number)
{
    const struct mx_super *s = &fm.super;
    if (!number || number > s->inodes || fm.names[number] > 1)
        return;                         /* it was looked at by its first name */
    unsigned char *p = fm_inode (number);
    unsigned mode = mx_mode (p);
    int changed = 0;
    if (!S_ISDIR (mode) && !S_ISREG (mode) && !S_ISLNK (mode))
        return;
    for (unsigned i = 0; i < 7; i++)
        fm_use_zone (mx_zone (s, p, i), &changed);
    for (unsigned i = 0; i < mx_levels (s); i++)
        fm_use_list (mx_zone (s, p, 7 + i), &changed, i);
    fm.changed |= changed;
}

/* A name was found for the inode NUMBER; its data, or NULL. */
static unsigned char *
fm_named (uint32_t number)
{
    if (!number || number > fm.super.inodes)
        return NULL;
    unsigned char *p = fm_inode (number);
    unsigned mode = mx_mode (p);
    fm.total++;
    if (fm.names[number])
        fm.links++;
    else {
        if (!mx_bit (fm.imap, number)) {
            printf ("Inode %" PRIu32 " marked unused, but used for file '", number);
            fm_print_name ();
            puts ("'");
            if (!fm.repair)
                fm.left = 1;
            else if (fm_ask ("Mark in use")) {
                mx_set (fm.imap, number);
                fm.changed = 1;
            }
        }
        if (S_ISDIR (mode))
            fm.directories++;
        else if (S_ISREG (mode))
            fm.regular++;
        else if (S_ISCHR (mode))
            fm.characters++;
        else if (S_ISBLK (mode))
            fm.blocks++;
        else if (S_ISLNK (mode))
            fm.symbolic++;
        else if (!S_ISSOCK (mode) && !S_ISFIFO (mode)) {
            printf ("The file `");
            fm_print_name ();
            printf ("' has mode %05o\n", mode);
        }
    }
    if (fm.names[number] == 255)
        puts ("Warning: inode count too big.");
    else
        fm.names[number]++;
    return p;
}

static void
fm_bad_directory (const char *what)
{
    fm_print_name ();
    printf (": bad directory: %s", what);
}

static void fm_walk (uint32_t);

/* The entry at OFFSET of the directory with the inode data DIR. */
static void
fm_entry (unsigned char *dir, uint64_t offset)
{
    const struct mx_super *s = &fm.super;
    unsigned char data[MX_BLOCK];
    unsigned entry = mx_entry_size (s), place = (unsigned) (offset % MX_BLOCK), size = mx_number_size (s);
    char name[FM_NAME] = "";
    uint32_t zone = fm_map (dir, offset / MX_BLOCK);
    if (!zone && offset > entry)
        return;
    fm_read_block (zone, data);
    uint32_t number = mx_get (data + place, size);
    /* The original leaves out the last byte of a name of full length. */
    memcpy (name, data + place + size, (size_t) s->name_length - 1);
    if (number > s->inodes) {
        printf ("The directory '");
        fm_print_name ();
        printf ("' contains a bad inode number for file '%.*s'.", s->name_length, (const char *) data + place + size);
        if (fm_ask (" Remove")) {
            mx_put (data + place, size, 0);
            fm_write_block (zone, data);
        }
        number = 0;
    }
    fm_push (name);
    unsigned char *p = fm_named (number);
    fm.depth--;
    if (offset <= entry) {
        const char *wanted = offset ? ".." : ".";
        if (p && !strcmp (name, wanted))
            return;
        fm_bad_directory (offset ? "'..' isn't second\n" : "'.' isn't first\n");
        fm.left = 1;
    }
    if (!p)
        return;
    fm_push (name);
    unsigned mode = mx_mode (p);
    if (fm.list) {
        if (fm.verbose)
            printf ("%6" PRIu32 " %07o %3u ", number, mode, mx_links (s, p));
        fm_print_name ();
        puts (S_ISDIR (mode) ? ":" : "");
    }
    fm_use_zones (number);
    /* Directories that contain each other would take for ever. */
    if (S_ISDIR (mode) && fm.names[number] < 255)
        fm_walk (number);
    fm.depth--;
}

static void
fm_walk (uint32_t number)
{
    unsigned char *p = fm_inode (number);
    unsigned entry = mx_entry_size (&fm.super);
    uint32_t size = mx_size (&fm.super, p);
    if (size < 2 * entry) {
        fm_bad_directory ("size < 32");
        fm.left = 1;
    }
    uint32_t zone = mx_get (mx_zone (&fm.super, p, 0), mx_zone_size (&fm.super));
    if (fm.super.version == 1 && (!fm.repair || fm.automatic) && (zone < fm.super.first || zone >= fm.super.zones)) {
        fm_bad_directory ("invalid i_zone, use --repair to fix\n");
        return;
    }
    if (fm.depth >= FM_DEPTH)
        return;
    for (uint64_t offset = 0; offset < size; offset += entry)
        fm_entry (p, offset);
}

static void
fm_check_inodes (void)
{
    const struct mx_super *s = &fm.super;
    for (uint32_t i = 1; i <= s->inodes && i; i++) {
        unsigned char *p = fm_inode (i);
        unsigned count = fm.names[i];
        int marked = mx_bit (fm.imap, i);
        if (!marked && mx_mode (p) && fm.warn_mode) {
            printf ("Inode %" PRIu32 " mode not cleared.", i);
            if (fm_ask ("Clear")) {
                mx_put (p, 2, 0);
                fm.changed = 1;
            }
        }
        if (!count) {
            if (!marked)
                continue;
            printf ("Inode %" PRIu32 " not used, marked used in the bitmap.", i);
            if (fm_ask ("Clear")) {
                mx_clear (fm.imap, i);
                fm.changed = 1;
            }
            continue;
        }
        if (!marked) {
            printf ("Inode %" PRIu32 " used, marked unused in the bitmap.", i);
            if (fm_ask ("Set")) {
                mx_set (fm.imap, i);
                fm.changed = 1;
            }
        }
        if (mx_links (s, p) != count) {
            printf ("Inode %" PRIu32 " (mode = %07o), i_nlinks=%u, counted=%u.", i, mx_mode (p), mx_links (s, p), count);
            if (fm_ask ("Set i_nlinks to count")) {
                mx_put_links (s, p, count);
                fm.changed = 1;
            }
        }
    }
}

static void
fm_check_zones (void)
{
    const struct mx_super *s = &fm.super;
    for (uint32_t z = s->first; z < s->zones; z++) {
        unsigned count = fm.users[z];
        int marked = fm_zone_marked (z);
        if ((unsigned) marked == count)
            continue;
        if (!count) {
            char byte;
            /* One that cannot be read was set aside. */
            if (pread (fm.fd, &byte, 1, (off_t) z * MX_BLOCK) != 1)
                continue;
            printf ("Zone %" PRIu32 ": marked in use, no file uses it.", z);
            if (fm_ask ("Unmark")) {
                mx_clear (fm.zmap, z - s->first + 1);
                fm.changed = 1;
            }
            continue;
        }
        printf ("Zone %" PRIu32 ": %sin use, counted=%u\n", z, marked ? "" : "not ", count);
    }
}

static void
fm_read (void *data, size_t size, uint64_t place, const char *what)
{
    if (pread (fm.fd, data, size, (off_t) place) != (ssize_t) size)
        fm_die ("%s", what);
}

static void *
fm_room (size_t size)
{
    void *p = calloc (size ? size : 1, 1);
    if (!p)
        fm_die ("cannot allocate memory");
    return p;
}

static void
fm_read_super (void)
{
    struct mx_super *s = &fm.super;
    struct stat st;
    if (fstat (fm.fd, &st) || S_ISCHR (st.st_mode))
        fm_die ("seek failed");
    fm_read (fm.block, sizeof fm.block, MX_BLOCK, "unable to read super block");
    if (mx_super_read (fm.block, s))
        fm_die ("bad magic number in super-block");
    if (s->log_size)
        fm_die ("Only 1k blocks/zones supported");
    if (!s->inodes || s->inodes == UINT32_MAX)
        fm_die ("bad s_ninodes field in super-block");
    if ((uint64_t) s->imaps * MX_BITS < (uint64_t) s->inodes + 1)
        fm_die ("bad s_imap_blocks field in super-block");
    if (s->first > s->zones)
        fm_die ("bad s_firstdatazone field in super-block");
    if ((uint64_t) s->zmaps * MX_BITS < (uint64_t) s->zones - s->first + 1)
        fm_die ("bad s_zmap_blocks field in super-block");
}

/* The second name of the root directory tells how long names are. */
static void
fm_find_name_length (void)
{
    struct mx_super *s = &fm.super;
    unsigned char data[MX_BLOCK];
    unsigned number = mx_number_size (s);
    fm_read_block (mx_get (mx_zone (s, fm_inode (MX_ROOT), 0), mx_zone_size (s)), data);
    for (unsigned size = 16; size < FM_NAME; size *= 2)
        if (!memcmp (data + size + number, "..", 3)) {
            s->name_length = (int) (size - number);
            return;
        }
}

static uint64_t fm_usual_first (void) { return 2 + (uint64_t) fm.super.imaps + fm.super.zmaps + mx_table_blocks (&fm.super); }

static void
fm_read_tables (void)
{
    const struct mx_super *s = &fm.super;
    uint64_t place = 2 * MX_BLOCK;
    size_t imap = (size_t) s->imaps * MX_BLOCK, zmap = (size_t) s->zmaps * MX_BLOCK,
           table = (size_t) mx_table_blocks (s) * MX_BLOCK;
    struct stat st;
    /* Do not ask for the memory when the file cannot have so much. */
    int short_file = !fstat (fm.fd, &st) && S_ISREG (st.st_mode);
    uint64_t have = short_file ? (uint64_t) st.st_size : UINT64_MAX;
    if (have < place + imap)
        fm_die ("Unable to read inode map");
    if (have < place + imap + zmap)
        fm_die ("Unable to read zone map");
    if (have < place + imap + zmap + table)
        fm_die ("Unable to read inodes");
    fm.imap = fm_room (imap);
    fm.zmap = fm_room (zmap);
    fm.table = fm_room (table);
    fm.names = fm_room ((size_t) s->inodes + 1);
    fm.users = fm_room (s->zones);
    fm_read (fm.imap, imap, place, "Unable to read inode map");
    fm_read (fm.zmap, zmap, place += imap, "Unable to read zone map");
    fm_read (fm.table, table, place += zmap, "Unable to read inodes");
    if (s->first != fm_usual_first ()) {
        puts ("Warning: Firstzone != Norm_firstzone");
        fm.left = 1;
    }
    fm_find_name_length ();
    if (!fm.show)
        return;
    printf ("%" PRIu32 " inodes\n%" PRIu32 " blocks\nFirstdatazone=%" PRIu32 " (%" PRIu64 ")\nZonesize=%d\nMaxsize=%" PRIu32 "\n",
            s->inodes, s->zones, s->first, fm_usual_first (), MX_BLOCK, s->max_size);
    if (s->version < 3)
        printf ("Filesystem state=%u\n", s->state);
    printf ("namelen=%d\n\n", s->name_length);
}

static void
fm_write (const void *data, size_t size, uint64_t place, const char *what)
{
    if (pwrite (fm.fd, data, size, (off_t) place) != (ssize_t) size)
        fm_die ("%s", what);
}

/* Put the tables back, with a mark of how it went. */
static void
fm_write_tables (void)
{
    struct mx_super *s = &fm.super;
    size_t imap = (size_t) s->imaps * MX_BLOCK, zmap = (size_t) s->zmaps * MX_BLOCK;
    if (s->version < 3) {
        s->state |= MX_FLAG_VALID;
        s->state = fm.left ? s->state | MX_FLAG_ERROR : s->state & ~(unsigned) MX_FLAG_ERROR;
        mx_put (fm.block + 18, 2, s->state);
    }
    fm_write (fm.block, sizeof fm.block, MX_BLOCK, "unable to write super-block");
    fm_write (fm.imap, imap, 2 * MX_BLOCK, "Unable to write inode map");
    fm_write (fm.zmap, zmap, 2 * MX_BLOCK + imap, "Unable to write zone map");
    fm_write (fm.table, (size_t) mx_table_blocks (s) * MX_BLOCK, 2 * MX_BLOCK + imap + zmap, "Unable to write inodes");
}

/* A mounted one is left alone, unless somebody insists. */
static void
fm_check_mounted (void)
{
    int go_on = 0;
    if (!mx_is_mounted (fm.path))
        return;
    printf ("%s is mounted.\t ", fm.path);
    int terminal = isatty (STDIN_FILENO) && isatty (STDOUT_FILENO);
    if (terminal && (!fm.repair || fm.automatic))
        putchar ('\n');
    else if (terminal) {
        int c, first = 0;
        printf ("Do you really want to continue (n/y)? ");
        fflush (stdout);
        while ((c = getchar ()) != EOF && c != '\n')
            if (!first)
                first = c;
        go_on = first == 'y' || first == 'Y';
        puts (go_on ? "y" : "n");
    }
    if (go_on)
        return;
    puts ("check aborted.");
    fflush (stdout);
    _exit (EXECUTION_SUCCESS);
}

static void
fm_statistics (void)
{
    const struct mx_super *s = &fm.super;
    uint64_t inodes = 0, zones = s->first;
    for (uint32_t i = 1; i <= s->inodes && i; i++)
        inodes += (unsigned) mx_bit (fm.imap, i);
    for (uint32_t z = s->first; z < s->zones; z++)
        zones += (unsigned) fm_zone_marked (z);
    printf ("\n%6" PRIu64 " inodes used (%" PRIu64 "%%)\n%6" PRIu64 " zones used (%" PRIu64 "%%)\n", inodes,
            inodes * 100 / s->inodes, zones, zones * 100 / s->zones);
    printf ("\n%6lu regular files\n%6lu directories\n%6lu character device files\n%6lu block device files\n%6ld links\n"
            "%6lu symbolic links\n------\n%6ld files\n", fm.regular, fm.directories, fm.characters, fm.blocks,
            (long) (fm.links - 2 * fm.directories + 1), fm.symbolic, (long) (fm.total - 2 * fm.directories + 1));
}

static void
fm_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "list", BOS_NO_ARG, 'l' }, { "auto", BOS_NO_ARG, 'a' }, { "repair", BOS_NO_ARG, 'r' },
        { "verbose", BOS_NO_ARG, 'v' }, { "super", BOS_NO_ARG, 's' }, { "uncleared", BOS_NO_ARG, 'm' },
        { "force", BOS_NO_ARG, 'f' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int option;
    (void) argc;
    (void) argv;
    memset (&fm, 0, sizeof fm);
    bos_getopt_init (&g, fm_prog, "larvsmfVh", longs, fm_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'l': fm.list = 1; break;
        case 'a': fm.automatic = fm.repair = 1; break;
        case 'r': fm.automatic = 0; fm.repair = 1; break;
        case 'v': fm.verbose = 1; break;
        case 's': fm.show = 1; break;
        case 'm': fm.warn_mode = 1; break;
        case 'f': fm.force = 1; break;
        case 'V':
            puts ("fsck.minix from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("fsck.minix"))
                builtin_help ();
            return;
        default:
            _exit (FM_USAGE);
        }
    if (!g.noperands) {
        builtin_error ("no device specified");
        bos_try_help (fm_prog);
        _exit (FM_USAGE);
    }
    fm.path = g.operands[0];
    fm_check_mounted ();
    if (fm.repair && !fm.automatic && (!isatty (STDIN_FILENO) || !isatty (STDOUT_FILENO)))
        fm_die ("need terminal for interactive repairs");
    fm.fd = open (fm.path, (fm.repair ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (fm.fd < 0)
        fm_die ("cannot open %s: %s", fm.path, strerror (errno));
    fm_read_super ();
    if (fm.force)
        printf ("Forcing filesystem check on %s.\n", fm.path);
    else if (fm.super.version < 3 && (fm.super.state & (MX_FLAG_VALID | MX_FLAG_ERROR)) == MX_FLAG_VALID) {
        if (fm.repair)
            printf ("%s is clean, no check.\n", fm.path);
        return;
    } else if (fm.repair)
        printf ("Filesystem on %s is dirty, needs checking.\n", fm.path);
    fm_read_tables ();

    if (fm.repair && !fm.automatic && !tcgetattr (STDIN_FILENO, &fm_terminal)) {
        struct termios raw = fm_terminal;
        raw.c_lflag &= ~(tcflag_t) (ICANON | ECHO);
        fm_raw = 1;
        signal (SIGINT, fm_signal);
        signal (SIGTERM, fm_signal);
        tcsetattr (STDIN_FILENO, TCSANOW, &raw);
    }
    if (!S_ISDIR (mx_mode (fm_inode (MX_ROOT))))
        fm_die ("root inode isn't a directory");
    fm_use_zones (MX_ROOT);
    fm_walk (MX_ROOT);
    fm_check_inodes ();
    fm_check_zones ();
    if (fm.verbose)
        fm_statistics ();
    if (fm.changed) {
        fm_write_tables ();
        printf ("----------------------------\nFILE SYSTEM HAS BEEN CHANGED\n----------------------------\n");
    } else if (fm.repair)
        fm_write_tables ();
    fm_terminal_back ();
    if (fm.repair && fsync (fm.fd) && errno != EINVAL)
        fm_die ("write failed");
    if (close (fm.fd))
        fm_die ("write failed");
    fflush (stdout);
    int status = (fm.changed ? FM_CORRECTED : 0) | (fm.left ? FM_LEFT : 0);
    if (status)
        _exit (status);
}

int
fsck_minix_builtin (WORD_LIST *list)
{
    fm_prog = bos_shim_prog_name ("fsck.minix");
    fm_words = list;
    return bos_run_apart_output (list, fm_main);
}

char *fsck_minix_doc[] = {
    "Look for mistakes in a Minix file system and repair them.",
    "",
    "Nothing is changed without -r or -a. One that is marked as clean is not",
    "looked at without -f, a mounted one only when that is confirmed.",
    "",
    "Options:",
    "  -l, --list       show the names of all files",
    "  -a, --auto       repair all without a question",
    "  -r, --repair     repair, with a question for each mistake",
    "  -v, --verbose    count files, inodes and zones at the end",
    "  -s, --super      show the numbers of the super block",
    "  -m, --uncleared  name unused inodes that still have a mode",
    "  -f, --force      look at a clean one, too",
    "  -h, --help       show this help",
    "  -V, --version    show the version",
    "",
    "Exit Status:",
    "0 without mistakes, 3 when all were corrected, 4 when some are left, 7 when",
    "some of them were corrected, 8 after an error, 16 for wrong use.",
    (char *) NULL
};

struct builtin fsck_minix_struct = {
    "fsck.minix", fsck_minix_builtin, BUILTIN_ENABLED, fsck_minix_doc,
    "fsck.minix [-larvsmf] DEVICE", 0
};
