/* SPDX-License-Identifier: MIT */
/* mkfs.fat(8), mkfs.vfat and mkdosfs. Sizes in the layout are logical
   sectors, except for the command line block count (KiB). */
#include "fat.h"
#include <linux/hdreg.h>
#include <sys/sysmacros.h>

static struct {
    const char *path, *bad, *name;
    int fd, verbose, atari, invariant, check, force, align, mbr, fixed_ss, explicit_size, auto32;
    unsigned ss, spc, reserved, copies, bits, roots, rootlen, length, count;
    unsigned media, drive, heads, track, hidden, serial, backup, total;
    uint64_t offset, blocks, bytes;
    fat_byte label[12], message[419];
} mk;

static void __attribute__((noreturn))
mk_usage (int error)
{
    FILE *out = error ? stderr : stdout;
    fprintf (out, "Usage: %s [OPTIONS] TARGET [BLOCKS]\n", fat_prog);
    fputs ("Format a file or block device as FAT. BLOCKS counts KiB.\n"
           "  -C              create a new image of BLOCKS KiB\n"
           "  -F 12|16|32     choose the entry width\n"
           "  -n LABEL        name the volume (11 bytes maximum)\n"
           "  -i HEX          set the serial number\n"
           "  -f N            write N copies of the FAT\n"
           "  -s N -S BYTES   sectors per cluster and bytes per sector\n"
           "  -r N -R N       minimum root entries and reserved sectors\n"
           "  -b N            FAT32 boot copy sector (0 omits it)\n"
           "  -a              skip cluster alignment\n"
           "  -g H/S -h N     heads, sectors per track and hidden sectors\n"
           "  -D N -M N       BIOS drive and media bytes\n"
           "  -m FILE         boot message (use - for stdin)\n"
           "  -c | -l FILE    scan for bad blocks or supply their numbers\n"
           "  -I              allow a disk with partitions\n"
           "  -A              switch between Atari and standard layout\n"
           "  -v              report geometry and allocation\n"
           "  --variant=standard|atari  choose layout\n"
           "  --codepage=N    encoding for the volume name\n"
           "  --invariant     use fixed timestamps and initial serial\n"
           "  --offset=N      begin at sector N\n"
           "  --mbr[=yes|no|auto]  include a partition spanning the volume\n"
           "  --help          display these options\n", out);
    _exit (bos_finish_output (error));
}

static int mk_option;
static const char *mk_argument;

static void __attribute__((noreturn))
mk_invalid (int range)
{
    const char *a = mk_argument;
    switch (mk_option) {
    case 'b': printf ("Bad location for backup boot sector : %s\n",a); break;
    case 'D': printf ("Bad drive number: %s\n",a); break;
    case 'f': printf ("Bad number of FATs : %s\n",a); break;
    case 'F': printf ("Bad FAT type : %s\n",a); break;
    case 'g': printf ("Bad format of geometry : %s\n",a); break;
    case 'h': printf ("Bad number of hidden sectors : %s\n",a); break;
    case 'i': puts (range && *a != '-' ? "Volume ID does not fit in 32 bit" : "Volume ID must be a hexadecimal number"); break;
    case 'M':
        if (range) printf ("FAT Media byte must either be between 0xF8 and 0xFF or be 0xF0 : %s\n",a);
        else printf ("Bad number for media descriptor : %s\n",a);
        break;
    case 'r': printf ("Bad number of root directory entries : %s\n",a); break;
    case 'R': printf ("Bad number of reserved sectors : %s\n",a); break;
    case 's': printf ("Bad number of sectors per cluster : %s\n",a); break;
    case 'S': printf ("Bad logical sector size : %s\n",a); break;
    case 0: printf ("Bad block count : %s\n",a); break;
    default:
        if (range) printf ("FAT offset must be between 0 and 9223372036854775807: %s\n",a);
        else printf ("Bad number for offset : %s\n",a);
    }
    mk_usage (1);
}

static uint64_t
mk_number (const char *s, unsigned base, uint64_t min, uint64_t max)
{
    char *end;
    errno = 0;
    uint64_t n = strtoull (s, &end, base);
    if (s == end || *end) mk_invalid (0);
    if (errno || n < min || n > max) mk_invalid (1);
    return n;
}

static void
mk_message (const char *path)
{
    FILE *fp = strcmp (path, "-") ? fopen (path, "r") : stdin;
    if (!fp) {
        perror (path);
        return;
    }
    memset (mk.message, 0, sizeof mk.message);
    unsigned i = 0, col = 0;
    int c;
    while ((c = getc (fp)) != EOF) {
        if (c == '\r')
            continue;
        if (i >= 418) {
            fprintf (stderr, "Warning: message too long; truncated\n");
            break;
        }
        if (c == '\t') {
            do mk.message[i++] = ' '; while ((++col % 8) && i < 418);
        } else if (c == '\n') {
            mk.message[i++] = '\r';
            if (i < 418)
                mk.message[i++] = '\n';
            col = 0;
        } else {
            mk.message[i++] = c;
            ++col;
        }
    }
    if (fp != stdin)
        fclose (fp);
}

static void
mk_options (void)
{
    enum { FIXED = BOS_OPT_FIRST, OFFSET, VARIANT, MBR, PAGE };
    static const struct bos_longopt opts[] = {
        {"help", BOS_NO_ARG, BOS_OPT_HELP}, {"invariant", BOS_NO_ARG, FIXED},
        {"offset", BOS_REQ_ARG, OFFSET}, {"variant", BOS_REQ_ARG, VARIANT},
        {"mbr", BOS_OPT_ARG, MBR}, {"codepage", BOS_REQ_ARG, PAGE}, {NULL,0,0}
    };
    bos_getopt g;
    int c;
    mk.ss = 512;
    mk.copies = 2;
    mk.align = 1;
    mk.drive = mk.backup = mk.hidden = UINT32_MAX;
    mk.mbr = -1;
    mk.serial = fat_serial ();
    mk.name = "";
    strcpy ((char *)mk.message, "This is not a bootable disk.  Please insert a bootable floppy and\r\n"
                                "press any key to try again ... \r\n");
    bos_getopt_init (&g, fat_prog, "aAb:cCD:f:F:g:h:i:Il:m:M:n:r:R:s:S:v", opts, fat_words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *a = g.optarg;
        mk_option = c;
        mk_argument = a;
        switch (c) {
        case BOS_OPT_HELP: mk_usage (0);
        case FIXED: mk.invariant = 1; mk.serial = 0x1234abcd; break;
        case OFFSET: mk.offset = mk_number (a, 0, 0, INT64_MAX/512); break;
        case PAGE: if (!fat_codepage (a)) mk_usage (1); break;
        case VARIANT:
            if (!strcasecmp (a, "standard")) mk.atari = 0;
            else if (!strcasecmp (a, "atari")) mk.atari = 1;
            else { printf ("Unknown variant: %s\n",a); mk_usage (1); }
            break;
        case MBR:
            if (!a || !strcasecmp (a,"y") || !strcasecmp (a,"yes")) mk.mbr = 1;
            else if (!strcasecmp (a,"n") || !strcasecmp (a,"no")) mk.mbr = 0;
            else if (!strcasecmp (a,"a") || !strcasecmp (a,"auto")) mk.mbr = -1;
            else { printf ("Unknown option for --mbr: '%s'\n",a); mk_usage (1); }
            break;
        case 'a': mk.align = 0; break;
        case 'A': mk.atari ^= 1; break;
        case 'b': mk.backup = mk_number (a,0,0,65535); break;
        case 'c': mk.check = 1; break;
        case 'C': mk.fd = -1; break;
        case 'D': mk.drive = mk_number (a,0,0,255); break;
        case 'f': mk.copies = mk_number (a,0,1,4); break;
        case 'F':
            mk.bits = mk_number (a,0,12,32);
            if (mk.bits != 12 && mk.bits != 16 && mk.bits != 32) mk_invalid (1);
            break;
        case 'g': {
            char *end;
            unsigned long h = strtoul (a,&end,0);
            if (*end != '/' || h < 1 || h > 65535) mk_invalid (1);
            mk.heads = h;
            mk.track = mk_number (end+1,0,1,65535);
            break;
        }
        case 'h': mk.hidden = mk_number (a,0,0,UINT32_MAX); break;
        case 'i': mk.serial = mk_number (a,16,0,UINT32_MAX); break;
        case 'I': mk.force = 1; break;
        case 'l': mk.bad = a; break;
        case 'm': mk_message (a); break;
        case 'M':
            mk.media = mk_number (a,0,240,255);
            if (mk.media > 240 && mk.media < 248) mk_invalid (1);
            break;
        case 'n': mk.name = a; break;
        case 'r': mk.roots = mk_number (a,0,16,32768); break;
        case 'R': mk.reserved = mk_number (a,0,1,65535); break;
        case 's':
            mk.spc = mk_number (a,0,1,128);
            if (mk.spc & (mk.spc-1)) mk_invalid (1);
            break;
        case 'S':
            mk.ss = mk_number (a,0,512,32768);
            if (mk.ss & (mk.ss-1)) mk_invalid (1);
            mk.fixed_ss = 1;
            break;
        case 'v': ++mk.verbose; break;
        default: mk_usage (1);
        }
    }
    if (!g.noperands) { puts ("No device specified."); mk_usage (1); }
    mk.path = g.operands[0];
    mk_option = 0;
    mk_argument = g.operands[1];
    mk.explicit_size = g.noperands >= 2;
    if (mk.explicit_size)
        mk.blocks = mk_number (g.operands[1],0,0,INT64_MAX/1024);
    else if (mk.fd == -1)
        fat_error (0, "Need intended size with -C.");
    if (g.noperands > 2) { fputs ("Excess arguments on command line\n",stderr); mk_usage (1); }
    if (mk.bad && mk.check)
        fat_error (0, "-c and -l are incompatible");
}

static void
mk_device (struct stat *st)
{
    char path[128];
    int logical;
    struct hd_geometry geo;
    snprintf (path, sizeof path, "/sys/dev/block/%u:%u/partition", major (st->st_rdev), minor (st->st_rdev));
    int partition = !access (path, F_OK);
    if (!ioctl (mk.fd, BLKSSZGET, &logical) && logical > (int)mk.ss && logical <= 32768)
        mk.ss = logical;
    if (!ioctl (mk.fd, HDIO_GETGEO, &geo)) {
        if (!mk.heads && geo.heads && geo.sectors) {
            mk.heads = geo.heads;
            mk.track = geo.sectors;
        }
        if (mk.hidden == UINT32_MAX)
            mk.hidden = geo.start;
    }
    if (!partition) {
        snprintf (path, sizeof path, "/sys/dev/block/%u:%u", major (st->st_rdev), minor (st->st_rdev));
        DIR *dir = opendir (path);
        if (dir && !mk.force) {
            struct dirent *de;
            while ((de = readdir (dir))) {
                char file[300];
                snprintf (file, sizeof file, "%s/partition", de->d_name);
                if (faccessat (dirfd (dir), file, F_OK, 0)) continue;
                /* A synthetic MBR can describe the volume itself. */
                snprintf (file, sizeof file, "%s/start", de->d_name);
                int fd = openat (dirfd (dir),file,O_RDONLY);
                char start[3];
                int self = fd >= 0 && read (fd,start,sizeof start) == 2 && !memcmp (start,"0\n",2);
                if (fd >= 0) close (fd);
                if (!self)
                    fat_error (0, "Partitions or virtual mappings on device '%s', not making filesystem (use -I to override)", mk.path);
            }
        }
        if (dir) closedir (dir);
        if (mk.mbr == -1) {
            strcat (path, "/removable");
            FILE *f = fopen (path, "r");
            if (f) {
                mk.mbr = getc (f) == '0';
                fclose (f);
            }
        }
    }
}

static void
mk_open (void)
{
    int create = mk.fd == -1;
    struct stat st;
    uint64_t bytes = 0;
    mk.fd = open (mk.path, O_RDWR | O_EXCL | (create ? O_CREAT : 0), 0666);
    if (mk.fd < 0) {
        if (errno == EBUSY)
            fat_error (0, "%s contains a mounted filesystem.", mk.path);
        if (create && errno == EEXIST)
            fat_error (0, "file %s already exists", mk.path);
        if (create) fat_error (0, "unable to create %s", mk.path);
        fat_error (0, "unable to open %s: %s", mk.path, strerror (errno));
    }
    if (fstat (mk.fd, &st)) fat_error (0, "unable to stat %s", mk.path);
    if (S_ISBLK (st.st_mode)) {
        mk_device (&st);
        if (ioctl (mk.fd, BLKGETSIZE64, &bytes))
            fat_error (0, "unable to discover size of %s", mk.path);
    } else if (S_ISREG (st.st_mode))
        bytes = st.st_size;
    else
        fat_error (0, "unable to discover size of %s", mk.path);
    if (mk.hidden == UINT32_MAX) mk.hidden = 0;
    if (mk.offset > (INT64_MAX - mk.blocks*1024)/mk.ss)
        fat_error (0, "Too large filesystem");
    mk.offset *= mk.ss;
    if (create) {
        bytes = mk.offset + mk.blocks*1024;
        if (ftruncate (mk.fd, bytes))
            fat_error (0, "unable to resize %s: %s", mk.path, strerror (errno));
    }
    mk.bytes = bytes;
    if (bytes && bytes <= mk.offset)
        fat_error (0, "Attempting to create a too small or a too large filesystem");
    if (!bytes)
        fat_error (0, "unable to discover size of %s", mk.path);
    uint64_t found = (bytes - mk.offset)/1024;
    if (mk.explicit_size && mk.blocks != found)
        fprintf (stderr, "Warning: block count mismatch: found %llu but assuming %llu.\n",
                 (unsigned long long)found, (unsigned long long)mk.blocks);
    if (!mk.explicit_size) mk.blocks = found;
}

static unsigned
mk_round (unsigned n, unsigned unit)
{
    return (n+unit-1)/unit*unit;
}

/* Solve for table length including the two reserved entries. A sector
   added to each table also reduces the number of data clusters. */
static int
mk_try (unsigned bits, unsigned spc, unsigned unit)
{
    unsigned res = mk_round (mk.reserved, unit);
    unsigned root = bits == 32 ? 0 : mk_round ((mk.roots*32 + mk.ss-1)/mk.ss, unit);
    if (mk.total <= res+root || res > 65535) return 0;
    uint64_t area = mk.total - res - root;
    uint64_t denom = (uint64_t)spc*mk.ss*8 + bits*mk.copies;
    uint64_t entries = area*mk.ss*8/denom + 2;
    unsigned len = mk_round ((entries*bits + mk.ss*8-1)/(mk.ss*8), unit);
    if (len*mk.copies >= area) return 0;
    unsigned count = (area-len*mk.copies)/spc;
    unsigned limit = bits == 12 ? 4084 : bits == 16 ? 65524 : 268435446;
    uint64_t max = (uint64_t)len*mk.ss*8/bits;
    if (mk.atari) {
        if (mk.verbose > 1)
            printf ("ss=%u: #clu=%u, fat_len=%u, maxclu=%llu\n",mk.ss,count,len,(unsigned long long)max);
        if (max > limit) {
            if (mk.verbose > 1) puts ("FAT too big");
            if (mk.fixed_ss)
                fat_error (0,"With this sector size, the maximum number of FAT entries would be exceeded.");
            if (mk.ss >= 16384)
                fat_error (0,"Would need a sector size > 16k, which GEMDOS can't work with");
            mk.ss *= 2;
            mk.total /= 2;
            return mk_try (bits,spc,unit);
        }
    }
    if (max > limit) max = limit;
    int large = count > limit || count+2 > (uint64_t)len*mk.ss*8/bits;
    int small = !mk.atari && ((bits == 16 && count < 4087) ||
                             (bits == 32 && !mk.bits && count < 65525));
    if (mk.verbose > 1 && !mk.atari) {
        printf ("Trying FAT%u: #clu=%u, fatlen=%u, maxclu=%u, limit=%s%u\n",
                bits, count, len, (unsigned)max, bits == 12 ? "" : bits == 16 ? "4087/" : "65525/", limit);
        if (large) printf ("Trying FAT%u: too much clusters\n", bits);
        else if (small) printf ("Trying FAT%u: not enough clusters%s\n", bits,
                                bits == 16 ? ", would be misdetected as FAT12" : "");
    }
    if (!count || large || small || (bits == 32 && !mk.bits)) return 0;
    mk.rootlen = root;
    mk.length = len;
    mk.count = count;
    return 1;
}

static void
mk_layout (void)
{
    uint64_t size = mk.blocks;
    unsigned floppy = 0, track = 0, media = 248, spc = 4, roots = 512;
    switch (mk.bytes%1024 ? 0 : mk.bytes/1024) {
    case 360: track = 9; media = 253; spc = 2; roots = 112; break;
    case 720: track = 9; media = 249; spc = 2; roots = 112; break;
    case 1200: track = 15; media = 249; spc = 1; roots = 224; break;
    case 1440: track = 18; media = 240; spc = 1; roots = 224; break;
    case 2880: track = 36; media = 240; spc = 2; roots = 224; break;
    }
    floppy = track != 0;
    if (!mk.heads) {
        uint64_t sectors = mk.bytes/mk.ss;
        mk.track = floppy ? track : sectors <= 4096 ? 16 : sectors <= 524288 ? 32 : 63;
        mk.heads = sectors <= 32768 ? 2 : sectors <= 65536 ? 4 : sectors <= 262144 ? 8 : 16;
        while (mk.heads < 255 && sectors > (uint64_t)mk.heads*63*1024)
            mk.heads = mk.heads == 128 ? 255 : mk.heads*2;
    }
    if (!mk.media) mk.media = media;
    if (mk.drive == UINT32_MAX) mk.drive = mk.media == 248 ? 128 : 0;
    int explicit_root = mk.roots != 0;
    if (!mk.roots) mk.roots = roots;
    /* A final half KiB still contributes one 512-byte sector. */
    uint64_t total = (size*1024 + (mk.bytes-mk.offset)%1024)/mk.ss;
    if (mk.align) total -= total%mk.track;
    if (!mk.bits && size >= 524288) {
        if (mk.verbose) puts ("Auto-selecting FAT32 for large filesystem");
        mk.auto32 = 1;
        mk.bits = 32;
    }
    if (mk.verbose && mk.mbr == 1) puts ("Adding MBR table");
    if (mk.atari) {
        spc = 2;
        while (!mk.fixed_ss && mk.ss < 32768 && total >= 65531) {
            mk.ss *= 2;
            total /= 2;
        }
        if (!mk.bits) mk.bits = floppy && size != 360 ? 12 : 16;
    }
    if (mk.bits == 32 && explicit_root)
        fprintf (stderr, "Warning: root directory entries specified with -r have no effect on FAT32\n");
    fat_label (mk.label, mk.name, 1);
    if (mk.bits == 32 && !mk.atari)
        spc = size*1024/mk.ss <= 520*1024 ? 1 : size <= 8*1048576 ? 8 :
              size <= 16*1048576 ? 16 : size <= 32*1048576 ? 32 : 64;
    if (mk.spc) spc = mk.spc;
    if (!mk.reserved) mk.reserved = mk.bits == 32 ? 32 : 1;
    if (mk.bits == 32 && mk.reserved < 2)
        fat_error (0, "On FAT32 at least 2 reserved sectors are needed.");
    if (mk.verbose > 1) {
        printf ("Boot jump code is %s\n", mk.atari ? "60 1c" : mk.bits == 32 ? "eb 58" : "eb 3c");
        printf ("Using %u reserved sectors\n", mk.reserved);
    }

    if (total > UINT32_MAX) fat_error (0, "Too large filesystem");
    mk.total = total;
    if (mk.align && total <= 8192 && mk.verbose > 1 && !mk.atari)
        puts ("Disabling alignment due to tiny filesystem");
    if (mk.atari && mk.verbose > 1) {
        printf ("Choosing %u bits for FAT\n",mk.bits);
        printf ("Sector size must be %u to have less than 65531 log. sectors\n",mk.ss);
    }
    unsigned chosen = 0, unit = 1;
    for (; spc <= 128; spc *= 2) {
        unit = mk.align && total > 8192 && !mk.atari ? spc : 1;
        if (mk.verbose > 1 && !mk.atari)
            printf ("Trying with %u sectors/cluster:\n", spc);
        for (unsigned b = 12; b <= 32; b = b == 12 ? 16 : b*2)
            if ((!mk.bits || mk.bits == b) && mk_try (b, spc, unit))
                chosen = b;
        if (chosen || mk.spc || mk.atari) break;
    }
    if (mk.atari && mk.total >= 65531)
        fat_error (0,"GEMDOS can't handle more than 65531 sectors");
    if (!chosen && floppy && !total) fat_error (0, "Too few blocks for viable filesystem");
    if (!chosen && mk.bits == 32 && total <= mk.reserved) {
        if (total >= mk.reserved || mk.ss > 512)
            fprintf (stderr, "WARNING: Number of clusters for 32 bit FAT is less then suggested minimum.\n");
        if (total < mk.reserved)
            fat_error (0, "Too few blocks for viable filesystem");
    }
    if (!chosen)
        fat_error (0, mk.spc ? "Not enough or too many clusters for filesystem - try less or more sectors per cluster" :
                   "Attempting to create a too small or a too large filesystem");
    if (mk.verbose > 1 && !mk.bits) printf ("Choosing %u bits for FAT\n", chosen);
    mk.bits = chosen;
    mk.spc = spc;
    mk.reserved = mk_round (mk.reserved,unit);
    if (unit > 1 && mk.rootlen*mk.ss/32 > 65535) fat_error (0, "Too many root directory entries");
    if ((mk.align && total > 8192 && !mk.atari) || chosen == 32) mk.roots = mk.rootlen*mk.ss/32;
    if (chosen == 32) {
        if (!mk.atari && mk.count < 65525)
            fprintf (stderr, "WARNING: Number of clusters for 32 bit FAT is less then suggested minimum.\n");
        if (!mk.atari && mk.auto32 && mk.count < 65525)
            fat_error (0, "Not enough or too many clusters for filesystem - try less or more sectors per cluster");
        if (mk.backup == UINT32_MAX)
            mk.backup = mk.reserved > 6 ? 6 : mk.reserved == 2 ? 0 : mk.reserved == 3 ? 2 : mk.reserved-2;
        if (mk.backup >= mk.reserved) fat_error (0, "Backup boot sector must be a reserved sector");
        if (mk.backup == 1) fat_error (0, "Backup boot sector must not be same as info sector (1)");
        if (mk.verbose > 1) printf ("Using sector %u as backup boot sector (0 = none)\n", mk.backup);
    }
    if (mk.atari && mk.total > 32765)
        puts ("Warning: More than 32765 sector need TOS 1.04 or higher.");
    if (mk.blocks < ((uint64_t)(mk.reserved + mk.copies*mk.length + mk.rootlen)*mk.ss+1023)/1024 + 32)
        fat_error (0, "Too few blocks for viable filesystem");
}

static const char *mk_plural (unsigned n) { return n == 1 ? "" : "s"; }

static void
mk_report (void)
{

    printf ("%s has %u head%s and %u sector%s per track,\nhidden sectors 0x%04x;\n", mk.path, mk.heads, mk_plural (mk.heads), mk.track, mk_plural (mk.track), mk.hidden);
    printf ("logical sector size is %u,\nusing 0x%02x media descriptor, with %u sectors;\ndrive number 0x%02x;\n",
            mk.ss, mk.media, mk.total, mk.drive);
    printf ("filesystem has %u %u-bit FAT%s and %u sector%s per cluster.\n",
            mk.copies, mk.bits, mk_plural (mk.copies), mk.spc, mk_plural (mk.spc));
    printf ("FAT size is %u sector%s, and provides %u cluster%s.\n", mk.length, mk_plural (mk.length), mk.count, mk_plural (mk.count));
    printf ("There %s %u reserved sector%s.\n", mk.reserved == 1 ? "is" : "are", mk.reserved, mk_plural (mk.reserved));
    if (mk.roots) printf ("Root directory contains %u slots and uses %u sectors.\n", mk.roots, mk.rootlen);
    printf ("Volume ID is %08x, ", mk.atari ? mk.serial & 0xffffff : mk.serial);
    if (memcmp (mk.label, FAT_NONE, 11)) printf ("volume label %s.\n", mk.name);
    else puts ("no volume label.");
}

/* The BIOS stub prints a zero-terminated message with INT 10h, waits
   for a key (INT 16h), and reboots (INT 19h). */
static void
mk_boot (fat_byte *p)
{
    int wide = mk.bits == 32;
    unsigned ext = wide ? 64 : 36;
    set16 (p+11, mk.ss);
    p[13] = mk.spc;
    set16 (p+14, mk.reserved);
    p[16] = mk.copies;
    set16 (p+17, mk.roots);
    if (mk.total < 65536) set16 (p+19, mk.total);
    else set32 (p+32, mk.total);
    p[21] = mk.media;
    set16 (p+24, mk.track);
    set16 (p+26, mk.heads);
    set32 (p+28, mk.hidden);
    if (wide) {
        set32 (p+36, mk.length);
        set32 (p+44, 2);
        set16 (p+48, 1);
        set16 (p+50, mk.backup);
    } else set16 (p+22, mk.length);
    p[ext] = mk.drive;
    if (mk.atari) {
        memcpy (p, "\x60\x1cmkdosf", 8);
        set32 (p+8, mk.serial & 0xffffff);
        goto partition;
    }
    p[0] = 0xeb;
    p[1] = ext+24;
    p[2] = 0x90;
    memcpy (p+3,"mkfs.fat",8);
    p[ext+2] = 0x29;
    set32 (p+ext+3, mk.serial);
    memcpy (p+ext+7, mk.label, 11);
    memcpy (p+ext+18, wide ? "FAT32   " : mk.bits == 16 ? "FAT16   " : "FAT12   ", 8);
    fat_byte *code = p+ext+26;
    const fat_byte stub[] = {
        0x0e,0x1f,0xbe,ext+55,0x7c,       /* DS = CS, SI = message */
        0xac,0x22,0xc0,0x74,11,            /* fetch and test AL */
        0x56,0xb4,14,0xbb,7,0,0xcd,16,0x5e,0xeb,0xf0,
        0x32,0xe4,0xcd,22,0xcd,25,0xeb,0xfe
    };
    memcpy (code, stub, sizeof stub);
    memcpy (code+sizeof stub, mk.message, 509-(ext+55));
partition:
    if (mk.mbr == 1) {
        unsigned cyl = mk.total/mk.track/mk.heads;
        int lba = cyl >= 1024 || mk.heads >= 255 || mk.track > 63;
        set32 (p+440, mk.serial);
        p[446] = 128;
        p[448] = 1;
        p[450] = wide ? 12 : lba ? 14 : mk.total >= 65536 ? 6 : mk.bits == 12 ? 1 : 4;
        p[451] = mk.total/mk.track%mk.heads;
        p[452] = ((cyl>>2)&192) | ((mk.total%mk.track+1)&63);
        p[453] = cyl;
        if (lba) {
            p[451] = 254;
            p[452] = p[453] = 255;
        }
        set32 (p+458, mk.total);
    }
    if (!mk.atari) set16 (p+510, 0xaa55);
}

static void
mk_bad_block (fat_byte *table, uint64_t block)
{
    uint64_t start = (uint64_t)(mk.reserved+mk.copies*mk.length+mk.rootlen)*mk.ss;
    uint64_t cluster = mk.ss*mk.spc;
    if (block >= mk.total/2 || block*1024 < start) {
        fprintf (stderr, "Block number %llu is %s\n", (unsigned long long)block,
                 block >= mk.total/2 ? "behind end of filesystem" : "before data area");
        fat_error (0, "Error in bad blocks file");
    }
    uint64_t pos = block*1024-start;
    for (uint64_t i = pos/cluster; i <= (pos+1023)/cluster && i < mk.count; ++i)
        fat_set (table, mk.bits, i+2, 0xffffff7);
}

static void
mk_scan (fat_byte *table)
{
    uint64_t bad = 0;
    if (mk.bad) {
        FILE *f = fopen (mk.bad,"r");
        if (!f) fat_error (0, "Can't open file of bad blocks");
        char line[128], *end;
        unsigned n = 0;
        while (fgets (line,sizeof line,f)) {
            ++n;
            if (*line == '\n') continue;
            uint64_t b = strtoull (line,&end,10);
            if (end == line || (*end && *end != '\n')) {
                fprintf (stderr,"Badly formed number in bad blocks file line %u\n",n);
                fat_error (0, "Error in bad blocks file");
            }
            mk_bad_block (table,b);
            ++bad;
        }
        if (ferror (f)) fat_error (0, "Error in bad blocks file");
        fclose (f);
    } else if (mk.check) {
        fat_byte buf[65536];
        if (mk.verbose) puts ("Searching for bad blocks ");
        for (uint64_t b = 0; b < mk.blocks;) {
            size_t n = mk.blocks-b < 64 ? mk.blocks-b : 64;
            if (pread (mk.fd,buf,n*1024,mk.offset+b*1024) == (ssize_t)n*1024) b += n;
            else {
                if (pread (mk.fd,buf,1024,mk.offset+b*1024) != 1024) {
                    mk_bad_block (table,b);
                    ++bad;
                }
                ++b;
            }
        }
    }
    if (bad) printf ("%llu bad block%s\n",(unsigned long long)bad,bad == 1 ? "" : "s");
}

static void
mk_zero (uint64_t pos, uint64_t size)
{
    static fat_byte zero[65536];    /* not const, which would store them in the program */
    while (size) {
        unsigned chunk = size < sizeof zero ? size : sizeof zero;
        fat_write (mk.fd,pos,zero,chunk);
        pos += chunk;
        size -= chunk;
    }
}

static void
fat_format (int argc, char **argv)
{
    (void)argc;
    (void)argv;
    puts ("mkfs.fat" FAT_VERSION);
    mk_options ();
    mk_open ();
    if (mk.ss > 4096)
        fprintf (stderr, "Warning: sector size %u > 4096 is non-standard, filesystem may not be usable\n", mk.ss);
    mk_layout ();
    if (mk.verbose) mk_report ();
    fat_byte boot[512] = {0}, info[512] = {0}, entry[32];
    uint64_t pos = mk.offset, len = (uint64_t)mk.length*mk.ss;
    int wide = mk.bits == 32;
    fat_byte *table = calloc (1, len);
    if (!table) fat_error (0, "Unable to allocate memory for FAT");
    fat_set (table, mk.bits, 0, 0xfffff00 | mk.media);
    fat_set (table, mk.bits, 1, 0xfffffff);
    if (wide) fat_set (table, 32, 2, mk.atari ? 0xfffffff : 0xffffff8);
    mk_scan (table);
    mk_boot (boot);
    mk_zero (pos, (uint64_t)mk.reserved*mk.ss);
    fat_write (mk.fd,pos,boot,512);
    if (wide) {
        memcpy (info, "RRaA", 4);
        memcpy (info+484, "rrAa", 4);
        set32 (info+488, mk.count-1);
        set32 (info+492, 2);
        set16 (info+510,0xaa55);
        fat_write (mk.fd,pos+mk.ss,info,512);
        if (mk.backup) {
            uint64_t copy = pos + (uint64_t)mk.backup*mk.ss;
            fat_write (mk.fd,copy,boot,512);
            if (mk.backup+1 < mk.reserved) fat_write (mk.fd,copy+mk.ss,info,512);
        }
    }
    pos += (uint64_t)mk.reserved*mk.ss;
    for (unsigned i = 0; i < mk.copies; ++i, pos += len)
        fat_write (mk.fd,pos,table,len);
    mk_zero (pos,wide ? mk.spc*mk.ss : mk.roots*32);
    if (memcmp (mk.label,FAT_NONE,11)) {
        fat_entry (entry, mk.label, mk.invariant);
        fat_write (mk.fd,pos,entry,32);
    }
    if (fsync (mk.fd) || close (mk.fd)) fat_error (0, "Write failed");
}
