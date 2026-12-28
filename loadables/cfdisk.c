/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include <poll.h>
#include <termios.h>
#include "terminfo-entry.h"
#include "disk-show.h"
#include "disk-script.h"
#include "disk-import.h"

static struct dl_disk disk;
static struct termios saved;
static int tty, dumb, readonly, result, rows = 24, cols = 80, details = 1;
static volatile sig_atomic_t interrupted;
static char message[256];
static struct dl_range *ranges;
struct row { int slot; uint64_t start, size; };

static void
stop (int sig)
{
    interrupted = sig;
}

static void
screen_size (void)
{
    struct winsize win;
    if (!ioctl (1,TIOCGWINSZ,&win) && win.ws_row >= 12 && win.ws_col >= 40) {
        rows = win.ws_row;
        cols = win.ws_col;
    }
}

static int
key (void)
{
    unsigned char ch;
    fflush (stdout);
    if (interrupted || read (0,&ch,1) != 1) return EOF;
    if (ch == 27) {
        struct pollfd input = {0,POLLIN,0};
        if (poll (&input,1,75) > 0 && read (0,&ch,1) == 1 && (ch == '[' || ch == 'O') &&
            read (0,&ch,1) == 1 && ch >= 'A' && ch <= 'D') return 256+ch;
        return 27;
    }
    return ch == '\r' ? '\n' : ch;
}

static int
prompt (const char *title, char *buf, size_t cap, int preset)
{
    size_t len = preset ? strlen (buf) : 0;
    if (!dumb) printf ("\033[%d;1H\033[K\033[?25h%s%.*s",rows-1,title,(int)len,buf);
    for (;;) {
        int c = key ();
        if (c == EOF || c == 27) {
            if (c == EOF && preset) result = 2;
            if (!dumb) fputs ("\033[?25l",stdout);
            return 0;
        }
        if (c == '\n') { buf[len] = 0; break; }
        if (c == 127 || c == 8) {
            if (len) {
                len--;
                if (!dumb) fputs ("\b \b",stdout);
            } else putchar ('\a');
        } else if (c >= 32 && c < 256 && len+1 < cap) {
            buf[len++] = c;
            if (!dumb) putchar (c);
        }
    }
    if (!dumb) fputs ("\033[?25l",stdout);
    return 1;
}

static struct dl_range *
get_ranges (const struct dl_disk *d)
{
    return ranges = realloc (ranges,((size_t)d->slots+1)*sizeof *ranges);
}

static void no_line (void) {}
static void no_progress (struct dl_disk *d, int i) {}

static void
script (int load)
{
    char name[PATH_MAX];
    if (!prompt ("Enter script file name: ",name,sizeof name,0) || !*name) return;
    const struct fd_dialog ui = {get_ranges,no_progress,no_line,1};
    FILE *fp = fopen (name,load ? "r" : "wx");
    int err = fp ? 0 : errno;
    if (fp) {
        if (load) err = fd_import (&disk,fp,&ui);
        else sf_dump (&disk,fp);
        if (fclose (fp)) err = errno;
    }
    snprintf (message,sizeof message,"%s",err ? strerror (err) : load ? "Script loaded" : "Script saved");
    if (load && err && !tty) result = 1;
    if (dumb && !load) putchar ('\r');
}

static void
dumb_line (const char *s)
{
    printf ("\r%-*.*s",cols-1,cols-1,s);
}

static int
choose_label (void)
{
    int choice = 0;
    while (!disk.label) {
        if (!dumb) printf ("\033[H\033[2J\033[%d;%dHSelect label type\033[%d;%dH%s gpt\033[%d;%dH%s dos"
                           "\033[%d;2H%s\033[%d;2HEnter selects a label. L loads a script. Q quits.",
                           rows/2-3,cols/2-9,rows/2-1,cols/2-9,choice ? "  " : ">>",
                           rows/2,cols/2-9,choice ? ">>" : "  ",rows-1,message,rows);
        int c = key ();
        if (c == EOF || c == 'q' || c == 'Q' || c == 27) return 0;
        if (c == 'l' || c == 'L') {
            script (1);
            if (result) return 0;
        }
        if (c == 256+'A' || c == 256+'B' || c == 'j' || c == 'k') choice ^= 1;
        if (c == '\n') {
            struct sf_head h = {.label=choice ? "dos" : "gpt"};
            if (sf_label (&disk,&h,0,NULL,0)) {
                dl_clear (&disk);
                strcpy (message,"Not enough room for this disk label");
            }
        }
    }
    if (dumb) dumb_line ("");
    return 1;
}

static int
order_rows (const void *a, const void *b)
{
    const struct row *x = a, *y = b;
    return (x->start > y->start)-(x->start < y->start);
}

static int
make_rows (struct row *list)
{
    struct dl_range *free_space;
    int n = sf_free_ranges (&disk,&free_space);
    for (int i = 0; i < n; i++)
        list[i] = (struct row){-1,free_space[i].from,free_space[i].to-free_space[i].from+1};
    free (free_space);
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part+i;
        if (p->used) list[n++] = (struct row){i,p->start,p->size};
    }
    qsort (list,n,sizeof *list,order_rows);
    return n;
}

static void
heading (char *buf, size_t len, const char *sep)
{
    char id[40], size[64];
    snprintf (buf,len,"Disk: %s%sSize: %s, %" PRIu64 " bytes, %" PRIu64 " sectors%sLabel: %s, identifier: %s",
              disk.path,sep,ds_fine_size (disk.bytes,size,sizeof size),disk.bytes,disk.sectors,
              sep,ds_label_name (&disk),ds_id (&disk,id));
}

static const char *buttons[] = {"Bootable","Delete","Resize","New","Quit","Type","Help","Write","Dump","Sort"};
static const char shortcuts[] = "bdrnqthWus";

static void
draw (struct row *list, int n, int cursor, const int *menu, int count, int selected)
{
    if (dumb) return;
    screen_size ();
    char buf[PATH_MAX+256];
    heading (buf,sizeof buf,"\r\n");
    fputs ("\033[H\033[2J",stdout);
    printf ("\033[H\033[1m%s\033[0m\033[5;1H    %-18s %10s %10s %10s %7s  %s\r\n",
            buf,"Device","Start","End","Sectors","Size","Type");
    int room = rows-11, first = cursor >= room ? cursor-room+1 : 0;
    for (int i = first; i < n && i < first+room; i++) {
        struct row *r = list+i;
        char node[PATH_MAX], size[64];
        struct dl_part *p = r->slot < 0 ? NULL : disk.part+r->slot;
        printf ("%s%s %-18.18s%c%10" PRIu64 " %10" PRIu64 " %10" PRIu64 " %7s  %.16s\033[0m\r\n",
                i == cursor ? "\033[7m" : "",i == cursor ? ">> " : "   ",
                p ? ds_node (&disk,r->slot+1,node,sizeof node) : "Free space",p && p->boot ? '*' : ' ',
                r->start,r->start+r->size-1,r->size,bos_human_size (r->size*disk.sector,0,size,sizeof size),
                p ? dl_type_name (&disk,p) : "");
    }
    if (details && list[cursor].slot >= 0) {
        struct dl_part *p = disk.part+list[cursor].slot;
        printf ("\033[%d;3HPartition type: %s",rows-6,dl_type_name (&disk,p));
        if (disk.label == DL_DOS) printf (" (%02x)",p->type);
        else { char uuid[40]; printf ("\033[%d;3HUUID: %s",rows-5,dl_guid_text (p->uuid,uuid)); }
    }
    printf ("\033[%d;1H",rows-3);
    for (int i = 0; i < count; i++) {
        if (i && i%(cols/12) == 0) fputs ("\r\n",stdout);
        printf ("%s[ %-8s]\033[0m ",i == selected ? "\033[7m" : "",buttons[menu[i]]);
    }
    printf ("\033[%d;1H%s\033[%d;1H%s",rows-1,message,rows,readonly ?
            "Read-only mode. Changes will remain in memory." : "Arrows move, Enter selects, h shows help.");
}

static void
change_size (struct row r)
{
    int i = r.slot, dos = disk.label == DL_DOS;
    uint64_t available = r.size;
    if (i < 0) {
        if (disk.ext >= 0 && r.start >= disk.part[disk.ext].start &&
            r.start-disk.part[disk.ext].start < disk.part[disk.ext].size) {
            strcpy (message,"Use fdisk to edit logical partitions."); return;
        }
        int limit = dos ? 4 : disk.slots;
        for (i = 0; i < limit && disk.part[i].used; i++);
        if (i == limit) { strcpy (message,"No partition slots available"); return; }
    } else {
        if (dos && (i >= 4 || i == disk.ext)) return;
        if (r.start > disk.last) return;
        available = disk.last-r.start+1;
        for (int j = 0; j < disk.slots; j++)
            if (disk.part[j].used && disk.part[j].start > r.start && disk.part[j].start-r.start < available)
                available = disk.part[j].start-r.start;
    }
    char line[128], initial[128];
    bos_human_size (available*disk.sector,0,initial,sizeof initial);
    strcpy (line,initial);
    uint64_t sectors;
    for (;;) {
        if (!prompt (r.slot < 0 ? "Partition size: " : "New size: ",line,sizeof line,1)) return;
        if (!*line || !strcmp (line,initial)) { sectors = available; break; }
        size_t n = strlen (line);
        int raw = line[n-1] == 's' || line[n-1] == 'S';
        if (raw) line[n-1] = 0;
        uint64_t value;
        int error = bashos_parse_size (line,&value);
        if (raw) line[n-1] = 'S';
        if (!error) {
            sectors = raw ? value : value/disk.sector;
            if (sectors && sectors <= available) break;
        }
        if (!dumb) printf ("\033[%d;1HInvalid size. Use M for MiB or S for sectors.",rows);
    }
    struct dl_part *p = disk.part+i;
    if (r.slot < 0) {
        *p = (struct dl_part){.used=1,.start=r.start};
        sf_type (&disk,"linux",1,p);
        if (!dos) dl_guid_new (p->uuid);
    }
    p->size = sectors;
    snprintf (message,sizeof message,"Partition %d %s",i+1,r.slot < 0 ? "created" : "resized");
}

static void
choose_type (struct dl_part *p)
{
    int dos = disk.label == DL_DOS;
    int count = dos ? sizeof dl_dos_types/sizeof *dl_dos_types : sizeof dl_gpt_types/sizeof *dl_gpt_types;
    int current = 0;
    for (int i = 0; i < count; i++)
        if (!strcmp (dl_type_name (&disk,p),dos ? dl_dos_types[i].name : dl_gpt_types[i].name)) current = i;
    for (;;) {
        if (!dumb) {
            puts ("\033[H\033[2JSelect partition type");
            int first = current/(rows-3)*(rows-3);
            for (int i = first; i < count && i < first+rows-3; i++) {
                printf ("%s%3d %s\033[0m\r\n",i == current ? "\033[7m" : "",i+1,
                        dos ? dl_dos_types[i].name : dl_gpt_types[i].name);
            }
        }
        int c = key ();
        if (c == 27 || c == EOF || c == 'q') return;
        if ((c == 256+'A' || c == 'k') && current) current--;
        if ((c == 256+'B' || c == 'j') && current+1 < count) current++;
        if (c == '\n') {
            if (!dos) dl_guid_read (dl_gpt_types[current].guid,p->kind);
            else if (!dl_is_extended (dl_dos_types[current].code)) p->type = dl_dos_types[current].code;
            return;
        }
    }
}

static int
order_parts (const void *a, const void *b)
{
    const struct dl_part *x = a, *y = b;
    if (x->used != y->used) return y->used-x->used;
    return (x->start > y->start)-(x->start < y->start);
}

static void
dialog (void)
{
    int dos = disk.label == DL_DOS, cursor = 0, selected = -1;
    struct row *list = calloc (3*(size_t)disk.slots+4,sizeof *list);
    if (!list) { result = 1; return; }
    for (;;) {
        int n = make_rows (list);
        if (!n) break;
        if (cursor >= n) cursor = n-1;
        int slot = list[cursor].slot;
        struct dl_part *p = slot >= 0 ? disk.part+slot : NULL;
        int menu[10], count = 0;
        if (p) {
            if (dos) menu[count++] = 0;
            menu[count++] = 1;
            menu[count++] = 2;
        } else menu[count++] = 3;
        if (selected < 0) selected = count;
        menu[count++] = 4;
        if (p) menu[count++] = 5;
        menu[count++] = 6;
        if (!readonly) menu[count++] = 7;
        menu[count++] = 8;
        if (ds_wrong_order (&disk,0)) menu[count++] = 9;
        selected %= count;
        draw (list,n,cursor,menu,count,selected);
        message[0] = 0;
        int c = key ();
        if (c == EOF) break;
        if (c == 256+'A' || c == 'k') { if (cursor) cursor--; selected = -1; continue; }
        if (c == 256+'B' || c == 'j') { if (cursor+1 < n) cursor++; selected = -1; continue; }
        if (c == 256+'C' || c == '\t') { selected = (selected+1)%count; continue; }
        if (c == 256+'D') { selected = (selected+count-1)%count; continue; }
        if (c == '\n') c = shortcuts[menu[selected]];
        if (c != 'W') c = tolower ((unsigned char)c);
        if (c == 'q') break;
        if (c == 'u') { script (0); continue; }
        if (c == 'h' || c == '?') {
            if (!dumb) puts ("\033[H\033[2JPartition editor\r\n"
                "n new   d delete   r resize   t type   b boot flag   s sort\r\n"
                "u save script   W confirm disk write   q leave   x details\r\nPress any key to return");
            key ();
        } else if (c == 'x') details ^= 1;
        else if (c == 'W' && !readonly) {
            char answer[32];
            if (prompt ("Write the partition table to disk? Type yes: ",answer,sizeof answer,0) &&
                !strcmp (answer,"yes")) {
                if (dl_commit (&disk)) strcpy (message,"Failed to write partition table");
                else if (!disk.regular && ioctl (disk.fd,BLKRRPART)) strcpy (message,"Written, but kernel reread failed");
                else strcpy (message,"The partition table has been altered.");
            }
        } else if (c == 'b' && p && dos) p->boot ^= 0x80;
        else if (c == 'd' && p && (!dos || (slot < 4 && slot != disk.ext))) {
            *p = (struct dl_part){0};
            selected = -1;
        } else if ((c == 'n' && !p) || (c == 'r' && p)) {
            change_size (list[cursor]);
            selected = -1;
        } else if (c == 's' && disk.ext < 0)
            qsort (disk.part,dos ? 4 : disk.slots,sizeof *disk.part,order_parts);
        else if (c == 't' && p && slot != disk.ext) choose_type (p);
        if (result) break;
        if (dumb && c != 'x') {
            dumb_line ("");
            if (c == 'b' || c == 'h' || c == 'n') putchar ('\r');
        }
    }
}

static void
run (int argc, char **argv)
{
    const char *locking = NULL;
    static const struct bos_longopt options[] = {
        {"color",2,'L'},{"lock",2,'l'},{"read-only",0,'r'},{"sector-size",1,'b'},{"zero",0,'z'},STANDARD};
    int c, lock = 0, zero = 0, sector = 0;
    parse ("L::rb:zhV",options);
    while ((c = option ("\nUsage:\n cfdisk [options] <disk>\n"
        " -L, --color[=auto|always|never]   --lock[=yes|no|nonblock]\n"
        " -r, --read-only    -b, --sector-size BYTES    -z, --zero")) != -1)
        switch (c) {
        case 'L':
            if (opts.optarg && strcmp (opts.optarg,"auto") && strcmp (opts.optarg,"always") &&
                strcmp (opts.optarg,"never")) fail (1,"unsupported color mode: '%s'",opts.optarg);
            break;
        case 'r': readonly = 1; break;
        case 'z': zero = 1; break;
        case 'l': locking = opts.optarg ? opts.optarg : "yes"; break;
        case 'b':
            sector = number (opts.optarg,10,UINT_MAX,"invalid sector size argument",1);
            if (sector != 512 && sector != 1024 && sector != 2048 && sector != 4096)
                fail (1,"invalid sector size argument");
            break;
        }
    const char *path = opts.noperands ? opts.operands[0] : "/dev/sda";
    ds.quiet = dl_quiet = 1;
    int err = dl_open (&disk,path,!readonly,sector);
    if (!readonly && (err == EACCES || err == EROFS)) {
        readonly = 1;
        err = dl_open (&disk,path,0,sector);
    }
    if (err) fail (1,"cannot open %s: %s",path,strerror (err));
    lock = lock_mode (locking,1);
    if (lock && flock (disk.fd,lock)) fail (1,"cannot lock %s: %s",path,strerror (errno));
    if (zero) dl_clear (&disk);
    const char *term = getenv ("TERM");
    struct ti_entry entry = {0};
    if (!term || !*term || bashos_ti_find (NULL,term,0,&entry) < 0) {
        fprintf (stderr,"Error opening terminal: %s.\n",term && *term ? term : "unknown"); _exit (1);
    }
    bashos_ti_free (&entry);
    dumb = !strcmp (term,"dumb");
    screen_size ();
    struct sigaction sa = {.sa_handler=stop};
    sigemptyset (&sa.sa_mask);
    sigaction (SIGINT,&sa,NULL);
    sigaction (SIGTERM,&sa,NULL);
    sigaction (SIGHUP,&sa,NULL);
    sigaction (SIGPIPE,&sa,NULL);
    sigaction (SIGQUIT,&sa,NULL);
    tty = !tcgetattr (0,&saved);
    if (tty) {
        struct termios raw = saved;
        raw.c_lflag &= ~(ICANON|ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr (0,TCSANOW,&raw);
    }
    if (dumb) {
        char buf[PATH_MAX+256];
        if (disk.label) heading (buf,sizeof buf,"");
        else strcpy (buf,"+ Select label type ---+| gpt                  || dos                  || sgi                  || sun                  |");
        for (int i = 0; i < rows; i++) printf ("%*s",cols,"");
        printf ("%-*.*s",cols,cols,buf);
    } else fputs ("\033[?1049h\033[?25l",stdout);
    if (disk.label || choose_label ()) dialog ();
    if (!dumb) fputs ("\033[0m\033[?25h\033[?1049l",stdout);
    if (result != 2) fputs ("\r\n",stdout);
    if (tty) tcsetattr (0,TCSANOW,&saved);
    if (result == 1) fail (1,"failed to create a new disklabel: %s",strerror (ENOTTY));
    if (result) _exit (bos_finish_output (result));
    if (interrupted) _exit (bos_finish_output (128+interrupted));
}

DISK_TOOL (cfdisk, "cfdisk", "Edit partitions in a terminal.",
           "cfdisk [options] <disk>");
