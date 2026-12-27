/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "gdisk-core.h"

/* A small ANSI terminal interface, without a curses dependency. */
#include <termios.h>

struct cg_row { uint64_t start, size; int number; };

static int
cg_order (const void *a, const void *b)
{
    const struct cg_row *x = a, *y = b;
    return x->start < y->start ? -1 : x->start > y->start;
}

static int
cg_rows (struct cg_row *rows)
{
    struct dl_range *r = xmalloc (((size_t) disk.slots + 1) * sizeof *r);
    int count = dl_free (&disk, 0, -1, r);
    for (int i = 0; i < count; i++)
        rows[i] = (struct cg_row) { r[i].from, r[i].to + 1 - r[i].from, 0 };
    free (r);
    for (int i = 0; i < disk.slots; i++)
        if (disk.part[i].used)
            rows[count++] = (struct cg_row) { disk.part[i].start, disk.part[i].size, i + 1 };
    qsort (rows, (size_t) count, sizeof *rows, cg_order);
    return count;
}

static struct termios saved_tty;
static volatile sig_atomic_t in_key;

static void
cg_interrupt (int sig)
{
    if (in_key)
        tcsetattr (0, TCSANOW, &saved_tty);
    const char reset[] = "\033[0m\033[?1049l";
    ssize_t ignored = write (1, reset, sizeof reset - 1);
    (void) ignored;
    _exit (128 + sig);
}

static int
cg_key (void)
{
    if (!tcgetattr (0, &saved_tty)) {
        struct termios raw = saved_tty;
        raw.c_lflag &= (tcflag_t) ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        in_key = 1;
        tcsetattr (0, TCSANOW, &raw);
    }
    int c = getchar ();
    if (c == 27 && getchar () == '[')
        c = 256 + getchar ();
    if (in_key)
        tcsetattr (0, TCSANOW, &saved_tty);
    in_key = 0;
    return c;
}

static void
cg_new (struct cg_row r)
{
    uint64_t end = r.start + r.size - 1, start = dl_up (&disk, r.start);
    if (start > end)
        start = r.start;
    printf ("First sector (default " U64 "): ", start);
    start = sector_input (ask (""), start, start, end, 0);
    if (start < r.start || start > end)
        return;
    char a[32], b[32];
    snprintf (a, sizeof a, U64, start);
    char *size = ask ("Size in sectors or K/M/G (Enter for remaining space): ");
    snprintf (b, sizeof b, U64, sector_input (size, end - start + 1, 0, end, 0) + start - 1);
    int n = first_unused ();
    if (!create_part (n, a, b))
        return;
    struct dl_part *p = slot (n);
    char *type = ask ("Partition type (8300): ");
    if (*type) set_type (p, type);
    rename_part (p, ask ("Partition name: "));
}

static void
cgdisk_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    int arrow = argc == 3 && (!strcmp (argv[1], "-a") || !strcmp (argv[2], "-a"));
    if (argc > 2 && !arrow) {
        fprintf (stderr, "Usage: cgdisk [-a] device_file\n");
        finish (1);
    }
    const char *path = argc == 1 ? device_prompt () : argv[arrow && !strcmp (argv[1], "-a") ? 2 : 1];
    const char *term = getenv ("TERM");
    if (!term || !*term || (!strstr (term, "xterm") && !strstr (term, "screen") && !strstr (term, "tmux")
        && strncmp (term, "vt", 2) && strcmp (term, "linux") && strcmp (term, "ansi") && strcmp (term, "dumb"))) {
        fprintf (stderr, "Error opening terminal: %s.\n", term && *term ? term : "unknown");
        finish (1);
    }
    if (!read_disk (path, 0))
        finish (1);
    int selected = 0, action = 0;
    alt_screen = 1;
    signal (SIGINT, cg_interrupt);
    signal (SIGQUIT, cg_interrupt);
    signal (SIGTERM, cg_interrupt);
    signal (SIGHUP, cg_interrupt);
    signal (SIGTSTP, cg_interrupt);
    fputs ("\033[?1049h", stdout);
    for (;;) {
        struct cg_row *rows = xmalloc ((2 * (size_t) disk.slots + 1) * sizeof *rows);
        int count = cg_rows (rows);
        if (!count) { free (rows); break; }
        if (selected >= count) selected = count - 1;
        if (selected < 0) selected = 0;
        struct cg_row row = rows[selected];
        struct dl_part *p = slot (row.number);
        const char *keys = p ? "idtabhlqvw" : "nabhlqvw";
        int items = (int) strlen (keys);
        if (action >= items) action = 0;
        printf ("\033[H\033[2J                         cgdisk 1.0.10\n\nDisk Drive: %s\nSize: " U64 ", %s\n\n"
                "Part. #     Size        Partition Type            Partition Name\n"
                "----------------------------------------------------------------\n",
                path, disk.sectors, size_text (disk.sectors));
        int top = selected > 10 ? selected - 10 : 0;
        for (int i = top; i < count && i < top + 11; i++) {
            struct dl_part *q = slot (rows[i].number);
            char name[160];
            fputs (i != selected ? " " : arrow ? ">" : "\033[7m ", stdout);
            if (q) printf ("%3d", rows[i].number);
            else fputs ("   ", stdout);
            printf ("        %-12s%-26.25s%.28s\033[0m\n", size_text (rows[i].size),
                    q ? part_type (q)->name : "free space", q ? ds_name (q, name) : "");
        }
        free (rows);
        putchar ('\n');
        for (int i = 0; keys[i]; i++) {
            const char *labels[] = { "Info", "Delete", "Type", "Align", "Backup", "Help", "Load", "Quit", "Verify", "Write", "New" };
            const char *all = "idtabhlqvwn";
            printf ("%s[%s]\033[0m ", action == i ? "\033[7m" : "", labels[strchr (all, keys[i]) - all]);
        }
        fflush (stdout);
        int c = cg_key ();
        if (c == EOF || c == 3 || c == 4) break;
        if (c == 256 + 'A' || c == 'k') { selected--; action = 0; continue; }
        if (c == 256 + 'B' || c == 'j') { selected++; action = 0; continue; }
        if (c == 256 + 'C' || c == '\t') { action = (action + 1) % items; continue; }
        if (c == 256 + 'D') { action = (action + items - 1) % items; continue; }
        if (c == '\n' || c == '\r') c = keys[action];
        if (c >= 256) continue;
        c = tolower (c);
        if (c == 'q') break;
        putchar ('\n');
        if (c == 'n' && !p) cg_new (row);
        if (c == 'd' && p) delete_part (p);
        if (c == 't' && p) set_type (p, ask ("Partition type: "));
        if (c == 'i' && p) info (row.number);
        if (c == 'a') {
            int n = number (ask ("Alignment in sectors: "));
            if (n > 0) disk.grain = (unsigned) n;
        }
        if (c == 'b') backup (ask ("Backup file: "));
        if (c == 'l') restore (ask ("Load file: "));
        if (c == 'v') verify ();
        if (c == 'w' && !strcmp (ask ("Type yes to write the partition table: "), "yes"))
            if (!commit_table ()) puts ("Unable to write the partition table.");
        if (c == 'h') puts ("Up and down select a row. Left and right select an action. Enter activates it. Q quits.");
        if (c && strchr ("ibhlvw", c)) ask ("Press Enter to continue.");
    }
    fputs ("\033[0m\033[?1049l", stdout);
}

int
cgdisk_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, cgdisk_main);
}

char *cgdisk_doc[] = { "Edit GUID partitions in a terminal.", NULL };
struct builtin cgdisk_struct = {
    "cgdisk", cgdisk_builtin, BUILTIN_ENABLED, cgdisk_doc, "cgdisk [-a] device_file", 0
};
