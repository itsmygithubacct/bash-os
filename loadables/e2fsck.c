/* SPDX-License-Identifier: MIT */
/* e2fsck, fsck.ext2, fsck.ext3, fsck.ext4: check and repair an ext2, ext3 or
   ext4 filesystem, as in e2fsprogs 1.47. Written from the manual page, the
   description of the format in the kernel's documentation, and observed
   behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#define BOS_OWN_COPY    /* it sets what the shared code keeps: runtime.h */
#include <config.h>

#include "loadables.h"

#include <ctype.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <termios.h>

#include "bos-gnu-help.h"
#include "ext-change.h"
#include "ext-fast.h"
#include "ext-fill.h"
#include "ext-fs.h"
#include "ext-mounted.h"
#include "ext-open.h"
#include "ext-replay.h"
#include "ext-walk.h"
#include "gnu-longopt.h"
#include "run-apart.h"

static const char *ck_program = "e2fsck", *ck_device, *ck_path_name;       /* what messages call it, and where it is */
static const char *ck_name (const unsigned char *);
static struct xf ck_fs;
static struct xw ck_w;
static int ck_no, ck_yes, ck_preen, ck_force, ck_verbose, ck_write;
static int ck_wrote;                    /* something was written, not worth saying */
static int ck_changed, ck_invalid;      /* something was repaired; something still is wrong */

/* What pass 1 finds. */
static unsigned char *ck_used, *ck_twice;       /* by cluster of the filesystem */
static unsigned char *ck_meta;          /* by cluster: superblocks, descriptors, bitmaps and tables */
static unsigned char *ck_inodes, *ck_dirs, *ck_badmode, *ck_odd, *ck_badlink;        /* by inode */
static uint32_t ck_own = 11;    /* the first inode that is not reserved */
static uint16_t *ck_said, *ck_found;    /* links: what the inode says, how many entries */
struct ck_dir { uint32_t number, parent, dotdot; };
struct ck_piece { uint32_t dir, logical; uint64_t at; };
static struct ck_dir *ck_dir;
static struct ck_piece *ck_piece;
static size_t ck_ndirs, ck_npieces, ck_piece_room, ck_holes;
static int ck_progress;                  /* the descriptor of -C */
static int ck_unclean;                   /* a check is needed, also without -f */
static int ck_failed;                    /* something could not be repaired */
static struct
{
    unsigned long files, dirs, links, regular, fast, symlinks, chr, blk, fifo, sock, large, broken, broken_dirs, depth[6], ind, dind, tind;
} ck_count;

/* The repair is done by a child, whose writes stay in memory. Its parent, that
   has not looked at anything yet, has another child check what came out, and
   only when that finds nothing any more it goes to the device. */
enum { CK_WRITE = 'w', CK_LOOK = 'l', CK_KEEP = 'k', CK_AGAIN = 99, CK_NO_MEMORY = 98, CK_STOPPED = -2 };
static int ck_read_fd = -1, ck_write_fd = -1;   /* the device, from the start to the end */
static struct xf ck_mmp_fs;
static struct xc_mmp ck_mmp;                    /* multiple mount protection, taken by the parent */
static int ck_noted;                            /* changed without a question: a noted error, orphans */
static int ck_mmp_taken, ck_look;               /* ck_look: this is the second look */
static const char *ck_doing;                    /* what is being read, for the message of an error */
static volatile sig_atomic_t ck_signal;
static volatile pid_t ck_child, ck_second;
static int ck_ask_fd = -1, ck_told_fd = -1;     /* to the parent, and from it */
static int ck_store = -1;               /* a file in memory with the blocks */
static int ck_replayed;                 /* the journal was replayed, in memory */
static int ck_last_round;
enum { CK_ROUNDS = 3 };         /* how often a check may begin again */

static void ck_cancel (void);
static void ck_signals (void (*how) (int));

static void __attribute__ ((noreturn))
ck_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static unsigned char *ck_claimed;       /* by cluster: what somebody had on the device, at the end of the first pass 1 */
static unsigned char *ck_shared_before; /* by cluster: what has to be written last because of an earlier round */
static int ck_rounds = -1;              /* a file in memory: these two for the next round, and all that had an owner in one of them */
static struct xw_bits ck_first, ck_last;        /* in the parent, by pieces of 1024 bytes */
#define CK_FIRST ((uint64_t) 1 << 63)
#define CK_LAST ((uint64_t) 1 << 62)
enum { CK_LOG = 1, CK_FAST = 2 };       /* what of the journal was replayed */

static int ck_kept_block (uint64_t block);
static int ck_resize_anew;
static uint64_t ck_head_at;             /* in the parent: the first piece of the journal, that goes last of all; and how many */
static uint32_t ck_head_pieces;
static void ck_die (const char *format, ...) __attribute__ ((noreturn, format (printf, 1, 2)));

/* When a piece of 1024 bytes is written. First the places that nobody had: the copies are there
   before anything points to them, and before what they were made of is changed. Last what several
   had, or what a new inode 7 takes from a file: the others have to point to their copies by then. */
static uint64_t
ck_when (uint64_t piece)
{
    uint64_t block = piece * 1024, c;

    if (ck_claimed == NULL || block < ck_fs.base)
        return 0;
    block = (block - ck_fs.base) / ck_fs.bs;
    if (block < ck_fs.first || block >= ck_fs.blocks)
        return 0;
    c = (block - ck_fs.first) / ck_fs.ratio;
    if (!(ck_claimed[c >> 3] >> (c & 7) & 1))
        return CK_FIRST;
    return (ck_twice[c >> 3] | (ck_shared_before ? ck_shared_before[c >> 3] : 0)) >> (c & 7) & 1 || (ck_resize_anew && ck_kept_block (block)) ? CK_LAST : 0;
}

static size_t
ck_map_size (void)
{
    return (size_t) ((ck_fs.blocks - ck_fs.first) / ck_fs.ratio) / 8 + 1;
}

/* A check that begins again finds what the round before it has changed, in memory: copies that
   have an owner, blocks that only one file still has. The device knows nothing of that, and the
   order of the writing goes by what is on the device. So the first round tells the others. */
static void
ck_remember (void)
{
    size_t n = ck_map_size ();
    uint64_t size = n;

    if (ck_rounds < 0 || ck_claimed == NULL)
        return;
    for (size_t i = 0; i < n; i++)
        ck_twice[i] |= ck_shared_before ? ck_shared_before[i] : 0;
    for (uint64_t b = ck_fs.first; ck_resize_anew && b < ck_fs.blocks; b++)
        if (ck_kept_block (b))
            ck_twice[(b - ck_fs.first) / ck_fs.ratio >> 3] |= (unsigned char) (1 << ((b - ck_fs.first) / ck_fs.ratio & 7));
    if (xf_pwrite_now (ck_rounds, &size, 8, 0) || xf_pwrite_now (ck_rounds, ck_claimed, n, 8) || xf_pwrite_now (ck_rounds, ck_twice, n, 8 + n)
        || xf_pwrite_now (ck_rounds, ck_w.late, n, 8 + 2 * n))
        ck_die ("%s while beginning again", strerror (ENOMEM));
}

/* What has an owner now is not taken for anything new, nor is what had one in an earlier round:
   the writing can end in the middle. */
static void
ck_recall (void)
{
    size_t n = ck_map_size ();
    unsigned char *late = xf_alloc (n);
    uint64_t size = 0;
    struct stat st;

    ck_claimed = xf_alloc (n);
    memcpy (ck_claimed, ck_used, n);
    memcpy (late, ck_used, n);
    if (ck_rounds >= 0 && fstat (ck_rounds, &st) == 0 && st.st_size > 0)
    {
        unsigned char *before = xf_alloc (n);

        ck_shared_before = xf_alloc (n);
        if (xf_pread_now (ck_rounds, &size, 8, 0) || size != n || xf_pread_now (ck_rounds, ck_claimed, n, 8) || xf_pread_now (ck_rounds, ck_shared_before, n, 8 + n)
            || xf_pread_now (ck_rounds, before, n, 8 + 2 * n))
            ck_die ("%s while beginning again", "The filesystem has another size than before");
        for (size_t i = 0; i < n; i++)
            late[i] |= before[i];
        free (before);
    }
    ck_w.late = late;
}

static int
ck_stage (uint64_t piece)
{
    if (piece - ck_head_at < ck_head_pieces)
        return 3;
    return xw_bits_get (&ck_first, piece) ? 0 : xw_bits_get (&ck_last, piece) ? 2 : 1;
}

/* The copy of the superblock that is used, when the first one is not. */
static uint64_t ck_copy_at;
static uint32_t ck_copy_size;

/* Hand what is held to the parent; what it says: 0 written, -1 still wrong, or an error. */
static int
ck_hand_over (int what)
{
    struct { int what, replayed; uint64_t n, last, copy_at; uint32_t copy_size; } say = { what, ck_replayed, 0, 0, ck_copy_at, ck_copy_size };
    int answer = EIO;

    for (size_t i = 0; i < xh.room; i++)
        if (xh.piece[i].name)
        {
            static const unsigned char none[1024];
            uint64_t at = say.n++ * (8 + sizeof none), name = xh.piece[i].name;

            say.last = name > say.last ? name : say.last;
            name |= ck_when (name - 1);
            if (xf_pwrite_now (ck_store, &name, 8, at) || xf_pwrite_now (ck_store, xh.piece[i].data ? xh.piece[i].data : none, sizeof none, at + 8))
                return ENOMEM;
        }
    fflush (stdout);
    if (ck_signal)
        ck_cancel ();
    ck_signals (SIG_IGN);               /* from here on the parent decides */
    if (write (ck_ask_fd, &say, sizeof say) != sizeof say || read (ck_told_fd, &answer, sizeof answer) != sizeof answer)
        return EIO;
    if (answer == CK_STOPPED)
        ck_cancel ();
    return answer;
}

static void __attribute__ ((noreturn))
ck_refuse (void)
{
    printf ("\n%s: ********** WARNING: Filesystem still has errors **********\n\n%s: They cannot all be repaired here, so none was; the filesystem is only marked as having errors.\n", ck_device, ck_device);
    ck_exit (4);
}

static const char *const ck_reserved[] = { "", "<The bad blocks inode>", "/", "<The user quota inode>", "<The group quota inode>", "<The boot loader inode>",
    "<The undelete directory inode>", "<The group descriptor inode>", "<The journal inode>", "<Reserved inode 9>", "<Reserved inode 10>" };

/* ---- questions ---- */

enum { CK_PREEN = 1, CK_NO_OK = 2, CK_QUIET = 4 };      /* safe to repair; declining is fine; not said with -p */

struct ck_word { const char *ask, *done; };
static const struct ck_word ck_fix = { "Fix", "FIXED" }, ck_clear = { "Clear", "CLEARED" }, ck_connect = { "Connect to /lost+found", "RECONNECTED" },
    ck_relocate = { "Relocate", "RELOCATED" }, ck_continue = { "Continue", "CONTINUING" }, ck_ignore = { "Ignore error", "IGNORED" }, ck_recreate = { "Recreate", "RECREATED" }, ck_allocate = { "Allocate", "ALLOCATED" }, ck_clone = { "Clone multiply-claimed blocks", "CLONED" },
    ck_delete = { "Delete file", "FILE DELETED" }, ck_clear_flag = { "Clear flag", "FLAG CLEARED" }, ck_create = { "Create", "CREATED" }, ck_salvage = { "Salvage", "SALVAGED" },
    ck_abort = { "Abort", "ABORTED" }, ck_truncate = { "Truncate", "TRUNCATED" }, ck_plain = { "", "RENAMED" }, ck_split = { "Split", "SPLIT" },
    ck_clear_inode = { "Clear inode", "INODE CLEARED" }, ck_index = { "Clear HTree index", "HTREE INDEX CLEARED" },
    ck_update = { "Update quota info for quota type", "UPDATED" }, ck_run_it = { "Run journal anyway", "RAN" }, ck_clear_journal = { "Clear journal", "CLEARED" }, ck_drop = { "Drop them", "DROPPED" };

static void
ck_stop_note (void)
{
    if (ck_changed && ck_ask_fd >= 0)
        printf ("\n%s: The repair did not come to its end, so nothing was %s.\n", ck_device, ck_invalid ? "repaired" : "changed");
    else if (ck_changed)
        printf ("\n%s: ***** FILE SYSTEM WAS MODIFIED *****\n", ck_device);
}

/* ---- signals ----

   The process that checks notes a signal and ends in an orderly way, with the
   terminal as it was. The parent hands it on, and is not stopped by it while
   it writes. */

static void
ck_note_signal (int number)
{
    ck_signal = number;
}

static void
ck_forward (int number)
{
    int before = errno;

    ck_signal = number;
    if (ck_child > 0)
        kill (ck_child, number);
    if (ck_second > 0)
        kill (ck_second, SIGKILL);
    errno = before;
}

static void
ck_signals (void (*how) (int))
{
    static const int all[] = { SIGINT, SIGTERM, SIGHUP };

    for (int i = 0; i < 3; i++)
    {
        struct sigaction now, act;

        if (sigaction (all[i], NULL, &now) == 0 && now.sa_handler == SIG_IGN && how != SIG_IGN)
            continue;                   /* as with nohup */
        memset (&act, 0, sizeof act);
        act.sa_handler = how;
        act.sa_flags = how == ck_forward ? SA_RESTART : 0;
        sigaction (all[i], &act, NULL);
    }
}

static void
ck_cancel (void)
{
    printf ("\n%s: e2fsck canceled.\n", ck_device);
    ck_stop_note ();
    ck_exit (32);
}

/* A key from the terminal: 1 yes, 0 no. */
static int
ck_key (const char *ask)
{
    struct termios old, raw;
    int have = tcgetattr (0, &old) == 0, answer = -1;

    printf ("%s<y>? ", ask);
    fflush (stdout);
    if (have)
    {
        raw = old;
        raw.c_lflag &= ~(tcflag_t) (ICANON | ECHO | ISIG);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr (0, TCSANOW, &raw);
    }
    while (answer < 0)
    {
        unsigned char c;
        ssize_t n = read (0, &c, 1);

        if (n < 0 && errno == EINTR && !ck_signal)
            continue;
        if (n <= 0 || c == 3 || c == 4)
        {
            if (have)
                tcsetattr (0, TCSANOW, &old);
            ck_cancel ();
        }
        if (c == 'y' || c == 'Y' || c == ' ' || c == '\n' || c == '\r')
            answer = 1;
        else if (c == 'n' || c == 'N' || c == 27)
            answer = 0;
        else if (c == 'a' || c == 'A')
            answer = 2;
    }
    if (have)
        tcsetattr (0, TCSANOW, &old);
    puts (answer == 2 ? "yes to all" : answer ? "yes" : "no");
    if (answer == 2)
        ck_yes = 1;
    return answer != 0;
}

/* Say what is wrong and ask whether to repair it. */
static int __attribute__ ((format (printf, 3, 4)))
ck_ask (int how, const struct ck_word *word, const char *format, ...)
{
    va_list args;
    int answer;

    if (ck_signal)
        ck_cancel ();
    if (ck_preen && how & CK_QUIET)
    {
        ck_changed = 1;
        return 1;
    }
    if (ck_preen)
        printf ("%s: ", ck_device);
    va_start (args, format);
    vprintf (format, args);
    va_end (args);
    if (ck_preen)
    {
        if (!(how & CK_PREEN))
        {
            fflush (stdout);
            fprintf (stderr, "\n\n%s: UNEXPECTED INCONSISTENCY; RUN fsck MANUALLY.\n\t(i.e., without -a or -p options)\n", ck_device);
            ck_exit (4);
        }
        printf ("%s.\n", word->done);
        ck_changed = 1;
        return 1;
    }
    if (ck_no || ck_yes)
    {
        answer = !ck_no;
        printf ("%s? %s\n\n", word->ask, answer ? "yes" : "no");
    }
    else
        answer = ck_key (word->ask);
    if (answer)
        ck_changed = 1;
    else if (!(how & CK_NO_OK))
        ck_invalid = 1;
    return answer;
}

static void __attribute__ ((format (printf, 1, 2)))
ck_say (const char *format, ...)
{
    va_list args;

    if (ck_preen)
        printf ("%s: ", ck_device);
    va_start (args, format);
    vprintf (format, args);
    va_end (args);
}

static void
ck_pass (const char *text)
{
    static int now;

    /* For a program that shows how far it is: the pass, how much of it is done, the device. */
    if (ck_progress > 0 && now)
        dprintf (ck_progress, "%d 1 1 %s\n", now, ck_device);
    now = text && text[5] >= '1' && text[5] <= '5' ? text[5] - '0' : 0;
    if (ck_progress > 0 && now)
        dprintf (ck_progress, "%d 0 1 %s\n", now, ck_device);
    if (text == NULL)
        return;
    if (ck_signal)
        ck_cancel ();
    if (!ck_preen)
        puts (text);
}

/* Nothing more can be done. */
static void __attribute__ ((noreturn))
ck_aborted (void)
{
    fflush (stdout);
    fprintf (stderr, "%s: aborted\n", ck_program);
    fflush (stderr);
    ck_stop_note ();
    if (ck_invalid)
        printf ("\n%s: ********** WARNING: Filesystem still has errors **********\n\n", ck_device);
    ck_exit (8 | (ck_invalid ? 4 : 0));
}

/* What cannot be repaired and what goes wrong while repairing. */
static void __attribute__ ((noreturn, format (printf, 1, 2)))
ck_die (const char *format, ...)
{
    va_list args;

    fflush (stdout);
    fprintf (stderr, "%s: ", ck_program);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    ck_aborted ();
}

/* ---- blocks and inodes ---- */

static int
ck_get (const unsigned char *map, uint64_t i)
{
    return map[i >> 3] >> (i & 7) & 1;
}

static void
ck_set (unsigned char *map, uint64_t i, int on)
{
    if (on)
        map[i >> 3] |= (unsigned char) (1u << (i & 7));
    else
        map[i >> 3] &= (unsigned char) ~(1u << (i & 7));
}

static uint64_t
ck_cluster (uint64_t block)
{
    return (block - ck_fs.first) / ck_fs.ratio;
}

static int
ck_place (uint64_t block)
{
    return block >= ck_fs.first && block < ck_fs.blocks;
}

static uint32_t ck_claiming;            /* the inode in work */
static int ck_resize_bad;               /* what inode 7 says of blocks is not to be believed */
static int ck_resize_anew;              /* and it is made anew when all claims are known */
static void ck_resize_blocks (void (*see) (uint64_t at));
static void ck_resize_share (uint64_t at);
static void ck_resize_claim (uint64_t at);

static void
ck_claim (uint64_t block)
{
    uint64_t c = ck_cluster (block);

    if (ck_get (ck_used, c) && !(ck_claiming == 7 && (ck_fs.ratio > 1 || ck_resize_bad)))
        ck_set (ck_twice, c, 1);
    ck_set (ck_used, c, 1);
}

static void
ck_put (uint32_t number, unsigned char *inode)
{
    if (!ck_no)
        xw_put_inode (&ck_w, number, inode);
}

static struct ck_dir *
ck_find_dir (uint32_t number)
{
    size_t low = 0, high = ck_ndirs;

    while (low < high)
    {
        size_t mid = (low + high) / 2;

        if (ck_dir[mid].number < number)
            low = mid + 1;
        else
            high = mid;
    }
    return low < ck_ndirs && ck_dir[low].number == number ? ck_dir + low : NULL;
}

/* ---- names ---- */

/* The next entry at *AT of a block of a directory: 0 at the end or damage. */
static int
ck_entry (const unsigned char *b, size_t size, size_t *at, const unsigned char **e)
{
    size_t length;

    if (*at + 8 > size)
        return 0;
    *e = b + *at;
    length = xf_g16 (*e + 4);
    if (length == 65535 || length == 0)
        length = 65536;
    if (length < 8 || length % 4 || *at + length > size || (size_t) (*e)[6] + 8 > length)
        return 0;
    *at += length;
    return 1;
}

struct ck_seek { uint32_t want; char name[256]; uint32_t parent; int first; };

static int
ck_seek_one (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    struct ck_seek *s = data;
    unsigned char *b;

    (void) logical, (void) block;
    if (kind != XG_DATA)
        return 0;
    b = xf_alloc (ck_fs.bs);
    for (uint32_t i = 0; i < count && !*s->name; i++)
    {
        size_t from = 0;
        const unsigned char *e;

        if (xf_read (&ck_fs, at + i, b))
            break;
        for (int n = 0; ck_entry (b, ck_fs.bs, &from, &e); n++)
        {
            if (n == 1 && s->first && e[6] == 2 && e[8] == '.' && e[9] == '.')
                s->parent = xf_g32 (e);
            if (s->want && xf_g32 (e) == s->want && !(e[6] <= 2 && e[8] == '.' && (e[6] == 1 || e[9] == '.')))
            {
                memcpy (s->name, e + 8, e[6]);
                s->name[e[6]] = '\0';
                break;
            }
        }
        s->first = 0;
    }
    free (b);
    return *s->name || (!s->want && s->parent) ? 1 : 0;
}

/* A folder that is kept in its inode: the number of its parent, 56 bytes of
   entries, and the others in an attribute, that has to be there even without
   any. PART 0 or 1; NULL when it is missing or wrong. */
static unsigned char *
ck_inside (unsigned char *inode, int part, size_t *n)
{
    uint32_t size = ck_fs.inode_size, extra = size > 128 ? xf_g16 (inode + 128) : 0;
    unsigned char *base = inode + 128 + extra + 4, *end = inode + size, *found = NULL;

    *n = 56;
    if (part == 0)
        return inode + 44;
    if (extra < 4 || extra % 4 || 128 + extra + 8 > size || xf_g32 (base - 4) != 0xEA020000)
        return NULL;
    for (unsigned char *e = base; end - e >= 4 && xf_g32 (e);)
    {
        uint32_t at = xf_g16 (e + 2), length, step = (16u + e[0] + 3) & ~3u;

        if (step > end - e)
            return NULL;
        length = xf_g32 (e + 8);
        if (xf_g32 (e + 4) == 0 && (at > end - base || length > end - base - at))
            return NULL;
        if (e[0] == 4 && e[1] == 7 && memcmp (e + 16, "data", 4) == 0)
        {
            if (xf_g32 (e + 4))
                return NULL;
            *n = length;
            found = base + at;
        }
        e += step;
    }
    return found;
}

/* Whether the second entry of the root is '..', whatever it leads to. */
static int
ck_root_good (void)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size), *b = xf_alloc (ck_fs.bs);
    const unsigned char *e = b;
    size_t from = 0;
    uint64_t at;
    int good = xf_inode (&ck_fs, 2, inode) == 0 && (at = xf_file_block (&ck_fs, inode, 0)) != 0 && xf_read (&ck_fs, at, b) == 0
               && ck_entry (b, ck_fs.bs, &from, &e) && ck_entry (b, ck_fs.bs, &from, &e) && e[6] == 2 && e[8] == '.' && e[9] == '.';

    free (inode);
    free (b);
    return good;
}

/* The path of directory NUMBER, from what is on the disk. */
static void
ck_path_of (uint32_t number, char *to, size_t size, int depth)
{
    unsigned char *inode;
    struct ck_seek up = { .first = 1 }, down = { .want = number, .first = 1 };
    size_t n;

    if (number == 2)
    {
        snprintf (to, size, ck_root_good () ? "/" : "...");
        return;
    }
    snprintf (to, size, "...");
    if (depth > 60 || number == 0 || number > ck_fs.inodes)
        return;
    inode = xf_alloc (ck_fs.inode_size);
    if (xf_inode (&ck_fs, number, inode) == 0 && (xf_g16 (inode) & 0170000) == 0040000)
        xg_walk (&ck_fs, inode, ck_seek_one, &up);
    {
        const struct ck_dir *known = ck_find_dir (number);

        if (known && known->parent)
            up.parent = known->parent;
    }
    if (up.parent && up.parent <= ck_fs.inodes && xf_inode (&ck_fs, up.parent, inode) == 0 && (xf_g16 (inode) & 0170000) == 0040000)
    {
        if (xf_g32 (inode + 32) & 0x10000000)
            for (int part = 0; part < 2 && !*down.name; part++)
            {
                size_t length, at = 0;
                const unsigned char *b = ck_inside (inode, part, &length), *e;

                while (b && ck_entry (b, length, &at, &e))
                    if (xf_g32 (e) == number && e[6])
                    {
                        snprintf (down.name, sizeof down.name, "%s", ck_name (e));
                        break;
                    }
            }
        else
            xg_walk (&ck_fs, inode, ck_seek_one, &down);
        ck_path_of (up.parent, to, size, depth + 1);
        n = strlen (to);
        if (*down.name)
            snprintf (to + n, size - n, "%s%s", n && to[n - 1] == '/' ? "" : "/", down.name);
        else
            snprintf (to + n, size - n, "%s<%u>", n && to[n - 1] == '/' ? "" : "/", number);
    }
    free (inode);
}

static const char *
ck_path (uint32_t number)
{
    static char text[4][4400];          /* one message has up to three */
    static int turn;
    char *to = text[turn = (turn + 1) % 4];

    if (number == 0)
        return "<The NULL inode>";
    if (!ck_find_dir (number) && number != 2)
    {
        snprintf (to, sizeof text[0], number < 11 ? "<%u>" : "...", number);
        return to;
    }
    ck_path_of (number, to, sizeof text[0], 0);
    return to;
}

/* The path of any inode: a file is looked for in all directories. */
static const char *
ck_any_path (uint32_t number)
{
    static char text[2][4700];
    static int turn;
    char *to = text[turn ^= 1];
    unsigned char *b;
    const unsigned char *e;

    if (number == 2 || ck_get (ck_dirs, number))
        return ck_path (number);
    b = xf_alloc (ck_fs.bs);
    snprintf (to, sizeof text[0], "<%u>", number);
    for (size_t i = 0; i < ck_npieces; i++)
    {
        size_t from = 0;

        if (ck_piece[i].at == 0 || xf_read (&ck_fs, ck_piece[i].at, b))
            continue;
        while (ck_entry (b, ck_fs.bs, &from, &e))
            if (xf_g32 (e) == number && e[6])
            {
                const char *in = ck_path (ck_piece[i].dir);

                snprintf (to, sizeof text[0], "%s%s%s", in, in[strlen (in) - 1] == '/' ? "" : "/", ck_name (e));
                free (b);
                return to;
            }
    }
    free (b);
    return to;
}

/* The name of an entry, with ^ and M- for what is not printed. */
static const char *
ck_name (const unsigned char *e)
{
    static char text[1200];
    char *to = text;

    for (int i = 0; i < e[6]; i++)
    {
        unsigned c = e[8 + i];

        if (c >= 128)
        {
            *to++ = 'M', *to++ = '-';
            c -= 128;
        }
        if (c < 32 || c == 127)
        {
            *to++ = '^';
            c ^= 64;
        }
        *to++ = (char) c;
    }
    *to = '\0';
    return text;
}

/* ---- the list of bad blocks: the "file" of inode 1 ---- */

struct ck_list { uint64_t *at; size_t n, room; };
static struct ck_list ck_bad, ck_bad_old;       /* as it is to be; blocks that the old one had, its map included */
static const char *ck_bad_file;                 /* -l, -L */
static int ck_bad_add, ck_bad_test, ck_bad_keep;        /* -l; -c; -k */
static int ck_bad_near;                         /* they may be read: copies are made of the files that have them */
static int ck_bad_write, ck_bad_store = -1;     /* the inode is to be written; what -c found, for another round */

static void
ck_list_add (struct ck_list *l, uint64_t at)
{
    if (l->n == l->room)
    {
        uint64_t *more = realloc (l->at, (l->room = l->room ? 2 * l->room : 256) * sizeof *more);

        if (more == NULL)
            ck_die ("out of memory");
        l->at = more;
    }
    l->at[l->n++] = at;
}

static int
ck_list_order (const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;

    return x < y ? -1 : x > y;
}

static void
ck_list_sort (struct ck_list *l)
{
    size_t to = 0;

    if (l->n)
        qsort (l->at, l->n, sizeof *l->at, ck_list_order);
    for (size_t i = 0; i < l->n; i++)
        if (i == 0 || l->at[i] != l->at[to - 1])
            l->at[to++] = l->at[i];
    l->n = to;
}

/* -l and -L: a number in each line. */
static void
ck_read_list (void)
{
    FILE *in = fopen (ck_bad_file, "re");
    char *line = NULL;
    size_t size = 0;

    if (in == NULL)
    {
        fflush (stdout);
        fprintf (stderr, "read_bad_blocks_file: %s while trying to open %s\n", strerror (errno), ck_bad_file);
        ck_exit (8);
    }
    while (getline (&line, &size, in) >= 0)
    {
        unsigned long long block;

        if (sscanf (line, "%llu", &block) != 1)
            continue;
        if (block > UINT32_MAX)
        {
            fflush (stdout);
            fprintf (stderr, "ext2fs_read_bb_FILE: %s while reading in list of bad blocks from file\n", strerror (EOVERFLOW));
            ck_exit (8);
        }
        if (block < ck_fs.first || block >= ck_fs.blocks)
            printf ("Bad block %llu out of range; ignored.\n", block);
        else
            ck_list_add (&ck_bad, block);
    }
    free (line);
    fclose (in);
}

/* -c: read the whole device, past the cache where that is possible. */
static void
ck_test_blocks (void)
{
    static const char start[] = "  0.00% done, 0:00 elapsed. (0/0/0 errors)";
    size_t bs = ck_fs.bs, many = 65536 / bs;
    uint64_t at;
    void *data;
    int fd;

    while (pread (ck_bad_store, &at, sizeof at, (off_t) (ck_bad.n * sizeof at)) == sizeof at)
        ck_list_add (&ck_bad, at);
    if (ck_bad.n)
    {   /* another round; the last one only says that it is whole */
        ck_bad.n--;
        return;
    }
    if (posix_memalign (&data, 65536, 65536))
        ck_die ("out of memory");
    if (!ck_preen)
    {
        fflush (stdout);
        fputs ("Checking for bad blocks (read-only test): ", stderr);
        fputs (start, stderr);
        for (size_t i = 0; i < sizeof start - 1; i++)
            fputc ('\b', stderr);
        fflush (stderr);
    }
    fd = open (ck_path_name, O_RDONLY | O_DIRECT | O_CLOEXEC);
    if (fd < 0)
        fd = open (ck_path_name, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        ck_die ("%s while opening %s", strerror (errno), ck_path_name);
    for (at = ck_fs.first; at < ck_fs.blocks; at += many - at % many)
    {
        size_t n = many - at % many;

        if (n > ck_fs.blocks - at)
            n = ck_fs.blocks - at;
        if (ck_signal)
            ck_cancel ();
        if (pread (fd, data, n * bs, (off_t) (at * bs)) == (ssize_t) (n * bs))
            continue;
        for (size_t i = 0; i < n; i++)
            if (pread (fd, data, bs, (off_t) ((at + i) * bs)) != (ssize_t) bs)
            {
                if (errno == EINVAL && fcntl (fd, F_GETFL) & O_DIRECT)
                {   /* not in pieces of this size: through the cache */
                    fcntl (fd, F_SETFL, fcntl (fd, F_GETFL) & ~O_DIRECT);
                    if (pread (fd, data, bs, (off_t) ((at + i) * bs)) == (ssize_t) bs)
                        continue;
                }
                ck_list_add (&ck_bad, at + i);
            }
    }
    close (fd);
    free (data);
    if (!ck_preen)
        fprintf (stderr, "done%*s\n", 49, "");
    for (size_t i = 0; i <= ck_bad.n; i++)
    {
        uint64_t one = i < ck_bad.n ? ck_bad.at[i] : 0;

        if (pwrite (ck_bad_store, &one, sizeof one, (off_t) (i * sizeof one)) != sizeof one)
            ck_die ("%s while keeping the list of bad blocks", strerror (errno));
    }
}

/* -c, -l and -L: the new list. It gets into the inode when pass 1 knows what is in use. */
static void
ck_new_list (void)
{
    if (!ck_bad_test && !ck_bad_file)
        return;
    if (ck_bad_test)
        ck_test_blocks ();
    else
        ck_read_list ();
    printf ("%s: Updating bad block inode.\n", ck_device);
    ck_bad_write = 1;
}

/* What the old list has. DATA: whether its blocks stay on the new one. */
static int
ck_old_list_run (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) logical, (void) block;
    for (uint32_t i = 0; i < count; i++)
        if (ck_place (at + i))
        {
            ck_list_add (&ck_bad_old, at + i);
            if (*(const int *) data && kind == XG_DATA)
                ck_list_add (&ck_bad, at + i);
        }
    return 0;
}

static int ck_in_heads (uint64_t);
static int ck_kept (uint64_t);

/* Bad block AT is a part of the filesystem itself. 1: it goes off the list; 2: the whole list goes. */
static int
ck_bad_in_heads (uint64_t at)
{
    const struct xf *x = &ck_fs;
    static const char last[] = "\nIf the block is really bad, the filesystem can not be fixed.\n",
                      more[] = "You can remove this block from the bad block list and hope\nthat the block is really OK.  But there are no guarantees.\n\n";
    uint64_t super, old, single;
    uint32_t count;

    for (uint32_t g = 0; g < x->groups; g++)
    {
        for (int field = GD_BLOCK_MAP; field <= GD_INODE_MAP; field += 4)
            if (at == xf_gd_block (x, g, field))
            {
                if (ck_ask (0, &ck_relocate, "Group %u's %s bitmap (%llu) is bad.  ", g, field == GD_BLOCK_MAP ? "block" : "inode", (unsigned long long) at) && !ck_no)
                {
                    printf ("%s: A bitmap cannot be moved here.\n", ck_device);
                    ck_aborted ();
                }
                return 0;
            }
        if (at >= xf_gd_block (x, g, GD_TABLE) && at < xf_gd_block (x, g, GD_TABLE) + x->table_blocks)
            return g == 0 && at == xf_gd_block (x, 0, GD_TABLE) && ck_ask (0, &ck_clear_inode, "Bad block list says the bad block list inode is bad.  ") ? 2 : 0;
        xf_group_heads (x, g, &super, &old, &single, &count);
        if (g == 0 && at == x->first + (uint64_t) (x->first == 0 && x->bs == 1024))
            ck_say ("The primary superblock (%llu) is on the bad block list.\n", (unsigned long long) at);
        else if (g == 0 && ((old && at >= old && at < old + xf_old_descs (x)) || (single && at == single)))
            ck_say ("Block %llu in the primary group descriptors is on the bad block list\n", (unsigned long long) at);
        else if (super && at == super)
        {
            if (!ck_preen)
                printf ("Warning: Group %u's superblock (%llu) is bad.\n", g, (unsigned long long) at);
            return 0;
        }
        else if ((old && at >= old && at < old + xf_old_descs (x)) || (single && at == single))
        {
            if (!ck_preen)
                printf ("Warning: Group %u's copy of the group descriptors has a bad block (%llu).\n", g, (unsigned long long) at);
            return 0;
        }
        else
            continue;
        return ck_ask (0, &ck_clear, "%s%s", last, ck_preen ? "" : more);
    }
    ck_say ("Programming error?  block #%llu claimed for no reason in process_bad_block.\n", (unsigned long long) at);
    return 0;
}

/* The list is known, also what is not changed by -c or -l: its blocks are in use. */
static void
ck_claim_bad (void)
{
    size_t to = 0;
    uint64_t last = UINT64_MAX;

    ck_list_sort (&ck_bad);
    ck_claiming = 1;
    for (size_t i = 0; i < ck_bad.n; i++)
    {
        uint64_t at = ck_bad.at[i];
        int gone = 0;

        if (ck_in_heads (at) || ck_kept (at))
            gone = ck_bad_in_heads (at);
        else if (ck_cluster (at) != last)
        {
            ck_claim (at);
            last = ck_cluster (at);
        }
        if (gone == 2)
        {
            to = 0;
            ck_bad_write = 1;
            break;
        }
        if (gone)
            ck_bad_write = 1;
        else
            ck_bad.at[to++] = at;
    }
    ck_bad.n = to;
}

/* Whether unused inode NUMBER lies in a bad block. Beyond the part of a table that is in use nobody looks. */
static int
ck_unfit (uint32_t number)
{
    const struct xf *x = &ck_fs;
    uint32_t g = (number - 1) / x->group_inodes, i = (number - 1) % x->group_inodes;
    uint64_t at = xf_gd_block (x, g, GD_TABLE) + (uint64_t) i * x->inode_size / x->bs;

    if (ck_bad.n == 0 || bsearch (&at, ck_bad.at, ck_bad.n, sizeof at, ck_list_order) == NULL)
        return 0;
    return !xw_lazy (x) || (!(xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_INODE_UNINIT) && i < x->group_inodes - xf_gd_count (x, g, GD_UNUSED));
}

/* Before pass 5: no new file may get such an inode. */
static void
ck_keep_unfit (void)
{
    for (uint32_t i = 1; ck_bad.n && i <= ck_fs.inodes; i++)
        if (!ck_get (ck_inodes, i) && ck_unfit (i))
            ck_set (ck_inodes, i, 1);
}

static int
ck_use_run (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) data, (void) logical, (void) block;
    for (uint32_t i = 0; kind != XG_DATA && i < count; i++)
        ck_set (ck_used, ck_cluster (at + i), 1);
    return 0;
}

/* Pass 1 has seen all blocks that are in use: write the list. */
static void
ck_write_bad (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode;
    struct xw_map map;

    if (!ck_bad_write || ck_no)
        return;
    inode = xf_alloc (x->inode_size);
    if (xf_inode (x, 1, inode))
        ck_aborted ();
    for (size_t i = 0; i < ck_bad_old.n; i++)
        if (!ck_get (ck_used, ck_cluster (ck_bad_old.at[i])))
            xw_mark (&ck_w, ck_bad_old.at[i], 0);
    for (size_t i = 0; i < ck_bad.n; i++)
        xw_mark (&ck_w, ck_bad.at[i], 1);
    memset (inode + 40, 0, 60);
    xf_p32 (inode + 32, 0);
    xw_map_begin (&map, &ck_w, inode, x->first);
    for (size_t i = 0; i < ck_bad.n; i++)
        xw_map_put (&map, i, ck_bad.at[i]);
    xw_map_end (&map);
    if (ck_w.error)
        ck_die ("%s while writing the list of bad blocks", strerror (ck_w.error));
    xw_set_size (inode, (uint64_t) ck_bad.n * x->bs);
    xw_set_blocks (x, inode, ck_bad.n * x->ratio);
    xg_walk (x, inode, ck_use_run, NULL);
    ck_put (1, inode);
    free (inode);
    ck_wrote = ck_noted = 1;
}

/* ---- pass 1: the inodes ---- */

static int ck_in_heads (uint64_t);
static int ck_other_features (void);
static const char *ck_any_path (uint32_t);
static void ck_inside_wrong (uint32_t, const char *);

/* Attribute blocks: several inodes may have the same. */

struct ck_ea { uint64_t at; uint32_t count, said; uint64_t values; int wrong; };
static struct ck_ea *ck_ea;
static size_t ck_nea;
static size_t *ck_ea_slot, ck_ea_slots, ck_ea_entered;  /* by the block: the number in ck_ea, and one; 0: free */

static size_t
ck_ea_place (uint64_t at)
{
    return (size_t) (at * 0x9E3779B97F4A7C15u >> 20) & (ck_ea_slots - 1);
}
static int ck_ea_done;          /* the counts on the disk were compared */

static struct ck_ea *
ck_find_ea (uint64_t at)
{
    if (ck_ea_slots)
        for (size_t i = ck_ea_place (at); ck_ea_slot[i]; i = (i + 1) & (ck_ea_slots - 1))
            if (ck_ea[ck_ea_slot[i] - 1].at == at)
                return ck_ea + ck_ea_slot[i] - 1;
    return NULL;
}

/* Number I is found by its block from now on. A place under its old block stays, and leads to nothing. */
static void
ck_ea_enter (size_t i)
{
    size_t at;

    if ((ck_ea_entered + 1) * 2 > ck_ea_slots)
    {
        free (ck_ea_slot);
        ck_ea_slots = ck_ea_slots ? ck_ea_slots * 2 : 256;
        ck_ea_slot = xf_alloc (ck_ea_slots * sizeof *ck_ea_slot);
        ck_ea_entered = 0;
        for (size_t k = 0; k < ck_nea; k++)
            if (k != i)
                ck_ea_enter (k);
    }
    for (at = ck_ea_place (ck_ea[i].at); ck_ea_slot[at]; at = (at + 1) & (ck_ea_slots - 1))
        ;
    ck_ea_slot[at] = i + 1;
    ck_ea_entered++;
}

struct ck_map
{
    uint32_t seen[2];           /* the last extent that was seen: its place in the file, its length */
    uint64_t seen_at;
    uint64_t begin, end;        /* of the last extent that is good; END is behind it */
    int deep;                   /* the levels of the map */
    uint32_t number;
    unsigned char *inode;
    int dir, regular, link, asked, clear, changed, stop, depth;
    unsigned long wrong;
    uint64_t blocks, last, before;      /* clusters counted; one more than the last logical block */
    uint64_t values;                    /* clusters of attributes in inodes of their own */
    uint64_t cluster;                   /* the last one, for bigalloc */
    uint64_t next_piece;                /* of a directory */
    int broken, levels, big;
    uint64_t nodes;                     /* blocks of the map itself */    uint64_t written;           /* like last, without the blocks that are only kept in reserve */
};

/* Until pass 1 has seen all inodes nobody knows whom a block belongs to: a damaged map can lead into the contents of
   another file. What is changed before is remembered, and ck_shared () looks whether somebody else has it, too. */
static uint64_t *ck_early_at;
static size_t ck_nearly;
static int ck_owners;           /* all is seen */

static void
ck_early (uint64_t at, const unsigned char *b)
{
    if (!ck_owners && ck_nearly % 1024 == 0)
    {
        uint64_t *more = realloc (ck_early_at, (ck_nearly + 1024) * sizeof *more);

        if (more == NULL)
            ck_die ("out of memory");
        ck_early_at = more;
    }
    if (!ck_owners)
        ck_early_at[ck_nearly++] = at;
    xw_block (&ck_w, at, b);
}

/* The image asks for more than can be there: end before memory is taken for it. */
static void
ck_too_much (const char *what)
{
    printf ("%s: %s; this cannot be checked here.\n", ck_device, what);
    ck_invalid = 1;
    ck_aborted ();
}

/* The most blocks that a directory may have: 2 GB with the block size 1024. */
static uint64_t
ck_dir_most (void)
{
    return ck_fs.incompat & FI_LARGE_DIR ? UINT32_MAX : (uint64_t) 1 << (21 - (ck_fs.bs > 1024 ? __builtin_ctz (ck_fs.bs / 1024) : 0));
}

/* How many blocks a directory has by its size; never more than there are. */
static uint32_t
ck_dir_blocks (const unsigned char *inode)
{
    uint64_t n = xg_length (inode) / ck_fs.bs;

    n = n > ck_dir_most () ? ck_dir_most () : n;
    return (uint32_t) (n > ck_fs.blocks ? ck_fs.blocks : n);
}

/* A block of a directory that would make it too large, or the second one of a symbolic link. 1: it has to go. */
static int
ck_dir_big (struct ck_map *m, uint64_t logical, uint64_t at)
{
    if (m->link ? logical == 0 : !m->dir || logical < ck_dir_most ())
        return 0;
    if (!m->big)
    {
        m->big = ck_ask (0, &ck_truncate, "Inode %u is too big.  ", m->number) ? 1 : -1;
        m->asked = 1;
        m->clear = m->big > 0;
    }
    ck_say ("Block #%llu (%llu) causes %s to be too big.  %s.\n", (unsigned long long) logical + (xf_g32 (m->inode + 32) & 0x80000 ? 1 : 0), (unsigned long long) at,
            m->link ? "symlink" : "directory", m->big > 0 ? "CLEARED" : "IGNORED");
    return 1;
}

/* Whether BLOCK may belong to a file. 1: it was taken out. */
static int
ck_bad_block (struct ck_map *m, uint64_t block, const char *what, long long logical)
{
    if (ck_place (block))
        return 0;
    if (!m->asked)
    {
        m->clear = m->number == 1 ? ck_ask (0, &ck_clear, "Bad block inode has illegal block(s).  ") : ck_ask (0, &ck_clear, "Inode %u has illegal block(s).  ", m->number);
        m->asked = 1;
    }
    if (m->number == 1)
        what ? ck_say ("Illegal %s (%llu) in bad block inode.  %s.\n", what, (unsigned long long) block, m->clear ? "CLEARED" : "IGNORED")
             : ck_say ("Illegal block #%lld (%u) in bad block inode.  %s.\n", logical, (uint32_t) block, m->clear ? "CLEARED" : "IGNORED");
    else if (what)
        ck_say ("Illegal %s (%llu) in inode %u.  %s.\n", what, (unsigned long long) block, m->number, m->clear ? "CLEARED" : "IGNORED");
    else
        ck_say ("Illegal block #%lld (%u) in inode %u.  %s.\n", logical, (uint32_t) block, m->number, m->clear ? "CLEARED" : "IGNORED");
    return 1;
}

static void
ck_add_piece (uint32_t dir, uint32_t logical, uint64_t at)
{
    if (ck_npieces % 1024 == 0 || ck_npieces >= ck_piece_room)
    {
        struct ck_piece *more = realloc (ck_piece, (ck_npieces + 1025) * sizeof *more);

        if (more == NULL)
            ck_die ("out of memory");
        ck_piece = more;
        ck_piece_room = ck_npieces + 1025;
    }
    ck_piece[ck_npieces++] = (struct ck_piece) { dir, logical, at };
}

/* Is this one of the blocks behind a copy of the descriptors that are kept for
   more of them? Inode 7 has these and no others. */
static int
ck_kept_block (uint64_t block)
{
    struct xf *x = &ck_fs;
    uint32_t group = (uint32_t) ((block - x->first) / x->group_blocks);
    uint64_t at = block - xf_group_first (x, group);

    return xf_has_super (x, group) && at > x->desc_blocks && at <= x->desc_blocks + xf_g16 (x->sb + SB_RESERVED_GDT);
}

static void
ck_note (struct ck_map *m, uint64_t at, uint64_t logical, int data)
{
    uint64_t c = ck_cluster (at);

    if (data)
    {
        if (m->before && at != m->before + 1 && logical)
            m->broken = 1;
        m->before = at;
        if (logical + 1 > m->last)
            m->last = logical + 1;
        if (m->dir)
        {
            for (uint64_t k = m->next_piece; k < logical; k++)
            {   /* holes; each of them gets a block of its own */
                if (++ck_holes > 65536 || ck_holes > ck_fs.blocks)
                    ck_too_much ("The directories have more holes than there are blocks to fill them");
                ck_add_piece (m->number, (uint32_t) k, 0);
            }
            m->next_piece = logical + 1;
            ck_add_piece (m->number, (uint32_t) logical, at);
        }
    }
    if (ck_fs.ratio > 1 && m->number != 7 && m->blocks && m->cluster == c)
        return;
    m->cluster = c;
    m->blocks++;
    if (m->number != 7 || ck_kept_block (at))
        ck_claim (at);
}

/* Block AT of the list's own map is something else, too: a bad block, or it belongs to the filesystem. */
static struct xw_bits ck_bad_map, ck_bad_seen;  /* the blocks of the map; what they list */
static int ck_bad_corrupt;

static int
ck_bad_twice (struct ck_map *m, unsigned char *slot, uint32_t at)
{
    if (!m->asked)
    {
        m->clear = ck_ask (0, &ck_clear, "Bad block inode has illegal block(s).  ");
        m->asked = 1;
    }
    if (ck_in_heads (at) || ck_kept (at))
        ck_say ("Bad block inode has an indirect block (%u) that conflicts with\nfilesystem metadata.  %s.\n", at, m->clear ? "CLEARED" : "IGNORED");
    else
        ck_say ("Bad block %u used as bad block inode indirect block.  %s.\n", at, m->clear ? "CLEARED" : "IGNORED");
    ck_bad_corrupt = 1;
    if (!m->clear)
        return 0;
    xf_p32 (slot, 0);
    return 1;
}

/* A block of numbers of the old map. *AT is cleared when it goes. */
static int
ck_old (struct ck_map *m, unsigned char *slot, int level, uint64_t logical)
{
    static const char *const names[] = { NULL, "indirect block", "double indirect block", "triple indirect block" };
    uint64_t per = ck_fs.bs / 4, span = 1;
    uint32_t at = xf_g32 (slot);
    unsigned char *b;
    char doing[60];
    int changed = 0, r;

    if (at == 0)
        return 0;
    if (ck_bad_block (m, at, names[level], (long long) logical))
    {
        if (!m->clear)
            return 0;
        xf_p32 (slot, 0);
        return 1;
    }
    if (level == 0 || m->link)
    {
        if (ck_dir_big (m, logical, at))
        {
            if (m->big < 0)
                return 0;
            xf_p32 (slot, 0);
            return 1;
        }
        if (m->number == 1)
        {
            if (xw_bits_get (&ck_bad_map, at))
                return ck_bad_twice (m, slot, at);
            ck_list_add (&ck_bad, at);
            xw_bits_set (&ck_bad_seen, at);
            return 0;
        }
        ck_note (m, at, logical, 1);
        return 0;
    }
    if (++m->nodes > ck_fs.blocks)
        ck_too_much ("The map of an inode goes in circles");
    if (m->number == 1)
    {
        if (ck_in_heads (at) || ck_kept (at) || xw_bits_get (&ck_bad_map, at) || xw_bits_get (&ck_bad_seen, at))
            return ck_bad_twice (m, slot, at);
        xw_bits_set (&ck_bad_map, at);
    }
    if (m->number != 7 && ck_in_heads (at))
    {
        if (m->number < 11)
        {   /* to repair this means to guess */
            printf ("Inode %u: %s %u is part of the filesystem's own data; this cannot be repaired here.\n", m->number, names[level], at);
            ck_invalid = 1;
            if (ck_no)
                return 0;
            ck_changed = 1;
            ck_aborted ();
        }
        if (!m->asked)
        {
            m->clear = ck_ask (0, &ck_clear, "Inode %u has illegal block(s).  ", m->number);
            m->asked = 1;
        }
        ck_say ("Inode %u: %s %u is part of the filesystem's own data.  %s.\n", m->number, names[level], at, m->clear ? "CLEARED" : "IGNORED");
        if (m->clear)
        {
            xf_p32 (slot, 0);
            return 1;
        }
        return 0;
    }
    if (level > m->levels)
        m->levels = level;
    m->blocks++;
    ck_claim (at);
    m->before = at;
    b = xf_alloc (ck_fs.bs);
    snprintf (doing, sizeof doing, "reading indirect blocks of inode %u", m->number);
    ck_doing = doing;
    r = xf_read (&ck_fs, at, b);
    ck_doing = NULL;
    if (r == 0)
    {
        for (int i = 1; i < level; i++)
            span *= per;
        for (uint64_t i = 0; i < per; i++)
            changed |= ck_old (m, b + i * 4, level - 1, logical + i * span);
        if (changed && !ck_no)
            ck_early (at, b);
    }
    free (b);
    return 0;
}

/* Take entry I out of a node of extents. */
static void
ck_cut (unsigned char *node, uint32_t i)
{
    uint32_t n = xf_g16 (node + 2);

    memmove (node + 12 * (i + 1), node + 12 * (i + 2), 12 * (n - i - 1));
    memset (node + 12 * n, 0, 12);
    xf_p16 (node + 2, n - 1);
}

/* Does the checksum of this block of a map agree? */
static int
ck_extent_sum (const struct ck_map *m, const unsigned char *node)
{
    unsigned char *copy;
    int same;

    if (!(ck_fs.ro_compat & FR_CSUM))
        return 1;
    copy = xf_alloc (ck_fs.bs);
    memcpy (copy, node, ck_fs.bs);
    xw_extent_csum (&ck_fs, m->number, m->inode, copy);
    same = memcmp (copy, node, ck_fs.bs) == 0;
    free (copy);
    return same;
}

#define CK_NO_LIMIT UINT64_MAX

/* Where the extents below the entry E of an index begin: what stands in front of
   it has to end there. The entry itself may be the wrong one. */
static uint64_t
ck_extents_until (const unsigned char *e, int depth)
{
    uint64_t at = xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32, start = xf_g32 (e);
    unsigned char *b;

    if (!ck_place (at))
        return CK_NO_LIMIT;
    b = xf_alloc (ck_fs.bs);
    if (xf_read (&ck_fs, at, b) || xf_g16 (b) != 0xF30A || xf_g16 (b + 2) == 0 || (int) xf_g16 (b + 6) != depth)
        start = CK_NO_LIMIT;
    else if (xf_g32 (b + 12) > start)
        start = xf_g32 (b + 12);
    free (b);
    return start;
}

/* Whether the entries of a block of the map make sense at level DEPTH: in
   order, and on the filesystem. Those of another level do not. */
static int
ck_fits_level (const unsigned char *b, int depth)
{
    uint64_t next = 0;

    for (uint32_t i = 1; i <= xf_g16 (b + 2); i++)
    {
        const unsigned char *e = b + 12 * i;
        uint32_t count = depth ? 1 : xf_g16 (e + 4) > 32768 ? xf_g16 (e + 4) - 32768u : xf_g16 (e + 4);
        uint64_t at = depth ? xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32 : xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32;

        if (count == 0 || xf_g32 (e) < next || !ck_place (at) || !ck_place (at + count - 1))
            return 0;
        next = (uint64_t) xf_g32 (e) + count;
    }
    return 1;
}

static int
ck_extents (struct ck_map *m, unsigned char *node, size_t size, int depth, uint64_t from, uint64_t limit)
{
    int changed = 0;
    uint64_t next = from, end = m->regular ? (xg_length (m->inode) + ck_fs.bs - 1) / ck_fs.bs : CK_NO_LIMIT;    /* of the file */

    for (uint32_t i = 0; i < xf_g16 (node + 2); i++)
    {
        unsigned char *e = node + 12 * (i + 1);
        uint32_t behind = xf_g16 (node + 2) - 1 - i;
        uint32_t logical = xf_g32 (e), count = depth ? 1 : xf_g16 (e + 4), raw = count;
        uint64_t at = depth ? xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32 : xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32;
        const char *wrong = NULL;

        if (count > 32768)
            count -= 32768;
        if (depth == 0)
        {
            m->seen[0] = logical;
            m->seen[1] = count;
            m->seen_at = at;
        }
        if (depth == 0 && (raw == 0 || !ck_place (at) || !ck_place (at + count - 1)))
            wrong = "an invalid extent";
        else if (depth == 0 && logical < next)
            wrong = logical >= m->begin ? "a duplicate extent" : "an out of order extent";
        else if (depth == 0 && ((uint64_t) logical + count > limit || (uint64_t) logical + count > UINT32_MAX))
            wrong = "an extent beyond the end";
        else if (depth == 0 && behind && xf_g32 (e + 12) > logical && xf_g32 (e + 12) < (uint64_t) logical + count
                 && ((uint64_t) logical + count > end
                     || (behind > 1 && xf_g32 (e + 24) > xf_g32 (e + 12) && xf_g32 (e + 24) < (uint64_t) logical + count)))
            wrong = "an extent beyond the end"; /* too long: it covers several behind it, or leads out of the file */
        else if (depth == 0 && behind && xf_g32 (e + 12) >= next && xf_g32 (e + 12) <= logical
                 && ((behind > 1 && xf_g32 (e + 24) <= logical) || (logical >= end && raw <= 32768)))
            wrong = "an out of order extent";   /* those behind it fit without it */
        else if (depth && !ck_place (at))
            wrong = "an invalid extent node";
        if (wrong)
        {
            int clear;

            if (depth)
                clear = ck_ask (0, &ck_clear, "Inode %u has an invalid extent node (blk %llu, lblk %u)\n", m->number, (unsigned long long) at, logical);
            else if (strstr (wrong, "beyond"))
                clear = ck_ask (0, &ck_clear, "Inode %u, end of extent exceeds allowed value\n\t(logical block %u, physical block %llu, len %u)\n", m->number, logical,
                                (unsigned long long) at, count);
            else if (strstr (wrong, "duplicate"))
                clear = ck_ask (0, &ck_clear, "Inode %u has a duplicate extent mapping\n\t(logical block %u, invalid physical block %llu, len %u)\n", m->number, logical,
                                (unsigned long long) at, count);
            else if (strstr (wrong, "order"))
                clear = ck_ask (0, &ck_clear, "Inode %u has out of order extents\n\t(invalid logical block %u, physical block %llu, len %u)\n", m->number, logical,
                                (unsigned long long) at, count);
            else
                clear = ck_ask (0, &ck_clear, "Inode %u has an invalid extent\n\t(logical block %u, invalid physical block %llu, len %u)\n", m->number, logical,
                                (unsigned long long) at, raw == 0 ? 0 : count);
            m->wrong++;
            if (clear)
            {
                ck_cut (node, i);
                changed = 1;
                i--;
            }
            continue;
        }
        if (depth == 0 && ck_dir_big (m, (uint64_t) logical + count - 1, at))
        {
            m->wrong++;
            if (m->big > 0)
            {
                ck_cut (node, i);
                changed = 1;
                i--;
            }
            continue;
        }
        if (depth == 0 && ck_fs.ratio > 1 && (at - ck_fs.first) % ck_fs.ratio != logical % ck_fs.ratio)
        {   /* the kernel frees whole clusters: it would take blocks from others */
            if (ck_ask (0, &ck_fix, "Inode %u logical block %u (physical block %llu) violates cluster allocation rules.\n", m->number, logical, (unsigned long long) at))
            {
                printf ("%s: Blocks that lie wrong in their cluster (bigalloc) cannot be moved here.\n", ck_device);
                ck_invalid = 1;
                ck_aborted ();
            }
            ck_failed |= !ck_no;
        }
        if (depth && ++m->nodes > ck_fs.blocks)
            ck_too_much ("The map of an inode goes in circles");
        if (depth == 0)
        {
            for (uint32_t k = 0; k < count; k++)
                ck_note (m, at + k, (uint64_t) logical + k, 1);
            if (raw <= 32768 && (uint64_t) logical + count > m->written)
                m->written = (uint64_t) logical + count;
            m->begin = logical;
            next = m->end = (uint64_t) logical + count;
        }
        else
        {
            unsigned char *b = xf_alloc (ck_fs.bs);
            int bad = xf_read (&ck_fs, at, b) || xf_g16 (b) != 0xF30A || xf_g16 (b + 2) == 0 || xf_g16 (b + 2) > xf_g16 (b + 4)
                      || (uint32_t) (xf_g16 (b + 4) + 1) * 12 > ck_fs.bs || (uint32_t) (xf_g16 (b + 4) + 3) * 12 < ck_fs.bs - 12,
                other = !bad && (int) xf_g16 (b + 6) != depth - 1;

            bad |= other && !ck_fits_level (b, depth - 1);

            if (bad)
            {
                if (ck_ask (0, &ck_clear, "Inode %u has an invalid extent node (blk %llu, lblk %u)\n", m->number, (unsigned long long) at, logical))
                {
                    ck_cut (node, i);
                    changed = 1;
                    i--;
                }
                m->wrong++;
            }
            else
            {
                uint32_t start = xf_g32 (b + 12);
                int new;

                if (other)
                {   /* all in it is right but the number of its level: Debian's says nothing, and the kernel does not read it */
                    other = ck_ask (CK_PREEN, &ck_fix, "Inode %u extent block %llu says it is of level %u, should be %d.  ", m->number, (unsigned long long) at, xf_g16 (b + 6), depth - 1);
                    xf_p16 (b + 6, (uint32_t) (depth - 1));
                }

                if (depth > m->deep)
                    m->deep = depth;
                if (start != logical
                    && ck_ask (0, &ck_fix, "Interior extent node level %d of inode %u:\nLogical start %u does not match logical start %u at next level.  ",
                               m->deep - depth, m->number, logical, start))
                {
                    xf_p32 (e, start);
                    changed = 1;
                }
                m->end = next;
                new = ck_extents (m, b, ck_fs.bs, depth - 1, next, i + 1 < xf_g16 (node + 2) ? ck_extents_until (e + 12, depth - 1) : limit);
                next = m->end;
                if (other)
                    new = 1;
                else if (!new && !ck_extent_sum (m, b))
                {
                    int before = ck_changed;

                    new = ck_ask (0, &ck_fix, "Inode %u extent block passes checks, but checksum does not match extent\n"
                                  "\t(logical block %u, physical block %llu, len %u)\n", m->number, m->seen[0], (unsigned long long) m->seen_at, m->seen[1]);
                    ck_changed = before;        /* as Debian's: not worth a status */
                    ck_wrote |= new;
                }
                if (new && xf_g16 (b + 2) == 0)
                {   /* nothing is left in it */
                    ck_cut (node, i);
                    changed = 1;
                    i--;
                }
                else
                {
                    m->blocks++;
                    ck_claim (at);
                    if (new && xf_g32 (e) != xf_g32 (b + 12))
                    {   /* the first one went */
                        xf_p32 (e, xf_g32 (b + 12));
                        changed = 1;
                    }
                    if (new && !ck_no)
                    {
                        xw_extent_csum (&ck_fs, m->number, m->inode, b);
                        ck_early (at, b);
                    }
                }
            }
            free (b);
        }
    }
    (void) size;
    return changed;
}

/* The bytes of an attribute area that something lies in already. 0: they were free, and are taken now. */
static int
ck_ea_take (unsigned char *taken, size_t size, size_t at, size_t n)
{
    if (at > size || n > size - at)
        return 1;
    for (size_t i = at; i < at + n; i++)
        if (taken[i])
            return 1;
    memset (taken + at, 1, n);
    return 0;
}

/* The hash of an attribute: the name, then the words of the value as they lie there. PLAIN: the
   bytes of the name count as signed, as some kernels had it. */
static uint32_t
ck_ea_hash (const unsigned char *entry, const unsigned char *value, size_t size, int plain)
{
    uint32_t h = 0;

    for (size_t i = 0; i < entry[0]; i++)
        h = h << 5 ^ h >> 27 ^ (plain ? (uint32_t) (int32_t) (signed char) entry[16 + i] : entry[16 + i]);
    for (size_t i = 0; i < size; i += 4)
        h = h << 16 ^ h >> 16 ^ xf_g32 (value + i);
    return h;
}

/* Attributes with values in inodes of their own (ea_inode). Such an inode has a flag, no name and
   one link; the hash of its contents is kept as atime, and how many attributes use it as ctime and
   version. An old form (of Lustre) has the number of its only user as mtime. Its size counts for
   each inode that uses it. */

static uint32_t *ck_uses;       /* by number, how many attributes lie in the inode; NULL: none do */
static int ck_with_values;      /* there are attributes of this kind */
static unsigned char *ck_table; /* the piece of the inode table that pass 1 has read */
static uint32_t ck_table_first, ck_table_n;

static uint64_t
ck_uses_said (const unsigned char *inode)
{
    return (uint64_t) xf_g32 (inode + 12) << 32 | xf_g32 (inode + 36);
}

/* Whether ENTRY of the inode NUMBER, OWNER belongs to the value in VALUE. 2: by the old form only. */
static int
ck_value_fits (const unsigned char *entry, uint32_t number, const unsigned char *owner, const unsigned char *value)
{
    uint32_t hash = xf_g32 (entry + 12);

    if (hash == ck_ea_hash (entry, value + 8, 4, 0) || hash == ck_ea_hash (entry, value + 8, 4, 1))
        return 1;
    return xf_g32 (value + 16) == number && xf_g32 (value + 100) == xf_g32 (owner + 100) ? 2 : 0;
}

/* Whether INODE holds the value of an attribute, whatever its mode says: it has the hash of its contents. */
static int
ck_value_whole (const unsigned char *inode)
{
    uint64_t size = xg_length (inode);
    unsigned char *copy, *b;
    uint32_t crc = ck_fs.seed;
    int good = xf_g32 (inode + 32) & 0x200000 && xf_g16 (inode + 26) == 1 && xf_g32 (inode + 104) == 0 && size && size <= 65536;

    if (!good)
        return 0;
    copy = xf_alloc (ck_fs.inode_size);
    b = xf_alloc (ck_fs.bs);
    memcpy (copy, inode, ck_fs.inode_size);
    xf_p16 (copy, 0100600);
    for (uint64_t i = 0; good && i * ck_fs.bs < size; i++)
    {
        uint64_t at = xf_file_block (&ck_fs, copy, i), part = size - i * ck_fs.bs;

        good = at && ck_place (at) && xf_read (&ck_fs, at, b) == 0;
        if (good)
            crc = xf_crc (crc, b, part < ck_fs.bs ? (size_t) part : ck_fs.bs);
    }
    good = good && crc == xf_g32 (inode + 8);
    free (copy);
    free (b);
    return good;
}

/* VALUE is inode AT, a sound value but for its mode. 1: it is put right. */
static int
ck_value_mode (uint32_t at, unsigned char *value)
{
    if (!ck_ask (0, &ck_fix, "Extended attribute inode %u is not a regular file.  ", at))
        return 0;
    xf_p16 (value, 0100000 | (xf_g16 (value) & 0777));
    return 1;
}

/* Write inode AT of a value, also where pass 1 has read it already. */
static void
ck_put_value (uint32_t at, unsigned char *value)
{
    ck_put (at, value);
    if (at >= ck_table_first && at - ck_table_first < ck_table_n)
        memcpy (ck_table + (size_t) (at - ck_table_first) * ck_fs.inode_size, value, ck_fs.inode_size);
}

/* The value of ENTRY is in an inode of its own. 1: the attributes are to go. */
static int
ck_value (uint32_t number, const unsigned char *owner, const unsigned char *entry, uint64_t *clusters)
{
    uint32_t at = xf_g32 (entry + 4), flags;
    unsigned char *value = xf_alloc (ck_fs.inode_size);
    uint64_t cluster = ck_fs.cluster;
    int fits, drop = 0;

    ck_with_values = 1;
    if (at < ck_own || at > ck_fs.inodes || xf_inode (&ck_fs, at, value))
    {
        drop = ck_ask (CK_PREEN, &ck_clear, "Inode %u has illegal extended attribute value inode %u.\n", number, at);
        goto done;
    }
    flags = xf_g32 (value + 32);
    fits = ck_value_fits (entry, number, owner, value);
    if ((xf_g16 (value) & 0170000) != 0100000 && fits == 1 && ck_value_whole (value) && ck_value_mode (at, value))
        ck_put_value (at, value);
    /* What holds a value but is damaged itself is not given up without a question. */
    if (xf_g16 (value + 26) == 0 || (xf_g16 (value) & 0170000) != 0100000 || (!(flags & 0x200000) && !fits))
        drop = ck_ask (flags & 0x200000 ? 0 : CK_PREEN, &ck_clear, "Inode %u has illegal extended attribute value inode %u.\n", number, at);
    else if (!(flags & 0x200000) && !ck_ask (CK_PREEN, &ck_fix, "EA inode %u for parent inode %u missing EA_INODE flag.\n ", at, number))
        drop = ck_ask (CK_PREEN, &ck_clear, "Inode %u has invalid extended attribute. EA inode %u missing EA_INODE flag.\n", number, at);
    else if (!fits)
        drop = ck_ask (CK_PREEN, &ck_clear, "Extended attribute in inode %u has a hash (%u) which is invalid\n", number, xf_g32 (entry + 12));
    else
    {
        if (!(flags & 0x200000))
        {
            xf_p32 (value + 32, flags | 0x200000);
            ck_put_value (at, value);
        }
        if (fits == 1)
            *clusters += (xf_g32 (entry + 8) + cluster - 1) / cluster;
    }
done:
    free (value);
    return drop;
}

/* Count the values that the attributes in AREA lead to. */
static void
ck_uses_in (const unsigned char *area, size_t size)
{
    for (size_t at = 0; size - at >= 20 && xf_g32 (area + at);)
    {
        size_t own = (16 + (size_t) area[at] + 3) & ~(size_t) 3;
        uint32_t value = xf_g32 (area + at + 4);

        if (own > size - at)
            break;
        if (value >= ck_own && value <= ck_fs.inodes && ck_uses[value] < UINT32_MAX)
            ck_uses[value]++;
        at += own;
    }
}

/* Read all inodes in use again and count the attributes that lie in others: some that were
   seen before are gone by now. */
static void
ck_count_uses (int early)
{
    struct xf *x = &ck_fs;
    size_t chunk = 1024;
    struct xw_bits seen;
    unsigned char *table, *b;

    if (!ck_with_values && !early)
        return;
    free (ck_uses);
    ck_uses = calloc ((size_t) x->inodes + 1, sizeof *ck_uses);
    if (ck_uses == NULL)
        ck_die ("out of memory");
    xw_bits_begin (&seen, x->blocks);
    table = xf_alloc (chunk * x->inode_size);
    b = xf_alloc (x->bs);
    for (uint32_t g = 0; g < x->groups; g++)
        for (uint32_t i = 0; i < x->group_inodes && !(xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_INODE_UNINIT); i += (uint32_t) chunk)
        {
            uint32_t part = x->group_inodes - i < chunk ? x->group_inodes - i : (uint32_t) chunk;

            if (xf_pread (x->fd, table, (size_t) part * x->inode_size, x->base + xf_gd_block (x, g, GD_TABLE) * x->bs + (uint64_t) i * x->inode_size))
                ck_aborted ();
            for (uint32_t k = 0; k < part; k++)
            {
                const unsigned char *inode = table + (size_t) k * x->inode_size;
                uint32_t extra = x->inode_size > 128 ? xf_g16 (inode + 128) : 0;
                uint64_t file = xf_g32 (inode + 104) | (x->incompat & FI_64BIT ? (uint64_t) xf_g16 (inode + 118) << 32 : 0);

                if (early ? xf_g16 (inode) == 0 || (!xf_bit (xw_inode_map (&ck_w, g), i + k) && (xf_g16 (inode + 26) == 0 || xf_g32 (inode + 20)))
                    : !ck_get (ck_inodes, g * x->group_inodes + i + k + 1))
                    continue;
                if (extra && extra % 4 == 0 && 128 + extra + 8 <= x->inode_size && xf_g32 (inode + 128 + extra) == 0xEA020000)
                    ck_uses_in (inode + 132 + extra, x->inode_size - 132 - extra);
                if (file && ck_place (file) && !xw_bits_get (&seen, file))
                {   /* a block that several have counts once */
                    xw_bits_set (&seen, file);
                    if (xf_read (x, file, b) == 0 && xf_g32 (b) == 0xEA020000)
                        ck_uses_in (b + 32, x->bs - 32);
                }
            }
        }
    xw_bits_free (&seen);
    free (table);
    free (b);
}

/* The attributes in AREA, SIZE bytes; those of BLOCK, or in inode NUMBER itself when that is 0.
   The first is at FIRST, the offsets count from AREA. VALUES gets the clusters of those that lie
   in inodes of their own. 1: they are to go. When only the inode of a value is damaged, just that
   attribute is taken out of AREA, and CUT set. */
static int
ck_attributes (uint32_t number, const unsigned char *owner, uint64_t block, unsigned char *area, size_t size, size_t first, uint64_t *values, int *cut)
{
    unsigned char *taken = xf_alloc (size), *out = xf_alloc (size / 8 + 1);
    size_t at = first, left = size - first;
    int drop = 0, whole = 0;

#define CK_EA_BAD(what) (block ? ck_ask (0, &ck_clear, "Extended attribute block %llu is corrupt (%s).  ", (unsigned long long) block, what) \
                               : ck_ask (0, &ck_clear, "Inode %u extended attribute is corrupt (%s).  ", number, what))
    memset (taken, 1, first);
    while (size - at >= 4 && xf_g32 (area + at))
    {
        const unsigned char *entry = area + at;
        size_t own = (16 + (size_t) entry[0] + 3) & ~(size_t) 3, offset, length;
        uint32_t inode, hash;

        if (ck_ea_take (taken, size, at, own))
        {
            drop = CK_EA_BAD ("allocation collision");
            goto done;
        }
        left -= own < left ? own : left;
        if (block && entry[1] == 0)
        {
            drop = CK_EA_BAD ("invalid name");
            break;
        }
        offset = xf_g16 (entry + 2);
        inode = xf_g32 (entry + 4);
        length = xf_g32 (entry + 8);
        hash = xf_g32 (entry + 12);
        if (inode)
        {
            if (!(ck_fs.incompat & FI_EA_INODE)
                && ck_ask (CK_PREEN, &ck_fix, "Inode %u references EA inode but superblock is missing EA_INODE feature\n", number))
            {
                ck_fs.incompat |= FI_EA_INODE;
                xf_p32 (ck_fs.sb + SB_INCOMPAT, ck_fs.incompat);
            }
            if (ck_value (number, owner, entry, values))
                out[at >> 3] |= (unsigned char) (1u << (at & 7));
        }
        else
        {
            size_t whole = (length + 3) & ~(size_t) 3;
            int inside;

            if (block && (length > size || offset > size - length))
            {
                drop = CK_EA_BAD ("invalid value");
                break;
            }
            if (!block && length > left)
            {
                drop = ck_ask (CK_PREEN, &ck_clear, "Extended attribute in inode %u has a value size (%u) which is invalid\n", number, (uint32_t) length);
                goto done;
            }
            inside = offset <= size && whole <= size - offset;
            if (length && ck_ea_take (taken, size, offset, whole))
                drop = CK_EA_BAD ("allocation collision");
            if (!drop && inside && (block || hash) && hash != ck_ea_hash (entry, area + offset, length, 0) && hash != ck_ea_hash (entry, area + offset, length, 1)
                && ck_ask (CK_PREEN, &ck_clear, "Extended attribute in inode %u has a hash (%u) which is invalid\n", number, hash))
                drop = 1;
            if (!block)
                left -= whole < left ? whole : left;
        }
        if (drop)
            break;
        at += own;
    }
    whole = size - at < 4 || xf_g32 (area + at) == 0;
    if (!drop && ck_ea_take (taken, size, at, 4))
    {
        drop = CK_EA_BAD ("allocation collision");
        whole = 0;
    }
#undef CK_EA_BAD
done:
    /* Damage that was answered with no: nothing is moved, as the entries lead nowhere. */
    for (size_t from = first, to = first; whole && !drop && from < size;)
    {   /* the values that lie in AREA stay where they are */
        size_t own = size - from >= 4 && xf_g32 (area + from) ? (16 + (size_t) area[from] + 3) & ~(size_t) 3 : 0;

        if (own == 0 || own > size - from)
        {
            drop = to == first && from > first;
            if (from > to)
                memset (area + to, 0, from - to);
            break;
        }
        if (xf_bit (out, (uint32_t) from))
            *cut = 1;
        else
        {
            memmove (area + to, area + from, own);
            to += own;
        }
        from += own;
    }
    free (out);
    free (taken);
    return drop;
}

/* The sum of an attribute block. */
static uint32_t
ck_ea_sum (uint64_t at, unsigned char *b)
{
    unsigned char id[8];
    uint32_t had = xf_g32 (b + 16), sum;

    xf_p32 (b + 16, 0);
    xf_p64 (id, at);
    sum = xf_crc (xf_crc (ck_fs.seed, id, 8), b, ck_fs.bs);
    xf_p32 (b + 16, had);
    return sum;
}

/* The largest size of a file, with extents or with the old map. */
static uint64_t
ck_most (int extents)
{
    uint64_t per = ck_fs.bs / 4, blocks = 12 + per + per * per + per * per * per;

    return (extents || blocks > UINT32_MAX ? (uint64_t) UINT32_MAX + 1 : blocks) * ck_fs.bs;
}

/* The map of the blocks of an inode in use. 1: the inode is to go. */
static int
ck_blocks (struct ck_map *m)
{
    unsigned char *inode = m->inode, *map = inode + 40;
    uint32_t flags = xf_g32 (inode + 32);
    uint64_t have, want, size = xg_length (inode), file = xf_g32 (inode + 104) | (uint64_t) xf_g16 (inode + 118) << 32, unit;
    int odd = (file && !(ck_fs.incompat & FI_64BIT) && file >> 32) || (file && !ck_place (file)) || (m->dir && size >> 32 && !(ck_fs.incompat & FI_LARGE_DIR))
              || (!(ck_fs.ro_compat & FR_HUGE_FILE) && xf_g16 (inode + 116)) || xf_g32 (inode + 112);

    if (odd)
    {   /* pass 2 tells it with the name */
        ck_set (ck_odd, m->number, 1);
        if (!(ck_fs.incompat & FI_64BIT))
            file &= 0xffffffff;
        if (m->dir)
            size &= 0xffffffff;
        if (!ck_place (file))
            file = 0;
    }
    if (file && ck_fs.compat & FC_EXT_ATTR)
    {
        unsigned char *b = xf_alloc (ck_fs.bs);
        struct ck_ea *a = ck_get (ck_used, ck_cluster (file)) ? ck_find_ea (file) : NULL, *more;
        int good = 1, drop = 0, cut = 0;
        uint64_t values = 0;

        if (a)
            ;                           /* another inode has it, too: it was looked at */
        else if (xf_read (&ck_fs, file, b) || xf_g32 (b) != 0xEA020000 || ck_in_heads (file))
        {
            good = 0;
            drop = ck_ask (0, &ck_clear, "Inode %u has a bad extended attribute block %llu.  ", m->number, (unsigned long long) file);
        }
        else if (xf_g32 (b + 8) != 1)
        {
            drop = ck_ask (0, &ck_clear, "Extended attribute block %llu has h_blocks > 1.  ", (unsigned long long) file);
            good = 0;
        }
        else
            drop = ck_attributes (m->number, inode, file, b, ck_fs.bs, 32, &values, &cut);
        if (cut && !drop)
        {
            xf_p32 (b + 12, 0);         /* the hash of all of them: none, so the kernel shares it with nobody else */
            if (ck_fs.ro_compat & FR_CSUM)
                xf_p32 (b + 16, ck_ea_sum (file, b));
            ck_early (file, b);
        }
        if (!a && good && !drop && ck_fs.ro_compat & FR_CSUM && xf_g32 (b + 8) == 1 && xf_g32 (b + 16) != ck_ea_sum (file, b)
            && ck_ask (0, &ck_fix, "Inode %u extended attribute block %llu passes checks, but checksum does not match block.  ", m->number, (unsigned long long) file))
        {
            xf_p32 (b + 16, ck_ea_sum (file, b));
            ck_early (file, b);
        }
        if (drop)
        {
            xf_p32 (inode + 104, 0);
            xf_p16 (inode + 118, 0);
            m->changed = 1;
        }
        else if (good)
        {
            m->blocks++;
            m->values += a ? a->values : values;
            if (a)
                a->count++;             /* several may have the same */
            else
            {
                ck_claim (file);
                more = realloc (ck_ea, (ck_nea + 1) * sizeof *more);
                if (more == NULL)
                    ck_die ("out of memory");
                ck_ea = more;
                ck_ea[ck_nea++] = (struct ck_ea) { file, 1, xf_g32 (b + 4), values, 0 };
                ck_ea_enter (ck_nea - 1);
            }
        }
        else
        {   /* it stays: nobody else may have it */
            m->blocks++;
            if (!ck_in_heads (file))
                ck_claim (file);
        }
        free (b);
    }
    if (xg_mapped (&ck_fs, inode))
    {
        if (flags & 0x80000)
        {
            uint32_t depth = xf_g16 (map + 6);

            if (xf_g16 (map) != 0xF30A || xf_g16 (map + 4) < 2 || xf_g16 (map + 4) > 4 || xf_g16 (map + 2) > xf_g16 (map + 4) || depth > 5)
            {
                if (ck_ask (0, &ck_clear_inode, "Inode %u has corrupt extent header.  ", m->number))
                {
                    memset (map, 0, 60);
                    xf_p32 (inode + 32, flags & ~0x80000u);
                    m->changed = 1;
                    m->stop = 1;
                }
                m->blocks = 0;
                m->wrong++;
            }
            else
            {
                m->depth = (int) depth;
                m->changed |= ck_extents (m, map, 60, (int) depth, 0, CK_NO_LIMIT);
            }
        }
        else
        {
            uint64_t logical = 12, span = 1;

            m->depth = -1;
            for (int i = 0; i < 12; i++)
                m->changed |= ck_old (m, map + i * 4, 0, (uint64_t) i);
            for (int level = 1; level < 4; level++)
            {
                span *= ck_fs.bs / 4;
                m->changed |= ck_old (m, map + (11 + level) * 4, level, logical);
                logical += span;
            }
            m->written = m->last;
        }
    }
    if (m->asked && m->clear)
        m->changed = 1;
    if (m->number == 1)
        return 0;                       /* only the map counts */
    if (m->dir && m->last == 0 && m->number == 2 && !(flags & 0x10000000))
        ck_add_piece (2, 0, 0);
    else if (m->dir && m->last == 0 && !(flags & 0x10000000))
    {
        if (ck_ask (0, &ck_clear, "Inode %u is a zero-length directory.  ", m->number))
            return 1;
    }
    /* Blocks in reserve may lie behind the end (fallocate -n), and there fs-verity keeps its tree. */
    if ((m->dir && size != m->last * ck_fs.bs && !(flags & 0x10000000))
        || (m->regular && (size > ck_most (flags & 0x80000) || (m->written && size < (m->written - 1) * ck_fs.bs + (m->deep > 0) && (!m->wrong || m->changed)
                                                                   && !(flags & 0x100000))))
        || (m->regular && m->number == xf_g32 (ck_fs.sb + SB_JOURNAL_INODE) && ck_fs.compat & FC_HAS_JOURNAL && (size % ck_fs.bs || size > m->last * ck_fs.bs || size < 1024 * (uint64_t) ck_fs.bs)))
        if (ck_ask (CK_PREEN, &ck_fix, "Inode %u, i_size is %llu, should be %llu.  ", m->number, (unsigned long long) size, (unsigned long long) (m->last * ck_fs.bs)))
        {
            xw_set_size (inode, m->last * ck_fs.bs);
            m->changed = 1;
        }
    unit = ck_fs.ro_compat & FR_HUGE_FILE && flags & 0x40000 ? ck_fs.bs : 512;
    have = xf_g32 (inode + 28) | (ck_fs.ro_compat & FR_HUGE_FILE ? (uint64_t) xf_g16 (inode + 116) << 32 : 0);
    want = (m->blocks + m->values) * ck_fs.cluster / unit;
    if (have != want && ck_ask (CK_PREEN, &ck_fix, "Inode %u, i_blocks is %llu, should be %llu.  ", m->number, (unsigned long long) have, (unsigned long long) want))
    {
        xf_p32 (inode + 28, (uint32_t) want);
        xf_p16 (inode + 116, (uint32_t) (want >> 32));
        m->changed = 1;
    }
    return 0;
}

/* A directory that came later. */
static void
ck_insert_dir (uint32_t number, uint32_t parent)
{
    struct ck_dir *more = realloc (ck_dir, (ck_ndirs + 1) * sizeof *more);
    size_t i = ck_ndirs++;

    if (more == NULL)
        ck_die ("out of memory");
    ck_dir = more;
    for (; i && ck_dir[i - 1].number > number; i--)
        ck_dir[i] = ck_dir[i - 1];
    ck_dir[i] = (struct ck_dir) { number, parent, parent };
}

static void
ck_add_dir (uint32_t number)
{
    struct ck_dir *more = realloc (ck_dir, (ck_ndirs + 1) * sizeof *more);

    if (more == NULL)
        ck_die ("out of memory");
    ck_dir = more;
    ck_dir[ck_ndirs++] = (struct ck_dir) { number, number == 2 ? 2 : 0, 0 };
    ck_set (ck_dirs, number, 1);
}

/* Without a root folder nothing is repaired. */
static void
ck_no_root (void)
{
    puts ("\nCannot proceed without a root inode; this cannot be repaired here.");
    ck_invalid = 1;
    ck_aborted ();
}

/* The list of deleted files is damaged: asked once. */
static int
ck_orphans_broken (void)
{
    static int answer = -1;

    if (answer < 0)
        answer = ck_ask (0, &ck_fix, "Inodes that were part of a corrupted orphan linked list found.  ");
    return answer;
}

/* Whether a symbolic link leads somewhere: as many characters as it says. */
static int
ck_link_good (const unsigned char *inode)
{
    uint64_t size = xg_length (inode), at;
    uint32_t flags = xf_g32 (inode + 32);
    unsigned char *b;
    int good;

    if (size == 0 || flags & 0x1000 || size >= ck_fs.bs)
        return 0;
    if (flags & 0x800)
        return 1;                       /* encrypted: not looked at */
    if (flags & 0x10000000)
    {   /* 60 bytes in the map, the rest in the attribute */
        size_t n;
        const unsigned char *rest = ck_inside ((unsigned char *) inode, 1, &n);
        size_t head = strnlen ((const char *) inode + 40, 60);

        return rest == NULL || size == (head < 60 ? head : 60 + strnlen ((const char *) rest, n));
    }
    if (size < 60)
        return !(flags & 0x80000) && strnlen ((const char *) inode + 40, 60) == size;
    at = xg_mapped (&ck_fs, inode) ? xf_file_block (&ck_fs, inode, 0) : 0;
    if (!ck_place (at))
        return 0;
    b = xf_alloc (ck_fs.bs);
    good = xf_read (&ck_fs, at, b) == 0 && strnlen ((const char *) b, ck_fs.bs) == size;
    free (b);
    return good;
}

/* Follow the index of a directory from the N entries of 8 bytes at ENTRY; SEEN
   counts the blocks. Whether it is whole. The hashes themselves are only
   looked at for their order. */
static int
ck_index_part (uint32_t number, const unsigned char *inode, const unsigned char *block, size_t from, int levels, unsigned char *seen, uint32_t blocks)
{
    const unsigned char *entry = block + from;
    size_t room = ck_fs.bs - from;
    uint32_t limit = xf_g16 (entry), count = xf_g16 (entry + 2), before = 0;
    /* The kernel takes the limit only when it is what fits, one less with checksums. */
    int good = count && count <= limit && limit == room / 8 - (ck_fs.ro_compat & FR_CSUM ? 1 : 0);

    if (good && ck_fs.ro_compat & FR_CSUM)
    {
        const unsigned char *tail = entry + (size_t) limit * 8;
        unsigned char id[4], none[4] = { 0 };
        uint32_t crc;

        xf_p32 (id, number);
        good = (size_t) limit * 8 + 8 <= room;
        crc = xf_crc (xf_crc (ck_fs.seed, id, 4), inode + 100, 4);
        crc = xf_crc (crc, block, from + (size_t) count * 8);
        good = good && xf_crc (xf_crc (crc, tail, 4), none, 4) == xf_g32 (tail + 4);
    }

    for (uint32_t i = 0; good && i < count; i++)
    {
        uint32_t hash = i ? xf_g32 (entry + i * 8) : 0, block = xf_g32 (entry + i * 8 + 4) & 0x0fffffff;

        good = block && block < blocks && !seen[block] && hash >= before;
        before = hash;
        if (good)
            seen[block] = 1;
        if (good && levels)
        {
            unsigned char *b = xf_alloc (ck_fs.bs);
            uint64_t at = xf_file_block (&ck_fs, inode, block);

            good = ck_place (at) && xf_read (&ck_fs, at, b) == 0 && xf_g32 (b) == 0 && xf_g16 (b + 4) == (ck_fs.bs & 0xffff)
                   && ck_index_part (number, inode, b, 8, levels - 1, seen, blocks);
            free (b);
        }
    }
    return good;
}

/* The directory becomes one without an index: its blocks are names one after
   another, and those of the index are empty. */
static void
ck_drop_index (uint32_t number, unsigned char *inode)
{
    uint32_t blocks = ck_dir_blocks (inode), tail = ck_fs.ro_compat & FR_CSUM ? 12 : 0;
    unsigned char *b = xf_alloc (ck_fs.bs);

    for (uint32_t i = 0; i < blocks; i++)
    {
        uint64_t at = xf_file_block (&ck_fs, inode, i);
        size_t from = i ? 0 : 12;

        if (!ck_place (at) || xf_read (&ck_fs, at, b))
            continue;
        if (xf_g16 (b + from + 4) != ((ck_fs.bs - from) & 0xffff) || (i && xf_g32 (b)))
            continue;                   /* names */
        memset (b + from + (i ? 8 : 12), 0, ck_fs.bs - from - (i ? 8 : 12));
        xf_p16 (b + from + 4, ck_fs.bs - (uint32_t) from - tail);
        if (tail)
        {
            xf_p16 (b + ck_fs.bs - 12 + 4, 12);
            b[ck_fs.bs - 5] = 0xDE;
            xw_dir_csum (&ck_fs, number, inode, b);
        }
        if (!ck_no)
            ck_early (at, b);
    }
    free (b);
    xf_p32 (inode + 32, xf_g32 (inode + 32) & ~0x1000u);
}

/* Look at the index of a directory. 1: it was dropped. */
static int
ck_htree (uint32_t number, unsigned char *inode)
{
    unsigned char *b, *seen;
    uint32_t blocks = ck_dir_blocks (inode);
    uint64_t at;
    int drop, good;

    if (!(ck_fs.compat & FC_DIR_INDEX))
    {
        drop = ck_ask (CK_PREEN, &ck_index, "Inode %u has INDEX_FL flag set on filesystem without htree support.\n", number);
        if (drop)
            ck_drop_index (number, inode);
        return drop;
    }
    b = xf_alloc (ck_fs.bs);
    seen = xf_alloc (blocks + 1ul);
    at = xf_file_block (&ck_fs, inode, 0);
    if (!ck_place (at) || xf_read (&ck_fs, at, b) || xf_g32 (b + 24) || b[29] < 8)
        drop = ck_ask (CK_PREEN, &ck_index, "HTREE directory inode %u has an invalid root node.\n", number);
    else if (b[28] > 2 && b[28] != 6)
        drop = ck_ask (CK_PREEN, &ck_index, "HTREE directory inode %u has an unsupported hash version (%u)\n", number, b[28]);
    else if (b[31] & 1)
        drop = ck_ask (CK_PREEN, &ck_index, "HTREE directory inode %u uses an incompatible htree root node flag.\n", number);
    else if (b[30] > (ck_fs.incompat & FI_LARGE_DIR ? 2 : 1))
        drop = ck_ask (CK_PREEN, &ck_index, "HTREE directory inode %u has a tree depth (%u) which is too big\n", number, b[30]);
    else
    {
        good = b[29] == 8 && ck_index_part (number, inode, b, 32, b[30], seen, blocks);
        for (uint32_t i = 1; i < blocks && good; i++)
            good = seen[i];
        drop = !good && ck_ask (0, &ck_index, "Problem in HTREE directory inode %u: the index does not lead to every block once.\n", number);
    }
    free (seen);
    free (b);
    if (drop)
        ck_drop_index (number, inode);
    return drop;
}

/* Whether attributes stand from ENTRY to END without the one that an encrypted
   file has. 0 also when they are not in order. */
static int
ck_no_key_in (const unsigned char *entry, const unsigned char *end)
{
    while (end - entry >= 4 && xf_g32 (entry))
    {
        size_t size = 16 + ((entry[0] + 3u) & ~3u);

        if ((size_t) (end - entry) < size + 4 || (entry[0] == 1 && entry[1] == 9 && entry[16] == 'c'))
            return 0;
        entry += size;
    }
    return end - entry >= 4;
}

/* An encrypted file without the attribute that says how. What cannot be read is
   not counted as missing. */
static int
ck_without_key (const unsigned char *inode)
{
    uint64_t at = xf_g32 (inode + 104);
    int none = 1;

    if (ck_fs.inode_size >= 160 && xf_g16 (inode + 128) <= ck_fs.inode_size - 132u && xf_g32 (inode + 128 + xf_g16 (inode + 128)) == 0xEA020000)
        none = ck_no_key_in (inode + 128 + xf_g16 (inode + 128) + 4, inode + ck_fs.inode_size);
    if (ck_fs.incompat & FI_64BIT)
        at |= (uint64_t) xf_g16 (inode + 118) << 32;
    if (none && at)
    {
        unsigned char *b = xf_alloc (ck_fs.bs);

        none = ck_place (at) && xf_read (&ck_fs, at, b) == 0 && xf_g32 (b) == 0xEA020000 && ck_no_key_in (b + 32, b + ck_fs.bs);
        free (b);
    }
    return none;
}

/* Whether the first block of an inode of no sensible type begins with the
   names "." for itself and "..": it is a folder that lost its type. */
static int
ck_folder_inside (uint32_t number, const unsigned char *inode)
{
    unsigned char *b;
    uint64_t at = 0;
    int r;

    if (xf_g32 (inode + 32) & 0x10000000)
    {   /* the number of the folder above, and names that fill the rest */
        const unsigned char *names = inode + 44, *e;
        size_t next = 0;

        if (!(ck_fs.incompat & FI_INLINE) || xf_g32 (inode + 40) == 0 || xf_g32 (inode + 40) > ck_fs.inodes || xg_length (inode) < 60)
            return 0;
        while (ck_entry (names, 56, &next, &e))
            if (xf_g32 (e) > ck_fs.inodes || (xf_g32 (e) && (e[6] == 0 || memchr (e + 8, '/', e[6]) || memchr (e + 8, '\0', e[6]))))
                return 0;
        return next == 56;
    }
    if (!(xf_g32 (inode + 32) & 0x80000))
        at = xf_g32 (inode + 40);
    else if (xf_g16 (inode + 40) == 0xF30A && xf_g16 (inode + 42) && xf_g16 (inode + 42) <= 4 && xf_g16 (inode + 46) <= 5)
        at = xf_file_block (&ck_fs, inode, 0);
    if (at == 0 || !ck_place (at))
        return 0;
    b = xf_alloc (ck_fs.bs);
    r = xf_read (&ck_fs, at, b) == 0 && xf_g32 (b) == number && xf_g16 (b + 4) == 12 && b[6] == 1 && b[8] == '.' && xf_g32 (b + 12) >= 1
        && xf_g32 (b + 12) <= ck_fs.inodes && b[18] == 2 && b[20] == '.' && b[21] == '.' && xf_g16 (b + 16) >= 12 && xf_g16 (b + 16) % 4 == 0;
    free (b);
    return r;
}

static void
ck_one_inode (uint32_t number, unsigned char *inode)
{
    int special;
    struct ck_map m = { .number = number, .inode = inode };
    uint32_t own = ck_own, links = xf_g16 (inode + 26), mode, flags, extra;
    int cut = 0;
    int keep = 0, whole = xf_inode_whole (&ck_fs, number, inode), asked = ck_changed + ck_invalid, reserved = number < own && number != 2,
        hidden = reserved || (ck_fs.compat & FC_ORPHAN_FILE && number == xf_g32 (ck_fs.sb + SB_ORPHAN_FILE))
                 || (ck_fs.ro_compat & FR_PROJECT && number == xf_g32 (ck_fs.sb + SB_PROJECT_QUOTA));

    ck_claiming = number;
    if (number == 7 && ck_resize_anew)
    {
        ck_set (ck_inodes, 7, 1);
        ck_said[7] = 1;
        ck_resize_blocks (ck_resize_claim);
        return;
    }
    mode = xf_g16 (inode) & 0170000;
    if (xf_g32 (inode + 20) && xf_g32 (inode + 20) < ck_fs.inodes)
    {   /* no time, but the number of the next one in the list of deleted files */
        if (ck_orphans_broken ())
        {
            xf_p32 (inode + 20, links ? 0 : (uint32_t) ck_w.now);
            if (links)
                m.changed = 1;
            else
            {
                ck_put (number, inode);
                whole = 1;
            }
        }
        ck_say ("Inode %u was part of the orphaned inode list.  %s.\n", number, ck_orphans_broken () ? "FIXED" : "IGNORED");
    }
    if (links == 0 && !reserved)
    {
        if (xf_g32 (inode + 20) == 0 && xf_g16 (inode) && ck_ask (CK_PREEN, &ck_fix, "Deleted inode %u has zero dtime.  ", number))
        {
            xf_p32 (inode + 20, (uint32_t) ck_w.now);
            ck_put (number, inode);
        }
        else if (!whole && !xf_is_zero (inode, ck_fs.inode_size)
                 && ck_ask (CK_PREEN, &ck_fix, "Inode %u passes checks, but checksum does not match inode.  ", number))
            ck_put (number, inode);
        return;
    }
    if (ck_fs.compat & FC_ORPHAN_FILE && number == xf_g32 (ck_fs.sb + SB_ORPHAN_FILE) && number >= own && mode != 0100000
        && ck_ask (CK_PREEN, &ck_clear, "Orphan file inode %u is not regular file.  ", number))
    {   /* it is one; what it holds is looked at later */
        mode = 0100000;
        xf_p16 (inode, mode);
        m.changed = 1;
    }
    if (number >= own && mode != 0040000 && mode != 0100000 && mode != 0120000 && ck_folder_inside (number, inode))
    {
        char kind[60];

        snprintf (kind, sizeof kind, "%s", mode == 0010000 ? "named pipe" : mode == 0020000 ? "character device" : mode == 0060000 ? "block device" : "socket");
        if (mode != 0010000 && mode != 0020000 && mode != 0060000 && mode != 0140000)
            snprintf (kind, sizeof kind, "unknown file type with mode 0%o", xf_g16 (inode));
        if (ck_ask (0, &ck_fix, "Inode %u is a %s but it looks like it is really a directory.\n", number, kind))
        {
            mode = 0040000;
            xf_p16 (inode, mode | (xf_g16 (inode) & 07777));
            m.changed = 1;
        }
    }
    if (number == 2 && mode != 0040000)
    {   /* everything hangs on it: a new one would only be a guess */
        printf ("Root inode is not a directory.\n");
        ck_no_root ();
    }
    if (reserved && xf_is_zero (inode, 128 - 4))
    {
        ck_set (ck_inodes, number, 1);
        if (!whole && ck_ask (CK_PREEN, &ck_fix, "Inode %u passes checks, but checksum does not match inode.  ", number))
            ck_put (number, inode);
        return;
    }
    if (xf_g32 (inode + 20) && links && ck_ask (CK_PREEN, &ck_fix, "Inode %u is in use, but has dtime set.  ", number))
    {
        xf_p32 (inode + 20, 0);
        m.changed = 1;
    }
    ck_set (ck_inodes, number, 1);
    ck_said[number] = (uint16_t) links;
    flags = xf_g32 (inode + 32);
    if (number == 1)
    {   /* these are only counted */
        if ((xf_g16 (inode) || xf_g16 (inode + 2) || xf_g16 (inode + 24) || links || xf_g32 (inode + 104))
            && ck_ask (0, &ck_clear, "The bad block inode looks invalid.  "))
        {
            memset (inode, 0, 128);
            ck_put (number, inode);
            ck_claim_bad ();
            return;
        }
        if (ck_bad_write)
        {   /* the map is made anew, only what it says counts */
            int stay = ck_bad_file ? ck_bad_add : ck_bad_keep;

            if (xg_mapped (&ck_fs, inode))
                xg_walk (&ck_fs, inode, ck_old_list_run, &stay);
            ck_claim_bad ();
            return;
        }
        xw_bits_begin (&ck_bad_map, ck_fs.blocks);
        xw_bits_begin (&ck_bad_seen, ck_fs.blocks);
        ck_blocks (&m);
        if (ck_bad_corrupt && !ck_ask (0, &ck_continue, "The bad block inode has probably been corrupted.  You probably\nshould stop now and run e2fsck -c to scan for bad blocks\nin the filesystem.\n"))
        {
            ck_invalid = 1;
            ck_aborted ();
        }
        ck_claim_bad ();
        if (ck_bad_write && xg_mapped (&ck_fs, inode))
        {
            int stay = 0;

            xg_walk (&ck_fs, inode, ck_old_list_run, &stay);
        }
        if (m.changed || (!whole && asked == ck_changed + ck_invalid
                          && ck_ask (0, &ck_fix, "Inode %u passes checks, but checksum does not match inode.  ", number)))
            ck_put (number, inode);
        return;
    }
    if (flags & 0x40000000)
    {
        int drop = mode != 0040000 && ck_ask (0, &ck_clear_flag, "Inode %u has the casefold flag set but is not a directory.  ", number);

        if (!drop && !(ck_fs.incompat & FI_CASEFOLD))
        {
            char who[24] = "/";

            if (number != 2)
                snprintf (who, sizeof who, "<%u>", number);
            drop = ck_ask (0, &ck_clear_flag, "Directory %s has the casefold flag, but the\ncasefold feature is not enabled.  ", who);
        }
        if (drop)
        {
            flags &= ~0x40000000u;
            xf_p32 (inode + 32, flags);
            m.changed = 1;
        }
    }
    if (flags & 0x200000 && mode != 0100000 && ck_value_whole (inode) && ck_value_mode (number, inode))
    {
        mode = 0100000;
        m.changed = 1;
    }
    if (flags & 0x200000 && mode != 0100000
        && ck_ask (0, &ck_clear_flag, "Inode %u has the ea_inode flag set but is not a regular file.  ", number))
    {
        flags &= ~0x200000u;
        xf_p32 (inode + 32, flags);
        m.changed = 1;
    }
    if ((number == 7 && xf_g16 (inode) && mode != 0100000) || (number < 11 && reserved && number != 3 && number != 4 && number != 7 && number != 8 && xf_g16 (inode)
        && !(number == 5 && mode == 0100000)            /* the kernel can keep a boot loader there */
        && !(ck_fs.ro_compat & FR_QUOTA && (number == xf_g32 (ck_fs.sb + SB_USER_QUOTA) || number == xf_g32 (ck_fs.sb + SB_GROUP_QUOTA)))))
    {
        if (ck_ask (0, &ck_clear, "Reserved inode %u (%s) has invalid mode.  ", number, ck_reserved[number]))
        {
            xf_p16 (inode, number == 7 && ck_fs.compat & FC_RESIZE_INODE ? 0100600 : 0);
            m.changed = 1;
        }
        if (number != 7)
        {
            if (m.changed)
                ck_put (number, inode);
            return;
        }
    }
    if (number == 7 && !(ck_fs.compat & FC_RESIZE_INODE))
    {
        if (xf_g32 (inode + 28) && ck_ask (CK_PREEN, &ck_fix, "Inode %u, i_blocks is %u, should be 0.  ", number, xf_g32 (inode + 28)))
        {
            xf_p32 (inode + 28, 0);
            m.changed = 1;
        }
        if (flags & 0x1000 && ck_ask (CK_PREEN, &ck_index, "Inode %u has INDEX_FL flag set but is not a directory.\n", number))
        {
            xf_p32 (inode + 32, flags & ~0x1000u);
            m.changed = 1;
        }
        if (m.changed)
            ck_put (number, inode);
        return;
    }
    if (number == 8 && !(ck_fs.compat & FC_HAS_JOURNAL))
    {
        if ((!xf_is_zero (inode + 40, 60) || !xf_is_zero (inode, 32)) && ck_ask (CK_PREEN | CK_NO_OK, &ck_clear, "Journal inode is not in use, but contains data.  "))
        {
            memset (inode, 0, 128);
            m.changed = 1;
        }
        else if (flags & 0x80000 && !(ck_fs.incompat & FI_EXTENTS)
                 && ck_ask (0, &ck_clear, "Inode %u has EXTENTS_FL flag set on filesystem without extents support.\n", number))
        {
            memset (inode, 0, 128);
            m.changed = 1;
        }
        if (m.changed)
            ck_put (number, inode);
        return;
    }
    for (int which = 0; which < 4; which++)
    {   /* A number that nothing reads, but that names a file of somebody: with the
           feature set one day, the file would be taken for one of the system. */
        static const struct { int field; const char *what; } left[] = {
            { SB_ORPHAN_FILE, "orphan file" }, { SB_PROJECT_QUOTA, "project quota file" },
            { SB_USER_QUOTA, "user quota file" }, { SB_GROUP_QUOTA, "group quota file" } };
        unsigned char *b;
        uint64_t at;
        int its = 0;

        if (number < own || number != xf_g32 (ck_fs.sb + left[which].field)
            || (which == 0 ? (ck_fs.compat & FC_ORPHAN_FILE) != 0 : ck_fs.ro_compat & FR_QUOTA || (which == 1 && ck_fs.ro_compat & FR_PROJECT)))
            continue;
        if (which < 2 && mode == 0100000)
        {   /* perhaps it is that file; then it goes, below */
            b = xf_alloc (ck_fs.bs);
            at = xf_file_block (&ck_fs, inode, 0);
            its = !ck_place (at) || xf_read (&ck_fs, at, b) || (which ? xf_g32 (b) == 0xD9C03F14 : xf_g32 (b + ck_fs.bs - 8) == 0x0B10CA04);
            free (b);
        }
        if (!its && ck_ask (CK_PREEN, &ck_clear, "The superblock has inode %u as %s, but does not use one.  ", number, left[which].what) && !ck_no)
        {
            xf_p32 (ck_fs.sb + left[which].field, 0);
            ck_wrote = 1;
        }
    }
    for (int which = 0; which < 2; which++)
    {
        int field = which ? SB_PROJECT_QUOTA : SB_ORPHAN_FILE, right;
        unsigned char *b;
        uint64_t at;

        /* The feature is gone; it is that file only when it looks like it. */
        if (number < own || number != xf_g32 (ck_fs.sb + field) || mode != 0100000
            || (which ? (ck_fs.ro_compat & FR_QUOTA && ck_fs.ro_compat & FR_PROJECT) : (ck_fs.compat & FC_ORPHAN_FILE) != 0))
            continue;
        b = xf_alloc (ck_fs.bs);
        at = xf_file_block (&ck_fs, inode, 0);
        right = ck_place (at) && xf_read (&ck_fs, at, b) == 0
                && (which ? xf_g32 (b) == 0xD9C03F14 : xf_g32 (b + ck_fs.bs - 8) == 0x0B10CA04);
        free (b);
        if (right && (which ? ck_ask (CK_PREEN, &ck_clear, "Quota inode is not in use, but contains data.  ")
                      : ck_ask (CK_PREEN, &ck_clear, "Orphan file inode %u is not in use, but contains data.  ", number)))
        {
            memset (inode, 0, ck_fs.inode_size);
            ck_put (number, inode);
            ck_set (ck_inodes, number, 0);
            ck_said[number] = 0;
            xf_p32 (ck_fs.sb + field, 0);
            return;
        }
        if (right)
            ck_found[number]++;         /* it has no name */
    }
    if (number < 11 && reserved && number != 7 && number != 8 && !(number == 5 && mode == 0100000)
        && !(ck_fs.ro_compat & FR_QUOTA && (number == xf_g32 (ck_fs.sb + SB_USER_QUOTA) || number == xf_g32 (ck_fs.sb + SB_GROUP_QUOTA))))
    {
        if ((number == 3 || number == 4) && (links || xf_g32 (inode + 28) || xf_g32 (inode + 40)))
        {
            if (ck_ask (CK_PREEN, &ck_clear, "Quota inode is not in use, but contains data.  "))
            {
                memset (inode, 0, 128);
                ck_put (number, inode);
            }
        }
        else if (xf_g16 (inode) == 0 && xf_g32 (inode + 28)
                 && ck_ask (CK_PREEN, &ck_fix, "Inode %u, i_blocks is %u, should be 0.  ", number, xf_g32 (inode + 28)))
        {
            xf_p32 (inode + 28, 0);
            ck_put (number, inode);
        }
        else if (m.changed || (!whole && ck_ask (CK_PREEN, &ck_fix, "Inode %u passes checks, but checksum does not match inode.  ", number)))
            ck_put (number, inode);
        return;
    }
    if (ck_fs.inode_size > 128)
    {
        extra = xf_g16 (inode + 128);
        if ((extra && extra < 4) || extra > ck_fs.inode_size - 128 || extra % 4)
        {
            if (ck_ask (CK_PREEN, &ck_fix, "Inode %u has a extra size (%u) which is invalid\n", number, extra))
            {
                xf_p16 (inode + 128, xf_g16 (ck_fs.sb + SB_WANT_EXTRA) ? xf_g16 (ck_fs.sb + SB_WANT_EXTRA) : 32);
                m.changed = 1;
            }
        }
        else if (extra && extra <= ck_fs.inode_size - 128 - 8 && xf_g32 (inode + 128 + extra) == 0xEA020000
                 && ck_attributes (number, inode, 0, inode + 128 + extra + 4, ck_fs.inode_size - 128 - extra - 4, 0, &m.values, &cut))
        {
            if (xf_g32 (inode + 32) & 0x10000000)
            {   /* a part of the contents of the file is among them */
                printf ("Inode %u has a part of its contents there; this cannot be repaired here.\n", number);
                ck_invalid = ck_failed = 1;
            }
            xf_p32 (inode + 128 + extra, 0);
            m.values = 0;
            m.changed = 1;
        }
        else if (cut)
            m.changed = 1;
    }
    if (flags & 0x80000 && !(ck_fs.incompat & FI_EXTENTS) && xf_g16 (inode + 40) != 0xF30A
        && ck_ask (0, &ck_clear, "Inode %u has EXTENTS_FL flag set on filesystem without extents support.\n", number))
    {
        flags &= ~0x80000u;
        xf_p32 (inode + 32, flags);
        m.changed = 1;
    }
    if (!(flags & 0x80000) && ck_fs.incompat & FI_EXTENTS && (mode == 0100000 || mode == 0040000) && xf_g16 (inode + 40) == 0xF30A
        && xf_g16 (inode + 44) == 4 && xf_g16 (inode + 42) <= 4 && ck_ask (0, &ck_fix, "Inode %u missing EXTENT_FL, but is in extents format\n", number))
    {
        flags |= 0x80000;
        xf_p32 (inode + 32, flags);
        m.changed = 1;
    }
    if (flags & 0x10000000 && !(ck_fs.incompat & FI_INLINE))
    {
        int good = xf_g16 (inode + 40) == 0xF30A
                   ? ck_ask (0, &ck_fix, "Inode %u has extent header but inline data flag is set.\n", number)
                   : ck_ask (0, &ck_clear, "Inode %u has inline data, but superblock is missing INLINE_DATA feature\n", number);

        /* Its map is looked at in any case, so that no block of it is given away. */
        flags &= ~0x10000000u;
        xf_p32 (inode + 32, flags);
        m.changed |= good;
        keep = !good;
    }
    if (flags & 0x10000000)
    {
        size_t n;

        if (ck_inside (inode, 1, &n) == NULL)
            ck_inside_wrong (number, "Inode");
        if (mode == 0040000 && xg_length (inode) != 60 + n
            && ck_ask (CK_PREEN, &ck_fix, "Inode %u, i_size is %llu, should be %llu.  ", number, (unsigned long long) xg_length (inode), (unsigned long long) (60 + n)))
        {
            xw_set_size (inode, 60 + n);
            m.changed = 1;
        }
    }
    if (flags & 0x800 && ck_without_key (inode)
        && ck_ask (0, &ck_clear_flag, "Inode %u has encrypt flag but no encryption extended attribute.\n", number))
    {
        flags &= ~0x800u;
        xf_p32 (inode + 32, flags);
        m.changed = 1;
    }
    if (flags & 0x2000 && ck_ask (CK_PREEN, &ck_clear, "Inode %u has imagic flag set.  ", number))
    {
        flags &= ~0x2000u;
        xf_p32 (inode + 32, flags);
        m.changed = 1;
    }
    if (!hidden && xf_g16 (inode) >> 12 != 1 && xf_g16 (inode) >> 12 != 2 && xf_g16 (inode) >> 12 != 4 && xf_g16 (inode) >> 12 != 6 && xf_g16 (inode) >> 12 != 8
        && xf_g16 (inode) >> 12 != 10 && xf_g16 (inode) >> 12 != 12)
    {   /* no kind of file: nothing it says of blocks counts */
        ck_set (ck_badmode, number, 1);
        if (xf_g32 (inode + 28) && ck_ask (CK_PREEN, &ck_fix, "Inode %u, i_blocks is %u, should be 0.  ", number, xf_g32 (inode + 28)))
        {
            xf_p32 (inode + 28, 0);
            ck_put (number, inode);
        }
        return;
    }
    m.dir = mode == 0040000;
    m.regular = mode == 0100000;
    m.link = mode == 0120000 && !(xf_g32 (inode + 32) & 0x80000);
    switch (mode)
    {
    case 0040000: ck_add_dir (number); ck_count.dirs++; break;
    case 0100000: ck_count.regular += !hidden; break;
    case 0120000: ck_count.symlinks++; ck_count.fast += xg_length (inode) < 60; break;
    case 0020000: ck_count.chr++; break;
    case 0060000: ck_count.blk++; break;
    case 0010000: ck_count.fifo++; break;
    case 0140000: ck_count.sock++; break;
    default: break;
    }
    special = mode == 0020000 || mode == 0060000 || mode == 0010000 || mode == 0140000;
    if (special && xf_g32 (inode + 32) & 0x80000 && ck_fs.incompat & FI_EXTENTS)
    {   /* it cannot have a map; pass 2 tells it with the name */
        ck_set (ck_badmode, number, 1);
        return;
    }
    if ((special || mode == 0120000) && xf_g32 (inode + 32) & 0x30)
    {
        static const char text[] = "Special (device/socket/fifo/symlink) file (inode %u) has immutable\nor append-only flag set.  ";

        if (ck_preen)
        {
            printf ("%s: ", ck_device);
            printf (text, number);
            puts ("IGNORED.");
        }
        else if (ck_ask (CK_NO_OK, &ck_clear, text, number))
        {
            xf_p32 (inode + 32, xf_g32 (inode + 32) & ~0x30u);
            m.changed = 1;
        }
    }
    if (mode == 0120000 && xf_g32 (inode + 32) & 0x80000 && xg_length (inode) && xg_length (inode) < 60 && xf_g16 (inode + 40) != 0xF30A
        && strnlen ((const char *) inode + 40, 60) == xg_length (inode) && ck_ask (0, &ck_clear, "Fast symlink %u has EXTENT_FL set.  ", number))
    {   /* the name stands there, not a map */
        xf_p32 (inode + 32, xf_g32 (inode + 32) & ~0x80000u);
        m.changed = 1;
    }
    if (special && xg_length (inode)
        && ck_ask (CK_PREEN, &ck_fix, "Special (device/socket/fifo) inode %u has non-zero size.  ", number))
    {
        xw_set_size (inode, 0);
        m.changed = 1;
    }
    if (ck_blocks (&m))
    {   /* it goes, and with it its blocks when the bitmaps are compared */
        memset (inode, 0, 128);
        xf_p32 (inode + 20, (uint32_t) ck_w.now);
        ck_put (number, inode);
        ck_set (ck_inodes, number, 0);
        ck_set (ck_dirs, number, 0);
        if (ck_ndirs && ck_dir[ck_ndirs - 1].number == number)
            ck_ndirs--;
        return;
    }
    if (m.stop && mode == 0100000)
    {   /* nothing of it is left */
        memset (inode, 0, 128);
        xf_p32 (inode + 20, (uint32_t) ck_w.now);
        ck_put (number, inode);
        ck_set (ck_inodes, number, 0);
        return;
    }
    if (flags & 0x1000 && m.dir && !(xf_g32 (inode + 32) & 0x10000000) && ck_htree (number, inode))
        m.changed = 1;
    else if (flags & 0x1000 && m.dir && xf_g32 (inode + 32) & 0x10000000 && !keep
             && ck_ask (CK_PREEN, &ck_index, "HTREE directory inode %u has an invalid root node.\n", number))
    {   /* there is no index inside an inode */
        xf_p32 (inode + 32, xf_g32 (inode + 32) & ~0x1000u);
        m.changed = 1;
    }
    if (flags & 0x1000 && !m.dir && ck_ask (CK_PREEN, &ck_index, "Inode %u has INDEX_FL flag set but is not a directory.\n", number))
    {
        xf_p32 (inode + 32, xf_g32 (inode + 32) & ~0x1000u);
        m.changed = 1;
    }
    if (mode == 0120000 && !ck_link_good (inode))
        ck_set (ck_badlink, number, 1);         /* pass 2 tells it with the name */
    if (m.regular && xg_length (inode) >> 31)
        ck_count.large++;
    if (hidden)
        m.levels = 0;
    if (m.broken && (!hidden || (number != 1 && number != 7)))
        *(m.dir ? &ck_count.broken_dirs : &ck_count.broken) += 1;
    if (m.depth >= 0 && m.depth < 6 && flags & 0x80000)
        ck_count.depth[m.depth]++;
    ck_count.ind += m.levels >= 1;
    ck_count.dind += m.levels >= 2;
    ck_count.tind += m.levels >= 3;
    if (!whole && asked == ck_changed + ck_invalid && !m.changed
        && ck_ask (CK_PREEN, &ck_fix, "Inode %u passes checks, but checksum does not match inode.  ", number))
        m.changed = 1;
    if (keep)
    {   /* the flag stays as it was */
        xf_p32 (inode + 32, xf_g32 (inode + 32) | 0x10000000);
    }
    if (m.changed || (!whole && ck_changed && !keep))
        ck_put (number, inode);
}

static void
ck_head (uint64_t block)
{
    ck_set (ck_used, ck_cluster (block), 1);
    ck_set (ck_meta, ck_cluster (block), 1);
}

static int
ck_in_heads (uint64_t block)
{
    return ck_get (ck_meta, ck_cluster (block));
}

static void
ck_heads (void)
{
    struct xf *x = &ck_fs;

    /* The blocks kept for more descriptors belong to inode 7. */
    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint64_t super, old, single;
        uint32_t count;

        xf_group_heads (x, g, &super, &old, &single, &count);
        if (g == 0)
            ck_head (x->first);
        if (super)
            ck_head (super);
        for (uint32_t i = 0; old && i < xf_old_descs (x); i++)
            if (ck_place (old + i))
                ck_head (old + i);
        if (single)
            ck_head (single);
        for (int field = GD_BLOCK_MAP; field <= GD_TABLE; field += 4)
            for (uint32_t i = 0; i < (field == GD_TABLE ? x->table_blocks : 1); i++)
                if (ck_place (xf_gd_block (x, g, field) + i))
                    ck_head (xf_gd_block (x, g, field) + i);
    }
    if (x->incompat & FI_MMP && ck_place (xf_g64 (x->sb + SB_MMP_BLOCK)))
        ck_head (xf_g64 (x->sb + SB_MMP_BLOCK));
}

static void
ck_ea_write (const struct ck_ea *a)
{
    unsigned char *b = xf_alloc (ck_fs.bs);

    if (!ck_no && xf_read (&ck_fs, a->at, b) == 0)
    {
        xf_p32 (b + 4, a->count);
        if (ck_fs.ro_compat & FR_CSUM)
            xf_p32 (b + 16, ck_ea_sum (a->at, b));
        ck_early (a->at, b);
    }
    free (b);
}

static void
ck_attribute_counts (void)
{
    for (size_t i = 0; i < ck_nea; i++)
        if (ck_ea[i].count != ck_ea[i].said
            && ck_ask (0, &ck_fix, "Extended attribute block %llu has reference count %u, should be %u.  ", (unsigned long long) ck_ea[i].at, ck_ea[i].said, ck_ea[i].count))
            ck_ea[i].wrong = 1;
    ck_ea_done = 1;
}

/* The numbers go into the blocks when each has its own: a file that had one, too, keeps its contents. */
static void
ck_attribute_write (void)
{
    for (size_t i = 0; i < ck_nea && !ck_no; i++)
        if (ck_ea[i].wrong && ck_ea[i].count)
            ck_ea_write (ck_ea + i);
}

/* ---- blocks that more than one owner claims ---- */

/* EA: 0 a block of the map, 1 the attribute block, which several inodes may
   have by right and which is one claim then, 2 one that is not in order. */
struct ck_claim { uint64_t at; uint32_t inode; int ea; };
struct ck_share { uint64_t at; uint32_t count; int meta; };     /* COUNT: claims of files */
static struct ck_claim *ck_claims, *ck_by_block;
static struct ck_share *ck_shares;
static size_t ck_nclaims, ck_nshares;

static struct ck_share *
ck_find_share (uint64_t at)
{
    size_t low = 0, high = ck_nshares;

    while (low < high)
    {
        size_t mid = (low + high) / 2;

        if (ck_shares[mid].at < at)
            low = mid + 1;
        else
            high = mid;
    }
    return low < ck_nshares && ck_shares[low].at == at ? ck_shares + low : NULL;
}

/* A file no longer has block AT. */
static void
ck_release (uint64_t at)
{
    struct ck_share *s;

    if (!ck_place (at) || ck_no)
        return;
    s = ck_find_share (at);
    if (s && s->count)
        s->count--;
    if ((s && (s->count || s->meta)) || ck_get (ck_meta, ck_cluster (at)))
        return;
    xw_mark (&ck_w, at, 0);
    ck_set (ck_used, ck_cluster (at), 0);
}

static int
ck_release_run (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    uint64_t *last = data;

    (void) kind, (void) logical, (void) block;
    for (uint32_t i = 0; i < count; i++)
        if (ck_fs.ratio == 1 || ck_cluster (at + i) != *last)
        {
            *last = ck_cluster (at + i);
            ck_release (at + i);
        }
    return 0;
}

/* Take inode NUMBER with all its blocks out of use. */
static void
ck_kill (uint32_t number)
{
    unsigned char *inode;
    uint64_t last = UINT64_MAX, file;

    if (ck_no)
        return;
    inode = xf_alloc (ck_fs.inode_size);
    if (xf_inode (&ck_fs, number, inode) == 0)
    {
        struct ck_ea *a;

        if (xg_mapped (&ck_fs, inode) && !ck_get (ck_badmode, number))
            xg_walk (&ck_fs, inode, ck_release_run, &last);
        file = xf_g32 (inode + 104) | (ck_fs.incompat & FI_64BIT ? (uint64_t) xf_g16 (inode + 118) << 32 : 0);
        if (file && (a = ck_find_ea (file)) != NULL && a->count)
        {
            a->count--;
            if (a->count == 0)
                ck_release (file);
            else if (ck_ea_done)
                ck_ea_write (a);
        }
        memset (inode, 0, 128);
        xf_p32 (inode + 20, (uint32_t) ck_w.now);
        ck_put (number, inode);
    }
    free (inode);
    if (xf_bit (xw_inode_map (&ck_w, (number - 1) / ck_fs.group_inodes), (number - 1) % ck_fs.group_inodes))
        xw_mark_inode (&ck_w, number, 0, ck_get (ck_dirs, number));
    ck_set (ck_inodes, number, 0);
    ck_set (ck_dirs, number, 0);
}

static void
ck_claim_add (uint32_t number, uint64_t at, int ea)
{
    if (!ck_place (at) || !ck_get (ck_twice, ck_cluster (at)))
        return;
    if (ck_nclaims > 65536 && ck_nclaims > 8 * ck_fs.blocks)
        ck_too_much ("The same blocks are claimed too many times");
    if (ck_nclaims % 1024 == 0)
    {
        struct ck_claim *more = realloc (ck_claims, (ck_nclaims + 1024) * sizeof *more);

        if (more == NULL)
            ck_die ("out of memory");
        ck_claims = more;
    }
    ck_claims[ck_nclaims++] = (struct ck_claim) { at, number, ea };
}

static int
ck_claim_run (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) kind, (void) logical, (void) block;
    for (uint32_t i = 0; i < count; i++)
        ck_claim_add (*(const uint32_t *) data, at + i, 0);
    return 0;
}

/* The attribute block of an inode, as ck_blocks () has claimed it; 0: none. */
static uint64_t
ck_ea_block (const unsigned char *inode)
{
    uint64_t at = xf_g32 (inode + 104);

    if (ck_fs.incompat & FI_64BIT)
        at |= (uint64_t) xf_g16 (inode + 118) << 32;
    return ck_fs.compat & FC_EXT_ATTR && at && ck_place (at) ? at : 0;
}

static int
ck_claim_order (const void *a, const void *b)
{
    const struct ck_claim *x = a, *y = b;

    if (x->at != y->at)
        return x->at < y->at ? -1 : 1;
    return x->inode != y->inode ? x->inode < y->inode ? -1 : 1 : x->ea - y->ea;
}

/* Where the claims of block AT begin among those in the order of the blocks. */
static size_t
ck_claims_of (uint64_t at)
{
    size_t low = 0, high = ck_nclaims;

    while (low < high)
    {
        size_t mid = (low + high) / 2;

        if (ck_by_block[mid].at < at)
            low = mid + 1;
        else
            high = mid;
    }
    return low;
}

static uint64_t ck_near;        /* the last block taken for a copy */

/* COUNT free blocks; when there are none, those that a bitmap calls used and
   that pass 1 has found with nobody. */
static uint64_t
ck_room (uint64_t goal, uint32_t count)
{
    uint64_t at = xw_find (&ck_w, goal, count);

    if (at == 0)
    {
        ck_w.only_also = 1;
        at = xw_find (&ck_w, goal, count);
        ck_w.only_also = 0;
    }
    return at;
}

/* COUNT blocks for a copy of those at AT; 0: no room. */
static uint64_t
ck_copy_run (uint64_t at, uint32_t count)
{
    unsigned char *b;
    uint64_t to = ck_room (ck_near + 1, count);

    if (to == 0)
        return 0;
    b = xf_alloc (ck_fs.bs);
    for (uint32_t i = 0; i < count; i++)
    {
        int wrong = xf_read (&ck_fs, at + i, b);

        if (wrong)
        {   /* only one of the bad blocks can come here, see ck_read_done () */
            if (!ck_ask (0, &ck_ignore, "Error reading block %llu (%s).  ", (unsigned long long) (at + i), strerror (wrong > 0 ? wrong : EIO)))
                ck_aborted ();
            memset (b, 0, ck_fs.bs);
        }
        xw_mark (&ck_w, to + i, 1);
        xw_block (&ck_w, to + i, b);
    }
    for (uint32_t i = 0; i < count; i++)
        ck_release (at + i);
    ck_near = to + count - 1;
    free (b);
    return to;
}

static int
ck_is_shared (uint64_t at, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++)
    {
        const struct ck_share *s = ck_find_share (at + i);

        if (s && (s->count > 1 || s->meta))
            return 1;
    }
    return 0;
}

/* Give a file copies of its shared blocks. 1: changed; -1: no room. */
static int
ck_clone_old (unsigned char *slot, int level)
{
    uint64_t at = xf_g32 (slot);
    int changed = 0;

    if (at == 0 || !ck_place (at))
        return 0;
    if (ck_is_shared (at, 1))
    {
        at = ck_copy_run (at, 1);
        if (at == 0)
            return -1;
        xf_p32 (slot, (uint32_t) at);
        changed = 1;
    }
    if (level)
    {
        unsigned char *b = xf_alloc (ck_fs.bs);
        int more = 0, r = 0;

        if (xf_read (&ck_fs, at, b) == 0)
            for (uint32_t i = 0; i < ck_fs.bs / 4 && r >= 0; i++)
            {
                r = ck_clone_old (b + i * 4, level - 1);
                more |= r > 0;
            }
        if (more)
            xw_block (&ck_w, at, b);
        free (b);
        if (r < 0)
            return -1;
    }
    return changed;
}

static int
ck_clone_extents (uint32_t number, const unsigned char *inode, unsigned char *node, int depth)
{
    int changed = 0, r = 0;

    for (uint32_t i = 0; i < xf_g16 (node + 2) && r >= 0; i++)
    {
        unsigned char *e = node + 12 * (i + 1);
        uint32_t count = depth ? 1 : xf_g16 (e + 4) > 32768 ? xf_g16 (e + 4) - 32768 : xf_g16 (e + 4);
        uint64_t at = depth ? xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32 : xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32;

        if (!ck_place (at) || !ck_place (at + count - 1))
            continue;
        if (ck_is_shared (at, count))
        {
            at = ck_copy_run (at, count);
            if (at == 0)
                return -1;
            xf_p32 (e + (depth ? 4 : 8), (uint32_t) at);
            xf_p16 (e + (depth ? 8 : 6), (uint32_t) (at >> 32));
            changed = 1;
        }
        if (depth)
        {
            unsigned char *b = xf_alloc (ck_fs.bs);

            if (xf_read (&ck_fs, at, b) == 0 && xf_g16 (b) == 0xF30A && xf_g16 (b + 6) == (uint32_t) depth - 1 && xf_g16 (b + 2) <= xf_g16 (b + 4)
                && (xf_g16 (b + 4) + 1u) * 12 <= ck_fs.bs)
            {
                r = ck_clone_extents (number, inode, b, depth - 1);
                if (r)
                {
                    xw_extent_csum (&ck_fs, number, inode, b);
                    xw_block (&ck_w, at, b);
                }
            }
            free (b);
        }
    }
    return r < 0 ? -1 : changed;
}

/* The extents of a file that no longer fit where they stand. */
struct ck_tree
{
    struct xw_runs runs;                /* COUNT as in the extent: above 32768 not written yet */
    uint64_t *node;                     /* the blocks of the old tree */
    size_t nodes, room;
};

static int
ck_tree_add (struct xw_runs *r, uint32_t logical, uint64_t at, uint32_t count, int unwritten)
{
    uint32_t most = unwritten ? 32767 : 32768, more = unwritten ? 32768 : 0;

    if (r->n)
    {
        struct xw_run *last = r->run + r->n - 1;
        uint32_t had = last->count > 32768 ? last->count - 32768 : last->count;

        if ((last->count > 32768) == unwritten && last->logical + had == logical && last->at + had == at && had + count <= most)
        {
            last->count += count;
            return 0;
        }
    }
    if (r->n == r->room)
    {
        size_t room = r->room ? r->room * 2 : 64;
        struct xw_run *run = realloc (r->run, room * sizeof *run);

        if (run == NULL)
            ck_die ("out of memory");
        r->run = run;
        r->room = room;
    }
    r->run[r->n++] = (struct xw_run) { .logical = logical, .at = at, .count = count + more };
    return 0;
}

/* Copies of the shared blocks of one extent, in as many pieces as the free
   space makes of them. What is not shared stays. -1: no room. */
static int
ck_split_extent (struct xw_runs *r, uint32_t logical, uint64_t at, uint32_t count, int unwritten)
{
    /* A length that found no room is not tried again: with the free blocks in single
       pieces the search for it would go through the whole filesystem each time. */
    static uint32_t most;
    uint32_t n = 0, piece;
    int shared = 0;

    if (r->n == 0)
        most = UINT32_MAX;
    for (; count; n -= piece)
    {
        if (n == 0)
            for (shared = ck_is_shared (at, 1), n = 1; n < count && ck_is_shared (at + n, 1) == shared; n++)
                ;
        if (!shared)
            ck_tree_add (r, logical, at, piece = n, unwritten);
        else
        {
            uint64_t to = 0;

            for (piece = n < most ? n : most; piece && (to = ck_copy_run (at, piece)) == 0; most = piece /= 2)
                ;
            if (to == 0)
                return -1;
            ck_tree_add (r, logical, to, piece, unwritten);
        }
        logical += piece;
        at += piece;
        count -= piece;
    }
    return 0;
}

static int
ck_tree_read (struct ck_tree *t, const unsigned char *node, int depth)
{
    int r = 0;

    for (uint32_t i = 0; i < xf_g16 (node + 2) && r == 0; i++)
    {
        const unsigned char *e = node + 12 * (i + 1);
        uint32_t count = xf_g16 (e + 4);
        int unwritten = count > 32768;
        uint64_t at = depth ? xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32 : xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32;
        unsigned char *b;

        if (unwritten)
            count -= 32768;
        if (depth == 0)
        {
            if (count == 0 || !ck_place (at) || !ck_place (at + count - 1))
                return -1;
            r = ck_split_extent (&t->runs, xf_g32 (e), at, count, unwritten);
            continue;
        }
        if (!ck_place (at))
            return -1;
        b = xf_alloc (ck_fs.bs);
        if (xf_read (&ck_fs, at, b) || xf_g16 (b) != 0xF30A || xf_g16 (b + 6) != (uint32_t) depth - 1 || xf_g16 (b + 2) > xf_g16 (b + 4)
            || (xf_g16 (b + 4) + 1u) * 12 > ck_fs.bs)
            r = -1;
        else
        {
            if (t->nodes == t->room)
            {
                t->node = realloc (t->node, (t->room = t->room * 2 + 16) * sizeof *t->node);
                if (t->node == NULL)
                    ck_die ("out of memory");
            }
            t->node[t->nodes++] = at;
            r = ck_tree_read (t, b, depth - 1);
        }
        free (b);
    }
    return r;
}

/* Copy the shared blocks of a file with extents piece by piece and give it a
   new tree. -1: no room, or a tree that cannot be read as a whole. */
static int
ck_clone_split (uint32_t number, unsigned char *inode)
{
    struct xf *x = &ck_fs;
    struct ck_tree t = { .node = NULL };
    uint32_t per = (x->bs - 12) / 12, flags = xf_g32 (inode + 32);
    uint64_t unit = flags & 0x40000 ? 1 : x->bs / 512, blocks = (xf_g32 (inode + 28) | (uint64_t) xf_g16 (inode + 116) << 32), need = 0, taken;
    int r = ck_tree_read (&t, inode + 40, xf_g16 (inode + 46));

    if (r == 0)
    {
        for (size_t i = 0; i < t.nodes; i++)
            ck_release (t.node[i]);
        for (size_t n = t.runs.n; n > 4; need += n)
            n = (n + per - 1) / per;
        for (uint64_t at = x->first, left = need; left && r == 0; at++)
        {
            if (at < x->blocks)
                left -= !xw_used (&ck_w, at);
            else if (ck_w.only_also)
                r = -1;
            else
            {
                ck_w.only_also = 1;
                at = x->first - 1;
                left = need;
            }
        }
    }
    if (r == 0)
    {
        taken = xw_map_extents (&ck_w, number, inode, &t.runs, t.runs.n ? t.runs.run[0].at : x->first);
        blocks += taken * unit;
        blocks -= blocks < t.nodes * unit ? blocks : t.nodes * unit;
        xf_p32 (inode + 28, (uint32_t) blocks);
        xf_p16 (inode + 116, (uint32_t) (blocks >> 32));
    }
    ck_w.only_also = 0;
    free (t.runs.run);
    free (t.node);
    return r;
}

static int
ck_piece_run (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) block;
    for (uint32_t i = 0; kind == XG_DATA && i < count; i++)
        ck_add_piece (*(const uint32_t *) data, (uint32_t) (logical + i), at + i);
    return 0;
}

/* Give inode NUMBER, and all that have its attribute block by right, a copy of
   that block. -1: no room. */
static int
ck_clone_ea (uint32_t number)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);
    struct ck_ea *a;
    uint64_t at, to;

    if (xf_inode (&ck_fs, number, inode) || (at = ck_ea_block (inode)) == 0 || !ck_get (ck_twice, ck_cluster (at)) || !ck_is_shared (at, 1))
    {
        free (inode);
        return 0;
    }
    to = ck_copy_run (at, 1);
    if (to == 0)
    {
        free (inode);
        return -1;
    }
    a = ck_find_ea (at);
    for (size_t i = ck_claims_of (at); i < ck_nclaims && ck_by_block[i].at == at; i++)
    {
        uint32_t other = ck_by_block[i].inode;

        if (ck_by_block[i].ea == 0 || (a ? !ck_get (ck_inodes, other) : other != number) || xf_inode (&ck_fs, other, inode) || ck_ea_block (inode) != at)
            continue;
        xf_p32 (inode + 104, (uint32_t) to);
        if (ck_fs.incompat & FI_64BIT)
            xf_p16 (inode + 118, (uint32_t) (to >> 32));
        ck_put (other, inode);
    }
    if (a)
    {
        a->at = to;
        ck_ea_enter ((size_t) (a - ck_ea));
    }
    if (a && ck_fs.ro_compat & FR_CSUM)
    {   /* the sum goes by the place */
        unsigned char *b = xf_alloc (ck_fs.bs);

        if (xf_read (&ck_fs, to, b) == 0)
        {
            xf_p32 (b + 16, ck_ea_sum (to, b));
            xw_block (&ck_w, to, b);
        }
        free (b);
    }
    free (inode);
    return 0;
}

static int
ck_clone_file (uint32_t number)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size), *map = inode + 40;
    int r = -1;

    if (xf_inode (&ck_fs, number, inode) == 0)
    {
        if (!xg_mapped (&ck_fs, inode))
            r = 0;                      /* it has its attributes alone */
        else if (xf_g32 (inode + 32) & 0x80000)
        {
            r = ck_clone_extents (number, inode, map, xf_g16 (map + 6));
            if (r < 0)                  /* what has its copies by now is no longer shared */
                r = ck_clone_split (number, inode);
        }
        else
        {
            r = 0;
            for (int i = 0; i < 15 && r >= 0; i++)
                r = ck_clone_old (map + i * 4, i < 12 ? 0 : i - 11);
        }
        ck_put (number, inode);
        if (ck_get (ck_dirs, number))
        {   /* its blocks are elsewhere now */
            size_t to = 0;

            for (size_t i = 0; i < ck_npieces; i++)
                if (ck_piece[i].dir != number)
                    ck_piece[to++] = ck_piece[i];
            ck_npieces = to;
            xg_walk (&ck_fs, inode, ck_piece_run, &number);
        }
    }
    free (inode);
    return r < 0 ? -1 : ck_clone_ea (number);
}

static void
ck_owner (uint32_t number)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);
    time_t when = 0;
    char text[64] = "";

    if (xf_inode (&ck_fs, number, inode) == 0)
        when = (int32_t) xf_g32 (inode + 16);
    ctime_r (&when, text);
    text[strcspn (text, "\n")] = '\0';
    if (number < 11)
        printf ("%s", ck_reserved[number]);
    else
        printf ("%s", ck_any_path (number));
    printf (" (inode #%u, mod time %s)", number, text);
    free (inode);
}

/* Whether AT is kept for descriptors to come. They are part of the filesystem
   and stand in inode 7. */
static int
ck_kept (uint64_t at)
{
    const struct xf *x = &ck_fs;
    uint32_t g = (uint32_t) ((at - x->first) / x->group_blocks), count;
    uint64_t super, old, single;

    if (!(x->compat & FC_RESIZE_INODE) || g >= x->groups)
        return 0;
    xf_group_heads (x, g, &super, &old, &single, &count);
    return old && at >= old && at < old + count;
}

/* Each block that was claimed twice in pass 1 has to have two owners here. When
   one of them is not known, nothing says that the block is free of the other:
   begin again (the inode can be gone since then), and never end well with it. */
static void
ck_owners_known (void)
{
    unsigned char *had;
    size_t clusters = (size_t) ((ck_fs.blocks - ck_fs.first) / ck_fs.ratio) + 1;

    if (ck_resize_bad)
        return;                         /* one owner can be inode 7, whose claims are passed over */
    had = xf_alloc (clusters / 8 + 2);
    for (size_t i = 0, n = 0; i < ck_nshares; i++)
    {
        uint64_t c = ck_cluster (ck_shares[i].at);

        if (i == 0 || c != ck_cluster (ck_shares[i - 1].at))
            n = ck_shares[i].meta != 0;
        n += ck_shares[i].count;
        if (n > 1)
            ck_set (had, c, 1);
    }
    for (size_t i = 0; i < clusters; i++)
        if (ck_get (ck_twice, i) && !ck_get (had, i))
        {
            if (ck_no)
                ck_invalid = 1;
            ck_failed = 1;
            break;
        }
    free (had);
}

static void
ck_shared (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode;
    size_t n = 0, files = 0;

    for (size_t i = 0; i < (size_t) ((x->blocks - x->first) / x->ratio) / 8 + 1 && !n; i++)
        n = ck_twice[i];
    ck_owners = 1;
    for (size_t i = 0; i < ck_nearly && n && !ck_no; i++)
        if (ck_place (ck_early_at[i]) && ck_get (ck_twice, ck_cluster (ck_early_at[i])))
        {   /* Debian's program goes on, and the other file has lost a part of its contents */
            printf ("%s: Block %llu had to be changed for one file, but something else has it, too; this cannot be repaired here.\n",
                    ck_device, (unsigned long long) ck_early_at[i]);
            ck_invalid = 1;
            ck_aborted ();
        }
    if (n == 0)
        return;
    inode = xf_alloc (x->inode_size);
    if (ck_preen)
        printf ("%s: Duplicate or bad block in use!\n", ck_device);
    else
        printf ("\nRunning additional passes to resolve blocks claimed by more than one inode...\nPass 1B: Rescanning for multiply-claimed blocks\n");
    for (uint32_t i = 1; i <= x->inodes; i++)
    {
        size_t from = ck_nclaims;
        uint64_t file;

        if (!ck_get (ck_inodes, i) || xf_inode (x, i, inode) || (i == 7 && ck_resize_bad))
            continue;
        if (i == 7 && ck_resize_anew)
            ck_resize_blocks (ck_resize_share);
        else if (xg_mapped (x, inode))
            xg_walk (x, inode, ck_claim_run, &i);
        file = i == 7 && ck_resize_anew ? 0 : ck_ea_block (inode);
        if (file && ck_find_ea (file))
            ck_claim_add (i, file, 1);
        else if (file && !ck_in_heads (file))
            ck_claim_add (i, file, 2);
        if (ck_nclaims == from || i == 1)
            continue;                   /* bad blocks: the others give way */
        files += i >= ck_own || i == 2;
        ck_say ("Multiply-claimed block(s) in inode %u:", i);
        for (size_t k = from; k < ck_nclaims;)
        {
            size_t end = k + 1;

            while (end < ck_nclaims && ck_claims[end].at == ck_claims[end - 1].at + 1)
                end++;
            printf (end - k > 1 ? " %llu--%llu" : " %llu", (unsigned long long) ck_claims[k].at, (unsigned long long) ck_claims[end - 1].at);
            k = end;
        }
        putchar ('\n');
    }
    ck_by_block = xf_alloc ((ck_nclaims + 1) * sizeof *ck_by_block);
    if (ck_nclaims)
    {
        memcpy (ck_by_block, ck_claims, ck_nclaims * sizeof *ck_by_block);
        qsort (ck_by_block, ck_nclaims, sizeof *ck_by_block, ck_claim_order);
    }
    ck_bad_near = 1;
    ck_shares = xf_alloc ((ck_nclaims + 1) * sizeof *ck_shares);
    for (size_t i = 0, ea = 0; i < ck_nclaims; i++)
    {
        const struct ck_claim *c = ck_by_block + i;

        if (i == 0 || c->at != c[-1].at)
        {
            ck_shares[ck_nshares++] = (struct ck_share) { c->at, 0, ck_get (ck_meta, ck_cluster (c->at)) || ck_kept (c->at) };
            ea = 0;
        }
        ck_shares[ck_nshares - 1].count += c->ea != 1 || !ea;
        ea |= c->ea == 1;
    }
    ck_owners_known ();
    ck_pass ("Pass 1C: Scanning directories for inodes with multiply-claimed blocks\nPass 1D: Reconciling multiply-claimed blocks");
    ck_say ("(There are %zu inodes containing multiply-claimed blocks.)\n\n", files);
    for (size_t from = 0, end; from < ck_nclaims; from = end)
    {
        uint32_t number = ck_claims[from].inode, *others = xf_alloc (64 * sizeof *others), still = 0;
        size_t nothers = 0, room = 64;
        int meta = 0;

        for (end = from; end < ck_nclaims && ck_claims[end].inode == number; end++)
        {
            size_t low = ck_claims_of (ck_claims[end].at);

            if (number == 7 || number == 1)
                break;
            meta |= ck_find_share (ck_claims[end].at)->meta;
            still += ck_is_shared (ck_claims[end].at, 1);
            for (; low < ck_nclaims && ck_by_block[low].at == ck_claims[end].at; low++)
            {
                size_t k;

                for (k = 0; k < nothers && others[k] != ck_by_block[low].inode; k++)
                    ;
                if (k < nothers || ck_by_block[low].inode == number)
                    continue;
                if (nothers == room)
                {
                    others = realloc (others, (room *= 2) * sizeof *others);
                    if (others == NULL)
                        ck_die ("out of memory");
                }
                others[nothers++] = ck_by_block[low].inode;
            }
        }
        if (number == 7 || number == 1)
        {   /* the others give way */
            while (end < ck_nclaims && ck_claims[end].inode == number)
                end++;
            free (others);
            continue;
        }
        ck_say ("File ");
        ck_owner (number);
        printf (" \n  has %zu multiply-claimed block(s), shared with %zu file(s):\n", end - from, nothers + (size_t) meta);
        if (meta)
            ck_say ("\t<filesystem metadata>\n");
        for (size_t k = 0; k < nothers; k++)
        {
            ck_say ("\t");
            ck_owner (others[k]);
            putchar ('\n');
        }
        free (others);
        if (!still && !ck_no && x->ratio == 1)
        {   /* (two blocks in one cluster are never reassigned) */
            ck_say ("Multiply-claimed blocks already reassigned or cloned.\n\n");
            continue;
        }
        if (ck_ask (0, &ck_clone, "%s", ""))
        {
            if (x->ratio > 1)
            {   /* and to delete a file for want of a copy would lose it */
                printf ("%s: Files that share clusters (bigalloc) cannot be given copies here.\n", ck_device);
                ck_invalid = 1;
                ck_aborted ();
            }
            if (ck_clone_file (number) == 0)
                continue;
            /* To delete the file for want of room would lose what other tools can still read. */
            ck_say ("Couldn't clone file: No space left on device\n");
            printf ("%s: No file is deleted for that. Make room in the filesystem, or make it larger, and check it again.\n", ck_device);
            ck_invalid = 1;
            ck_aborted ();
        }
        if (number >= ck_own && ck_ask (0, &ck_delete, "%s", ""))
            ck_kill (number);
        else
            ck_invalid = ck_failed = 1;
    }
    ck_bad_near = 0;
    free (ck_by_block);
    ck_by_block = NULL;
    free (inode);
}

/* ---- inodes that were deleted or cut while still open ---- */

/* Cut the old map of a file after KEEP blocks. */
/* Give back the cluster of block AT. With LOGICAL a block of a file that keeps KEEP
   blocks: what else is in the cluster where it ends may still be in use. */
static uint64_t ck_given, ck_at_end;    /* blocks given back; a block in the cluster at the end */

static void
ck_give (uint64_t at)
{
    if (xw_used (&ck_w, at))
        ck_given += ck_fs.ratio;
    xw_mark (&ck_w, at, 0);
}

static void
ck_give_run (uint64_t at, uint32_t count, uint64_t logical, uint64_t keep)
{
    for (uint32_t i = 0; i < count; i++)
        if (keep % ck_fs.ratio && (logical + i) / ck_fs.ratio == keep / ck_fs.ratio)
            ck_at_end = at + i;
        else
            ck_give (at + i);
}

static int
ck_cut_old (unsigned char *slot, int level, uint64_t logical, uint64_t keep)
{
    uint64_t per = ck_fs.bs / 4, span = 1, at = xf_g32 (slot);
    unsigned char *b;
    int changed = 0;

    if (at == 0 || !ck_place (at))
        return 0;
    for (int i = 0; i < level; i++)
        span *= per;
    if (logical + span <= keep)
        return 0;
    if (level)
    {
        b = xf_alloc (ck_fs.bs);
        if (xf_read (&ck_fs, at, b) == 0)
            for (uint64_t i = 0; i < per; i++)
                changed |= ck_cut_old (b + i * 4, level - 1, logical + i * (span / per), keep);
        if (changed && logical < keep)
            ck_early (at, b);
        free (b);
    }
    if (logical < keep)
        return 0;
    xw_mark (&ck_w, at, 0);
    xf_p32 (slot, 0);
    return 1;
}

static int
ck_cut_extents (uint32_t number, const unsigned char *inode, unsigned char *node, int depth, uint64_t keep)
{
    int changed = 0;

    for (uint32_t i = xf_g16 (node + 2); i-- > 0;)
    {
        unsigned char *e = node + 12 * (i + 1);
        uint32_t logical = xf_g32 (e), raw = depth ? 1 : xf_g16 (e + 4), count = raw > 32768 ? raw - 32768 : raw;
        uint64_t at = depth ? xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32 : xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32;

        if (!ck_place (at) || !ck_place (at + count - 1))
            continue;
        if (depth)
        {
            unsigned char *b = xf_alloc (ck_fs.bs);
            int r = 0;

            if (xf_read (&ck_fs, at, b) == 0 && xf_g16 (b) == 0xF30A && xf_g16 (b + 6) == (uint32_t) depth - 1 && xf_g16 (b + 2) <= xf_g16 (b + 4)
                && (xf_g16 (b + 4) + 1u) * 12 <= ck_fs.bs)
                r = ck_cut_extents (number, inode, b, depth - 1, keep);
            if (r && xf_g16 (b + 2) == 0)
            {
                ck_give (at);
                ck_cut (node, i);
                changed = 1;
            }
            else if (r)
            {
                xw_extent_csum (&ck_fs, number, inode, b);
                ck_early (at, b);
            }
            free (b);
        }
        else if (logical >= keep)
        {
            ck_give_run (at, count, logical, keep);
            ck_cut (node, i);
            changed = 1;
        }
        else if ((uint64_t) logical + count > keep)
        {
            uint32_t left = (uint32_t) (keep - logical);

            ck_give_run (at + left, count - left, logical + left, keep);
            xf_p16 (e + 4, raw > 32768 ? left + 32768 : left);
            changed = 1;
        }
    }
    return changed;
}

static int
ck_count_run (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) kind, (void) at, (void) logical, (void) block;
    *(uint64_t *) data += count;
    return 0;
}

struct ck_quota { struct xf *x; const unsigned char *inode; struct xq_old old; uint64_t blocks; int broken; };

/* Whether a run of the file is in the logical cluster *DATA. */
static int
ck_in_cluster (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    uint64_t want = *(uint64_t *) data;

    (void) at, (void) block;
    return kind == XG_DATA && logical / ck_fs.ratio <= want && (logical + count - 1) / ck_fs.ratio >= want;
}

static uint64_t
ck_owned (const unsigned char *inode)
{
    return (xf_g32 (inode + 28) | (uint64_t) xf_g16 (inode + 116) << 32) * (xf_g32 (inode + 32) & 0x40000 ? ck_fs.bs : 512);
}

static int ck_quota_block (const struct ck_quota *q, uint32_t n, unsigned char *to);

/* The owners of INODE have BYTES and INODES less: their entries are changed where they are. */
static void
ck_quota_less (const unsigned char *inode, uint64_t bytes, uint32_t inodes)
{
    static const int fields[] = { SB_USER_QUOTA, SB_GROUP_QUOTA, SB_PROJECT_QUOTA };
    struct xf *x = &ck_fs;
    uint32_t ids[] = { xf_g16 (inode + 2) | xf_g16 (inode + 120) << 16, xf_g16 (inode + 24) | xf_g16 (inode + 122) << 16,
                       x->inode_size > 128 && xf_g16 (inode + 128) >= 32 ? xf_g32 (inode + 156) : 0 };
    unsigned char *own, b[1024], *whole;

    if (!(x->ro_compat & FR_QUOTA) || (bytes == 0 && inodes == 0))
        return;
    own = xf_alloc (x->inode_size);
    whole = xf_alloc (x->bs);
    for (int kind = 0; kind < (x->ro_compat & FR_PROJECT ? 3 : 2); kind++)
    {
        uint32_t number = xf_g32 (x->sb + fields[kind]), n = 1;
        struct ck_quota q = { .x = x, .inode = own };

        if (number == 0 || number > x->inodes || xf_inode (x, number, own))
            continue;
        q.blocks = xg_length (own) / 1024;
        for (int shift = 24; n && shift >= 0; shift -= 8)
            n = ck_quota_block (&q, n, b) ? 0 : xf_g32 (b + (ids[kind] >> shift & 255) * 4);
        if (n == 0 || ck_quota_block (&q, n, b))
            continue;                   /* the check of the quota says so */
        for (int i = 0; i < 14; i++)
        {
            unsigned char *e = b + 16 + i * 72;
            uint64_t at;

            if (xf_g32 (e) != ids[kind] || xf_is_zero (e, 72))
                continue;
            xf_p64 (e + 24, xf_g64 (e + 24) > inodes ? xf_g64 (e + 24) - inodes : 0);
            xf_p64 (e + 48, xf_g64 (e + 48) > bytes ? xf_g64 (e + 48) - bytes : 0);
            at = xf_file_block (x, own, n / (x->bs / 1024));
            if (at && xf_read (x, at, whole) == 0)
            {
                memcpy (whole + n % (x->bs / 1024) * 1024, b, 1024);
                ck_early (at, whole);
            }
            break;
        }
    }
    free (own);
    free (whole);
}

/* The values of the attributes of INODE that go together with it, up to N of them into AT. */
static uint32_t
ck_values_of (const unsigned char *inode, const unsigned char **entries, uint32_t n, unsigned char *b)
{
    uint64_t file = xf_g32 (inode + 104) | (uint64_t) xf_g16 (inode + 118) << 32;
    uint32_t extra = ck_fs.inode_size > 128 ? xf_g16 (inode + 128) : 0, have = 0;
    const unsigned char *area[2] = { NULL, NULL };
    size_t size[2] = { 0, 0 };

    if (extra && 128 + extra + 8 <= ck_fs.inode_size && xf_g32 (inode + 128 + extra) == 0xEA020000)
    {
        area[0] = inode + 132 + extra;
        size[0] = ck_fs.inode_size - 132 - extra;
    }
    if (file && ck_place (file) && xf_read (&ck_fs, file, b) == 0 && xf_g32 (b) == 0xEA020000 && xf_g32 (b + 4) <= 1)
    {   /* when others have the block, it stays, and what it leads to */
        area[1] = b + 32;
        size[1] = ck_fs.bs - 32;
    }
    for (int k = 0; k < 2; k++)
        for (size_t at = 0; area[k] && size[k] - at >= 20 && xf_g32 (area[k] + at);)
        {
            size_t own = (16 + (size_t) area[k][at] + 3) & ~(size_t) 3;

            if (own > size[k] - at)
                break;
            if (xf_g32 (area[k] + at + 4) && have++ < n)
                entries[have - 1] = area[k] + at;
            at += own;
        }
    return have;
}

static void ck_orphan_clear (uint32_t, unsigned char *);

/* Attribute inode NUMBER has one user less. */
static void
ck_value_less (uint32_t number)
{
    unsigned char *value = xf_alloc (ck_fs.inode_size);

    if (xf_inode (&ck_fs, number, value) == 0)
    {
        uint64_t count = ck_uses_said (value) - 1;

        if (ck_uses && ck_uses[number])
            ck_uses[number]--;

        xf_p32 (value + 12, (uint32_t) (count >> 32));
        xf_p32 (value + 36, (uint32_t) count);
        if (count)
            ck_put (number, value);
        else
        {
            xf_p16 (value + 26, 0);
            ck_orphan_clear (number, value);
        }
    }
    free (value);
}

/* Finish what the kernel had begun with inode NUMBER. */
static void
ck_orphan (uint32_t number, unsigned char *inode)
{
    uint32_t n = 0, *at = NULL;

    ck_say ("%s orphaned inode %u (uid=%u, gid=%u, mode=0%o, size=%llu)\n", xf_g16 (inode + 26) ? "Truncating" : "Clearing", number,
            xf_g16 (inode + 2) | xf_g16 (inode + 120) << 16, xf_g16 (inode + 24) | xf_g16 (inode + 122) << 16, xf_g16 (inode), (unsigned long long) xg_length (inode));
    if (xf_g16 (inode + 26) == 0 && xq_values (&ck_fs, inode))
    {
        unsigned char *b = xf_alloc (ck_fs.bs);
        const unsigned char **entries;

        n = ck_values_of (inode, NULL, 0, b);
        entries = xf_alloc ((n + 1) * sizeof *entries);
        at = xf_alloc ((n + 1) * sizeof *at);
        ck_values_of (inode, entries, n, b);
        for (uint32_t i = 0; i < n; i++)
            at[i] = xf_g32 (entries[i] + 4);
        free (entries);
        free (b);
    }
    ck_orphan_clear (number, inode);
    for (uint32_t i = 0; i < n; i++)
        ck_value_less (at[i]);
    free (at);
}

static void
ck_orphan_clear (uint32_t number, unsigned char *inode)
{
    uint32_t links = xf_g16 (inode + 26);
    uint64_t size = xg_length (inode), blocks = 0, had = ck_owned (inode), keep = links ? (size + ck_fs.bs - 1) / ck_fs.bs : 0, file = xf_g32 (inode + 104) | (uint64_t) xf_g16 (inode + 118) << 32;
    unsigned char *map = inode + 40;
    uint32_t values = xq_values (&ck_fs, inode);

    if (xg_mapped (&ck_fs, inode) && xg_walk (&ck_fs, inode, xg_nothing, NULL) == 0)
    {
        ck_given = ck_at_end = 0;
        if (xf_g32 (inode + 32) & 0x80000)
            ck_cut_extents (number, inode, map, xf_g16 (map + 6), keep);
        else
        {
            uint64_t logical = 12, span = 1;

            for (int i = 0; i < 12; i++)
                ck_cut_old (map + i * 4, 0, (uint64_t) i, keep);
            for (int level = 1; level < 4; level++)
            {
                ck_cut_old (map + (11 + level) * 4, level, logical, keep);
                span *= ck_fs.bs / 4;
                logical += span;
            }
        }
        if (xf_g16 (map) == 0xF30A && xf_g16 (map + 2) == 0)
            xf_p16 (map + 6, 0);
        if (ck_at_end)
        {
            uint64_t cluster = keep / ck_fs.ratio;

            if (xg_walk (&ck_fs, inode, ck_in_cluster, &cluster) == 0)
                ck_give (ck_at_end);
        }
        if (ck_fs.ratio == 1 && values == 0)
        {
            xg_walk (&ck_fs, inode, ck_count_run, &blocks);
            blocks += file != 0;
        }
        else
            blocks = had / ck_fs.bs > ck_given ? had / ck_fs.bs - ck_given : 0;
        xw_set_blocks (&ck_fs, inode, blocks);
        xf_p32 (inode + 32, xf_g32 (inode + 32) & ~0x40000u);
    }
    if (!(xf_g32 (inode + 32) & 0x200000))      /* a value counts for its users only */
        ck_quota_less (inode, links ? had - (ck_owned (inode) < had ? ck_owned (inode) : had) : had, links ? 0 : 1 + values);
    if (links == 0)
    {
        if (file && ck_place (file))
        {
            unsigned char *b = xf_alloc (ck_fs.bs);

            if (xf_read (&ck_fs, file, b) == 0 && xf_g32 (b) == 0xEA020000)
            {
                if (xf_g32 (b + 4) <= 1)
                    xw_mark (&ck_w, file, 0);
                else
                {
                    struct ck_ea a = { file, xf_g32 (b + 4) - 1, 0 };

                    ck_ea_write (&a);
                }
            }
            free (b);
            xf_p32 (inode + 104, 0);
            xf_p16 (inode + 118, 0);
            xw_set_blocks (&ck_fs, inode, 0);
        }
        xw_mark_inode (&ck_w, number, 0, (xf_g16 (inode) & 0170000) == 0040000);
        xf_p32 (inode + 20, (uint32_t) ck_w.now);
    }
    else
        xf_p32 (inode + 20, 0);
    ck_put (number, inode);
    ck_wrote = ck_noted = 1;
}

/* Whether NUMBER can be on the list of orphans. */
static int
ck_orphan_good (uint32_t number, unsigned char *inode)
{
    int mode;

    if (number < ck_own || number > ck_fs.inodes || xf_inode (&ck_fs, number, inode)
        || !xf_bit (xw_inode_map (&ck_w, (number - 1) / ck_fs.group_inodes), (number - 1) % ck_fs.group_inodes))
        return 0;
    mode = xf_g16 (inode) & 0170000;
    return mode == 0100000 || mode == 0040000 || mode == 0120000 || (xf_g16 (inode + 26) == 0 && mode);
}

static int ck_orphans_stay;     /* files that are gone but could not be cleared */

/* A file that is gone and has attributes in inodes of their own, which go with it. When these
   are not in order it stays, as a wrong one could be cleared. */
static int
ck_orphan_stays (uint32_t number, const unsigned char *inode)
{
    unsigned char *b, *value;
    const unsigned char **entries;
    uint32_t n;
    int good = 1;

    if (xf_g16 (inode + 26) || xq_values (&ck_fs, inode) == 0)
        return 0;
    b = xf_alloc (ck_fs.bs);
    value = xf_alloc (ck_fs.inode_size);
    n = ck_values_of (inode, NULL, 0, b);
    entries = xf_alloc ((n + 1) * sizeof *entries);
    ck_values_of (inode, entries, n, b);
    for (uint32_t i = 0; good && i < n; i++)
    {
        uint32_t at = xf_g32 (entries[i] + 4), same = 0;

        for (uint32_t k = 0; k < n; k++)
            same += xf_g32 (entries[k] + 4) == at;
        good = at != number && ck_orphan_good (at, value) && xf_inode_whole (&ck_fs, at, value) && xf_g32 (value + 32) & 0x200000
               && (xf_g16 (value) & 0170000) == 0100000 && xf_g16 (value + 26) == 1 && xf_g32 (value + 104) == 0
               && ck_value_fits (entries[i], number, inode, value) == 1
               && xg_mapped (&ck_fs, value) && xg_walk (&ck_fs, value, xg_nothing, NULL) == 0;
        if (!good)
            break;
        /* With a count that is too low the value would go although others have it. */
        if (ck_uses == NULL)
            ck_count_uses (1);
        if (ck_uses_said (value) < ck_uses[at])
        {
            good = ck_ask (CK_PREEN, &ck_fix, "Extended attribute inode %u ref count is %llu, should be %u. ", at, (unsigned long long) ck_uses_said (value), ck_uses[at]);
            if (good)
            {
                xf_p32 (value + 12, 0);
                xf_p32 (value + 36, ck_uses[at]);
                ck_put (at, value);
            }
            ck_force = 1;
        }
        good = good && ck_uses_said (value) >= same;
    }
    free (entries);
    free (value);
    free (b);
    if (good)
        return 0;
    ck_orphans_stay = 1;
    ck_say ("Orphaned inode %u has an attribute in an inode of its own (ea_inode); it stays for the kernel to clear.\n", number);
    return 1;
}

/* Let the list go on with NEXT after NUMBER. */
static void
ck_orphan_next (uint32_t number, uint32_t next)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);

    if (xf_inode (&ck_fs, number, inode) == 0 && xf_g32 (inode + 20) != next)
    {
        xf_p32 (inode + 20, next);
        ck_put (number, inode);
        ck_wrote = 1;
    }
    free (inode);
}

/* Whether the list of orphans can be followed to its end. */
static int
ck_orphans_whole (void)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);
    uint32_t next = xf_g32 (ck_fs.sb + SB_LAST_ORPHAN), steps = 0;

    while (next && steps++ <= ck_fs.inodes && ck_orphan_good (next, inode))
        next = xf_g32 (inode + 20);
    free (inode);
    return next == 0;
}

/* The checksum of a block of the orphan file, whose inode is OWN. */
static uint32_t
ck_orphan_sum (const unsigned char *own, uint64_t at, const unsigned char *b)
{
    struct xf *x = &ck_fs;
    unsigned char id[8];
    uint32_t crc;

    xf_p32 (id, xf_g32 (x->sb + SB_ORPHAN_FILE));
    crc = xf_crc (xf_crc (x->seed, id, 4), own + 100, 4);
    xf_p64 (id, at);
    return xf_crc (xf_crc (crc, id, 8), b, x->bs - 8);
}

static int
ck_orphan_block_good (const unsigned char *own, uint64_t at, const unsigned char *b)
{
    size_t bs = ck_fs.bs;

    return xf_g32 (b + bs - 8) == 0x0B10CA04 && xf_g32 (b + bs - 4) == (ck_fs.ro_compat & FR_CSUM ? ck_orphan_sum (own, at, b) : 0);
}

/* Do without the orphan file; the kernel does not need one. */
static void
ck_drop_orphan_file (uint32_t file)
{
    struct xf *x = &ck_fs;

    if (file >= ck_own && file <= x->inodes && ck_get (ck_inodes, file))
        ck_kill (file);
    x->compat &= ~(uint32_t) FC_ORPHAN_FILE;
    x->ro_compat &= ~(uint32_t) FR_ORPHANS;
    xf_p32 (x->sb + SB_COMPAT, x->compat);
    xf_p32 (x->sb + SB_RO_COMPAT, x->ro_compat);
    xf_p32 (x->sb + SB_ORPHAN_FILE, 0);
    ck_wrote = 1;
}

/* When no inodes are noted there, each of its blocks is empty. */
static void
ck_orphan_file (void)
{
    struct xf *x = &ck_fs;
    uint32_t file = xf_g32 (x->sb + SB_ORPHAN_FILE);
    unsigned char *own, *b;
    int refused = 0, hole = 0, odd = 0;

    if (x->compat & FC_ORPHAN_FILE && !(x->compat & FC_HAS_JOURNAL) && ck_ask (CK_PREEN, &ck_clear, "Superblock has orphan file without journal.\n") && !ck_no)
        ck_drop_orphan_file (file);
    if (!(x->compat & FC_ORPHAN_FILE) || (x->ro_compat & FR_ORPHANS && !ck_no) || file == 0 || file > x->inodes || !ck_get (ck_inodes, file))
        return;
    own = xf_alloc (x->inode_size);
    b = xf_alloc (x->bs);
    if (xf_inode (x, file, own) == 0 && (xf_g16 (own) & 0170000) == 0100000 && xg_length (own) % x->bs)
    {
        ck_say ("Orphan file (inode %u) size is not multiple of block size.\n", file);
        odd = 1;
    }
    else if (xf_inode (x, file, own) == 0 && (xf_g16 (own) & 0170000) == 0100000)
        for (uint64_t i = 0; i < xg_length (own) / x->bs && i < x->blocks; i++)
        {
            uint64_t at = xf_file_block (x, own, i);

            if (at == 0)
            {
                ck_say ("Orphan file (inode %u) contains hole at block %llu.\n", file, (unsigned long long) i);
                hole = 1;
                break;
            }
            if (xf_read (x, at, b) || (ck_orphan_block_good (own, at, b) && xf_is_zero (b, x->bs - 8)))
                continue;
            if (!ck_ask (CK_PREEN, &ck_clear, "Orphan file (inode %u) block %llu is not clean.\n", file, (unsigned long long) i) || ck_no)
            {
                refused = 1;
                continue;
            }
            memset (b, 0, x->bs);
            xf_p32 (b + x->bs - 8, 0x0B10CA04);
            if (x->ro_compat & FR_CSUM)
                xf_p32 (b + x->bs - 4, ck_orphan_sum (own, at, b));
            xw_block (&ck_w, at, b);
        }
    if (odd)
    {
        uint32_t count = xw_orphan_blocks (x);

        if (ck_ask (CK_PREEN, &ck_recreate, "Failed to initialize orphan file.\n") && !ck_no)
        {   /* pass 5 has made the bitmaps right */
            ck_drop_orphan_file (file);
            if (xw_free_blocks (x) > count + 8)
            {
                printf ("Creating orphan file (%u blocks): ", count);
                if (xw_make_orphans (&ck_w, count, x->first) == 0 || ck_w.error)
                    ck_die ("the orphan file could not be written");
                printf (" Done.\n");
            }
        }
    }
    else if (hole)
    {
        if (ck_ask (0, &ck_clear, "Failed to initialize orphan file.\n") && !ck_no)
            ck_drop_orphan_file (file);
    }
    else if (refused && ck_no)
        ck_ask (0, &ck_recreate, "Failed to initialize orphan file.\n");
    free (own);
    free (b);
}

static void
ck_orphans (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size);
    uint32_t next = xf_g32 (x->sb + SB_LAST_ORPHAN), file = xf_g32 (x->sb + SB_ORPHAN_FILE), kept = 0, first = 0;

    if (next && !ck_orphan_good (next, inode))
    {
        ck_say ("Illegal orphaned inode %u in superblock.\n", next);
        ck_unclean |= 1;
        next = 0;
        if (ck_no)
            ck_invalid = 1;
        else
        {
            xf_p32 (x->sb + SB_LAST_ORPHAN, 0);
            ck_wrote = ck_changed = 1;
        }
    }
    else if (!ck_orphans_whole ())
    {
        next = 0;
        ck_force |= !ck_no;     /* nothing is cleared by such a list; the passes find the inodes */
    }
    for (uint32_t steps = 0; next && !ck_no; steps++)
    {
        uint32_t now = next;

        if (steps > x->inodes || !ck_orphan_good (now, inode))
            break;              /* pass 1 finds what is left */
        next = xf_g32 (inode + 20);
        if (ck_orphan_stays (now, inode))
        {
            if (kept)
                ck_orphan_next (kept, now);
            else
                first = now;
            kept = now;
        }
        else
            ck_orphan (now, inode);
        xf_p32 (x->sb + SB_LAST_ORPHAN, next);
    }
    if (kept)
    {
        ck_orphan_next (kept, next);
        xf_p32 (x->sb + SB_LAST_ORPHAN, first);
    }
    kept = 0;
    if (!ck_no && x->compat & FC_ORPHAN_FILE && x->ro_compat & FR_ORPHANS && file && file <= x->inodes)
    {
        unsigned char *own = xf_alloc (x->inode_size), *b = xf_alloc (x->bs);

        if (xf_inode (x, file, own) == 0 && (xf_g16 (own) & 0170000) == 0100000)
            for (uint64_t i = 0; i < xg_length (own) / x->bs && i < x->blocks; i++)
            {
                uint64_t at = xf_file_block (x, own, i);

                if (at == 0 || xf_read (x, at, b) || !ck_orphan_block_good (own, at, b))
                    continue;       /* pass 1 finds what is left */
                if (xf_is_zero (b, x->bs - 8))
                    continue;
                for (uint32_t k = 0; k + 8 < x->bs; k += 4)
                {
                    if (xf_g32 (b + k) && ck_orphan_good (xf_g32 (b + k), inode))
                    {
                        if (ck_orphan_stays (xf_g32 (b + k), inode))
                        {
                            kept++;
                            continue;
                        }
                        ck_orphan (xf_g32 (b + k), inode);
                    }
                    xf_p32 (b + k, 0);
                }
                if (x->ro_compat & FR_CSUM)
                    xf_p32 (b + x->bs - 4, ck_orphan_sum (own, at, b));
                ck_early (at, b);
            }
        if (kept == 0)
            x->ro_compat &= ~(uint32_t) FR_ORPHANS;
        xf_p32 (x->sb + SB_RO_COMPAT, x->ro_compat);
        ck_wrote = 1;
        free (own);
        free (b);
    }
    free (inode);
    free (ck_uses);                     /* it is counted again after pass 1 */
    ck_uses = NULL;
}

/* ---- the inode with the room for more descriptors ---- */

static void
ck_resize_inode (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size), *top = xf_alloc (x->bs), *part = xf_alloc (x->bs);
    uint32_t reserved = xf_g16 (x->sb + SB_RESERVED_GDT), per = x->bs / 4;
    uint64_t dind, first = x->first + (uint64_t) (x->first == 0 && x->bs == 1024) + 1 + x->desc_blocks;
    int good;

    if (xf_inode (x, 7, inode))
        goto out;
    if (!(x->compat & FC_RESIZE_INODE))
    {
        if (!xf_is_zero (inode + 40, 60) && ck_ask (CK_NO_OK, &ck_clear, "Resize_inode not enabled, but the resize inode is non-zero.  "))
        {
            memset (inode, 0, 128);
            ck_put (7, inode);
        }
        goto out;
    }
    dind = xf_g32 (inode + 40 + 13 * 4);
    good = xf_g16 (inode + 26) && (xf_g16 (inode) & 0170000) == 0100000 && ck_place (dind) && !(xf_g32 (inode + 32) & 0x80000) && xf_is_zero (inode + 40, 52)
           && xf_g32 (inode + 40 + 14 * 4) == 0 && xf_read (x, dind, top) == 0;
    for (uint32_t i = 0; good && i < reserved; i++)
    {
        uint32_t n = 0;

        if (xf_g32 (top + (x->desc_blocks + i) % per * 4) != first + i || xf_read (x, first + i, part))
            good = 0;
        for (uint32_t g = 1; good && g < x->groups; g++)
            if (xf_has_super (x, g) && n < per && xf_g32 (part + n++ * 4) != first + i + (uint64_t) g * x->group_blocks)
                good = 0;
    }
    for (uint32_t i = reserved; good && i < per; i++)
        if (xf_g32 (top + (x->desc_blocks + i) % per * 4))
        {   /* which of the two is right cannot be known */
            printf ("The superblock says that %u blocks are kept for descriptors, but inode 7 has more; this cannot be repaired here.\n", reserved);
            ck_changed = 1;
            if (ck_no)
            {
                ck_changed = 0;
                ck_invalid = 1;
                break;
            }
            ck_aborted ();
        }
    ck_resize_bad = !good;
    if (!good && ck_ask (0, &ck_recreate, "Resize inode not valid.  ") && !ck_no)
    {   /* not yet: the bitmap can call a block free that a file has */
        ck_resize_bad = 0;
        ck_resize_anew = 1;
    }
out:
    free (inode);
    free (top);
    free (part);
}

/* The blocks that a new inode 7 is going to have; SEE gets each of them. */
static void
ck_resize_blocks (void (*see) (uint64_t at))
{
    struct xf *x = &ck_fs;
    uint32_t reserved = xf_g16 (x->sb + SB_RESERVED_GDT);
    uint64_t first = x->first + (uint64_t) (x->first == 0 && x->bs == 1024) + 1 + x->desc_blocks;

    for (uint32_t g = 0; g < x->groups; g++)
        for (uint32_t i = 0; i < reserved && (g == 0 || xf_has_super (x, g)); i++)
            if (ck_place (first + i + (uint64_t) g * x->group_blocks))
                see (first + i + (uint64_t) g * x->group_blocks);
}

static void
ck_resize_claim (uint64_t at)
{
    ck_claim (at);
}

static void
ck_resize_share (uint64_t at)
{
    ck_claim_add (7, at, 0);
}

/* All claims are known, and whoever had one of its blocks has a copy. */
static void
ck_resize_make (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode;
    uint64_t dind;

    if (!ck_resize_anew || ck_failed)
        return;
    inode = xf_alloc (x->inode_size);
    dind = xf_inode (x, 7, inode) ? 0 : xf_g32 (inode + 40 + 13 * 4);
    free (inode);
    if (ck_place (dind) && !ck_get (ck_used, ck_cluster (dind)))
        xw_mark (&ck_w, dind, 0);       /* its old one, which nobody else has */
    ck_w.resize_at = ck_room (x->first + 2 + xf_g16 (x->sb + SB_RESERVED_GDT) + x->desc_blocks + x->table_blocks, 1);
    if (ck_w.resize_at == 0)
    {
        printf ("%s: There is no free block for the resize inode. Make room in the filesystem, or make it larger, and check it again.\n", ck_device);
        ck_invalid = 1;
        ck_aborted ();
    }
    xw_make_resize (&ck_w);
}

/* What is left of the list of orphans leads nowhere. */
static void
ck_orphans_left (void)
{
    uint32_t number = xf_g32 (ck_fs.sb + SB_LAST_ORPHAN);

    if (number == 0)
        return;
    if (ck_no)
        return;                 /* the inodes on it were named already */
    if (ck_orphans_broken () && !ck_no)
        xf_p32 (ck_fs.sb + SB_LAST_ORPHAN, 0);
}

static void
ck_pass_1 (void)
{
    struct xf *x = &ck_fs;
    size_t chunk = 1024;
    unsigned char *table = xf_alloc (chunk * x->inode_size);

    if (ck_orphans_stay)
    {
        printf ("%s: the values of their attributes are in use by files that are gone; this cannot be checked here.\n", ck_device);
        ck_aborted ();
    }
    ck_pass ("Pass 1: Checking inodes, blocks, and sizes");
    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint32_t n = x->group_inodes, flags = xf_g16 (xf_gd (x, g) + GD_FLAGS);

        if (xw_lazy (x))
            n = flags & GF_INODE_UNINIT ? 0 : n - (xf_gd_count (x, g, GD_UNUSED) > n ? 0 : xf_gd_count (x, g, GD_UNUSED));
        for (uint32_t i = 0; i < n; i += chunk)
        {
            uint32_t part = n - i < chunk ? n - i : (uint32_t) chunk;

            ck_doing = "getting next inode from scan";
            if (xf_pread (x->fd, table, (size_t) part * x->inode_size, x->base + xf_gd_block (x, g, GD_TABLE) * x->bs + (uint64_t) i * x->inode_size))
            {
                printf ("Error reading block %llu (%s) while getting next inode from scan.\n",
                        (unsigned long long) (xf_gd_block (x, g, GD_TABLE) + (uint64_t) i * x->inode_size / x->bs), "Attempt to read block from filesystem resulted in short read");
                ck_invalid = 1;
                ck_aborted ();
            }
            ck_doing = NULL;
            ck_table = table;
            ck_table_first = g * x->group_inodes + i + 1;
            ck_table_n = part;
            for (uint32_t k = 0; k < part; k++)
                ck_one_inode (g * x->group_inodes + i + k + 1, table + (size_t) k * x->inode_size);
        }
    }
    free (table);
    ck_table_n = 0;
    ck_write_bad ();
    ck_orphans_left ();
    ck_attribute_counts ();
    if (!ck_no)
        ck_recall ();
    ck_shared ();
    ck_attribute_write ();
    ck_resize_make ();
    if (!ck_get (ck_dirs, 2))
    {
        printf ("Root inode not allocated.\n");
        ck_no_root ();
    }
}

/* ---- pass 2: the directories ---- */

static int
ck_piece_order (const void *a, const void *b)
{
    const struct ck_piece *x = a, *y = b;

    if ((x->logical == 0) != (y->logical == 0) && ck_fs.compat & FC_DIR_INDEX)
        return x->logical == 0 ? -1 : 1;
    if (x->at != y->at)
        return x->at < y->at ? -1 : 1;
    return x->dir != y->dir ? x->dir < y->dir ? -1 : 1 : x->logical < y->logical ? -1 : x->logical > y->logical;
}

static int
ck_type (uint32_t number)
{
    static const unsigned char types[] = { 0, 5, 3, 0, 2, 0, 4, 0, 1, 0, 7, 0, 6, 0, 0, 0 };
    unsigned char *inode = xf_alloc (ck_fs.inode_size);
    int type = xf_inode (&ck_fs, number, inode) ? 0 : types[xf_g16 (inode) >> 12];

    free (inode);
    return type;
}

/* A block of an index has no names of its own. */
static int
ck_index_node (const unsigned char *inode, uint32_t logical, const unsigned char *b)
{
    if (!(xf_g32 (inode + 32) & 0x1000))
        return 0;
    if (logical == 0)
        return b[28 + 1] == 8;
    return xf_g32 (b) == 0 && xf_g16 (b + 4) == ck_fs.bs && b[6] == 0 && b[7] == 0;
}

/* A group said of inodes with a name that they were never in use. The first
   pass did not look at them, so all begins again. */
static int ck_anew;

/* Whether NUMBER is the orphan file or the quota file of the projects, which
   have no name. What only the superblock calls so may be somebody's file. */
static int
ck_nameless (uint32_t number)
{
    const struct xf *x = &ck_fs;
    int orphans = x->compat & FC_ORPHAN_FILE && number == xf_g32 (x->sb + SB_ORPHAN_FILE), r = 0;
    unsigned char *inode, *b;
    uint64_t at;

    if (number < ck_own || (!orphans && !(x->ro_compat & FR_PROJECT && number == xf_g32 (x->sb + SB_PROJECT_QUOTA))))
        return 0;
    inode = xf_alloc (x->inode_size);
    b = xf_alloc (x->bs);
    if (xf_inode (x, number, inode) == 0 && (at = xf_file_block (x, inode, 0)) && ck_place (at) && xf_read (x, at, b) == 0)
        r = orphans ? xf_g32 (b + x->bs - 8) == 0x0B10CA04 : xf_g32 (b) == 0xD9C03F14;
    free (inode);
    free (b);
    return r;
}

/* An entry leads to an inode that is not in use. Where the group says that
   none was ever used, the group is taken to be wrong, not the name. Returns
   whether the name is known to lead nowhere. */
static int
ck_unused_area (const unsigned char *e, uint32_t dir, uint32_t number)
{
    struct xf *x = &ck_fs;
    uint32_t g = (number - 1) / x->group_inodes, unused = xw_lazy (x) ? xf_gd_count (x, g, GD_UNUSED) : 0;
    int yes;

    if (xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_INODE_UNINIT)
        yes = ck_ask (CK_PREEN, &ck_fix, "Entry '%s' in %s (%u) references inode %u in group %u where _INODE_UNINIT is set.\n", ck_name (e), ck_path (dir), dir, number, g);
    else if (unused && (number - 1) % x->group_inodes >= x->group_inodes - (unused > x->group_inodes ? x->group_inodes : unused))
        yes = ck_ask (CK_PREEN, &ck_fix, "Entry '%s' in %s (%u) references inode %u found in group %u's unused inodes area.\n", ck_name (e), ck_path (dir), dir, number, g);
    else
        return !ck_anew;
    if (yes)
    {
        xf_p16 (xf_gd (x, g) + GD_FLAGS, xf_g16 (xf_gd (x, g) + GD_FLAGS) & ~(uint32_t) GF_INODE_UNINIT);
        xw_set_count (x, g, GD_UNUSED, 0);
        ck_anew = 1;
    }
    return !ck_anew;
}

/* Whether the entries from AT to the end of the block look right. */
static int
ck_chain (const unsigned char *b, size_t at, size_t size)
{
    const unsigned char *e;

    while (at < size)
        if (!ck_entry (b, size, &at, &e) || xf_g32 (e) > ck_fs.inodes || (xf_g32 (e) && e[6] == 0) || (xf_g32 (e) == 0 && e[6]))
            return 0;
    return at == size;
}

/* Repair the entry at AT: it ends where the next good ones begin, and stays
   when it says something. Returns its new length. */
static uint32_t
ck_salvage_at (unsigned char *b, size_t at, size_t size)
{
    unsigned char *e = b + at;
    size_t next;

    if (size - at < 12)
    {   /* too little for an entry: the one before takes it */
        size_t from = 0;
        const unsigned char *last = NULL;

        while (from < at && ck_entry (b, size, &from, &last))
            ;
        if (last && from == at)
            xf_p16 (b + (last - b) + 4, xf_g16 (last + 4) + (uint32_t) (size - at));
        return 0;
    }
    for (next = at + 12; next < size && !ck_chain (b, next, size); next += 4)
        ;
    if (next > size)
        next = size;
    xf_p16 (e + 4, next - at > 65535 ? 0 : (uint32_t) (next - at));
    if (xf_g32 (e) == 0 || xf_g32 (e) > ck_fs.inodes || e[6] == 0 || e[6] + 8u > next - at || memchr (e + 8, '\0', e[6]) || memchr (e + 8, '/', e[6]))
    {
        xf_p32 (e, 0);
        e[6] = e[7] = 0;
    }
    return (uint32_t) (next - at);
}

/* Directory DIR gets a block at the place LOGICAL, where it has none. */
static void
ck_fill_hole (uint32_t dir, unsigned char *inode, uint32_t logical)
{
    struct xf *x = &ck_fs;
    unsigned char *map = inode + 40, *slot = NULL, *b = xf_alloc (x->bs), *table = xf_alloc (x->bs);
    size_t size = x->bs - (x->ro_compat & FR_CSUM ? 12 : 0);
    uint32_t n = xf_g16 (map + 2), i, per = x->bs / 4;
    uint64_t at = 0, holder = 0;

    if (x->ratio == 1 && xf_g32 (inode + 32) & 0x80000)
    {
        if (xf_g16 (map) == 0xF30A && xf_g16 (map + 6) == 0 && n < 4)
        {
            for (i = 0; i < n && xf_g32 (map + 12 * (i + 1)) < logical; i++)
                ;
            slot = map + 12 * (i + 1);
            memmove (slot + 12, slot, 12 * (n - i));
        }
    }
    else if (x->ratio == 1 && logical < 12)
        slot = map + logical * 4;
    else if (x->ratio == 1 && logical < 12 + per)
    {
        holder = xf_g32 (map + 48);
        if (ck_place (holder) && !ck_in_heads (holder) && xf_read (x, holder, table) == 0)
            slot = table + (logical - 12) * 4;
    }
    if (slot)
        at = ck_room (x->first, 1);
    if (at)
        xw_mark (&ck_w, at, 1);
    if (at == 0)
    {
        ck_say ("Couldn't allocate block #%u of directory inode %u.\n", logical, dir);
        ck_invalid = ck_failed = 1;
        goto out;
    }
    if (xf_g32 (inode + 32) & 0x80000)
    {
        xf_p32 (slot, logical);
        xf_p16 (slot + 4, 1);
        xf_p16 (slot + 6, (uint32_t) (at >> 32));
        xf_p32 (slot + 8, (uint32_t) at);
        xf_p16 (map + 2, n + 1);
    }
    else
        xf_p32 (slot, (uint32_t) at);
    if (holder)
        xw_block (&ck_w, holder, table);
    if (logical == 0)
    {
        struct ck_dir *d = ck_find_dir (dir);

        xw_entry (x, b, dir, 12, ".", 2);
        xw_entry (x, b + 12, dir == 2 ? 2 : 0, size - 12, "..", 2);
        ck_found[dir]++;
        if (dir == 2)
            ck_found[2]++;
        if (d)
            d->dotdot = dir == 2 ? 2 : 0;
    }
    else
        xw_entry (x, b, 0, size, "", 0);
    if (x->ro_compat & FR_CSUM)
        xw_dir_csum (x, dir, inode, b);
    xw_block (&ck_w, at, b);
    xf_p32 (inode + 28, xf_g32 (inode + 28) + x->bs / 512);
    if (xg_length (inode) < ((uint64_t) logical + 1) * x->bs)
        xw_set_size (inode, ((uint64_t) logical + 1) * x->bs);
    ck_put (dir, inode);
out:
    free (b);
    free (table);
}

/* Fields of inode NUMBER that pass 1 left because it did not know the name. */
static void
ck_odd_fields (const unsigned char *e, uint32_t dir, uint32_t number)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);
    const char *in = ck_path (dir);
    char name[5600];
    int changed = 0;
    uint64_t file;

    if (e[8] == '.' && (e[6] == 1 || (dir == 2 && e[6] == 2 && e[9] == '.')))
        snprintf (name, sizeof name, "%s", in);
    else
        snprintf (name, sizeof name, "%s%s%s", in, in[strlen (in) - 1] == '/' ? "" : "/", ck_name (e));
    if (xf_inode (&ck_fs, number, inode) == 0)
    {
        if (!(ck_fs.incompat & FI_64BIT) && xf_g16 (inode + 118)
            && ck_ask (CK_PREEN, &ck_clear, "i_file_acl_hi for inode %u (%s) is %u, should be zero.\n", number, name, xf_g16 (inode + 118)))
        {
            xf_p16 (inode + 118, 0);
            changed = 1;
        }
        if (xf_g32 (inode + 112) && ck_ask (0, &ck_clear, "i_faddr for inode %u (%s) is %u, should be zero.\n", number, name, xf_g32 (inode + 112)))
        {
            xf_p32 (inode + 112, 0);
            changed = 1;
        }
        file = xf_g32 (inode + 104) | (ck_fs.incompat & FI_64BIT ? (uint64_t) xf_g16 (inode + 118) << 32 : 0);
        if (file && !ck_place (file)
            && ck_ask (0, &ck_clear, "Extended attribute block for inode %u (%s) is invalid (%llu).\n", number, name, (unsigned long long) file))
        {
            xf_p32 (inode + 104, 0);
            xf_p16 (inode + 118, 0);
            changed = 1;
        }
        if (!(ck_fs.ro_compat & FR_HUGE_FILE) && xf_g16 (inode + 116)
            && ck_ask (CK_PREEN, &ck_clear, "i_blocks_hi for inode %u (%s) is %u, should be zero.\n", number, name, xf_g16 (inode + 116)))
        {
            xf_p16 (inode + 116, 0);
            changed = 1;
        }
        if ((xf_g16 (inode) & 0170000) == 0040000 && xf_g32 (inode + 108) && !(ck_fs.incompat & FI_LARGE_DIR)
            && ck_ask (CK_PREEN, &ck_clear, "i_size_high for inode %u (%s) is %u, should be zero.\n", number, name, xf_g32 (inode + 108)))
        {
            xf_p32 (inode + 108, 0);
            changed = 1;
        }
    }
    if (changed)
    {
        ck_put (number, inode);
        ck_set (ck_odd, number, 0);
    }
    free (inode);
}

static void
ck_names (const struct ck_piece *p)
{
    struct xf *x = &ck_fs;
    unsigned char *b = xf_alloc (x->bs), *inode = xf_alloc (x->inode_size), sum[4];
    size_t size = x->bs - (x->ro_compat & FR_CSUM ? 12 : 0), at = 0;
    uint32_t dir = p->dir;
    int changed = 0, bad = 0, n = 0, node, renamed = 0;

    if (!ck_get (ck_inodes, dir) || xf_inode (x, dir, inode))
        goto out;
    if (p->at == 0)
    {
        if (ck_ask (CK_PREEN, &ck_allocate, "Directory inode %u has an unallocated block #%u.  ", dir, p->logical) && !ck_no)
            ck_fill_hole (dir, inode, p->logical);
        goto out;
    }
    ck_doing = "reading directory block";
    if (xf_read (x, p->at, b))
        goto out;
    ck_doing = NULL;
    if (xf_g32 (inode + 32) & 0x10000000)
        goto out;
    node = ck_index_node (inode, p->logical, b);
    if (node && p->logical)
        goto out;
    if (size < x->bs)
    {
        unsigned char *copy = xf_alloc (x->bs);

        memcpy (copy, b, x->bs);
        memcpy (sum, b + x->bs - 4, 4);
        if (!node)
        {
            xw_dir_csum (x, dir, inode, copy);
            bad = memcmp (copy, b, x->bs) != 0;
        }
        else
            size = x->bs;
        free (copy);
    }
    while (at < size)
    {
        unsigned char *e = b + at;
        uint32_t length = at + 8 <= size ? xf_g16 (e + 4) : 0, number;
        int gone = 0, want, dot = 0, untyped = 0;

        if (length == 65535 || (length == 0 && x->bs == 65536))
            length = 65536;
        if (length < 8 || length % 4 || at + length > size || (uint32_t) e[6] + 8 > length)
        {
            if (!ck_ask (0, &ck_salvage, "Directory inode %u, block #%u, offset %zu: directory corrupted\n", dir, p->logical, at))
                ck_aborted ();
            length = ck_salvage_at (b, at, size);
            changed = renamed = 1;
            if (length == 0)
                break;
        }
        number = xf_g32 (e);
        if (p->logical == 0 && n < 2)
        {
            const char *word = n ? ".." : ".";
            int right = e[6] == n + 1 && memcmp (e + 8, word, (size_t) n + 1) == 0;

            if (number == 0 && !right)
            {
                if (ck_ask (0, &ck_fix, "Missing '%s' in directory inode %u.\n", word, dir))
                {
                    xf_p32 (e, n ? 0 : dir);
                    e[6] = (unsigned char) (n + 1);
                    e[7] = x->incompat & FI_FILETYPE ? 2 : 0;
                    memcpy (e + 8, word, (size_t) n + 1);
                    changed = 1;
                }
            }
            else if (!right)
            {
                int yes = n ? ck_ask (0, &ck_fix, "Second entry '%s' (inode=%u) in directory inode %u should be '..'\n", ck_name (e), number, dir)
                          : ck_ask (0, &ck_fix, "First entry '%s' (inode=%u) in directory inode %u (%s) should be '.'\n", ck_name (e), number, dir, ck_path (dir));

                if (yes)
                {
                    xf_p32 (e, n ? 0 : dir);
                    e[6] = (unsigned char) (n + 1);
                    e[7] = x->incompat & FI_FILETYPE ? 2 : 0;
                    memcpy (e + 8, word, (size_t) n + 1);
                    changed = 1;
                }
            }
            else if (n == 0 && number != dir && ck_ask (0, &ck_fix, "Invalid inode number for '.' in directory inode %u.\n", dir))
            {
                xf_p32 (e, dir);
                changed = 1;
            }
            if (n == 0 && length >= 24 && e[6] == 1 && e[8] == '.' && xf_g32 (e)
                && (changed || ck_ask (0, &ck_split, "Directory entry for '.' in %s (%u) is big.\n", ck_path (dir), dir)))
            {   /* room for the second entry, which may still stand there */
                xf_p16 (e + 4, 12);
                xf_p16 (e + 12 + 4, length - 12 > 65535 ? 0 : length - 12);
                length = 12;
                changed = 1;
            }
            if (n)
            {
                struct ck_dir *d = ck_find_dir (dir);

                if (d)
                    d->dotdot = right ? xf_g32 (e) : 0;
            }
            if (e[6] == n + 1 && e[8] == '.' && (n == 0 || e[9] == '.') && e[8 + e[6]]
                && ck_ask (CK_PREEN, &ck_fix, "'%s' directory entry in directory inode %u is not NULL terminated\n", word, dir))
            {
                e[8 + e[6]] = '\0';
                changed = 1;
            }
            number = xf_g32 (e);
            if (number == 0 || number > x->inodes || !ck_get (ck_inodes, number))
            {
                if (number && number <= x->inodes)
                    ck_found[number]++;
                n++;
                at += length;
                continue;
            }
            dot = 1;
        }
        if (number == 0)
        {
            at += length;
            n++;
            continue;
        }
        if (dot && !(ck_no && dot == 1 && number == dir && ck_uses && ck_uses[number]))
            ;
        else if (!dot && (number > x->inodes || (number < ck_own && number != 2) || ck_nameless (number)))
            gone = ck_ask (0, &ck_clear, "Entry '%s' in %s (%u) has invalid inode #: %u.\n", ck_name (e), ck_path (dir), dir, number) ? 1 : -1;
        else if (!dot && !ck_get (ck_inodes, number) && ck_unused_area (e, dir, number))
            gone = ck_ask (CK_PREEN, &ck_clear, "Entry '%s' in %s (%u) has deleted/unused inode %u.  ", ck_name (e), ck_path (dir), dir, number) ? 1 : -1;
        else if (ck_uses && ck_uses[number])
            for (int turn = 0; turn < 2 && !gone; turn++)       /* else it counts as a name */
                gone = ck_ask (0, &ck_clear, "Entry '%s' in %s (%u) references EA inode %u.\n", ck_name (e), ck_path (dir), dir, number);
        else if (e[6] == 1 && e[8] == '.')
            gone = ck_ask (0, &ck_clear, "Entry '.' in %s (%u) is duplicate '.' entry.\n", ck_path (dir), dir) ? 1 : -1;
        else if (e[6] == 2 && e[8] == '.' && e[9] == '.')
            gone = ck_ask (0, &ck_clear, "Entry '..' in %s (%u) is duplicate '..' entry.\n", ck_path (dir), dir) ? 1 : -1;
        else if (number == dir)
            gone = ck_ask (0, &ck_clear, "Entry '%s' in %s (%u) is a link to '.'  ", ck_name (e), ck_path (dir), dir) ? 1 : -1;
        else if (number == 2)
            gone = ck_ask (0, &ck_clear, "Entry '%s' in %s (%u) is a link to the root inode.\n", ck_name (e), ck_path (dir), dir) ? 1 : -1;
        else if (e[6] == 0)
            gone = ck_ask (0, &ck_clear, "Entry '' in %s (%u) has a zero-length name.\n", ck_path (dir), dir) ? 1 : -1;
        if (gone > 0)
        {
            xf_p32 (e, 0);
            changed = 1;
        }
        if (gone)
        {
            at += length;
            n++;
            continue;
        }
        if (!dot && ck_get (ck_badlink, number))
        {
            ck_set (ck_badlink, number, 0);
            if (ck_ask (0, &ck_clear, "Symlink %s%s%s (inode #%u) is invalid.\n", dir == 2 ? "" : ck_path (dir), "/", ck_name (e), number))
            {
                ck_kill (number);
                xf_p32 (e, 0);
                changed = 1;
                at += length;
                n++;
                continue;
            }
        }
        if (!dot && ck_get (ck_badmode, number))
        {
            unsigned char *other = xf_alloc (x->inode_size);

            const char *kind;

            xf_inode (x, number, other);
            switch (xf_g16 (other) & 0170000)
            {
            case 0020000: kind = "character device"; break;
            case 0060000: kind = "block device"; break;
            case 0010000: kind = "FIFO"; break;
            case 0140000: kind = "socket"; break;
            default: kind = NULL;
            }
            if (kind ? ck_ask (0, &ck_clear, "Inode %u (%s%s%s) is an illegal %s.\n", number, dir == 2 ? "" : ck_path (dir), "/", ck_name (e), kind)
                : ck_ask (0, &ck_clear, "Inode %u (%s%s%s) has invalid mode (0%o).\n", number, dir == 2 ? "" : ck_path (dir), "/", ck_name (e), xf_g16 (other)))
            {
                ck_kill (number);
                xf_p32 (e, 0);
                changed = 1;
            }
            ck_set (ck_badmode, number, 0);
            untyped = 1;
            free (other);
            if (xf_g32 (e) == 0)
            {
                at += length;
                n++;
                continue;
            }
        }
        if (ck_get (ck_odd, number))
            ck_odd_fields (e, dir, number);
        for (int i = 0, asked = 0; i < e[6]; i++)
            if (e[8 + i] == '/' || e[8 + i] == '\0')
            {
                if (!asked && !ck_ask (0, &ck_fix, "Entry '%s' in %s (%u) has illegal characters in its name.\n", ck_name (e), ck_path (dir), dir))
                    break;
                asked = 1;
                e[8 + i] = '.';
                changed = renamed = 1;
            }
        want = x->incompat & FI_FILETYPE && !untyped ? ck_type (number) : 0;
        if (e[7] != want && !(xf_g32 (inode + 32) & 0x40000800))
        {
            int fix = !(x->incompat & FI_FILETYPE) ? ck_ask (CK_PREEN, &ck_clear, "Entry '%s' in %s (%u) has filetype set.\n", ck_name (e), ck_path (dir), dir)
                      : e[7] == 0 ? ck_ask (CK_PREEN, &ck_fix, "Setting filetype for entry '%s' in %s (%u) to %d.\n", ck_name (e), ck_path (dir), dir, want)
                      : ck_ask (0, &ck_fix, "Entry '%s' in %s (%u) has an incorrect filetype (was %d, should be %d).\n", ck_name (e), ck_path (dir), dir, e[7], want);

            if (fix)
            {
                e[7] = (unsigned char) want;
                changed = 1;
            }
        }
        if (!dot && ck_get (ck_dirs, number))
        {
            struct ck_dir *d = ck_find_dir (number);

            if (d && d->parent)
            {
                if (ck_ask (0, &ck_clear, "Entry '%s' in %s (%u) is a link to directory %s (%u).\n", ck_name (e), ck_path (dir), dir, ck_path (number), number))
                {
                    xf_p32 (e, 0);
                    changed = 1;
                    at += length;
                    n++;
                    continue;
                }
            }
            else if (d)
                d->parent = dir;
        }
        if (ck_found[number]++ && !dot && !ck_get (ck_dirs, number))
            ck_count.links++;
        n++;
        at += length;
    }
    if (bad && !changed && ck_ask (CK_PREEN, &ck_fix, "Directory inode %u, block #%u: directory passes checks but fails checksum.\n", dir, p->logical))
        changed = 1;
    if (changed && !ck_no)
    {
        if (x->ro_compat & FR_CSUM && !node)
            xw_dir_csum (x, dir, inode, b);
        xw_block (&ck_w, p->at, b);
        if (xf_g32 (inode + 32) & 0x1000 && (renamed || (node && x->ro_compat & FR_CSUM)))
        {   /* its index would not lead to the new names */
            ck_drop_index (dir, inode);
            ck_put (dir, inode);
        }
    }
out:
    free (b);
    free (inode);
}

/* Damage inside of contents that are kept in an inode: change nothing. */
static void
ck_inside_wrong (uint32_t number, const char *kind)
{
    int before = ck_changed;

    if (ck_ask (0, &ck_abort, "%s %u is kept in the inode itself and is corrupt; this cannot be repaired here.\n", kind, number))
        ck_changed = before;
    ck_invalid = 1;
    ck_aborted ();
}

/* The names of a folder that is kept in its inode are only read. When one of
   them is wrong, nothing at all is changed: without them, what lies below would
   be taken for lost. */
static void
ck_names_inside (uint32_t dir)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size);
    struct ck_dir *own = ck_find_dir (dir);
    int plain, bad = 0;

    if (own == NULL || !ck_get (ck_inodes, dir) || xf_inode (x, dir, inode) || !(xf_g32 (inode + 32) & 0x10000000))
    {
        free (inode);
        return;
    }
    plain = !(xf_g32 (inode + 32) & 0x40000800);
    own->dotdot = xf_g32 (inode + 40);
    ck_found[dir]++;
    if (own->dotdot && own->dotdot <= x->inodes)
        ck_found[own->dotdot]++;
    for (int part = 0; part < 2 && !bad; part++)
    {
        size_t length, at = 0;
        const unsigned char *b = ck_inside (inode, part, &length), *e;

        bad = b == NULL;
        while (b && !bad && at < length)
        {
            uint32_t number;
            struct ck_dir *d;

            if (!ck_entry (b, length, &at, &e))
            {
                bad = 1;
                break;
            }
            number = xf_g32 (e);
            if (number == 0)
                continue;
            if (number > x->inodes || number < ck_own || number == dir || !ck_get (ck_inodes, number) || e[6] == 0
                || (e[6] == 1 && e[8] == '.') || (e[6] == 2 && e[8] == '.' && e[9] == '.')
                || ck_get (ck_badlink, number) || ck_get (ck_badmode, number)
                || (plain && x->incompat & FI_FILETYPE && e[7] != ck_type (number)))
                bad = 1;
            for (int i = 0; plain && i < e[6]; i++)
                bad |= e[8 + i] == '/' || e[8 + i] == '\0';
            if (bad)
                break;
            if (ck_get (ck_odd, number))
                ck_odd_fields (e, dir, number);
            if (ck_get (ck_dirs, number))
            {
                d = ck_find_dir (number);
                if (d && d->parent)
                    bad = 1;
                else if (d)
                    d->parent = dir;
            }
            if (ck_found[number]++ && !ck_get (ck_dirs, number))
                ck_count.links++;
        }
    }
    free (inode);
    if (bad)
        ck_inside_wrong (dir, "Directory inode");
}

static void ck_find_doubles (void);

/* ---- the index of a folder: does each name lie where its hash leads? ---- */

/* The names below BLOCK of an index lie between LOW and HIGH. WRONG, by block: 1 too low, 2 too high. */
static void
ck_index_names (const unsigned char *inode, const unsigned char *block, size_t from, int levels, uint32_t low, uint32_t high, int kind, int plain,
                unsigned char *wrong, uint32_t blocks)
{
    const unsigned char *entry = block + from, *e;
    uint32_t count = xf_g16 (entry + 2);
    unsigned char *b = xf_alloc (ck_fs.bs);

    for (uint32_t i = 0; i < count && from + (i + 1) * 8 <= ck_fs.bs; i++)
    {
        uint32_t number = xf_g32 (entry + i * 8 + 4) & 0x0fffffff, first = i ? xf_g32 (entry + i * 8) : low,
                 last = i + 1 < count && from + (i + 2) * 8 <= ck_fs.bs ? xf_g32 (entry + i * 8 + 8) : high;
        uint64_t at = xf_file_block (&ck_fs, inode, number);
        size_t next = 0;

        if (number >= blocks || !ck_place (at) || xf_read (&ck_fs, at, b))
            continue;
        if (levels)
            ck_index_names (inode, b, 8, levels - 1, first, last, kind, plain, wrong, blocks);
        else
            while (ck_entry (b, ck_fs.bs, &next, &e))
                if (xf_g32 (e) && e[6])
                {
                    uint32_t hash = xn_hash (ck_fs.sb, e + 8, e[6], kind, plain);

                    if (hash < (first & ~1u))
                        wrong[number] |= 1;
                    if (hash > last)
                        wrong[number] |= 2;
                }
    }
    free (b);
}

/* What pass 1 left of the indexes leads to every block; now the names are in order, too. */
static void
ck_index_hashes (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size), *b = xf_alloc (x->bs);

    for (uint32_t dir = 1; dir <= x->inodes && x->compat & FC_DIR_INDEX; dir++)
    {
        uint32_t blocks, kind;
        unsigned char *wrong;
        uint64_t at;
        int bad = 0;

        if (!ck_get (ck_dirs, dir) || xf_inode (x, dir, inode)
            || (xf_g32 (inode + 32) & (0x1000 | 0x10000000 | 0x40000000)) != 0x1000)    /* no index, or one by names without case */
            continue;
        at = xf_file_block (x, inode, 0);
        if (!ck_place (at) || xf_read (x, at, b) || xf_g32 (b + 24) || b[29] != 8 || b[28] > 2 || b[30] > 2)
            continue;
        blocks = ck_dir_blocks (inode);
        kind = b[28];
        wrong = xf_alloc (blocks + 1ul);
        ck_index_names (inode, b, 32, b[30], 0, 0xFFFFFFFF, (int) kind, (xf_g32 (x->sb + SB_FLAGS) & 2) != 0, wrong, blocks);
        for (uint32_t k = 0; k < blocks; k++)
        {
            bad |= wrong[k];
            if (wrong[k] & 1)
                ck_say ("Problem in HTREE directory inode %u: block #%u has bad min hash\n", dir, k);
            if (wrong[k] & 2)
                ck_say ("Problem in HTREE directory inode %u: block #%u has bad max hash\n", dir, k);
        }
        free (wrong);
        if (bad && ck_ask (0, &ck_index, "Invalid HTREE directory inode %u (%s).  ", dir, ck_path (dir)))
        {
            ck_drop_index (dir, inode);
            ck_put (dir, inode);
        }
    }
    free (b);
    free (inode);
}

/* What was repaired so far stays, the groups say the truth, and the next round
   reads all of their inodes. */
static void __attribute__ ((noreturn))
ck_begin_anew (void)
{
    int r = -1;

    if (!ck_last_round)
    {
        if (xw_write_groups (&ck_w) || xw_write_supers (&ck_w))
            ck_die ("%s while beginning again", strerror (ck_w.error));
        r = ck_hand_over (CK_KEEP);
        if (r > 0)
            ck_die ("%s while beginning again", strerror (r));
        ck_remember ();
        puts ("Restarting e2fsck from the beginning...");
        ck_exit (CK_AGAIN);
    }
    ck_refuse ();
}

static void
ck_pass_2 (void)
{
    ck_pass ("Pass 2: Checking directory structure");
    if (ck_npieces)
        qsort (ck_piece, ck_npieces, sizeof *ck_piece, ck_piece_order);
    for (size_t i = 0; i < ck_ndirs && ck_fs.incompat & FI_INLINE; i++)
        ck_names_inside (ck_dir[i].number);
    for (size_t i = 0; i < ck_npieces; i++)
        ck_names (ck_piece + i);
    ck_index_hashes ();
    ck_find_doubles ();
    if (ck_anew)
        ck_begin_anew ();
}

/* ---- pass 3: everything hangs together ---- */

static uint32_t ck_lost;
static void ck_raise (uint32_t);

/* Write NUMBER as '..' of directory DIR. */
static void
ck_set_up (uint32_t dir, uint32_t number)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size), *b = xf_alloc (x->bs);
    uint64_t at;

    if (!ck_no && xf_inode (x, dir, inode) == 0 && xf_g32 (inode + 32) & 0x10000000)
    {
        xf_p32 (inode + 40, number);
        ck_put (dir, inode);
    }
    else if (!ck_no && xf_inode (x, dir, inode) == 0 && (at = xf_file_block (x, inode, 0)) != 0 && xf_read (x, at, b) == 0)
    {
        uint32_t first = xf_g16 (b + 4);

        if (first >= 12 && first < x->bs - 12)
        {
            xf_p32 (b + first, number);
            if (x->ro_compat & FR_CSUM)
            {
                struct xg_sums s = { .w = &ck_w, .number = dir, .inode = inode, .kind = 1, .indexed = xf_g32 (inode + 32) & 0x1000 ? 1 : 0 };

                xg_directory (&s, 0, b);
            }
            xw_block (&ck_w, at, b);
        }
    }
    free (inode);
    free (b);
}

/* Give directory DIR one more block. 0: done. */
static int
ck_longer (uint32_t dir, unsigned char *inode)
{
    struct xf *x = &ck_fs;
    uint64_t n = ck_dir_blocks (inode), at, last = n ? xf_file_block (x, inode, n - 1) : 0;
    unsigned char *map = inode + 40, *b, *e;
    size_t size = x->bs - (x->ro_compat & FR_CSUM ? 12 : 0);
    uint32_t used = xf_g16 (map + 2);

    if (x->ratio > 1 || (xf_g32 (inode + 32) & 0x80000 ? xf_g16 (map + 6) != 0 : n >= 12))
        return -1;
    at = ck_room (last + 1, 1);
    if (at == 0)
        return -1;
    if (xf_g32 (inode + 32) & 0x80000)
    {
        e = map + 12 * used;            /* the last one */
        if (used && xf_g16 (e + 4) < 32768 && (uint64_t) xf_g32 (e) + xf_g16 (e + 4) == n && last + 1 == at)
            xf_p16 (e + 4, xf_g16 (e + 4) + 1u);
        else if (used < 4)
        {
            e += 12;
            xf_p32 (e, (uint32_t) n);
            xf_p16 (e + 4, 1);
            xf_p16 (e + 6, (uint32_t) (at >> 32));
            xf_p32 (e + 8, (uint32_t) at);
            xf_p16 (map + 2, used + 1);
        }
        else
            return -1;
    }
    else
        xf_p32 (map + n * 4, (uint32_t) at);
    xw_mark (&ck_w, at, 1);
    b = xf_alloc (x->bs);
    xw_entry (x, b, 0, size, "", 0);
    if (x->ro_compat & FR_CSUM)
        xw_dir_csum (x, dir, inode, b);
    xw_block (&ck_w, at, b);
    free (b);
    xw_set_size (inode, (n + 1) * x->bs);
    xf_p32 (inode + 28, xf_g32 (inode + 28) + x->bs / 512);
    ck_put (dir, inode);
    return 0;
}

/* Put NAME for inode NUMBER into directory DIR. 0: done. */
static int
ck_add_name (uint32_t dir, const char *name, uint32_t number, int type)
{
    struct xf *x = &ck_fs;
    unsigned char *inode, *b;
    size_t length = strlen (name), need = 8 + ((length + 3) & ~(size_t) 3), size = x->bs - (x->ro_compat & FR_CSUM ? 12 : 0);
    int done = 0;

    if (ck_no)
        return -1;
    inode = xf_alloc (x->inode_size);
    b = xf_alloc (x->bs);
    if (xf_inode (x, dir, inode) == 0 && xf_g32 (inode + 32) & 0x1000 && !(xf_g32 (inode + 32) & 0x10000000))
    {   /* the index does not know the new name */
        ck_drop_index (dir, inode);
        ck_put (dir, inode);
    }
    if (xf_inode (x, dir, inode) == 0 && !(xf_g32 (inode + 32) & 0x10000000))
        for (uint64_t i = 0; !done; i++)
        {
            uint64_t at;
            size_t from = 0;
            const unsigned char *seen;

            if (i >= ck_dir_blocks (inode) && ck_longer (dir, inode))
                break;
            at = xf_file_block (x, inode, i);
            if (at == 0 || xf_read (x, at, b) || ck_index_node (inode, (uint32_t) i, b))
                continue;
            for (size_t here = 0; ck_entry (b, size, &from, &seen); here = from)
            {
                unsigned char *e = b + here;
                size_t own = xf_g32 (e) ? 8 + ((e[6] + 3u) & ~3u) : 0, whole = from - here;

                if (whole - own < need)
                    continue;
                if (own)
                {
                    xf_p16 (e + 4, (uint32_t) own);
                    e += own;
                }
                xw_entry (x, e, number, whole - own, name, type);
                if (x->ro_compat & FR_CSUM)
                    xw_dir_csum (x, dir, inode, b);
                xw_block (&ck_w, at, b);
                done = 1;
                break;
            }
        }
    free (inode);
    free (b);
    return done ? 0 : -1;
}

/* Have a /lost+found, asking first. */
static int
ck_need_lost (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode, *b;
    uint32_t number;
    uint64_t at;
    size_t size = x->bs - (x->ro_compat & FR_CSUM ? 12 : 0);
    struct xw_runs runs;

    if (ck_lost || !ck_get (ck_dirs, 2))
        return ck_lost != 0;
    if (!ck_ask (CK_PREEN, &ck_create, "/lost+found not found.  ") || ck_no)
        return 0;
    for (number = ck_own; number <= x->inodes && (ck_get (ck_inodes, number) || ck_unfit (number)); number++)
        ;
    at = ck_room (x->first, 1);
    if (number > x->inodes || at == 0)
        return 0;
    inode = xw_new_inode (&ck_w, 0040700, 2);
    b = xf_alloc (x->bs);
    memset (&runs, 0, sizeof runs);
    xw_mark (&ck_w, at, 1);
    if (x->incompat & FI_EXTENTS)
    {
        xw_add_run (&runs, 0, at, 1);
        xf_p32 (inode + 32, 0x80000);
        xw_map_extents (&ck_w, number, inode, &runs, at + 1);
        free (runs.run);
    }
    else
        xf_p32 (inode + 40, (uint32_t) at);
    xw_set_size (inode, x->bs);
    xw_set_blocks (x, inode, x->ratio);
    xw_entry (x, b, number, 12, ".", 2);
    xw_entry (x, b + 12, 2, size - 12, "..", 2);
    if (x->ro_compat & FR_CSUM)
        xw_dir_csum (x, number, inode, b);
    xw_block (&ck_w, at, b);
    xw_put_inode (&ck_w, number, inode);
    xw_mark_inode (&ck_w, number, 1, 1);
    free (inode);
    free (b);
    ck_set (ck_inodes, number, 1);
    ck_insert_dir (number, 2);
    if (ck_add_name (2, "lost+found", number, 2))
        return 0;
    ck_set (ck_dirs, number, 1);
    ck_said[number] = ck_found[number] = 2;
    ck_found[2]++;
    ck_raise (2);
    ck_count.dirs++;
    ck_lost = number;
    return 1;
}

/* One link more in what the inode says. */
static void
ck_raise (uint32_t number)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);

    if (xf_inode (&ck_fs, number, inode) == 0)
    {
        xf_p16 (inode + 26, ++ck_said[number]);
        ck_put (number, inode);
    }
    free (inode);
}

/* A folder left this one: one link less, if there is one to take. */
static void
ck_lower (uint32_t number)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);

    if (ck_get (ck_dirs, number) && ck_said[number] > 2 && xf_inode (&ck_fs, number, inode) == 0)
    {
        xf_p16 (inode + 26, --ck_said[number]);
        ck_put (number, inode);
    }
    free (inode);
}

/* Put NUMBER into /lost+found as #NUMBER. 0: done. */
static int
ck_reconnect (uint32_t number)
{
    char name[24];

    if (ck_no || !ck_need_lost ())
        return -1;
    snprintf (name, sizeof name, "#%u", number);
    if (ck_add_name (ck_lost, name, number, ck_type (number)))
        return -1;
    ck_found[number]++;
    ck_raise (number);
    return 0;
}

static int
ck_find_lost (void)
{
    unsigned char *inode = xf_alloc (ck_fs.inode_size);
    struct ck_piece *p = ck_piece;

    ck_lost = 0;
    for (size_t i = 0; i < ck_npieces && !ck_lost; i++, p++)
        if (p->dir == 2)
        {
            unsigned char *b = xf_alloc (ck_fs.bs);
            size_t from = 0;
            const unsigned char *e;

            if (xf_read (&ck_fs, p->at, b) == 0)
                while (ck_entry (b, ck_fs.bs, &from, &e))
                    if (e[6] == 10 && memcmp (e + 8, "lost+found", 10) == 0 && xf_g32 (e) && xf_g32 (e) <= ck_fs.inodes && ck_get (ck_dirs, xf_g32 (e)))
                        ck_lost = xf_g32 (e);
            free (b);
        }
    free (inode);
    return ck_lost != 0;
}

/* ---- names that stand twice in a directory ---- */

struct ck_double { uint64_t hash, at; uint32_t off, dir, order; };
static struct ck_double *ck_doubles;
static size_t ck_ndoubles;

static int
ck_double_order (const void *a, const void *b)
{
    const struct ck_double *x = a, *y = b;

    return x->hash != y->hash ? x->hash < y->hash ? -1 : 1 : x->order < y->order ? -1 : x->order > y->order;
}

/* All names of a directory, those of the same hash together. */
static struct ck_double *
ck_all_names (uint32_t dir, const unsigned char *inode, size_t *count)
{
    struct xf *x = &ck_fs;
    unsigned char *b = xf_alloc (x->bs);
    size_t size = x->bs - (x->ro_compat & FR_CSUM ? 12 : 0), room = 0, n = 0;
    struct ck_double *list = NULL;
    uint64_t blocks = ck_dir_blocks (inode);

    for (uint64_t i = 0; i < blocks; i++)
    {
        uint64_t at = xf_file_block (x, inode, i);
        size_t from = 0;
        const unsigned char *e;

        if (!ck_place (at) || xf_read (x, at, b) || ck_index_node (inode, (uint32_t) i, b))
            continue;
        while (ck_entry (b, size, &from, &e))
        {
            uint64_t hash = 0xcbf29ce484222325u;

            if (xf_g32 (e) == 0)
                continue;
            for (int k = 0; k < e[6]; k++)
                hash = (hash ^ e[8 + k]) * 0x100000001b3u;
            if (n == room)
                list = xrealloc (list, (room = room ? room * 2 : 256) * sizeof *list);
            list[n] = (struct ck_double) { hash, at, (uint32_t) (e - b), dir, (uint32_t) n };
            n++;
        }
    }
    free (b);
    if (n)
        qsort (list, n, sizeof *list, ck_double_order);
    *count = n;
    return list;
}

/* Find them after pass 2, when all blocks can be read. */
static void
ck_find_doubles (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size), *one = xf_alloc (x->bs), *two = xf_alloc (x->bs);

    for (size_t i = 0; i < ck_ndirs; i++)
    {
        struct ck_double *list;
        size_t n = 0;
        uint32_t dir = ck_dir[i].number;
        int told = 0;

        if (!ck_get (ck_inodes, dir) || xf_inode (x, dir, inode) || xf_g32 (inode + 32) & (0x10000000 | 0x40000000 | 0x800))
            continue;
        list = ck_all_names (dir, inode, &n);
        for (size_t k = 1; k < n; k++)
        {
            unsigned char *a = one, *b = two;

            if (list[k].hash != list[k - 1].hash || xf_read (x, list[k - 1].at, one) || xf_read (x, list[k].at, two))
                continue;
            a += list[k - 1].off;
            b += list[k].off;
            if (a[6] != b[6] || memcmp (a + 8, b + 8, a[6]))
                continue;
            if (ck_no && !told++)
                printf ("Duplicate entry '%s' found.\n\tMarking %s (%u) to be rebuilt.\n\n", ck_name (b), ck_path (dir), dir);
            ck_doubles = xrealloc (ck_doubles, (ck_ndoubles + 1) * sizeof *ck_doubles);
            ck_doubles[ck_ndoubles++] = list[k];
        }
        free (list);
    }
    free (inode);
    free (one);
    free (two);
}

/* Whether a directory has the name. */
static int
ck_has_name (uint32_t dir, const unsigned char *inode, const char *name)
{
    unsigned char *b = xf_alloc (ck_fs.bs);
    size_t n = 0, length = strlen (name);
    struct ck_double *list = ck_all_names (dir, inode, &n);
    int found = 0;

    for (size_t i = 0; i < n && !found; i++)
    {
        const unsigned char *e = b + list[i].off;

        if (xf_read (&ck_fs, list[i].at, b))
            continue;
        found = e[6] == length && memcmp (e + 8, name, length) == 0;
    }
    free (list);
    free (b);
    return found;
}

/* The later one gets another name; the same file twice loses one. */
static void
ck_rename_doubles (void)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size), *b = xf_alloc (x->bs);

    if (ck_ndoubles)
        ck_pass ("Pass 3A: Optimizing directories");
    for (size_t i = 0; i < ck_ndoubles; i++)
    {
        const struct ck_double *d = ck_doubles + i;
        unsigned char *e = b + d->off;
        char name[260];
        size_t length;
        uint32_t number;
        int type;

        if (xf_inode (x, d->dir, inode) || xf_read (x, d->at, b) || xf_g32 (e) == 0)
            continue;
        number = xf_g32 (e);
        type = e[7];
        length = e[6] > 250 ? 250 : e[6];
        memcpy (name, e + 8, length);
        for (int k = 0; k < 1000; k++)
        {
            snprintf (name + length, sizeof name - length, "~%d", k);
            if (!ck_has_name (d->dir, inode, name))
                break;
        }
        if (!ck_ask (0, &ck_plain, "Entry '%s' in %s (%u) has a non-unique filename.\nRename to %s", ck_name (e), ck_path (d->dir), d->dir, name))
            continue;
        if (ck_no)
            continue;
        xf_p32 (e, 0);
        if (x->ro_compat & FR_CSUM)
            xw_dir_csum (x, d->dir, inode, b);
        xw_block (&ck_w, d->at, b);
        if (ck_add_name (d->dir, name, number, type))
        {
            printf ("There is no room for the new name.\n");
            ck_aborted ();
        }
    }
    free (inode);
    free (b);
}

static void
ck_pass_3 (void)
{
    ck_pass ("Pass 3: Checking directory connectivity");
    ck_find_lost ();
    for (size_t i = 0; i < ck_ndirs; i++)
    {
        struct ck_dir *d = ck_dir + i, *up = d;
        size_t steps = 0;

        if (!ck_get (ck_inodes, d->number))
            continue;
        while (up && up->number != 2 && up->parent && steps++ <= ck_ndirs)
            up = ck_find_dir (up->parent);
        if (up == NULL || up->number != 2)
        {   /* it does not lead to the root */
            uint32_t number = d->number;
            int done = ck_ask (0, &ck_connect, "Unconnected directory inode %u (was in %s)\n", number, ck_path (d->dotdot)) && ck_reconnect (number) == 0;

            d = ck_find_dir (number);   /* the list may have grown */
            i = (size_t) (d - ck_dir);
            if (done)
            {
                d->parent = ck_lost;
                if (d->dotdot && d->dotdot <= ck_fs.inodes && d->dotdot != d->parent)
                {
                    ck_found[d->dotdot]--;
                    ck_lower (d->dotdot);
                }
                if (d->dotdot != d->parent)
                {
                    ck_found[d->parent]++;
                    ck_raise (d->parent);
                    ck_set_up (d->number, d->parent);
                }
                d->dotdot = d->parent;
            }
        }
        if (d->dotdot != d->parent)
        {
            if (ck_ask (0, &ck_fix, "'..' in %s (%u) is %s (%u), should be %s (%u).\n", d->parent ? ck_path (d->number) : "...", d->number, ck_path (d->dotdot), d->dotdot,
                        ck_path (d->parent), d->parent))
            {
                if (d->dotdot && d->dotdot <= ck_fs.inodes)
                    ck_found[d->dotdot]--;
                if (d->parent)
                    ck_found[d->parent]++;
                ck_set_up (d->number, d->parent);
                d->dotdot = d->parent;
            }
        }
    }
    if (!ck_no)
        ck_need_lost ();
    ck_rename_doubles ();
}

/* ---- pass 4: the links ---- */

static void
ck_pass_4 (void)
{
    struct xf *x = &ck_fs;
    uint32_t own = ck_own, orphans = x->compat & FC_ORPHAN_FILE ? xf_g32 (x->sb + SB_ORPHAN_FILE) : 0,
             project = xf_g32 (x->sb + SB_PROJECT_QUOTA);
    unsigned char *inode = xf_alloc (x->inode_size);

    ck_pass ("Pass 4: Checking reference counts");
    for (uint32_t i = 2; i <= x->inodes; i = i == 2 && own > 2 && own <= x->inodes ? own : i + 1)
    {
        if (!ck_get (ck_inodes, i) || i == orphans || (i == project && x->ro_compat & FR_PROJECT))
            continue;
        if (ck_uses && ck_uses[i])
        {
            if (ck_found[i] == 0 && xf_inode (x, i, inode) == 0 && ck_uses_said (inode) != ck_uses[i]
                && ck_ask (CK_PREEN, &ck_fix, "Extended attribute inode %u ref count is %llu, should be %u. ", i, (unsigned long long) ck_uses_said (inode), ck_uses[i]))
            {
                xf_p32 (inode + 12, 0);
                xf_p32 (inode + 36, ck_uses[i]);
                ck_put (i, inode);
            }
            ck_found[i] = 1;
        }
        if (ck_found[i] == 0)
        {
            if (xf_inode (x, i, inode))
                continue;
            if (xf_g32 (inode + 32) & 0x200000 && (xf_g16 (inode) & 0170000) == 0100000
                && ck_ask (CK_PREEN, &ck_clear, "Regular filesystem inode %u has EA_INODE flag set. ", i))
            {
                xf_p32 (inode + 32, xf_g32 (inode + 32) & ~0x200000u);
                ck_put (i, inode);
            }
            if (xf_g32 (inode + 28) == 0 && xf_g16 (inode + 116) == 0 && xg_length (inode) == 0 && (xf_g16 (inode) & 0170000) == 0100000
                && ck_ask (CK_PREEN, &ck_clear, "Unattached zero-length inode %u.  ", i))
            {
                ck_kill (i);
                continue;
            }
            if (!ck_ask (0, &ck_connect, "Unattached inode %u\n", i) || ck_reconnect (i))
                continue;
        }
        if (ck_said[i] != ck_found[i] && !(ck_said[i] == 1 && ck_get (ck_dirs, i) && x->ro_compat & FR_DIR_NLINK && ck_found[i] > 64998))
            if (ck_ask (CK_PREEN, &ck_fix, "Inode %u ref count is %u, should be %u.  ", i, ck_said[i], ck_found[i]) && xf_inode (x, i, inode) == 0)
            {
                xf_p16 (inode + 26, ck_found[i]);
                ck_put (i, inode);
            }
    }
    free (inode);
}

/* ---- pass 5: the bitmaps and counts ---- */

struct ck_runs { const char *title; int asked, sign; uint64_t from, last, step; };

static void
ck_run_end (struct ck_runs *r)
{
    if (!r->asked || r->from == UINT64_MAX)
        return;
    if (!ck_preen)
    {
        if (r->from == r->last)
            printf (" %c%llu", r->sign, (unsigned long long) r->from);
        else
            printf (" %c(%llu--%llu)", r->sign, (unsigned long long) r->from, (unsigned long long) r->last);
    }
    r->from = UINT64_MAX;
}

static void
ck_run (struct ck_runs *r, int sign, uint64_t n)
{
    if (!r->asked)
    {
        if (!ck_preen)
            printf ("%s differences: ", r->title);
        r->asked = 1;
        r->from = UINT64_MAX;
    }
    if (r->from != UINT64_MAX && r->sign == sign && r->last + (r->step ? r->step : 1) == n)
    {
        r->last = n;
        return;
    }
    ck_run_end (r);
    r->sign = sign;
    r->from = r->last = n;
}

static int
ck_runs_ask (struct ck_runs *r)
{
    if (!r->asked)
        return 0;
    ck_run_end (r);
    if (ck_preen)
    {
        ck_changed = 1;                 /* as Debian: without a word */
        return 1;
    }
    return ck_ask (CK_PREEN, &ck_fix, "\n");
}

/* The bits of a bitmap behind the last one that counts have to be set. */
static void
ck_padding (void)
{
    struct xf *x = &ck_fs;
    int bad[2] = { 0, 0 };

    for (int turn = 0; turn < 2; turn++)        /* 0: look, 1: repair */
        for (int kind = 0; kind < 2; kind++)
        {
            if (turn && (!bad[kind] || !ck_ask (CK_PREEN, &ck_fix, "Padding at end of %s bitmap is not set. ", kind ? "inode" : "block")))
                continue;
            for (uint32_t g = 0; g < x->groups; g++)
            {
                uint32_t from = kind ? x->group_inodes : (uint32_t) ((xf_group_last (x, g) - xf_group_first (x, g)) / x->ratio + 1);
                unsigned char *map;

                if (from >= x->bs * 8 || (xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_FLAGS) & (kind ? GF_INODE_UNINIT : GF_BLOCK_UNINIT)))
                    continue;
                map = kind ? xw_inode_map (&ck_w, g) : xw_block_map (&ck_w, g);
                for (uint32_t i = from; i < x->bs * 8; i++)
                    if (!xf_bit (map, i))
                    {
                        if (turn == 0)
                        {
                            bad[kind] = 1;
                            break;
                        }
                        map[i >> 3] |= (unsigned char) (1u << (i & 7));
                        ck_w.changed[g] |= kind ? 2 : 1;
                    }
            }
        }
}

/* The checksums of the bitmaps that stay as they are. */
static void
ck_map_sums (int kind)
{
    struct xf *x = &ck_fs;
    int said = 0;

    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint32_t want, have = xf_gd_count (x, g, kind ? GD_INODE_CSUM : GD_BLOCK_CSUM);

        if (ck_w.changed[g] & (kind ? 2 : 1) || xf_g16 (xf_gd (x, g) + GD_FLAGS) & (kind ? GF_INODE_UNINIT : GF_BLOCK_UNINIT))
            continue;
        want = xw_map_csum (x, kind ? xw_inode_map (&ck_w, g) : xw_block_map (&ck_w, g), kind ? x->group_inodes : x->group_clusters);
        if (x->desc_size < 64)
            want &= 0xffff;
        if (want == have)
            continue;
        if (!said++ && !ck_preen)
            printf ("%s bitmap differences: ", kind ? "Inode" : "Block");
        ck_say ("Group %u %s bitmap does not match checksum.\n%s", g, kind ? "inode" : "block", ck_preen ? "" : ck_no || ck_invalid ? "IGNORED.\n" : "FIXED.\n");
        if (ck_no || ck_invalid)
            ck_invalid = 1;
        else
        {
            ck_changed = 1;
            ck_w.changed[g] |= kind ? 2 : 1;
        }
    }
}

/* How many inodes at the end of each group were never used: up to the last
   one in use, as Debian's sets it after a check that may write. The next
   check then has less to read. It says nothing, and is no error. */
static void
ck_unused_marks (void)
{
    struct xf *x = &ck_fs;

    for (uint32_t g = 0; !ck_no && !ck_invalid && xw_lazy (x) && g < x->groups; g++)
    {
        const unsigned char *map = xw_inode_map (&ck_w, g);
        uint32_t n = x->group_inodes;

        while (n && !xf_bit (map, n - 1) && !ck_get (ck_inodes, g * x->group_inodes + n))
            n--;
        if (xf_gd_count (x, g, GD_UNUSED) != x->group_inodes - n)
        {
            xw_set_count (x, g, GD_UNUSED, x->group_inodes - n);
            ck_w.changed[g] |= 4;
            ck_wrote = 1;
        }
    }
}

/* Groups that are said to be unused, and are not. */
static void
ck_not_unused (void)
{
    struct xf *x = &ck_fs;

    for (int kind = 0; kind < 2 && xw_lazy (x); kind++)
        for (uint32_t g = 0; g < x->groups; g++)
        {
            uint32_t mark = kind ? GF_INODE_UNINIT : GF_BLOCK_UNINIT;
            int used = 0;

            if (!(xf_g16 (xf_gd (x, g) + GD_FLAGS) & mark))
                continue;
            for (uint32_t i = 0; !used && i < (kind ? x->group_inodes : x->group_clusters); i++)
            {
                uint64_t at = kind ? (uint64_t) g * x->group_inodes + i + 1 : ck_cluster (xf_group_first (x, g) + (uint64_t) i * x->ratio);

                if (kind)
                    used = ck_get (ck_inodes, at);
                else if (xf_group_first (x, g) + (uint64_t) i * x->ratio >= x->blocks)
                    break;
                else
                    used = ck_get (ck_used, at) && !ck_get (ck_meta, at);
            }
            if (used && ck_ask (CK_PREEN, &ck_fix, "Group %u %s(s) in use but group is marked %s_UNINIT\n", g, kind ? "inode" : "block", kind ? "INODE" : "BLOCK"))
            {
                if (kind)
                    xw_inode_map (&ck_w, g);
                else
                    xw_block_map (&ck_w, g);
                xw_flags (x, g, 0, mark);
                ck_w.changed[g] |= kind ? 2 : 1;
            }
        }
}

static void
ck_pass_5 (void)
{
    struct xf *x = &ck_fs;
    struct ck_runs blocks = { .title = "Block bitmap", .step = ck_fs.ratio }, inodes = { .title = "Inode bitmap" };
    uint32_t *free_blocks = xf_alloc (x->groups * sizeof *free_blocks), *free_inodes = xf_alloc (x->groups * sizeof *free_inodes),
             *directories = xf_alloc (x->groups * sizeof *directories);
    uint64_t all_blocks = 0, had;
    uint32_t all_inodes = 0, per = x->group_blocks / x->ratio;

    ck_pass ("Pass 5: Checking group summary information");
    ck_keep_unfit ();
    ck_not_unused ();
    for (uint32_t g = 0; g < x->groups; g++)
    {
        const unsigned char *map = xw_block_map (&ck_w, g);

        for (uint32_t i = 0; i < per; i++)
        {
            uint64_t b = xf_group_first (x, g) + (uint64_t) i * x->ratio;
            int have, want;

            if (b >= x->blocks)
                break;
            have = xf_bit (map, i);
            want = ck_get (ck_used, ck_cluster (b));
            if (have != want)
                ck_run (&blocks, want ? '+' : '-', b);
            free_blocks[g] += !want;
        }
        all_blocks += (uint64_t) free_blocks[g] * x->ratio;
    }
    if (!ck_runs_ask (&blocks) && blocks.asked)
    {
        all_blocks = 0;
        for (uint32_t g = 0; g < x->groups; g++)
        {
            free_blocks[g] = 0;
            for (uint32_t i = 0; i < per; i++)
                free_blocks[g] += xf_group_first (x, g) + (uint64_t) i * x->ratio < x->blocks && !xf_bit (xw_block_map (&ck_w, g), i);
            all_blocks += (uint64_t) free_blocks[g] * x->ratio;
        }
    }
    else if (blocks.asked)
        for (uint32_t g = 0; g < x->groups; g++)
            for (uint32_t i = 0; i < per; i++)
            {
                uint64_t b = xf_group_first (x, g) + (uint64_t) i * x->ratio;
                unsigned char *map = xw_block_map (&ck_w, g), bit = (unsigned char) (1u << (i & 7));

                if (b < x->blocks && xf_bit (map, i) != ck_get (ck_used, ck_cluster (b)))
                {
                    map[i >> 3] ^= bit;
                    ck_w.changed[g] |= 1;
                    if (xw_lazy (x))
                        xw_flags (x, g, 0, GF_BLOCK_UNINIT);
                }
            }
    for (uint32_t g = 0; g < x->groups; g++)
        if (xf_gd_count (x, g, GD_FREE_BLOCKS) != free_blocks[g]
            && ck_ask (CK_PREEN | CK_QUIET, &ck_fix, "Free blocks count wrong for group #%u (%u, counted=%u).\n", g, xf_gd_count (x, g, GD_FREE_BLOCKS), free_blocks[g]))
        {
            xw_set_count (x, g, GD_FREE_BLOCKS, free_blocks[g]);
            ck_w.changed[g] |= 1;
        }
    had = xw_free_blocks (x);
    if (had != all_blocks && ck_ask (CK_PREEN | CK_QUIET | CK_NO_OK, &ck_fix, "Free blocks count wrong (%llu, counted=%llu).\n", (unsigned long long) had, (unsigned long long) all_blocks))
        xw_set_free_blocks (x, all_blocks);

    for (uint32_t g = 0; g < x->groups; g++)
    {
        const unsigned char *map = xw_inode_map (&ck_w, g);

        for (uint32_t i = 0; i < x->group_inodes; i++)
        {
            uint32_t n = g * x->group_inodes + i + 1;
            int have = xf_bit (map, i), want = ck_get (ck_inodes, n);

            if (have != want)
                ck_run (&inodes, want ? '+' : '-', n);
            free_inodes[g] += !want;
            directories[g] += want && ck_get (ck_dirs, n);
        }
        all_inodes += free_inodes[g];
    }
    if (!ck_runs_ask (&inodes) && inodes.asked)
    {
        all_inodes = 0;
        for (uint32_t g = 0; g < x->groups; g++)
        {
            free_inodes[g] = 0;
            for (uint32_t i = 0; i < x->group_inodes; i++)
                free_inodes[g] += !xf_bit (xw_inode_map (&ck_w, g), i);
            all_inodes += free_inodes[g];
        }
    }
    else if (inodes.asked)
        for (uint32_t g = 0; g < x->groups; g++)
            for (uint32_t i = 0; i < x->group_inodes; i++)
            {
                unsigned char *map = xw_inode_map (&ck_w, g);

                if (xf_bit (map, i) != ck_get (ck_inodes, g * x->group_inodes + i + 1))
                {
                    map[i >> 3] ^= (unsigned char) (1u << (i & 7));
                    ck_w.changed[g] |= 2;
                    if (xw_lazy (x))
                        xw_flags (x, g, 0, GF_INODE_UNINIT);
                }
            }
    for (uint32_t g = 0; g < x->groups; g++)
    {
        if (xf_gd_count (x, g, GD_FREE_INODES) != free_inodes[g]
            && ck_ask (CK_PREEN | CK_QUIET, &ck_fix, "Free inodes count wrong for group #%u (%u, counted=%u).\n", g, xf_gd_count (x, g, GD_FREE_INODES), free_inodes[g]))
        {
            xw_set_count (x, g, GD_FREE_INODES, free_inodes[g]);
            ck_w.changed[g] |= 2;
        }
        if (xf_gd_count (x, g, GD_DIRS) != directories[g]
            && ck_ask (CK_PREEN | CK_QUIET, &ck_fix, "Directories count wrong for group #%u (%u, counted=%u).\n", g, xf_gd_count (x, g, GD_DIRS), directories[g]))
        {
            xw_set_count (x, g, GD_DIRS, directories[g]);
            ck_w.changed[g] |= 2;
        }
    }
    if (xf_g32 (x->sb + SB_FREE_INODES) != all_inodes
        && ck_ask (CK_PREEN | CK_QUIET | CK_NO_OK, &ck_fix, "Free inodes count wrong (%u, counted=%u).\n", xf_g32 (x->sb + SB_FREE_INODES), all_inodes))
        xf_p32 (x->sb + SB_FREE_INODES, all_inodes);
    ck_unused_marks ();
    ck_padding ();
    if (x->ro_compat & FR_CSUM)
    {
        ck_map_sums (1);
        ck_map_sums (0);
    }
    free (free_blocks);
    free (free_inodes);
    free (directories);
}

/* ---- quota files ---- */


static int
ck_quota_block (const struct ck_quota *q, uint32_t n, unsigned char *to)
{
    enum { QB = 1024 };
    unsigned char *b = xf_alloc (q->x->bs);
    uint32_t per = q->x->bs / QB;
    uint64_t at = xf_file_block (q->x, q->inode, n / per);
    int bad = at == 0 || xf_read (q->x, at, b) != 0;

    if (!bad)
        memcpy (to, b + (size_t) (n % per) * QB, QB);
    free (b);
    return bad ? -1 : 0;
}

/* The entries below block N, LEVEL steps above the leaves; ID is their number so far. */
static void
ck_quota_tree (struct ck_quota *q, uint32_t n, int level, uint32_t id)
{
    unsigned char *b = xf_alloc (1024);

    if (n == 0 || n >= q->blocks || q->old.n > q->blocks * 14 || ck_quota_block (q, n, b))
        q->broken = 1;
    else if (level)
    {
        for (uint32_t i = 0; i < 256 && !q->broken; i++)
            if (xf_g32 (b + i * 4))
                ck_quota_tree (q, xf_g32 (b + i * 4), level - 1, id << 8 | i);
    }
    else
        for (int i = 0; i < 14; i++)
        {
            unsigned char *e = b + 16 + i * 72, *more;

            if (xf_g32 (e) != id || xf_is_zero (e, 72))
                continue;
            more = realloc (q->old.entries, (q->old.n + 1) * 72);
            if (more == NULL)
                ck_die ("out of memory");
            q->old.entries = more;
            memcpy (more + q->old.n++ * 72, e, 72);
            break;
        }
    free (b);
}

static int
ck_update_quota (int kind)
{
    char text[60];
    struct ck_word word = { text, ck_update.done };

    snprintf (text, sizeof text, "%s %d", ck_update.ask, kind);
    return ck_ask (CK_PREEN | CK_QUIET, &word, "%s", "");
}

static void
ck_quotas (void)
{
    static const int fields[] = { SB_USER_QUOTA, SB_GROUP_QUOTA, SB_PROJECT_QUOTA };
    static const uint32_t magic[] = { 0xD9C01F11, 0xD9C01927, 0xD9C03F14 };
    struct xf *x = &ck_fs;
    unsigned char *inode;

    if (!(x->ro_compat & FR_QUOTA))
        return;
    inode = xf_alloc (x->inode_size);
    for (int kind = 0; kind < (x->ro_compat & FR_PROJECT ? 3 : 2); kind++)
    {
        uint32_t number = xf_g32 (x->sb + fields[kind]);
        struct ck_quota q = { .x = x, .inode = inode };
        struct xq use;
        unsigned char head[1024];
        int wrong = 0;

        if (number == 0 || number > x->inodes || !ck_get (ck_inodes, number) || xf_inode (x, number, inode))
            continue;
        q.blocks = xg_length (inode) / 1024;
        if (ck_quota_block (&q, 0, head) || xf_g32 (head) != magic[kind])
            q.broken = 1;
        else
        {
            memcpy (q.old.head, head, 24);
            ck_quota_tree (&q, 1, 4, 0);
        }
        xq_count (&ck_w, kind, &use);
        for (size_t i = 0; i < q.old.n; i++)
        {
            const unsigned char *e = q.old.entries + i * 72;
            uint64_t inodes = 0, bytes = 0;

            for (size_t k = 0; k < use.n; k++)
                if (use.use[k].id == xf_g32 (e))
                {
                    inodes = use.use[k].inodes;
                    bytes = use.use[k].bytes;
                }
            if (inodes == xf_g64 (e + 24) && bytes == xf_g64 (e + 48))
                continue;
            wrong = 1;
            fflush (stdout);
            if (!ck_preen)
                fprintf (stderr, "[QUOTA WARNING] Usage inconsistent for ID %u:actual (%llu, %llu) != expected (%llu, %llu)\n", xf_g32 (e), (unsigned long long) bytes,
                         (unsigned long long) inodes, (unsigned long long) xf_g64 (e + 48), (unsigned long long) xf_g64 (e + 24));
        }
        for (size_t k = 0; k < use.n; k++)
        {
            size_t i;

            for (i = 0; i < q.old.n && xf_g32 (q.old.entries + i * 72) != use.use[k].id; i++)
                ;
            if (i < q.old.n)
                continue;
            wrong = 1;
            fflush (stdout);
            if (!ck_preen)
                fprintf (stderr, "[QUOTA WARNING] Missing quota entry ID %u\n", use.use[k].id);
        }
        fflush (stderr);
        free (use.use);
        if ((wrong || q.broken) && ck_update_quota (kind) && !ck_no)
        {
            xw_mark_inode (&ck_w, number, 0, 0);
            xg_give_back (&ck_w, inode);
            xq_before = q.broken && q.old.n == 0 ? NULL : &q.old;
            xq_write (&ck_w, kind, number);
            xq_before = NULL;
        }
        free (q.old.entries);
    }
    free (inode);
}

/* ---- the command ---- */

static void __attribute__ ((noreturn))
ck_usage (void)
{
    fflush (stdout);
    fprintf (stderr, "Usage: %s [-panyrcdfktvDFV] [-b superblock] [-B blocksize]\n"
             "\t\t[-l|-L bad_blocks_file] [-C fd] [-j external_journal]\n\t\t[-E extended-options] [-z undo_file] device\n\n"
             "Emergency help:\n -p                   Automatic repair (no questions)\n -n                   Make no changes to the filesystem\n"
             " -y                   Assume \"yes\" to all questions\n -c                   Check for bad blocks and add them to the badblock list\n"
             " -f                   Force checking even if filesystem is marked clean\n -v                   Be verbose\n"
             " -b superblock        Use alternative superblock\n -B blocksize         Force blocksize when looking for superblock\n"
             " -j external_journal  Set location of the external journal\n -l bad_blocks_file   Add to badblocks list\n"
             " -L bad_blocks_file   Set badblocks list\n -z undo_file         Create an undo file\n", ck_program);
    ck_exit (16);
}

static void
ck_summary (void)
{
    struct xf *x = &ck_fs;
    unsigned long inodes = x->inodes - xf_g32 (x->sb + SB_FREE_INODES), broken = ck_count.broken + ck_count.broken_dirs, part;
    uint64_t blocks = x->blocks - xw_free_blocks (x);

    part = inodes ? (1000 * broken + inodes / 2) / inodes : 0;
    if (!ck_verbose)
    {
        printf ("%s: %lu/%u files (%lu.%lu%% non-contiguous), %llu/%llu blocks\n", ck_device, inodes, x->inodes, part / 10, part % 10, (unsigned long long) blocks,
                (unsigned long long) x->blocks);
        return;
    }
#define S(n) ((n) == 1 ? "" : "s")
    printf ("\n%12lu inode%s used (%2.2f%%, out of %u)\n", inodes, S (inodes), 100.0 * (double) inodes / x->inodes, x->inodes);
    printf ("%12lu non-contiguous file%s (%.1f%%)\n", ck_count.broken, S (ck_count.broken), 100.0 * (double) ck_count.broken / (double) (inodes ? inodes : 1));
    printf ("%12lu non-contiguous director%s (%.1f%%)\n", ck_count.broken_dirs, ck_count.broken_dirs == 1 ? "y" : "ies",
            100.0 * (double) ck_count.broken_dirs / (double) (inodes ? inodes : 1));
    printf ("             # of inodes with ind/dind/tind blocks: %lu/%lu/%lu\n", ck_count.ind, ck_count.dind, ck_count.tind);
    for (int i = 5; i >= 0; i--)
        if (ck_count.depth[i])
        {
            printf ("             Extent depth histogram: ");
            for (int k = 0; k <= i; k++)
                printf ("%s%lu", k ? "/" : "", ck_count.depth[k]);
            putchar ('\n');
            break;
        }
    printf ("%12llu block%s used (%2.2f%%, out of %llu)\n", (unsigned long long) blocks, S (blocks), 100.0 * (double) blocks / (double) x->blocks, (unsigned long long) x->blocks);
    printf ("%12zu bad block%s\n", ck_bad.n, S (ck_bad.n));
    printf ("%12lu large file%s\n", ck_count.large, S (ck_count.large));
    printf ("\n%12lu regular file%s\n", ck_count.regular, S (ck_count.regular));
    printf ("%12lu director%s\n", ck_count.dirs, ck_count.dirs == 1 ? "y" : "ies");
    printf ("%12lu character device file%s\n", ck_count.chr, S (ck_count.chr));
    printf ("%12lu block device file%s\n", ck_count.blk, S (ck_count.blk));
    printf ("%12lu fifo%s\n", ck_count.fifo, S (ck_count.fifo));
    printf ("%12lu link%s\n", ck_count.links, S (ck_count.links));
    printf ("%12lu symbolic link%s (%lu fast symbolic link%s)\n", ck_count.symlinks, S (ck_count.symlinks), ck_count.fast, S (ck_count.fast));
    printf ("%12lu socket%s\n", ck_count.sock, S (ck_count.sock));
    printf ("------------\n%12lu file%s\n", ck_count.regular + ck_count.dirs + ck_count.chr + ck_count.blk + ck_count.fifo + ck_count.links + ck_count.symlinks + ck_count.sock,
            S (ck_count.regular + ck_count.dirs + ck_count.chr + ck_count.blk + ck_count.fifo + ck_count.links + ck_count.symlinks + ck_count.sock));
#undef S
}

/* Say why the filesystem cannot be had. */
static void __attribute__ ((noreturn))
ck_no_open (const char *wrong)
{
    fflush (stdout);
    if (strcmp (wrong, "corrupt"))      /* that one was told before */
        fprintf (stderr, "%s: %s while trying to open %s\n", ck_program, wrong, ck_path_name);
    fflush (stderr);
    if (strcmp (wrong, strerror (ENOENT)) == 0)
        puts ("Possibly non-existent device?");
    else if (strcmp (wrong, strerror (ENXIO)) == 0)
        puts ("Possibly non-existent or swap device?");
    else if (strcmp (wrong, strerror (EBUSY)) == 0)
        puts ("Filesystem mounted or opened exclusively by another program?");
    else if (strcmp (wrong, strerror (EROFS)) == 0)
        puts ("Disk write-protected; use the -n option to do a read-only\ncheck of the device.");
    else if (strncmp (wrong, "Attempt to read", 15) == 0)
        puts ("Could this be a zero-length partition?");
    else if (strcmp (wrong, strerror (EACCES)) == 0)
        printf ("You must have %s access to the filesystem or be root\n", ck_no ? "r/o" : "r/w");
    else if (strncmp (wrong, "Filesystem revision", 19) == 0)
        puts ("The filesystem revision is apparently too high for this version of e2fsck.\n(Or the filesystem superblock is corrupt)\n");
    if (strncmp (wrong, "Bad magic", 9) == 0 || strstr (wrong, "corrupt") || strstr (wrong, "checksum") || strstr (wrong, "unsupported")
        || strcmp (wrong, strerror (EIO)) == 0 || strstr (wrong, "currently active") || strncmp (wrong, "Filesystem revision", 19) == 0)
    {
        if (ck_preen)
            printf ("%s: ", ck_device);
        printf ("\nThe superblock could not be read or does not describe a valid ext2/ext3/ext4\nfilesystem.  If the device is valid and it really contains an ext2/ext3/ext4\n"
                "filesystem (and not swap or ufs or something else), then the superblock\nis corrupt, and you might try running e2fsck with an alternate superblock:\n"
                "    e2fsck -b 8193 <device>\n or\n    e2fsck -b 32768 <device>\n\n");
        fflush (stdout);
        if (strncmp (wrong, "Bad magic", 9) == 0)
            xo_contains (ck_path_name);
    }
    ck_exit (8);
}

/* Whether the descriptors lead to places in the filesystem; or what is wrong. */
static const char *
ck_descriptors (const struct xf *x)
{
    static const struct { int field; const char *what; } parts[] = { { GD_BLOCK_MAP, "bad block for block bitmap" },
        { GD_INODE_MAP, "bad block for inode bitmap" }, { GD_TABLE, "bad block for inode table" } };

    unsigned char *taken = xf_alloc ((size_t) (x->blocks / 8 + 1));

    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint64_t super, old, single;
        uint32_t count;

        xf_group_heads (x, g, &super, &old, &single, &count);
        ck_set (taken, super, 1);
        ck_set (taken, single, 1);
        for (uint32_t i = 0; old && i < count; i++)
            if (old + i < x->blocks)
                ck_set (taken, old + i, 1);
    }
    for (uint32_t g = 0; g < x->groups; g++)
        for (int i = 0; i < 3; i++)
        {
            uint64_t at = xf_gd_block (x, g, parts[i].field), n = i == 2 ? x->table_blocks : 1,
                     from = x->incompat & FI_FLEX_BG ? x->first : xf_group_first (x, g),
                     last = x->incompat & FI_FLEX_BG ? x->blocks - 1 : xf_group_last (x, g);

            int bad = at < from || at > last || n > last - at + 1;

            for (uint64_t k = 0; !bad && k < n; k++)
            {
                bad = ck_get (taken, at + k);
                ck_set (taken, at + k, 1);
            }
            if (bad)
            {
                free (taken);
                return parts[i].what;
            }
        }
    free (taken);
    return NULL;
}

/* Open with the first copy of the superblock that is good. */
static const char *
ck_copy (uint32_t bs, int how)
{
    const char *wrong = "Bad magic number in super-block";
    int no_sum;

    for (uint32_t size = bs ? bs : 1024; size <= (bs ? bs : 65536); size *= 2)
    {
        wrong = xf_open (&ck_fs, ck_path_name, how, (uint64_t) size * 8 + (size == 1024), size, &no_sum);
        if (wrong == NULL && ck_descriptors (&ck_fs))
        {
            xf_close (&ck_fs);
            wrong = "The ext2 superblock is corrupt";
        }
        if (wrong == NULL)
        {
            ck_copy_at = (uint64_t) size * 8 + (size == 1024);
            ck_copy_size = size;
            break;
        }
    }
    return wrong;
}

/* Checks of what the superblock says before the passes. */
static void
ck_super (void)
{
    struct xf *x = &ck_fs;
    int bad = 0;

    for (uint32_t g = 0; !xw_lazy (x) && g < x->groups; g++)
        if ((xf_g16 (xf_gd (x, g) + GD_FLAGS) & (GF_BLOCK_UNINIT | GF_INODE_UNINIT) || xf_gd_count (x, g, GD_UNUSED))
            && ck_ask (CK_PREEN, &ck_fix, "Group descriptor %u marked uninitialized without feature set.\n", g))
        {
            xf_p16 (xf_gd (x, g) + GD_FLAGS, xf_g16 (xf_gd (x, g) + GD_FLAGS) & ~(uint32_t) (GF_BLOCK_UNINIT | GF_INODE_UNINIT));
            xw_set_count (x, g, GD_UNUSED, 0);
            ck_w.changed[g] |= 4;
        }
    if (xw_lazy (x))
    {
        for (uint32_t g = 0; g < x->groups; g++)
            bad += xf_g16 (xf_gd (x, g) + GD_CSUM) != xf_gd_csum (x, g);
        if (bad)
        {
            int changed = ck_changed, invalid = ck_invalid, yes = ck_ask (CK_PREEN, &ck_fix, "One or more block group descriptor checksums are invalid.  ");

            /* As with Debian's this alone does not count as an error; the check is made without -f, too. */
            ck_changed = changed;
            ck_invalid = invalid;
            ck_wrote |= yes;
            ck_force = 1;

            for (uint32_t g = 0; g < x->groups; g++)
            {
                unsigned char *d = xf_gd (x, g);

                if (xf_g16 (d + GD_CSUM) == xf_gd_csum (x, g))
                    continue;
                ck_say ("Group descriptor %u checksum is 0x%04x, should be 0x%04x.  %s.\n", g, xf_g16 (d + GD_CSUM), xf_gd_csum (x, g), yes ? "FIXED" : "IGNORED");
                /* What such a one says about parts never written is not to be trusted. */
                xf_p16 (d + GD_FLAGS, xf_g16 (d + GD_FLAGS) & ~(uint32_t) (GF_BLOCK_UNINIT | GF_INODE_UNINIT));
                xw_set_count (x, g, GD_UNUSED, 0);
                ck_w.changed[g] |= 4;
            }
        }
        if (xf_g16 (xf_gd (x, x->groups - 1) + GD_FLAGS) & GF_BLOCK_UNINIT
            && ck_ask (CK_PREEN, &ck_fix, "Last group block bitmap uninitialized.  "))
        {   /* it is not as long as the others, so its map cannot be left to a rule */
            unsigned char *d = xf_gd (x, x->groups - 1);

            xf_p16 (d + GD_FLAGS, xf_g16 (d + GD_FLAGS) & ~(uint32_t) GF_BLOCK_UNINIT);
            ck_w.changed[x->groups - 1] |= 4;
            ck_wrote = 1;
        }
        for (uint32_t g = 0; g < x->groups; g++)
            if (xf_gd_count (x, g, GD_UNUSED) > xf_gd_count (x, g, GD_FREE_INODES))
            {   /* more that were never used than are free: this alone does not count as an error either */
                int changed = ck_changed;

                if (ck_ask (CK_PREEN, &ck_fix, "Group descriptor %u has invalid unused inodes count %u.  ", g, xf_gd_count (x, g, GD_UNUSED)))
                {
                    xw_set_count (x, g, GD_UNUSED, 0);
                    ck_w.changed[g] |= 4;
                    ck_wrote = 1;
                }
                ck_changed = changed;
                ck_force = 1;
            }
    }
}

/* The features that are known here, besides those of FI_. */
enum { CK_COMPAT = 1 | 2 | FC_HAS_JOURNAL | FC_EXT_ATTR | FC_RESIZE_INODE | FC_DIR_INDEX | 0x200 | FC_FAST_COMMIT | 0x800 | FC_ORPHAN_FILE,
       CK_RO = 0x1F77B };

/* The superblock has marks that are not known here. */
static void __attribute__ ((noreturn))
ck_new_features (void)
{
    unsigned char sb[1024];
    int fd = ck_read_fd;

    fflush (stdout);
    if (fd >= 0 && xf_pread (fd, sb, sizeof sb, 1024) == 0)
    {
        fprintf (stderr, "%s has unsupported feature(s):", ck_device);
        xf_show_names (stderr, xf_g32 (sb + SB_COMPAT) & ~(uint32_t) CK_COMPAT, xf_compat_names, "FEATURE_C");
        xf_show_names (stderr, xf_g32 (sb + SB_INCOMPAT) & ~(uint32_t) (FI_FILETYPE | FI_RECOVER | FI_JOURNAL_DEV | FI_META_BG | FI_EXTENTS | FI_64BIT | FI_MMP
                       | FI_FLEX_BG | FI_EA_INODE | FI_CSUM_SEED | FI_LARGE_DIR | FI_INLINE | FI_ENCRYPT | FI_CASEFOLD), xf_incompat_names, "FEATURE_I");
        xf_show_names (stderr, xf_g32 (sb + SB_RO_COMPAT) & ~(uint32_t) CK_RO, xf_ro_names, "FEATURE_R");
        fputc ('\n', stderr);
    }
    fprintf (stderr, "e2fsck: Get a newer version of e2fsck!\n");
    ck_exit (8);
}

/* The first blocks of a journal without a hole. */
static int
ck_count_block (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    uint64_t *n = data;

    (void) at, (void) block;
    if (kind == XG_DATA && logical == *n)
        *n += count;
    return 0;
}

static uint64_t
ck_journal_blocks (const unsigned char *inode)
{
    uint64_t n = 0;

    return xg_walk (&ck_fs, inode, ck_count_block, &n) ? 0 : n;
}

/* Whether inode NUMBER is a journal that can be believed. */
static int
ck_journal_good (uint32_t number)
{
    struct xf *x = &ck_fs;
    unsigned char *inode = xf_alloc (x->inode_size);
    uint64_t have;
    int good = number && number <= x->inodes && xf_inode (x, number, inode) == 0 && xj_believe (x, number, inode, NULL, &have) == 0;

    free (inode);
    return good;
}

/* It is of a kind that nobody here knows: leave it alone. */
static void
ck_journal_unknown (const char *what)
{
    if (ck_ask (0, &ck_abort, "%s\n", what))
        ck_changed = 0;
    ck_invalid = 1;
    if (ck_no)
        puts ("Journal superblock is corrupt.\nFix? no\n");
    printf ("\n%s: ********** WARNING: Filesystem still has errors **********\n\n", ck_device);
    fflush (stdout);
    if (ck_no)
        fprintf (stderr, "%s: The journal superblock is corrupt while checking journal for %s\n%s: Cannot proceed with file system check\n", ck_program, ck_path_name, ck_program);
    ck_exit (12);
}

/* The checksum of the first block of a journal, where it has one. */
static void
ck_journal_sum (unsigned char *b)
{
    if (xf_b32 (b + 4) == 4 && xf_b32 (b + 40) & (XJ_SUM2 | XJ_SUM3))
    {
        memset (b + 252, 0, 4);
        bos_put_be32 (b + 252, xf_crc (~0u, b, 1024));
    }
}

/* The first block of the journal says what the kernel needs to know of it. */
static void
ck_journal_head (void)
{
    struct xf *x = &ck_fs;
    uint32_t number = xf_g32 (x->sb + SB_JOURNAL_INODE), type, features;
    unsigned char *inode, *b;
    uint64_t at, have, size;
    int changed = 0, wrong = 0;

    if (!(x->compat & FC_HAS_JOURNAL) || !ck_journal_good (number))
        return;
    inode = xf_alloc (x->inode_size);
    b = xf_alloc (x->bs);
    if (xf_inode (x, number, inode) || (at = xf_file_block (x, inode, 0)) == 0 || xf_read (x, at, b))
        goto out;
    type = xf_b32 (b + 4);
    features = xf_b32 (b + 40);
    have = ck_journal_blocks (inode);
    size = xg_length (inode) / x->bs;
    if (!(x->incompat & FI_RECOVER) && size < have)
        size = have;                    /* its map is right, as was looked at above */
    if (xg_length (inode) % x->bs || xg_length (inode) / x->bs != have)
        ck_force = 1;                   /* pass 1 repairs the size */
    if (type == 0 || type > 5)
        ck_journal_unknown ("Journal version not supported by this e2fsck.");
    if (type == 4 && features & ~(uint32_t) (1 | XJ_64BIT | XJ_ASYNC | XJ_SUM2 | XJ_SUM3 | XJ_FAST))
        ck_journal_unknown ("Journal superblock has an unknown incompatible feature flag set.");
    if (type == 4 && xf_b32 (b + 44))
        ck_journal_unknown ("Journal superblock has an unknown read-only feature flag set.");
    if ((type == 3 && !xf_is_zero (b + 36, 1024 - 36)) || (type == 4 && xf_b32 (b + 64) > 1))
    {
        ck_say ("Found invalid V2 journal superblock fields (from V1 journal).\nClearing fields beyond the V1 journal superblock...\n\n");
        if (type == 3)
            memset (b + 36, 0, 1024 - 36);
        else
            bos_put_be32 (b + 64, 1);
        if (type == 4 && ck_no)
            ck_invalid = 1;
        else if (!ck_no)
            changed = ck_force = 1;
    }
    if (changed)
        ck_journal_sum (b);
    wrong = xj_head_look (x, b, have < size ? have : size) == EUCLEAN;
    /* When the filesystem was not in use, the journal holds nothing that is still
       wanted. Else changes are lost with it, and somebody has to agree. */
    if (wrong && ck_ask (x->incompat & FI_RECOVER ? 0 : CK_PREEN, &ck_fix, "Journal superblock is corrupt.\n"))
    {
        uint32_t sequence = xf_b32 (b + 24) + (uint32_t) have, fast = xf_b32 (b + 84);
        uint64_t all = size >= 1024 && size < have ? size : have;

        memset (b, 0, 1024);
        if (x->compat & FC_FAST_COMMIT && all > 1024)
        {   /* without room for them the kernel does not mount it */
            fast = fast ? fast : 256;
            bos_put_be32 (b + 84, (uint32_t) (all - fast >= 1024 && fast < all ? fast : all - 1024));
        }
        bos_put_be32 (b, 0xC03B3998);
        bos_put_be32 (b + 4, 4);
        bos_put_be32 (b + 12, x->bs);
        bos_put_be32 (b + 16, (uint32_t) all);
        bos_put_be32 (b + 20, 1);
        bos_put_be32 (b + 24, sequence ? sequence : 1);      /* what still stands there is older */
        memcpy (b + 48, x->sb + SB_UUID, 16);
        bos_put_be32 (b + 64, 1);
        changed = ck_force = 1;
        if (x->incompat & FI_RECOVER)
        {
            x->incompat &= ~(uint32_t) FI_RECOVER;
            xf_p32 (x->sb + SB_INCOMPAT, x->incompat);
        }
    }
    else if (!wrong && xf_b32 (b + 28) && !(x->incompat & FI_RECOVER))
    {
        int before = ck_invalid;

        if (ck_ask (0, &ck_run_it, "Superblock needs_recovery flag is clear, but journal has data.\n"))
        {
            x->incompat |= FI_RECOVER;
            xf_p32 (x->sb + SB_INCOMPAT, x->incompat);
            ck_wrote = ck_force = 1;
        }
        else if (ck_ask (0, &ck_clear_journal, "%s", ""))
        {
            bos_put_be32 (b + 28, 0);
            changed = 1;
        }
        if (ck_no)
            ck_invalid = before;
    }
    if (changed && !ck_no)
    {
        ck_journal_sum (b);
        ck_early (at, b);
        ck_wrote = 1;
    }
out:
    free (inode);
    free (b);
}

static int
ck_journal_count (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) at, (void) logical, (void) block;
    *(uint64_t *) data += kind == XG_MAP ? 1 : count;
    return 0;
}

static void
ck_journal (void)
{
    struct xf *x = &ck_fs;
    uint32_t number = xf_g32 (x->sb + SB_JOURNAL_INODE), found;
    unsigned char *inode;
    uint64_t have;
    int fix = 0, how, safe;

    if (!(x->compat & FC_HAS_JOURNAL))
    {
        if (number && ck_journal_good (number))
            fix = ck_ask (0, &ck_clear, "Superblock has_journal flag is clear, but a journal is present.\n");
        else if (number)
            fix = ck_ask (0, &ck_clear, "Superblock has an invalid journal (inode %u).\n", number);
        if (fix)
        {
            xf_p32 (x->sb + SB_JOURNAL_INODE, 0);
            ck_wrote = 1;
        }
        if (x->incompat & FI_RECOVER && (number == 0 || fix)
            && ck_ask (0, &ck_clear, "Superblock needs_recovery flag is set, but no journal is present.\n"))
        {
            x->incompat &= ~(uint32_t) FI_RECOVER;
            xf_p32 (x->sb + SB_INCOMPAT, x->incompat);
            ck_wrote = ck_force = 1;
        }
        return;
    }
    if (!xf_is_zero (x->sb + SB_JOURNAL_UUID, 16))
    {
        if (number == 0 && !(x->incompat & FI_RECOVER))
            return;
        printf ("Can't find external journal\n\n%s: ********** WARNING: Filesystem still has errors **********\n\n", ck_device);
        ck_exit (12);                   /* the newest state is there, not here */
    }
    /* With nothing waiting in the journal nothing can be lost with it, so -p may go on. */
    safe = x->incompat & FI_RECOVER ? 0 : CK_PREEN;
    inode = xf_alloc (x->inode_size);
    fix = xj_find (x, 0, &how, &found, inode, NULL, &have) == 0;
    if (fix && how == XJ_EIGHT)
    {
        fix = ck_ask (safe, &ck_fix, "Superblock has an invalid journal (inode %u); the journal is in inode 8.\n", number);
        if (fix)
            xf_p32 (x->sb + SB_JOURNAL_INODE, 8);
    }
    else if (fix && how == XJ_COPY)
    {
        fix = ck_ask (safe, &ck_fix, "Journal inode (inode 8) is damaged; the superblock has a copy of its block map.\n");
        if (fix)
        {
            uint64_t blocks = 0;

            xg_walk (x, inode, ck_journal_count, &blocks);
            xw_set_blocks (x, inode, blocks);
            xf_p32 (x->sb + SB_JOURNAL_INODE, 8);
            xw_put_inode (&ck_w, 8, inode);
            ck_wrote = ck_force = 1;
        }
    }
    else if (fix)
    {
        free (inode);
        return;
    }
    free (inode);
    if (!fix)
    {
        fix = ck_ask (safe, &ck_clear, "Superblock has an invalid journal (inode %u).\n", number);
        if (fix)
        {
            xf_p32 (x->sb + SB_JOURNAL_INODE, 0);
            x->compat &= ~(uint32_t) FC_HAS_JOURNAL;
            x->incompat &= ~(uint32_t) FI_RECOVER;
            xf_p32 (x->sb + SB_COMPAT, x->compat);
            xf_p32 (x->sb + SB_INCOMPAT, x->incompat);
            puts ("*** journal has been deleted; \"tune2fs -j\" makes a new one ***\n");
            if (x->compat & FC_ORPHAN_FILE)
                ck_say ("The filesystem has an orphan file, too, that is of no use without a journal.\n");
        }
        else if (x->incompat & FI_RECOVER && !ck_no)
            ck_die ("The journal of %s cannot be believed, and changes may wait there", ck_device);
    }
    if (fix && !ck_no)
    {
        ck_wrote = ck_force = 1;
        if (xw_write_supers (&ck_w))
            ck_die ("%s while writing out and closing file system", strerror (ck_w.error));
    }
}

static void
ck_journal_lost (uint64_t block)
{
    printf ("JBD2: Invalid checksum recovering data block %llu in log\n", (unsigned long long) block);
}

#define CK_FAST_TEXT "The journal of %s has fast commits that cannot be replayed here (%s): mount it once"

/* What the journal still holds goes to its places. */
static int
ck_replay (struct xw *w, struct xj_end *say)
{
    struct xf *x = w->x;
    unsigned char sb[1024];
    uint32_t mark = xf_g16 (x->sb + SB_STATE) & 2;
    int r = xj_replay (w, say);

    if (r == 0)
        r = xf_pread (x->fd, sb, sizeof sb, 1024);
    if (r || (ck_copy_at && !xh.on))    /* a damaged one gets no right checksum before it is replaced */
        return r;
    xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) | mark);
    /* The journal may have held the superblock too. */
    xf_p32 (sb + SB_INCOMPAT, say->keep ? xf_g32 (sb + SB_INCOMPAT) | FI_RECOVER : xf_g32 (sb + SB_INCOMPAT) & ~(uint32_t) FI_RECOVER);
    if (xf_g32 (sb + SB_RO_COMPAT) & FR_CSUM)
        xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
    r = xf_pwrite (x->fd, sb, sizeof sb, 1024);
    return r == 0 && fsync (x->fd) < 0 && errno != EINVAL ? errno : r;
}

/* What a transaction of ours is made of: blocks as they are when all is written. */
struct ck_way { int fd; uint64_t base; uint32_t bs; const unsigned char *super; };

static int
ck_way_give (void *data, uint64_t block, unsigned char *to)
{
    const struct ck_way *way = data;
    uint64_t at = way->base + block * way->bs;
    int r = xf_pread (way->fd, to, way->bs, at);

    if (r == 0 && block == 1024 / way->bs)
        memcpy (to + 1024 % way->bs, way->super, 1024);
    return r < 0 ? EIO : r;
}

static int
ck_way_take (void *data, uint64_t block, unsigned char *to)
{
    const struct ck_way *way = data;
    int r = xf_pread_now (way->fd, to, way->bs, way->base + block * way->bs);

    return r < 0 ? EIO : r;
}

static int
ck_way_put (void *data, uint64_t block, const unsigned char *from)
{
    const struct ck_way *way = data;

    return xf_pwrite_now (way->fd, from, way->bs, way->base + block * way->bs);
}

static int
ck_way_sync (void *data)
{
    const struct ck_way *way = data;

    return fsync (way->fd) < 0 && errno != EINVAL ? errno : 0;
}

/* The blocks of Y that are held, in their order, and the one of the superblock. */
static uint64_t *
ck_held_blocks (const struct xf *y, uint64_t *n)
{
    uint64_t *block = xf_alloc ((xh.n + 1) * sizeof *block), k = 0;

    block[(*n)++] = 1024 / y->bs;
    for (size_t i = 0; i < xh.room; i++)
        if (xh.piece[i].name && (xh.piece[i].name - 1) * 1024 >= y->base)
            block[(*n)++] = ((xh.piece[i].name - 1) * 1024 - y->base) / y->bs;
    qsort (block, *n, sizeof *block, xh_name_order);
    for (uint64_t i = 0; i < *n; i++)
        if (i == 0 || block[i] != block[i - 1])
            block[k++] = block[i];
    *n = k;
    return block;
}

/* Write what is held. A superblock without the clean mark goes first and the
   right one last, so that a power failure between them is noticed. An image with
   holes gets the room for all of it before the first write. */
static int
ck_write_out (int replayed)
{
    unsigned char sb[1024], last[1024];
    struct xj_log log = { .at = NULL };
    struct ck_way way = { .fd = ck_write_fd, .super = sb };
    uint64_t *block = NULL, blocks = 0;
    int fd = ck_write_fd, r = xf_pread (fd, last, sizeof last, 1024), no_sum;

    if (r == 0 && (r = xh_reserve (fd)) != 0)
        fprintf (stderr, "%s: There is no room for the image %s to hold the repair; nothing was changed.\n", ck_program, ck_path_name);
    if (r == 0)
        r = xf_pread_now (fd, sb, sizeof sb, 1024);
    if (r == 0 && replayed)
    {   /* in the order of a journal, and then all of it once more */
        struct xf y;
        struct xw w;
        /* That was asked the first time. What the fast commits change makes sense only as a
           whole, so all goes through the journal once more: it is a journal to replay until the
           last of it is in its place. */
        struct xj_end say = { .drop = 1, .keep = (replayed & CK_FAST) != 0, .log = &log };
        const char *wrong;

        xh.on = 0;
        memset (&w, 0, sizeof w);
        xf_opened = fd;
        wrong = xf_open (&y, ck_path_name, XF_WRITE, ck_copy_at, ck_copy_size, &no_sum);
        if (wrong)
        {
            fprintf (stderr, "%s: %s while opening %s again to replay its journal; nothing was changed\n", ck_program, wrong, ck_path_name);
            r = EIO;
        }
        else
        {
            xw_init (&w, &y);
            if (say.keep)
                say.block = block = ck_held_blocks (&y, &blocks);
            say.n = blocks;
            r = ck_replay (&w, &say);
            if (say.keep && r == ENOSPC)
                fprintf (stderr, "%s: The journal of %s is too small for all that has to be written at once; nothing was changed. Mount it once.\n", ck_program, ck_path_name);
            if (say.keep && r == EFBIG)
                fprintf (stderr, "%s: The journal of %s has no room for the number of a block that has to be written; nothing was changed. Mount it once.\n", ck_program, ck_path_name);
            if (log.at)
            {
                way.base = y.base;
                way.bs = y.bs;
                ck_head_at = (y.base + log.at[0] * y.bs) / 1024;
                ck_head_pieces = y.bs / 1024;
            }
            xw_free (&w);
            xf_close (&y);
        }
        xh.on = 1;
        if (r == 0 && log.at)
        {   /* the empty journal itself does not go through it */
            uint64_t k = 0;

            for (uint64_t i = 0; i < blocks; i++)
                if (block[i] != log.at[0])
                    block[k++] = block[i];
            memcpy (sb, last, sizeof sb);
            xf_p32 (sb + SB_INCOMPAT, xf_g32 (sb + SB_INCOMPAT) | FI_RECOVER);
            if (xf_g32 (sb + SB_RO_COMPAT) & FR_CSUM)
                xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
            r = xj_transaction (&log, way.bs, block, k, (uint64_t) xf_g32 (last + SB_WTIME), ck_way_give, ck_way_take, ck_way_put, ck_way_sync, &way);
            if (r == 0)
            {   /* what is held empties it, last of all: with a number that is not used yet */
                unsigned char *head = xf_alloc (way.bs);
                uint64_t at = way.base + log.at[0] * way.bs;

                r = xf_pread (fd, head, way.bs, at);
                if (r == 0)
                {
                    xj_head_set (head, log.sequence + 2, 0, xf_b32 (head + 40));
                    r = xf_pwrite (fd, head, way.bs, at);
                }
                r = r < 0 ? EIO : r;
                free (head);
            }
        }
        free (log.at);
        free (block);
        if (r == 0)
            r = xf_pread_now (fd, sb, sizeof sb, 1024);
    }
    if (ck_copy_at)
        memcpy (sb, last, sizeof sb);
    if (replayed & CK_FAST)
        xf_p32 (sb + SB_INCOMPAT, xf_g32 (sb + SB_INCOMPAT) | FI_RECOVER);
    if (r == 0 && xf_g16 (sb + SB_MAGIC) == 0xEF53)
    {
        xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) & ~1u);
        if (xf_g32 (sb + SB_RO_COMPAT) & FR_CSUM)
            xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
        r = xf_pwrite (fd, sb, sizeof sb, 1024);        /* held, for what follows */
        if (r == 0 && !ck_copy_at)
            r = xf_pwrite_now (fd, sb, sizeof sb, 1024);
        if (r == 0 && fsync (fd) < 0 && errno != EINVAL)
            r = errno;
    }
    xh_stage = ck_stage;
    if (r == 0)
        r = xh_release (fd);
    if (r == 0 && fsync (fd) < 0 && errno != EINVAL)
        r = errno;
    if (r == 0)
        r = xf_pwrite_now (fd, last, sizeof last, 1024);
    if (r == 0 && fsync (fd) < 0 && errno != EINVAL)
        r = errno;
    return r < 0 ? EIO : r;
}

/* The device is opened once, before anything is asked, and nobody can mount it
   until the end. The descriptor for reading serves the second look. */
static void
ck_open_device (void)
{
    struct stat a, b;

    ck_read_fd = open (ck_path_name, O_RDONLY | O_CLOEXEC);
    if (ck_read_fd < 0)
        ck_no_open (strerror (errno));
    if (!ck_write)
        return;
    ck_write_fd = open (ck_path_name, O_RDWR | O_EXCL | O_CLOEXEC);
    if (ck_write_fd < 0)
        ck_no_open (strerror (errno));
    if (fstat (ck_read_fd, &a) < 0 || fstat (ck_write_fd, &b) < 0 || a.st_dev != b.st_dev || a.st_ino != b.st_ino || a.st_rdev != b.st_rdev)
        ck_die ("%s was exchanged while it was opened", ck_device);
}

/* A block that cannot be read may name blocks and files that are in use, so
   nothing is decided without it. */
static void
ck_read_done (int fd, size_t n, uint64_t at, int r)
{
    struct xf *x = &ck_fs;

    if (ck_signal)
        ck_cancel ();
    if (r == 0 || (r < 0 && ck_no && ck_unclean & 2))
        return;                         /* it was said that the device is too short */
    xf_after_read = NULL;
    if (n > x->bs)
    {
        unsigned char *b = xf_alloc (x->bs);

        for (uint64_t k = at / x->bs; k * x->bs < at + n; k++)
            if (xf_pread_now (fd, b, x->bs, k * x->bs))
            {
                at = k * x->bs;
                break;
            }
        free (b);
    }
    {   /* a file that gets a copy may have bad blocks, for that it gets one */
        uint64_t block = (at - x->base) / x->bs;

        if (ck_bad_near && ck_bad.n && bsearch (&block, ck_bad.at, ck_bad.n, sizeof block, ck_list_order))
        {
            xf_after_read = ck_read_done;
            return;
        }
    }
    printf ("Error reading block %llu (%s)", (unsigned long long) ((at - x->base) / x->bs),
            r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r));
    if (ck_doing)
        printf (" while %s", ck_doing);
    if (ck_preen)
    {
        puts (".  ");
        fflush (stdout);
        fprintf (stderr, "\n%s: UNEXPECTED INCONSISTENCY; RUN fsck MANUALLY.\n\t(i.e., without -a or -p options)\n", ck_device);
        ck_exit (4);
    }
    puts (".");
    ck_invalid = 1;
    ck_aborted ();
}

/* ---- multiple mount protection ---- */

static void
ck_mmp_wrong (const struct xf *x, const struct xc_mmp *m, const char *wrong)
{
    if (strstr (wrong, "e2fsck being run"))
    {
        time_t when = (time_t) xf_g64 (m->data + XC_WHEN);

        fflush (stdout);
        fprintf (stderr, "%s: %s while checking MMP block\n", ck_program, wrong);
        printf ("MMP check failed: If you are sure the filesystem is not in use on any node, run:\n'tune2fs -f -E clear_mmp %s'\n", ck_device);
        printf ("MMP_block:\n    mmp_magic: 0x%x\n    mmp_check_interval: %u\n    mmp_sequence: %08x\n    mmp_update_date: %s    mmp_update_time: %lld\n",
                xf_g32 (m->data), xf_g16 (m->data + XC_INTERVAL), xf_g32 (m->data + XC_SEQUENCE), ctime (&when) ? ctime (&when) : "?\n", (long long) when);
        printf ("    mmp_node_name: %.64s\n    mmp_device_name: %.32s\n", (const char *) m->data + XC_NODE, (const char *) m->data + XC_DEVICE);
    }
    else if (strstr (wrong, "magic") || strstr (wrong, "checksum") || strstr (wrong, "range"))
    {
        const char *text = strstr (wrong, "magic") ? "Superblock has invalid MMP magic.  " : strstr (wrong, "checksum") ? "Superblock MMP block checksum does not match.  "
                           : "Superblock has invalid MMP block.  ";

        if (ck_no || ck_preen)
            ck_ask (0, &ck_fix, "%s", text);
        else
            printf ("%s\nWhether another computer uses the filesystem cannot be told. If you are sure that none does, run:\n'tune2fs -f -E clear_mmp %s'\n",
                    text, ck_device);
    }
    else
        ck_no_open (wrong);
    (void) x;
    printf ("\n%s: ********** WARNING: Filesystem still has errors **********\n\n", ck_device);
    ck_exit (12);
}

/* In the parent, before the check begins. */
static void
ck_mmp_take (void)
{
    const char *wrong;
    int no_sum;

    xf_opened = ck_write_fd;
    if (xf_open (&ck_mmp_fs, ck_path_name, XF_WRITE | XF_SUPER_ONLY, 0, 0, &no_sum))
        return;                         /* the check tells why */
    if (ck_mmp_fs.incompat & FI_MMP)
    {
        if ((wrong = xc_mmp_begin (&ck_mmp_fs, &ck_mmp, ck_path_name)))
            ck_mmp_wrong (&ck_mmp_fs, &ck_mmp, wrong);
        ck_mmp_taken = 1;
    }
    else
        xf_close (&ck_mmp_fs);
}

/* In the process that checks. */
static void
ck_mmp_look (void)
{
    struct xf *x = &ck_fs;
    struct xc_mmp m = { xf_g64 (x->sb + SB_MMP_BLOCK), NULL };
    const char *wrong;

    if (!ck_no)
    {
        if (ck_mmp_taken)
            return;
        printf ("%s: The superblock does not tell whether another computer uses the filesystem, a copy of it says that one could.\n"
                "If you are sure that none does, run:\n'tune2fs -f -E clear_mmp %s'\n", ck_device, ck_device);
        ck_exit (8);
    }
    m.data = xf_alloc (x->bs);
    wrong = m.block < x->first || m.block >= x->blocks ? "beyond filesystem range" : xc_mmp_read (x, &m);
    if (wrong == NULL && xf_g32 (m.data + XC_SEQUENCE) == XC_CHECKED)
        wrong = "MMP: e2fsck being run";
    if (wrong)
        ck_mmp_wrong (x, &m, wrong);
    free (m.data);
}

/* The error that the kernel noted in the journal belongs into the superblock. */
static void
ck_journal_error (void)
{
    struct xf *x = &ck_fs;
    uint32_t number = xf_g32 (x->sb + SB_JOURNAL_INODE);
    unsigned char *inode, *b;
    uint64_t at;

    if (!(x->compat & FC_HAS_JOURNAL) || number == 0 || number > x->inodes)
        return;
    inode = xf_alloc (x->inode_size);
    b = xf_alloc (x->bs);
    if (xf_inode (x, number, inode) == 0 && (at = xf_file_block (x, inode, 0)) && xf_read (x, at, b) == 0
        && xf_b32 (b) == 0xC03B3998 && xf_b32 (b + 32))
    {
        xf_p16 (x->sb + SB_STATE, xf_g16 (x->sb + SB_STATE) | 2);
        if (!ck_no)
        {
            bos_put_be32 (b + 32, 0);
            if (xf_b32 (b + 4) == 4 && xf_b32 (b + 40) & (XJ_SUM2 | XJ_SUM3))
            {
                memset (b + 252, 0, 4);
                bos_put_be32 (b + 252, xf_crc (~0u, b, 1024));
            }
            ck_early (at, b);
            ck_wrote = ck_noted = 1;
        }
    }
    free (inode);
    free (b);
}

/* The end of the parent. After a refusal the superblock says that there are
   errors, so that the next check does not take the filesystem for clean. */
static void
ck_leave (int status, int written)
{
    unsigned char sb[1024];

    if (status < 32 && status & 4 && !written && xf_pread_now (ck_write_fd, sb, sizeof sb, 1024) == 0 && xf_g16 (sb + SB_MAGIC) == 0xEF53
        && !(xf_g16 (sb + SB_STATE) & 2))
    {
        int sum = xf_g32 (sb + SB_REV) == 1 && xf_g32 (sb + SB_RO_COMPAT) & FR_CSUM;

        if (!sum || xf_g32 (sb + SB_CSUM) == xf_super_csum (sb))
        {
            xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) | 2);
            if (sum)
                xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
            if (xf_pwrite_now (ck_write_fd, sb, sizeof sb, 1024) || (fsync (ck_write_fd) < 0 && errno != EINVAL))
                fprintf (stderr, "%s: the filesystem could not be marked as having errors: %s\n", ck_program, strerror (errno));
        }
    }
    if (ck_mmp_taken)
    {
        int r;

        xh.on = 0;
        r = xc_mmp_end (&ck_mmp_fs, &ck_mmp, ck_path_name);
        if (r)
        {
            fprintf (stderr, "%s: %s while giving back the MMP block\n", ck_program, strerror (r < 0 ? EIO : r));
            status |= 8;
        }
    }
    ck_exit (status);
}

/* Divide the work: this returns in a child that repairs, or in one that checks
   what was repaired (1). The parent never comes back. */
static int
ck_divide (void)
{
    ck_rounds = memfd_create ("e2fsck", MFD_CLOEXEC);
    if (ck_rounds < 0)
        ck_die ("%s while starting the check", strerror (errno));
    for (int round = 0;; round++)
    {
        int ask[2], told[2], status = 0, store = memfd_create ("e2fsck", MFD_CLOEXEC), written = 0;
        struct { int what, replayed; uint64_t n, last, copy_at; uint32_t copy_size; } say;
        pid_t child;

        fflush (NULL);
        ck_signals (ck_forward);
        if (store < 0 || pipe2 (ask, O_CLOEXEC) < 0 || pipe2 (told, O_CLOEXEC) < 0 || (child = fork ()) < 0)
            ck_die ("%s while starting the check", strerror (errno));
        if (child == 0)
        {
            close (ask[0]);
            close (told[1]);
            ck_child = 0;
            ck_ask_fd = ask[1];
            ck_told_fd = told[0];
            ck_store = store;
            ck_last_round = round == CK_ROUNDS;
            if (round)          /* what the rounds before have done was not written yet */
                ck_force = ck_changed = 1;
            if (!xh.on)
                xh_begin (1024);
            return 0;
        }
        ck_child = child;
        if (ck_signal)
            kill (child, ck_signal);
        close (ask[1]);
        close (told[0]);
        if (read (ask[0], &say, sizeof say) == sizeof say)
        {
            int answer = 0;

            if (!xh.on)
                xh_begin (1024);
            xw_bits_begin (&ck_first, say.last + 1);
            xw_bits_begin (&ck_last, say.last + 1);
            for (uint64_t i = 0; i < say.n && answer == 0; i++)
            {
                unsigned char piece[8 + 1024];
                uint64_t number;

                answer = xf_pread_now (store, piece, sizeof piece, i * sizeof piece);
                memcpy (&number, piece, 8);
                if (answer == 0 && number & (CK_FIRST | CK_LAST))
                {
                    struct xw_bits *when = number & CK_FIRST ? &ck_first : &ck_last;

                    number &= ~(CK_FIRST | CK_LAST);
                    xw_bits_set (when, number - 1);
                }
                if (answer == 0)
                    answer = xh_write (-1, piece + 8, 1024, (number - 1) * 1024);
            }
            ck_replayed |= say.replayed;
            ck_copy_at = say.copy_at;
            ck_copy_size = say.copy_size;
            if (answer == 0 && say.what == CK_LOOK)
            {
                pid_t second = fork ();

                if (second == 0)
                {
                    int null = open ("/dev/null", O_RDWR);

                    ck_signals (SIG_IGN);
                    xf_no_memory = CK_NO_MEMORY;
                    dup2 (null, 1);
                    dup2 (null, 2);
                    return 1;
                }
                ck_second = second;
                if (ck_signal && second > 0)
                    kill (second, SIGKILL);
                while (second > 0 && waitpid (second, &status, 0) < 0 && errno == EINTR)
                    ;
                ck_second = 0;
                answer = second < 0 ? errno : WIFEXITED (status) && WEXITSTATUS (status) == 0 ? 0 : ck_signal ? CK_STOPPED
                         : WIFEXITED (status) && WEXITSTATUS (status) == CK_NO_MEMORY ? ENOMEM : -1;
            }
            else if (answer == 0 && say.what == CK_KEEP)
                answer = -1;
            if (answer == 0)
            {
                answer = ck_write_out (ck_replayed);
                written = 1;
            }
            if (write (told[1], &answer, sizeof answer) < 0)
                answer = EIO;
        }
        close (told[1]);
        close (ask[0]);
        close (store);
        while (waitpid (child, &status, 0) < 0 && errno == EINTR)
            ;
        ck_child = 0;
        if (WIFEXITED (status) && WEXITSTATUS (status) == CK_AGAIN && !written && round < CK_ROUNDS)
            continue;
        if (!WIFEXITED (status))
        {
            printf ("%s: The check ended with signal %d; %s.\n", ck_device, WTERMSIG (status), written ? "the repair was written" : "nothing was changed");
            ck_leave (8, written);
        }
        ck_leave (WEXITSTATUS (status), written);
    }
}

static int
ck_extended (const char *list, int *only_journal)
{
    char *copy = strdup (list), *next = copy, *word;
    static const char *const names[] = { "fragcheck", "journal_only", "discard", "nodiscard", "optimize_extents", "no_optimize_extents", "inode_count_fullmap",
        "no_inode_count_fullmap", "bmap2extent", "unshare_blocks", "fixes_only", "check_encoding", NULL };

    while (copy && (word = strsep (&next, ",")) != NULL)
    {
        int i;

        if (*word == '\0' || strncmp (word, "ea_ver=", 7) == 0 || strncmp (word, "readahead_kb=", 13) == 0)
            continue;
        for (i = 0; names[i] && strcmp (names[i], word); i++)
            ;
        if (names[i] == NULL)
        {
            fprintf (stderr, "Unknown extended option: %s\n\nExtended options are separated by commas, and may take an argument which\nis set off by an equals ('=') sign.  "
                     "Valid extended options are:\n\n\tea_ver=<ea_version (1 or 2)>\n\tfragcheck\n\tjournal_only\n\tdiscard\n\tnodiscard\n\toptimize_extents\n"
                     "\tno_optimize_extents\n\tinode_count_fullmap\n\tno_inode_count_fullmap\n\treadahead_kb=<buffer size>\n\tbmap2extent\n\tunshare_blocks\n"
                     "\tfixes_only\n\tcheck_encoding\n\n", word);
            ck_exit (1);
        }
        *only_journal |= i == 1;
    }
    free (copy);
    return 0;
}

/* The end without the passes: what the journal and the orphans asked for is written. */
static void __attribute__ ((noreturn))
ck_early_end (void)
{
    int r = ck_no || xh.n == 0 ? 0 : ck_hand_over (ck_changed ? CK_LOOK : CK_WRITE);

    ck_ask_fd = -1;
    if (r)
        ck_die ("%s while writing out and closing file system", r < 0 ? "The filesystem needs a check with -f" : strerror (r));
    ck_exit (0);
}

/* The filesystem has to fit on the device: everything that follows takes memory
   by the numbers in the superblock. */
static void
ck_device_size (void)
{
    struct xf *x = &ck_fs;
    off_t end = lseek (x->fd, 0, SEEK_END);
    uint64_t have = end > 0 && (uint64_t) end > x->base ? ((uint64_t) end - x->base) / x->bs : 0;

    if (end < 0 || x->blocks <= have)
        return;
    if (ck_ask (CK_NO_OK, &ck_abort, "The filesystem size (according to the superblock) is %llu blocks\nThe physical size of the device is %llu blocks\n"
                "Either the superblock or the partition table is likely to be corrupt!\n", (unsigned long long) x->blocks, (unsigned long long) have))
    {
        ck_changed = 0;
        ck_exit (8);
    }
    ck_unclean |= 2;
    if (x->blocks > have * 4 + 65536)
        ck_too_much ("The filesystem is much larger than the device");
}

/* How much room the inodes have to keep for new fields. */
static void
ck_extra_sizes (void)
{
    static const struct { int at; const char *what; } fields[] = { { 348, "required" }, { 350, "desired" } };
    unsigned char *sb = ck_fs.sb;

    if (ck_fs.inode_size <= 128)
        return;
    for (int i = 0; i < 2; i++)
    {
        uint32_t n = xf_g16 (sb + fields[i].at);

        if (n && (n < 4 || n % 4 || n > ck_fs.inode_size - 128)
            && ck_ask (0, &ck_fix, "Bad %s extra isize in superblock (%u).  ", fields[i].what, n))
            xf_p16 (sb + fields[i].at, 32);
    }
}

/* The last mount and the last write cannot lie ahead. The wrong clock may be that of the
   computer: this is not counted as damage. */
static int
ck_times (void)
{
    static const struct { int at, high; const char *what; } fields[] = { { SB_MTIME, SB_MTIME_HI, "mount" }, { SB_WTIME, SB_WTIME_HI, "write" } };
    unsigned char *sb = ck_fs.sb;
    int changed = ck_changed, invalid = ck_invalid, fixed = 0;

    for (int i = 0; i < 2; i++)
    {
        time_t then = xf_time (sb, fields[i].at, fields[i].high);
        char text[2][40] = { "?", "?" };

        if (then <= ck_w.now)
            continue;
        if (then <= ck_w.now + 86400)
        {
            ck_say ("Superblock last %s time is in the future.\n\t(by less than a day, probably due to the hardware clock being incorrectly set)\n", fields[i].what);
            if (ck_no)
                continue;
        }
        else
        {
            if (ctime_r (&then, text[0]))
                text[0][strcspn (text[0], "\n")] = 0;
            if (ctime_r (&ck_w.now, text[1]))
                text[1][strcspn (text[1], "\n")] = 0;
            if (!ck_ask (CK_PREEN, &ck_fix, "Superblock last %s time (%s,\n\tnow = %s) is in the future.\n", fields[i].what, text[0], text[1]))
                continue;
        }
        xf_p32 (sb + fields[i].at, (uint32_t) ck_w.now);
        sb[fields[i].high] = (unsigned char) ((uint64_t) ck_w.now >> 32);
        fixed = 1;
    }
    ck_changed = changed;
    ck_invalid = invalid;
    return fixed;
}

/* Whether the first copy of the superblock has other features than this one;
   those that the kernel sets by itself are not compared. */
static int
ck_other_features (void)
{
    const struct xf *x = &ck_fs;
    unsigned char copy[1024];

    for (uint32_t g = 1; g < x->groups; g++)
        if (xf_has_super (x, g))
        {
            if (xf_pread (x->fd, copy, sizeof copy, x->base + xf_group_first (x, g) * x->bs) || xf_g16 (copy + SB_MAGIC) != 0xEF53)
                return 0;
            /* The kernel adds some of them only here; none gets lost here. */
            return ((xf_g32 (copy + SB_COMPAT) ^ x->compat) & ~(uint32_t) (FC_EXT_ATTR | FC_RESIZE_INODE | FC_DIR_INDEX))
                   || (xf_g32 (copy + SB_COMPAT) & ~x->compat & (FC_EXT_ATTR | FC_RESIZE_INODE | FC_DIR_INDEX))
                   || (xf_g32 (copy + SB_RO_COMPAT) & ~x->ro_compat & FR_EXTRA_ISIZE)
                   || (xf_g32 (copy + SB_INCOMPAT) & ~x->incompat & FI_FILETYPE)
                   || ((xf_g32 (copy + SB_INCOMPAT) ^ x->incompat) & ~(uint32_t) (FI_RECOVER | FI_EXTENTS | FI_FILETYPE))
                   || ((xf_g32 (copy + SB_RO_COMPAT) ^ x->ro_compat) & ~(uint32_t) (FR_LARGE_FILE | FR_DIR_NLINK | FR_EXTRA_ISIZE | FR_ORPHANS));
        }
    return 0;
}

static _Noreturn void
ck_no_number (int option, const char *text)
{
    fprintf (stderr, "\nInvalid non-numeric argument to -%c (\"%s\")\n\n", option, text);
    ck_exit (1);
}

/* Ready to repair. The time is that of the computer, also where the tools that
   make filesystems take one from E2FSPROGS_FAKE_TIME. */
static void
ck_begin (void)
{
    const char *given = getenv ("E2FSCK_TIME");

    xw_init (&ck_w, &ck_fs);
    ck_w.now = given ? (time_t) strtoll (given, NULL, 0) : time (NULL);
}

static void
ck_main (int argc, char **argv)
{
    struct xf *x = &ck_fs;
    WORD_LIST *words = NULL;
    bos_getopt g;
    const char *name = strrchr (argv[0], '/') ? strrchr (argv[0], '/') + 1 : argv[0], *wrong, *extended = NULL;
    int c, version = 0, only_journal = 0, copied = 0, modes = 0, errors, status, no_sum;
    uint64_t super = 0;
    uint32_t bs = 0;
    char where[256], *end;
    size_t clusters;
    int r, given;

    bos_pipe_as_given ();
    setvbuf (stderr, NULL, _IOLBF, BUFSIZ);
    ck_program = name;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, ck_program, "panyrcC:B:dE:fvtFVM:b:I:j:P:l:L:N:SsDkz:", NULL, words);
    g.no_hint = g.short_only = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'p': case 'a': modes += !ck_preen; ck_preen = 1; break;
        case 'n': modes += !ck_no; ck_no = 1; break;
        case 'y': modes += !ck_yes; ck_yes = 1; break;
        case 'f': ck_force = 1; break;
        case 'v': ck_verbose = 1; break;
        case 'V': version = 1; break;
        case 'b':
            super = strtoull (g.optarg, &end, 0);
            if (*end || end == g.optarg)
                ck_no_number ('b', g.optarg);
            break;
        case 'C':
            ck_progress = (int) strtol (g.optarg, &end, 0);
            if (*end || end == g.optarg)
                ck_no_number ('C', g.optarg);
            if (ck_progress > 0 && fcntl (ck_progress, F_GETFD) < 0)
            {
                fprintf (stderr, "Error validating file descriptor %d: %s\n%s: Invalid completion information file descriptor\n", ck_progress, strerror (errno), ck_program);
                ck_exit (8);
            }
            break;
        case 'B': bs = (uint32_t) strtoul (g.optarg, NULL, 0); break;
        case 'E': extended = g.optarg; break;
        case 'r': case 'd': case 't': case 'F': break;
        case 'c': ck_bad_test++; break;
        case 'k': ck_bad_keep = 1; break;
        case 'l': case 'L':
            ck_bad_file = g.optarg;
            ck_bad_add = c == 'l';
            break;
        case 'j': case 'D': case 'z':
            fprintf (stderr, "%s: the option -%c is not supported here\n", ck_program, c);
            ck_exit (16);
        default: ck_usage ();
        }
    if (g.noperands != 1 && !version)
        ck_usage ();
    if (ck_bad_test && ck_bad_file)
    {
        fputs ("The -c and the -l/-L options may not be both used at the same time.\n", stderr);
        ck_exit (16);
    }
    if (ck_no && (ck_bad_test || ck_bad_file))
    {
        fprintf (stderr, "%s: The -n and %s options are incompatible.\n", ck_program, ck_bad_test ? "-c" : "-l/-L");
        ck_exit (8);
    }
    if (ck_bad_test > 1)
    {
        fprintf (stderr, "%s: -c twice is not supported here; \"badblocks -n -b BLOCKSIZE -o LIST DEVICE\" and then -l LIST do the same\n", ck_program);
        ck_exit (16);
    }
    if (modes > 1)
    {
        fprintf (stderr, "%s: Only one of the options -p/-a, -n or -y may be specified.\n", ck_program);
        ck_exit (8);
    }
    if (extended)
        ck_extended (extended, &only_journal);
    if (!ck_preen || version)
        fprintf (stderr, "e2fsck %s\n", XF_VERSION);
    if (version)
    {
        fprintf (stderr, "\tUsing EXT2FS Library version %s\n", "1.47.2, 1-Jan-2025");
        ck_exit (0);
    }
    if (!ck_preen && !ck_no && !ck_yes && (!isatty (0) || !isatty (1)))
    {
        fputs ("e2fsck: need terminal for interactive repairs\n", stderr);
        ck_exit (8);
    }
    ck_device = blkid_get_devname (NULL, g.operands[0], NULL);
    ck_path_name = ck_device;
    if (ck_device == NULL)
    {
        fprintf (stderr, "Unable to resolve '%s'\n", g.operands[0]);
        ck_exit (8);
    }
    c = xm_use (ck_path_name, where, sizeof where);
    if (c & (XM_MOUNTED | XM_BUSY))
    {
        fflush (stdout);
        if (!ck_no)
        {
            if (c & XM_MOUNTED)
                printf ("%s is mounted.\n", ck_device);
            else
                printf ("%s is in use.\n", ck_device);
            fflush (stdout);
            fprintf (stderr, "%s: Cannot continue, aborting.\n\n\n", ck_program);
            ck_exit (8);
        }
        printf ("Warning!  %s is %s.\n", ck_device, c & XM_MOUNTED ? "mounted" : "in use");
    }
    ck_write = !ck_no;
    ck_open_device ();
    if (ck_write)
        ck_mmp_take ();
    if (ck_bad_test && (ck_bad_store = memfd_create ("badblocks", MFD_CLOEXEC)) < 0)
        ck_die ("%s while starting the check", strerror (errno));
    if (ck_write && ck_divide ())
    {   /* the second look */
        ck_no = ck_force = ck_look = 1;
        ck_bad_test = 0;
        ck_bad_file = NULL;
        ck_yes = ck_preen = ck_verbose = ck_write = only_journal = ck_progress = 0;
        super = 0;
    }
    if (!ck_look)
        ck_signals (ck_note_signal);
    xf_opened = ck_write ? ck_write_fd : ck_read_fd;
    wrong = xf_open (x, ck_path_name, ck_write ? XF_WRITE : 0, super, super ? bs ? bs : 1024 : 0, &no_sum);
    if (wrong && super && !bs)
        for (uint32_t size = 2048; wrong && size <= 65536; size *= 2)
            wrong = xf_open (x, ck_path_name, ck_write ? XF_WRITE : 0, super, size, &no_sum);
    if (wrong && !super && !ck_preen && (strncmp (wrong, "Bad magic", 9) == 0 || strstr (wrong, "corrupt") || strstr (wrong, "checksum") || strstr (wrong, "size incorrect")))
    {
        const char *again;

        printf ("ext2fs_open2: %s\n%s: Superblock invalid, trying backup blocks...\n", wrong, ck_program);
        again = ck_copy (0, ck_write ? XF_WRITE : 0);
        if (again == NULL)
        {
            wrong = NULL;
            copied = 1;
        }
    }
    else if (wrong && strstr (wrong, "unsupported"))
        ck_new_features ();
    if (wrong)
        ck_no_open (wrong);
    if (x->sb[SB_LABEL])
    {   /* from here on the label stands for the device */
        static char label[17];

        memcpy (label, x->sb + SB_LABEL, 16);
        for (char *at = label; *at; at++)
            if (*at == '/')
                *at = '_';
        ck_device = label;
    }
    ck_device_size ();
    if (x->compat & ~(uint32_t) CK_COMPAT || x->ro_compat & ~(uint32_t) CK_RO)
        ck_new_features ();
    if (!(x->incompat & FI_64BIT) && xf_g16 (x->sb + SB_DESC_SIZE) && xf_g16 (x->sb + SB_DESC_SIZE) != 32)
    {
        ck_say ("Corruption found in superblock.  (desc_size = %u).\n", xf_g16 (x->sb + SB_DESC_SIZE));
        ck_no_open ("corrupt");
    }
    {
        uint64_t kept = xf_g32 (x->sb + SB_RESERVED) | (x->incompat & FI_64BIT ? (uint64_t) xf_g32 (x->sb + SB_RESERVED_HI) << 32 : 0);

        if (kept > x->blocks / 2)
        {
            ck_say ("Corruption found in superblock.  (r_blocks_count = %u).\n", (uint32_t) kept);
            ck_no_open ("corrupt");
        }
    }
    if (x->bs == 1024 && x->first == 0 && x->ratio == 1)
    {
        ck_say ("Superblock first_data_block = 0, should have been 1\n");
        ck_no_open ("corrupt");
    }
    wrong = copied ? NULL : ck_descriptors (x);
    if (wrong && !super)
    {
        uint32_t size = x->bs;

        printf ("ext2fs_check_desc: Corrupt group descriptor: %s\n%s: Group descriptors look bad... trying backup blocks...\n", wrong, ck_program);
        xf_close (x);
        wrong = ck_copy (size, ck_write ? XF_WRITE : 0);
        copied = 1;
    }
    if (super && !wrong)
    {
        ck_copy_at = super;
        ck_copy_size = x->bs;
    }
    if (wrong)
        ck_die ("The group descriptors of %s are damaged and no good copy was found", ck_device);
    if (copied && ck_preen)
        ck_ask (0, &ck_fix, "The superblock or the group descriptors were damaged.\n");
    if ((super || copied) && xf_g16 (x->sb + SB_STATE) & 1)
        ck_force = 1;               /* else the state of the copy says so */
    if ((super || copied) && !ck_no)
        ck_changed = 1;
    ck_own = xf_g32 (x->sb + SB_REV) ? xf_g32 (x->sb + SB_FIRST_INODE) : 11;
    if (ck_own != 11)
    {   /* with a wrong number here every file would be taken for a reserved one */
        printf ("Corruption found in superblock.  (first_ino = %u).\nNothing was changed.  \"e2fsck -b BLOCK\" uses a copy of the superblock.\n", ck_own);
        ck_exit (8);
    }
    given = ck_force;
    ck_begin ();
    xf_after_read = ck_read_done;
    if (x->incompat & FI_MMP && !ck_look)
        ck_mmp_look ();
    ck_journal ();
    ck_journal_head ();
    if (x->incompat & FI_RECOVER)
    {
        if (ck_no)
            ck_say ("Warning: skipping journal recovery because doing a read-only filesystem check.\n");
        else
        {
            struct xj_end say = { .lost = ck_journal_lost, .collect = 1 };
            const char *why;

            printf ("%s: recovering journal\n", ck_device);
            if (ck_copy_at)
            {   /* it stands for the first one from here on, unless the journal has a newer one */
                ck_w.first = 1;
                if (xw_write_groups (&ck_w) || xw_write_supers (&ck_w))
                    ck_die ("%s while writing out and closing file system", strerror (ck_w.error));
                ck_w.first = 0;
            }
            r = ck_replay (&ck_w, &say);
            if (r)
                ck_die ("%s while recovering journal of %s", r == ENOTSUP ? "The journal is of a kind that is not supported here"
                        : r == EUCLEAN ? "The journal superblock is corrupt" : strerror (r < 0 ? EIO : r), ck_device);
            ck_replayed = CK_LOG;
            xw_free (&ck_w);
            xf_close (x);
            wrong = xf_open (x, ck_path_name, XF_WRITE, 0, 0, &no_sum);
            if (wrong)
                ck_no_open (wrong);
            ck_begin ();
            if (say.hurt & (XJ_BLOCK | XJ_LIST))
                printf ("Journal checksum error found in %s\n", ck_device);
            else if (say.hurt & XJ_COMMIT)
                printf ("Journal transaction %u was corrupt, replay was aborted.\n", say.transaction);
            if (say.fast || say.odd)
            {
                r = say.odd ? XJ_FAST_WAITS : xl_replay (&ck_w, say.records, say.fast, &why);
                if (r == XJ_FAST_WAITS)
                {
                    if (say.odd)
                        why = "they are of a kind that is not known here";
                    if (ck_yes)         /* a yes to all is none to the loss of what was synced */
                        ck_die (CK_FAST_TEXT ". Nothing was changed.\nWithout them the last changes that were synced are lost; to drop them all the same, run it without -y and answer the question", ck_device, why);
                    if (!ck_ask (0, &ck_drop, CK_FAST_TEXT ".\nWithout them the last changes that were synced are lost.\n", ck_device, why))
                        ck_die ("The journal of %s was left as it is", ck_device);
                    say.drop = 1;
                }
                else if (r)
                    ck_die ("%s while recovering journal of %s", strerror (r < 0 ? EIO : r), ck_device);
                else
                {
                    ck_replayed |= CK_FAST;
                    ck_wrote = ck_force = 1;
                }
            }
            free (say.records);
            if (say.hurt || say.drop)
            {   /* something of it is missing: everything has to be looked at */
                xf_p16 (x->sb + SB_STATE, xf_g16 (x->sb + SB_STATE) & ~1u);
                ck_force = 1;
            }
            ck_journal ();              /* it may have held the inode, or the superblock */
        }
    }
    ck_journal_error ();
    if (!only_journal)
        ck_orphans ();
    /* As Debian's: the copies stay, for the case that this goes wrong; except when one of them was used or the features are others. */
    ck_w.first = !super && !copied && !ck_other_features ();
    if (ck_wrote && (xw_write_groups (&ck_w) || xw_write_supers (&ck_w)))
        ck_die ("%s while writing out and closing file system", strerror (ck_w.error));
    if (only_journal)
        ck_early_end ();
    memset (ck_w.changed, 0, x->groups);
    errors = !(xf_g16 (x->sb + SB_STATE) & 1);
    r = ck_changed + ck_invalid;
    ck_super ();
    ck_extra_sizes ();
    if (given || xf_g32 (x->sb + SB_INTERVAL))
        ck_force |= ck_times ();
    if (ck_changed + ck_invalid != r || ck_bad_test || ck_bad_file)
        ck_force = 1;
    if (!ck_force)
    {
        time_t now = ck_w.now;
        uint64_t sum = 0;
        uint32_t inodes = 0;
        int odd = 0;
        uint32_t state = xf_g16 (x->sb + SB_STATE);
        int mounts = xf_g16 (x->sb + SB_MOUNTS), most = (int16_t) xf_g16 (x->sb + SB_MAX_MOUNTS);
        uint32_t every = xf_g32 (x->sb + SB_INTERVAL);
        time_t last = xf_time (x->sb, SB_LASTCHECK, SB_LASTCHECK_HI);
        const char *why = NULL;
        char text[200];

        for (uint32_t g = 0; g < x->groups; g++)
        {
            odd |= xf_gd_count (x, g, GD_FREE_BLOCKS) > x->group_clusters || xf_gd_count (x, g, GD_FREE_INODES) > x->group_inodes
                   || xf_gd_count (x, g, GD_DIRS) > x->group_inodes;
            sum += (uint64_t) xf_gd_count (x, g, GD_FREE_BLOCKS) * x->ratio;
            inodes += xf_gd_count (x, g, GD_FREE_INODES);
        }
        if (state & 2 || odd || ck_unclean > 1)
            why = " contains a file system with errors";
        else if (!(state & 1) || ck_unclean)
            why = " was not cleanly unmounted";
        else if (most > 0 && mounts >= most)
        {
            snprintf (text, sizeof text, " has been mounted %d times without being checked", mounts);
            why = text;
        }
        else if (!ck_no && ck_other_features ())
            why = " primary superblock features different from backup";
        else if (every && now >= last + (time_t) every)
        {
            snprintf (text, sizeof text, " has gone %lld days without being checked", (long long) ((now - last) / 86400));
            why = text;
        }
        if (why == NULL)
        {
            printf ("%s: clean, %u/%u files, %llu/%llu blocks", ck_device, x->inodes - inodes, x->inodes,
                    (unsigned long long) (x->blocks - sum), (unsigned long long) x->blocks);
            if (most > 0 && most - mounts <= 5)
                most - mounts == 1 ? printf (" (check after next mount)") : printf (" (check in %d mounts)", most - mounts);
            putchar ('\n');
            if (!ck_no && (sum != xw_free_blocks (x) || inodes != xf_g32 (x->sb + SB_FREE_INODES)))
            {   /* the kernel brings the totals up to date only when it is done with a filesystem */
                xw_set_free_blocks (x, sum);
                xf_p32 (x->sb + SB_FREE_INODES, inodes);
                xf_p32 (x->sb + SB_WTIME, (uint32_t) ck_w.now);
                if (xw_write_supers (&ck_w))
                    ck_die ("%s while writing out and closing file system", strerror (ck_w.error));
            }
            ck_early_end ();
        }
        printf ("%s%s, check forced.\n", ck_device, why);
    }
    if (x->incompat & FI_CSUM_SEED && !(x->ro_compat & FR_CSUM)
        && ck_ask (CK_PREEN | CK_NO_OK, &ck_fix, "Superblock metadata_csum_seed is not necessary without metadata_csum."))
    {
        x->incompat &= ~(uint32_t) FI_CSUM_SEED;
        xf_p32 (x->sb + SB_INCOMPAT, x->incompat);
    }
    if (!(x->compat & FC_RESIZE_INODE) && xf_g16 (x->sb + SB_RESERVED_GDT)
        && ck_ask (CK_NO_OK, &ck_fix, "Filesystem does not have resize_inode enabled, but s_reserved_gdt_blocks\nis %u; should be zero.  ", xf_g16 (x->sb + SB_RESERVED_GDT)))
    {
        xf_p16 (x->sb + SB_RESERVED_GDT, 0);
        ck_wrote = 1;
    }
    ck_new_list ();
    clusters = (size_t) (x->blocks / x->ratio + x->group_blocks + 8) / 8 + 1;
    ck_used = xf_alloc (clusters);
    ck_twice = xf_alloc (clusters);
    ck_w.also = ck_used;
    ck_inodes = xf_alloc (x->inodes / 8 + 2);
    ck_dirs = xf_alloc (x->inodes / 8 + 2);
    ck_badmode = xf_alloc (x->inodes / 8 + 2);
    ck_odd = xf_alloc (x->inodes / 8 + 2);
    ck_badlink = xf_alloc (x->inodes / 8 + 2);
    ck_meta = xf_alloc (clusters);
    ck_said = xf_alloc ((x->inodes + 2ul) * 2);
    ck_found = xf_alloc ((x->inodes + 2ul) * 2);
    ck_heads ();
    ck_resize_inode ();
    memcpy (ck_used, ck_meta, clusters);
    ck_pass_1 ();
    ck_count_uses (0);
    ck_pass_2 ();
    ck_pass_3 ();
    ck_count_uses (0);
    ck_pass_4 ();
    ck_pass_5 ();
    ck_orphan_file ();
    ck_pass (NULL);
    ck_quotas ();
    if (!ck_no)
    {
        int whole = !ck_invalid;

        for (uint32_t i = 0; i < x->groups; i++)
            ck_w.changed[i] &= 3;
        ck_w.first = !super && !copied && !ck_other_features ();
        if (ck_changed || ck_wrote || !(xf_g16 (x->sb + SB_STATE) & 1))
            xw_write_groups (&ck_w);
        if (whole)
        {
            xf_p16 (x->sb + SB_STATE, (xf_g16 (x->sb + SB_STATE) | 1) & ~2u);
            xf_p32 (x->sb + SB_LASTCHECK, (uint32_t) ck_w.now);
            x->sb[SB_LASTCHECK_HI] = (unsigned char) ((uint64_t) ck_w.now >> 32);
            xf_p16 (x->sb + SB_MOUNTS, 0);
            memset (x->sb + 404, 0, 108);       /* the first and the last error that the kernel met */
            memset (x->sb + 632, 0, 4);
        }
        else
            xf_p16 (x->sb + SB_STATE, xf_g16 (x->sb + SB_STATE) & ~1u);
        xf_p32 (x->sb + SB_WTIME, (uint32_t) ck_w.now);
        if (xw_write_supers (&ck_w) == 0 && fsync (x->fd) < 0 && errno != EINVAL)
            ck_w.error = errno;
        if (ck_w.error)
            ck_die ("%s while writing out and closing file system", strerror (ck_w.error));
    }
    if (!ck_no)
    {   /* somebody who said no to something knows that it is not whole */
        r = ck_failed ? -1 : ck_hand_over ((ck_changed || ck_wrote) && !ck_invalid ? CK_LOOK : CK_WRITE);
        if (r < 0 && !ck_last_round && !ck_preen)
        {
            ck_remember ();
            puts ("\nRestarting e2fsck from the beginning...");
            ck_exit (CK_AGAIN);
        }
        if (r < 0)
            ck_refuse ();
        ck_ask_fd = -1;
        if (r)
            ck_die ("%s while writing out and closing file system", strerror (r));
    }
    status = 0;
    if (ck_changed)
    {
        if (!ck_preen)
            ck_stop_note ();
        status |= 1;
    }
    else if (ck_noted && !ck_preen)
        printf ("\n%s: ***** FILE SYSTEM WAS MODIFIED *****\n", ck_device);
    if (!ck_no && errors)
        status |= 1;                    /* the mark is taken off */
    if (ck_invalid)
    {
        printf ("\n%s: ********** WARNING: Filesystem still has errors **********\n\n", ck_device);
        status = 4;
    }
    ck_summary ();
    ck_exit (status);
}

/* Also under the names fsck.ext2, fsck.ext3 and fsck.ext4. */
int
bos_e2fsck (const char *name, WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help (name))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    bos_no_child = xf_no_memory = 8;    /* 1 would say that it is repaired */
    return bos_run_apart (list, ck_main);
}

int
e2fsck_builtin (WORD_LIST *list)
{
    return bos_e2fsck ("e2fsck", list);
}

char *e2fsck_doc[] = {
    "Check an ext2, ext3 or ext4 filesystem on DEVICE, or in an image file, and",
    "repair it.",
    "",
    "  -n    only look: answer no to every question",
    "  -y    answer yes to every question",
    "  -p    repair what is safe to repair without a question, as at boot",
    "  -f    check also when the filesystem seems to be in order",
    "  -b N  use the copy of the superblock in block N; -B SIZE: of this block size",
    "  -c    look for blocks that cannot be read, and keep them out of use",
    "  -l FILE  add the blocks in FILE to the list of bad ones; -L FILE: only these",
    "  -v    show more counts at the end",
    "",
    "Exit Status:",
    "0 in order, 1 repaired, 4 not all repaired, 8 the check failed, 16 wrong use,",
    "32 canceled.",
    (char *) NULL
};

struct builtin e2fsck_struct = {
    "e2fsck", e2fsck_builtin, BUILTIN_ENABLED, e2fsck_doc, "e2fsck [OPTION]... DEVICE", 0
};
