/* SPDX-License-Identifier: MIT */
/* rsync: the command line, here and as it is made for the other side. */
#ifndef BASHOS_RSYNC_OPTIONS_H
#define BASHOS_RSYNC_OPTIONS_H

#include "rsync/rsync-hash.h"
#include "rsync/rsync-filter.h"

#define RS_USAGE_AT "main.c(1886)"
#define RS_BLOCK_MAX (128 * 1024)

static void rs_usage_error (const char *fmt, ...) __attribute__ ((format (printf, 1, 2), noreturn));

static void
rs_usage_error (const char *fmt, ...)
{
    va_list ap;
    char *s = NULL;
    va_start (ap, fmt);
    if (vasprintf (&s, fmt, ap) < 0)
        s = NULL;
    va_end (ap);
    rs_msg (M_ERROR, "rsync: %s\n", s ? s : "bad option");
    rs_exit (RX_SYNTAX, RS_USAGE_AT);
}

static void
rs_unsupported (const char *what)
{
    rs_msg (M_ERROR, "rsync: %s is not supported by this rsync\n", what);
    rs_exit (RX_UNSUPPORTED, RS_USAGE_AT);
}

static const struct { const char *name; int most, level, side_level; const char *help; } rs_info_words[I_COUNT] = {
    [I_BACKUP] = { "BACKUP", 1, 2, 0, "Name each file of which a backup is kept" },
    [I_COPY] = { "COPY", 1, 1, 0, "Name files that the receiver copies from its own disk" },
    [I_DEL] = { "DEL", 1, 1, 0, "Name what the receiver deletes" },
    [I_FLIST] = { "FLIST", 2, 1, 0, "Say that the list of files is made or read (1-2)" },
    [I_MISC] = { "MISC", 2, 1, 2, "Other remarks (1-2)" },
    [I_MOUNT] = { "MOUNT", 1, 2, 0, "Name mount points that are found or left out" },
    [I_NAME] = { "NAME", 2, 1, 2, "1: name what changes; 2: what stays the same, too" },
    [I_NONREG] = { "NONREG", 1, 0, 0, "Name special files that are left out (on by default)" },
    [I_PROGRESS] = { "PROGRESS", 2, 9, 0, "1: progress of each file; 2: of the whole transfer" },
    [I_REMOVE] = { "REMOVE", 1, 2, 0, "Name files that the sender removes" },
    [I_SKIP] = { "SKIP", 2, 2, 0, "Name files that an option leaves out (1-2)" },
    [I_STATS] = { "STATS", 3, 1, 0, "Numbers at the end (1-3)" },
    [I_SYMSAFE] = { "SYMSAFE", 1, 1, 0, "Name symbolic links that lead out of the tree" }
};

static const char *const rs_debug_words[] = {
    "ACL", "BACKUP", "BIND", "CHDIR", "CONNECT", "CMD", "DEL", "DELTASUM", "DUP", "EXIT", "FILTER",
    "FLIST", "FUZZY", "GENR", "HASH", "HLINK", "ICONV", "IO", "NSTR", "OWN", "PROTO", "RECV", "SEND",
    "TIME", NULL
};

static void
rs_print_version (FILE *f)
{
    fprintf (f, "rsync  version %s  protocol version %d\n", RS_VERSION, RS_PROTOCOL);
    fputs ("Builtin of bash-os; speaks protocols 30 to 32.\n"
           "Capabilities:\n"
           "    64-bit files, 64-bit inums, 64-bit timestamps, 64-bit long ints,\n"
           "    socketpairs, symlinks, symtimes, hardlinks, hardlink-specials,\n"
           "    hardlink-symlinks, IPv6, atimes, batchfiles, inplace, append, ACLs,\n"
           "    xattrs, optional secluded-args, iconv, prealloc, stop-at, no crtimes\n"
           "Checksum list:\n"
           "    xxh128 xxh3 xxh64 (xxhash) md5 md4 sha1 none\n"
           "Compress list:\n"
           "    zstd lz4 zlibx zlib none\n"
           "Daemon auth list:\n"
           "    sha512 sha256 sha1 md5 md4\n", f);
}

static const char rs_help[] =
"Copy files here or to and from another machine, sending only what differs.\n"
"\n"
"Usage: rsync [OPTION]... SRC [SRC]... DEST\n"
"  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST:DEST\n"
"  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST::DEST\n"
"  or   rsync [OPTION]... SRC [SRC]... rsync://[USER@]HOST[:PORT]/DEST\n"
"  or   rsync [OPTION]... [USER@]HOST:SRC [DEST]\n"
"  or   rsync [OPTION]... [USER@]HOST::SRC [DEST]\n"
"  or   rsync [OPTION]... rsync://[USER@]HOST[:PORT]/SRC [DEST]\n"
"HOST: goes through a remote shell; HOST:: and rsync:// talk to an rsync daemon,\n"
"where the path begins with the name of a module. Without DEST, files are listed.\n"
"\n"
"What is copied\n"
"--archive, -a            the same as -rlptgoD\n"
"--recursive, -r          go into folders\n"
"--dirs, -d               copy folders, but not what is in them\n"
"--relative, -R           keep the whole path of each SRC\n"
"--no-implied-dirs        with -R, do not copy attributes of the folders on the way\n"
"--files-from=FILE        read the names to copy from FILE\n"
"--from0, -0              names and rules in files end with a zero byte\n"
"--one-file-system, -x    stay in one file system\n"
"--links, -l              copy symbolic links as links\n"
"--copy-links, -L         copy what links point to\n"
"--copy-unsafe-links      the same, for links that lead out of the tree only\n"
"--safe-links             leave out links that lead out of the tree\n"
"--munge-links            make links harmless on the receiving side\n"
"--copy-dirlinks, -k      copy the folder that a link points to\n"
"--keep-dirlinks, -K      on the receiving side, use a link to a folder as a folder\n"
"                         if that folder is inside the destination\n"
"--hard-links, -H         keep hard links between the files\n"
"--devices, --specials    copy devices; copy sockets and FIFOs\n"
"-D                       both of these\n"
"--drop-D                 never create devices or special files here\n"
"--max-size=SIZE          leave out larger files\n"
"--min-size=SIZE          leave out smaller files\n"
"--prune-empty-dirs, -m   leave out folders that would stay empty\n"
"--ignore-missing-args    no error for a SRC that does not exist\n"
"--delete-missing-args    delete it at the destination\n"
"--remove-source-files    remove files from the source once they are copied\n"
"\n"
"Rules\n"
"--exclude=PATTERN        leave out what matches\n"
"--include=PATTERN        do not leave out what matches\n"
"--exclude-from=FILE      read such patterns from FILE\n"
"--include-from=FILE      read such patterns from FILE\n"
"--filter=RULE, -f        add a rule: '- PATTERN', '+ PATTERN', 'merge FILE' and others\n"
"-F                       read rules from .rsync-filter in every folder;\n"
"                         twice: and do not copy those files\n"
"--cvs-exclude, -C        leave out what CVS ignores\n"
"\n"
"Attributes\n"
"--perms, -p              keep permissions\n"
"--executability, -E      keep only whether a file can be executed\n"
"--chmod=CHANGES          change permissions on the way\n"
"--acls, -A               keep ACLs (with -p)\n"
"--xattrs, -X             keep extended attributes\n"
"--owner, -o              keep the owner (root only)\n"
"--group, -g              keep the group\n"
"--numeric-ids            use the numbers of owners and groups, not their names\n"
"--usermap=LIST           give files other owners, as FROM:TO,...\n"
"--groupmap=LIST          give files other groups\n"
"--chown=USER:GROUP       give all files this owner and group\n"
"--times, -t              keep the time of the last change\n"
"--atimes, -U             keep the time of the last use\n"
"--omit-dir-times, -O     leave out folders from --times\n"
"--omit-link-times, -J    leave out links from --times\n"
"--open-noatime           do not change the time of use of the files read\n"
"--super                  try what only root may do\n"
"\n"
"What is up to date\n"
"--ignore-times, -I       look into files of the same size and time as well\n"
"--size-only              the same size is enough\n"
"--checksum, -c           compare checksums, not size and time\n"
"--modify-window=NUM, -@  times may differ by NUM seconds\n"
"--update, -u             leave files alone that are newer at the destination\n"
"--existing               create no new files\n"
"--ignore-existing        leave files alone that exist\n"
"--compare-dest=DIR       also compare with DIR, and copy only what differs from it\n"
"--copy-dest=DIR          the same, and copy unchanged files from DIR\n"
"--link-dest=DIR          the same, and make hard links to unchanged files in DIR\n"
"--fuzzy, -y              look for a similar file if there is none of that name\n"
"\n"
"Deleting\n"
"--delete                 delete what is not in the source, while copying\n"
"--delete-before, --delete-during (--del), --delete-delay, --delete-after\n"
"                         choose when that is done\n"
"--delete-excluded        delete what the rules leave out, too\n"
"--ignore-errors          delete even after read errors\n"
"--force                  a folder that is not empty may be replaced\n"
"--max-delete=NUM         delete no more than NUM files\n"
"\n"
"How files are written\n"
"--backup, -b             keep the old file, with a suffix\n"
"--suffix=SUFFIX          that suffix (~ if there is no --backup-dir)\n"
"--backup-dir=DIR         keep old files in DIR\n"
"--whole-file, -W         send files whole; --no-W sends differences\n"
"--inplace                change files directly, without a temporary file\n"
"--append                 add to files that are shorter\n"
"--append-verify          the same, and check the old part\n"
"--partial                keep a file that was cut off\n"
"--partial-dir=DIR        keep it in DIR\n"
"-P                       the same as --partial --progress\n"
"--delay-updates          put all files in place at the end\n"
"--temp-dir=DIR, -T       write temporary files in DIR\n"
"--sparse, -S             leave holes for runs of zero bytes\n"
"--preallocate            reserve space first\n"
"--fsync                  wait until each file is on the disk\n"
"--mkpath                 create the folders above DEST\n"
"--dry-run, -n            only show what would be done\n"
"\n"
"The connection\n"
"--rsh=COMMAND, -e        the remote shell to use (ssh)\n"
"--rsync-path=PROGRAM     the rsync to run there\n"
"--remote-option=OPT, -M  an option for the other side only\n"
"--old-args               let the remote shell split and expand names\n"
"--secluded-args, -s      send names in the protocol, not on the command line\n"
"--trust-sender           do not check the names that the other side sends\n"
"--compress, -z           compress the data\n"
"--compress-choice=NAME   how (--zc): zstd, lz4, zlibx, zlib or none\n"
"--compress-level=NUM     how much (--zl)\n"
"--skip-compress=LIST     suffixes of files that are not worth it\n"
"--checksum-choice=NAME   the checksum (--cc): xxh128, xxh3, xxh64, md5, md4, sha1, none\n"
"--checksum-seed=NUM      the seed for the checksums of blocks\n"
"--block-size=SIZE, -B    the size of the blocks that are compared\n"
"--bwlimit=RATE           send no more than RATE kilobytes in a second\n"
"--timeout=SECONDS        give up after silence\n"
"--contimeout=SECONDS     give up if a daemon does not answer\n"
"--stop-after=MINS        stop after so many minutes\n"
"--stop-at=TIME           stop at that time (y-m-dTh:m)\n"
"--blocking-io            use blocking pipes to the remote shell\n"
"--port=PORT, --address=ADDRESS, --ipv4 (-4), --ipv6 (-6), --password-file=FILE,\n"
"--no-motd                for connections to a daemon\n"
"--protocol=NUM           speak an older protocol (30 or newer)\n"
"\n"
"What is shown\n"
"--verbose, -v            say more; may be repeated\n"
"--quiet, -q              show errors only\n"
"--itemize-changes, -i    show what changes in each file\n"
"--out-format=FORMAT      show each file in this form\n"
"--progress               show progress\n"
"--stats                  show numbers at the end\n"
"--human-readable, -h     shorter numbers; -hh counts in 1024s\n"
"--8-bit-output, -8       do not escape bytes of file names\n"
"--info=WORDS             choose what is shown; --info=help lists the words\n"
"--debug=WORDS            say more on del, deltasum, filter and flist; other words\n"
"                         have no output\n"
"--stderr=MODE            errors, all or client: what goes to standard error\n"
"--outbuf=N|L|B           how standard output is buffered\n"
"--log-file=FILE          write a log\n"
"--log-file-format=FORMAT in this form\n"
"--list-only              list files, copy nothing\n"
"--help, -h (*)           show this text (* only without other arguments)\n"
"--version, -V            show the version\n"
"\n"
"--no-OPTION turns off an option that another one brings with it, as in -a --no-g.\n"
"--write-batch=FILE        save the transfer for replay\n"
"--only-write-batch=FILE   save it without updating the destination\n"
"--read-batch=FILE         apply a saved transfer\n"
"--iconv=LOCAL,REMOTE      translate file names between encodings\n"
"Not supported: --fake-super, --copy-as, --crtimes,\n"
"--copy-devices, --write-devices, and running as a daemon.\n";

/* ----- values ----- */

static int
rs_number (const char *name, const char *v)
{
    char *end;
    errno = 0;
    long n = strtol (v, &end, 0);
    if (end == v || *end)
        rs_usage_error ("%s=%s: invalid numeric value", name, v);
    if (errno || n > INT_MAX || n < INT_MIN)
        rs_usage_error ("%s=%s: number too large or too small", name, v);
    return (int) n;
}

/* A size such as 1.5M, 700, 2kb or 1g-1; UNIT is that of a bare number. */
static int64_t
rs_size (const char *name, const char *v, char unit, int64_t least, int64_t most)
{
    const char *p = v;
    double n = 0, scale = 1;
    int64_t mult = 1, step = 1024;
    int digits = 0, neg = 0, extra = 0, power = 0;
    if (*p == '-' && unit != 'K') {
        neg = 1;
        p++;
    }
    for (; isdigit ((unsigned char) *p); p++, digits++)
        n = n * 10 + (*p - '0');
    if (*p == '.')
        for (p++; isdigit ((unsigned char) *p); p++, digits++)
            n += (*p - '0') * (scale /= 10);
    if (!digits)
        rs_usage_error ("%s=%s is invalid", name, v);
    char c = *p && *p != '+' && *p != '-' ? *p++ : unit;
    switch (tolower ((unsigned char) c)) {
        case 'b': power = 0; break;
        case 'k': power = 1; break;
        case 'm': power = 2; break;
        case 'g': power = 3; break;
        case 't': power = 4; break;
        case 'p': power = 5; break;
        default: rs_usage_error ("%s=%s is invalid", name, v);
    }
    if (power && (*p == 'b' || *p == 'B')) {
        step = 1000;
        p++;
    } else if (power && (*p == 'i' || *p == 'I') && (p[1] == 'b' || p[1] == 'B'))
        p += 2;
    while (power--)
        mult *= step;
    if ((*p == '+' || *p == '-') && p[1] == '1') {
        extra = *p == '+' ? 1 : -1;
        p += 2;
    }
    if (*p)
        rs_usage_error ("%s=%s is invalid", name, v);
    n *= (double) mult;
    if (n + extra > 9.2e18 || neg)
        rs_usage_error ("%s=%s is too large", name, v);
    int64_t r = (int64_t) n + extra;
    if (r < least)
        rs_usage_error ("%s=%s is too small (min: %s%s)", name, v, rs_num (least, 0, 0), least == 0 ? "" : " or 0 for unlimited");
    if (r > most) {
        int was = o.human;
        o.human = 3;
        const char *m = rs_n (most);
        o.human = was;
        rs_usage_error ("%s=%s is too large (max: %s)", name, v, m);
    }
    return r;
}

static void
rs_info_set (const char *v, int soft)
{
    char *list = rs_dup (v), *save = NULL;
    for (char *w = strtok_r (list, ",", &save); w; w = strtok_r (NULL, ",", &save)) {
        size_t n = strlen (w);
        int level = 1, digits = 0;
        while (n && isdigit ((unsigned char) w[n - 1]))
            n--, digits++;
        if (digits)
            level = atoi (w + n);
        w[n] = 0;
        if (!strcasecmp (w, "help")) {
            fputs ("Use WORD or WORD1 for level 1, WORD2 for level 2 and so on; WORD0 turns it off.\n\n", stdout);
            for (int i = 0; i < I_COUNT; i++)
                printf ("%-10s %s\n", rs_info_words[i].name, rs_info_words[i].help);
            fputs ("\nALL        All of them (ALL4: at level 4)\n"
                   "NONE       None of them (as ALL0)\n"
                   "HELP       This text\n"
                   "\nWhat -v turns on:\n"
                   "0) NONREG\n"
                   "1) COPY,DEL,FLIST,MISC,NAME,STATS,SYMSAFE\n"
                   "2) BACKUP,MISC2,MOUNT,NAME2,REMOVE,SKIP\n", stdout);
            fflush (stdout);
            rs_exit (0, NULL);
        }
        int all = !strcasecmp (w, "all"), none = !strcasecmp (w, "none"), known = all || none;
        for (int i = 0; i < I_COUNT; i++)
            if (all || none || !strcasecmp (w, rs_info_words[i].name)) {
                known = 1;
                if (soft && o.info_said[i])
                    continue;
                o.info[i] = (unsigned char) (none ? 0 : level > rs_info_words[i].most ? rs_info_words[i].most : level);
                if (!soft)
                    o.info_said[i] = 1;
            }
        if (!known) {
            rs_msg (M_ERROR, "Unknown --info item: \"%s\"\n", w);
            rs_exit (RX_SYNTAX, "options.c(487)");
        }
    }
    free (list);
}

static void
rs_debug_set (const char *v)
{
    char *list = rs_dup (v), *save = NULL;
    for (char *w = strtok_r (list, ",", &save); w; w = strtok_r (NULL, ",", &save)) {
        static const char *const ours[D_COUNT] = { "del", "deltasum", "filter", "flist" };
        size_t n = strlen (w);
        while (n && isdigit ((unsigned char) w[n - 1]))
            n--;
        int on = strcasecmp (w, "none") && !(w[n] && !atoi (w + n));
        w[n] = 0;
        int known = !strcasecmp (w, "all") || !strcasecmp (w, "none");
        for (int i = 0; i < D_COUNT; i++)
            if (known || !strcasecmp (w, ours[i]))
                o.debug[i] = (signed char) (1 + on);
        if (!strcasecmp (w, "help")) {
            fputs ("These words are accepted; there is output for DEL, DELTASUM, FILTER and FLIST:\n", stdout);
            for (int i = 0; rs_debug_words[i]; i++)
                printf ("%s\n", rs_debug_words[i]);
            fflush (stdout);
            rs_exit (0, NULL);
        }
        for (int i = 0; rs_debug_words[i] && !known; i++)
            known = !strcasecmp (w, rs_debug_words[i]);
        if (!known) {
            rs_msg (M_ERROR, "Unknown --debug item: \"%s\"\n", w);
            rs_exit (RX_SYNTAX, "options.c(487)");
        }
    }
    free (list);
}

/* --chmod: CHANGE[,CHANGE...], each with D or F for folders or files only. */
static rs_chmod *
rs_chmod_parse (const char *v)
{
    rs_chmod *first = NULL, **at = &first;
    const char *p = v;
    mode_t mask = umask (0);
    umask (mask);
    if (!*p)
        return NULL;
    for (;;) {
        rs_chmod *c = rs_alloc (sizeof *c);
        unsigned who = 0, perm = 0, top = 0;
        char op = 0;
        c->dirs = c->files = 1;
        c->and = 07777;
        if (*p == 'D') {
            c->files = 0;
            p++;
        } else if (*p == 'F') {
            c->dirs = 0;
            p++;
        }
        if (isdigit ((unsigned char) *p)) {
            for (; *p >= '0' && *p <= '7'; p++)
                perm = perm << 3 | (unsigned) (*p - '0');
            if ((*p && *p != ',') || perm > 07777)
                goto bad;
            c->and = 0;
            c->or = perm;
        } else {
            int copy_x = 0, all = 0;
            for (;; p++) {
                if (*p == 'u') who |= 0100, top |= 04000;
                else if (*p == 'g') who |= 010, top |= 02000;
                else if (*p == 'o') who |= 01;
                else if (*p == 'a') who |= 0111, top |= 06000;
                else break;
            }
            if (!who) {
                who = 0111;
                top = 06000;
                all = 1;
            }
            if (*p != '+' && *p != '-' && *p != '=')
                goto bad;
            op = *p++;
            unsigned special = 0;
            for (; *p && *p != ','; p++) {
                if (*p == 'r') perm |= 4;
                else if (*p == 'w') perm |= 2;
                else if (*p == 'x') perm |= 1;
                else if (*p == 'X') copy_x = 1;
                else if (*p == 's') special |= top;
                else if (*p == 't') special |= 01000;
                else goto bad;
            }
            unsigned bits = who * perm;
            unsigned x = copy_x ? who : 0;
            if (all) {
                bits &= ~(unsigned) mask;
                x &= ~(unsigned) mask;
            }
            bits |= special;
            c->copy_x = (int) x;
            if (op == '+')
                c->or = bits;
            else if (op == '-') {
                c->and = 07777 & ~bits;
                c->copy_x = -(int) x;
            } else {
                c->and = 07777 & ~(who * 7 | (all ? 0 : top));
                c->or = bits;
            }
        }
        *at = c;
        at = &c->next;
        if (!*p)
            return first;
        if (*p++ != ',')
            goto bad;
    }
bad:
    rs_usage_error ("Invalid argument passed to --chmod (%s)", v);
}

static mode_t
rs_chmod_do (const rs_chmod *c, mode_t mode)
{
    int dir = S_ISDIR (mode);
    for (; c; c = c->next) {
        if (dir ? !c->dirs : !c->files)
            continue;
        int x = dir || mode & 0111;
        mode = (mode & ~(mode_t) 07777) | (mode & c->and) | c->or;
        if (x && c->copy_x > 0)
            mode |= (mode_t) c->copy_x;
        else if (x && c->copy_x < 0)
            mode &= ~(mode_t) -c->copy_x;
    }
    return mode;
}

/* ----- the table ----- */

enum {
    /* plain switches use A_ON with a pointer; the rest is done in one place */
    A_ON = 1, A_COUNT, A_TEXT, A_INT, A_SPECIAL
};
enum {
    X_ARCHIVE = 1, X_D, X_P, X_INFO, X_DEBUG, X_STDERR, X_EXCLUDE, X_INCLUDE, X_EXCLUDE_FROM,
    X_INCLUDE_FROM, X_FILTER, X_F, X_DELETE, X_DEL_BEFORE, X_DEL_DURING, X_DEL_DELAY, X_DEL_AFTER,
    X_DEL_EXCLUDED, X_MAX_SIZE, X_MIN_SIZE, X_MAX_ALLOC, X_BLOCK, X_BWLIMIT, X_CHMOD, X_CHOWN, X_USERMAP,
    X_GROUPMAP, X_COMPARE, X_COPY, X_LINK, X_REMOTE, X_CC, X_ZC, X_NEW_Z, X_OLD_Z, X_SEED, X_STOP_AFTER,
    X_STOP_AT, X_OUTBUF, X_ICONV, X_WRITE, X_ONLY, X_READ, X_NOT, X_VERSION, X_HELP, X_SERVER, X_SENDER, X_E, X_APPEND_VERIFY,
    X_INC, X_H, X_ACLS, X_OLD_D, X_MSGS2STDERR, X_DAEMON, X_XATTRS, X_STATS, X_PROGRESS, X_IGNORED,
    X_IGNORED_ARG, X_PARTIAL_DIR, X_CRTIMES, X_PRESERVE, X_DELAY, X_DELTA, X_MUNGE
};

typedef struct { const char *name; char c; char kind; char neg; int what; const void *to; int arg; } rs_option;

#define ON(n, c, f) { n, c, A_ON, 1, 0, &o.f, 0 }
#define ON1(n, c, f) { n, c, A_ON, 0, 0, &o.f, 0 }
#define TEXT(n, c, f) { n, c, A_TEXT, 0, 0, &o.f, 1 }
#define NUM(n, c, f, neg) { n, c, A_INT, neg, 0, &o.f, 1 }
#define SP(n, c, x, neg, arg) { n, c, A_SPECIAL, neg, x, NULL, arg }

static const rs_option rs_options[] = {
    { "verbose", 'v', A_COUNT, 1, 0, &o.verbose, 0 }, ON1 ("quiet", 'q', quiet), ON ("checksum", 'c', checksum),
    SP ("archive", 'a', X_ARCHIVE, 0, 0), ON ("recursive", 'r', recurse), SP ("inc-recursive", 0, X_INC, 1, 0),
    SP ("i-r", 0, X_INC, 1, 0), ON ("relative", 'R', relative), ON ("implied-dirs", 0, implied_dirs),
    ON ("i-d", 0, implied_dirs), ON ("backup", 'b', backup), TEXT ("backup-dir", 0, backup_dir),
    TEXT ("suffix", 0, suffix), ON1 ("update", 'u', update), ON ("inplace", 0, inplace), { "append", 0, A_COUNT, 1, 0, &o.append, 0 },
    SP ("append-verify", 0, X_APPEND_VERIFY, 0, 0), ON ("dirs", 'd', dirs), SP ("old-dirs", 0, X_OLD_D, 0, 0),
    SP ("old-d", 0, X_OLD_D, 0, 0), ON ("mkpath", 0, mkpath), ON ("links", 'l', links), ON1 ("copy-links", 'L', copy_links),
    ON1 ("copy-unsafe-links", 0, copy_unsafe), ON1 ("safe-links", 0, safe_links), SP ("munge-links", 0, X_MUNGE, 1, 0),
    ON1 ("copy-dirlinks", 'k', copy_dirlinks), ON1 ("keep-dirlinks", 'K', keep_dirlinks), ON ("hard-links", 'H', hard_links),
    ON ("perms", 'p', perms), ON ("executability", 'E', executability), SP ("chmod", 0, X_CHMOD, 0, 1),
    SP ("acls", 'A', X_ACLS, 1, 0), SP ("xattrs", 'X', X_XATTRS, 1, 0), ON ("owner", 'o', owner), ON ("group", 'g', group),
    ON ("devices", 0, devices), ON ("specials", 0, specials), SP ("D", 'D', X_D, 1, 0), ON ("drop-D", 0, drop_devices),
    SP ("copy-devices", 0, X_NOT, 0, 0), SP ("write-devices", 0, X_NOT, 1, 0), ON ("times", 't', times),
    { "atimes", 'U', A_COUNT, 1, 0, &o.atimes, 0 }, SP ("crtimes", 'N', X_CRTIMES, 1, 0), ON ("open-noatime", 0, open_noatime),
    ON ("omit-dir-times", 'O', omit_dir_times), ON ("omit-link-times", 'J', omit_link_times), ON ("super", 0, super),
    SP ("fake-super", 0, X_NOT, 0, 0), ON ("sparse", 'S', sparse), ON1 ("preallocate", 0, preallocate),
    ON1 ("dry-run", 'n', dry_run), ON ("whole-file", 'W', whole_file), SP ("checksum-choice", 0, X_CC, 0, 1),
    SP ("cc", 0, X_CC, 0, 1), { "one-file-system", 'x', A_COUNT, 1, 0, &o.one_fs, 0 }, SP ("block-size", 'B', X_BLOCK, 0, 1),
    TEXT ("rsh", 'e', rsh), TEXT ("rsync-path", 0, rsync_path), ON1 ("existing", 0, existing),
    ON1 ("ignore-non-existing", 0, existing), ON1 ("ignore-existing", 0, ignore_existing),
    ON1 ("remove-source-files", 0, remove_source), ON1 ("remove-sent-files", 0, remove_source),
    SP ("del", 0, X_DEL_DURING, 0, 0), SP ("delete", 0, X_DELETE, 0, 0), SP ("delete-before", 0, X_DEL_BEFORE, 0, 0),
    SP ("delete-during", 0, X_DEL_DURING, 0, 0), SP ("delete-delay", 0, X_DEL_DELAY, 0, 0),
    SP ("delete-after", 0, X_DEL_AFTER, 0, 0), SP ("delete-excluded", 0, X_DEL_EXCLUDED, 0, 0),
    ON1 ("ignore-missing-args", 0, ignore_missing), ON1 ("delete-missing-args", 0, del_missing),
    ON ("ignore-errors", 0, ignore_errors), ON ("force", 0, force), NUM ("max-delete", 0, max_delete, 0),
    SP ("max-size", 0, X_MAX_SIZE, 0, 1), SP ("min-size", 0, X_MIN_SIZE, 0, 1), SP ("max-alloc", 0, X_MAX_ALLOC, 0, 1),
    ON ("partial", 0, partial), SP ("partial-dir", 0, X_PARTIAL_DIR, 0, 1), SP ("delay-updates", 0, X_DELAY, 1, 0),
    ON ("prune-empty-dirs", 'm', prune), ON ("numeric-ids", 0, numeric_ids), SP ("usermap", 0, X_USERMAP, 0, 1),
    SP ("groupmap", 0, X_GROUPMAP, 0, 1), SP ("chown", 0, X_CHOWN, 0, 1), NUM ("timeout", 0, timeout, 1),
    NUM ("contimeout", 0, contimeout, 1), ON1 ("ignore-times", 'I', ignore_times), ON1 ("size-only", 0, size_only),
    NUM ("modify-window", '@', modify_window, 0), TEXT ("temp-dir", 'T', temp_dir), { "fuzzy", 'y', A_COUNT, 1, 0, &o.fuzzy, 0 },
    SP ("compare-dest", 0, X_COMPARE, 0, 1), SP ("copy-dest", 0, X_COPY, 0, 1), SP ("link-dest", 0, X_LINK, 0, 1),
    { "compress", 'z', A_COUNT, 1, 0, &o.compress, 0 }, SP ("compress-choice", 0, X_ZC, 0, 1), SP ("zc", 0, X_ZC, 0, 1),
    NUM ("compress-level", 0, compress_level, 0), NUM ("zl", 0, compress_level, 0),
    SP ("compress-threads", 0, X_IGNORED_ARG, 0, 1), SP ("zt", 0, X_IGNORED_ARG, 0, 1),
    TEXT ("skip-compress", 0, skip_compress), SP ("new-compress", 0, X_NEW_Z, 0, 0), SP ("old-compress", 0, X_OLD_Z, 0, 0),
    ON1 ("cvs-exclude", 'C', cvs), SP ("filter", 'f', X_FILTER, 0, 1), SP ("F", 'F', X_F, 0, 0),
    SP ("exclude", 0, X_EXCLUDE, 0, 1), SP ("exclude-from", 0, X_EXCLUDE_FROM, 0, 1), SP ("include", 0, X_INCLUDE, 0, 1),
    SP ("include-from", 0, X_INCLUDE_FROM, 0, 1), TEXT ("files-from", 0, files_from), ON ("from0", '0', from0),
    ON ("old-args", 0, old_args), ON ("secluded-args", 's', secluded), ON ("protect-args", 0, secluded),
    ON1 ("trust-sender", 0, trust_sender), SP ("copy-as", 0, X_NOT, 0, 1), TEXT ("address", 0, bind_address),
    NUM ("port", 0, port, 0), SP ("sockopts", 0, X_NOT, 0, 1), ON ("blocking-io", 0, blocking_io), SP ("outbuf", 0, X_OUTBUF, 0, 1),
    SP ("stats", 0, X_STATS, 0, 0), ON ("8-bit-output", '8', eight_bit), SP ("human-readable", 'h', X_H, 1, 0),
    SP ("progress", 0, X_PROGRESS, 1, 0), SP ("P", 'P', X_P, 0, 0), { "itemize-changes", 'i', A_COUNT, 1, 0, &o.itemize, 0 },
    SP ("remote-option", 'M', X_REMOTE, 0, 1), TEXT ("out-format", 0, out_format), TEXT ("log-format", 0, out_format),
    TEXT ("log-file", 0, log_file), TEXT ("log-file-format", 0, log_format), TEXT ("password-file", 0, password_file),
    SP ("early-input", 0, X_NOT, 0, 1), ON1 ("list-only", 0, list_only), SP ("bwlimit", 0, X_BWLIMIT, 1, 1),
    SP ("stop-after", 0, X_STOP_AFTER, 0, 1), SP ("time-limit", 0, X_STOP_AFTER, 0, 1), SP ("stop-at", 0, X_STOP_AT, 0, 1),
    ON ("fsync", 0, fsync), SP ("write-batch", 0, X_WRITE, 0, 1), SP ("only-write-batch", 0, X_ONLY, 0, 1),
    SP ("read-batch", 0, X_READ, 0, 1), NUM ("protocol", 0, protocol, 0), SP ("iconv", 0, X_ICONV, 1, 1),
    SP ("checksum-seed", 0, X_SEED, 0, 1), { "ipv4", '4', A_ON, 0, 4, &o.ipv, 0 }, { "ipv6", '6', A_ON, 0, 6, &o.ipv, 0 },
    SP ("version", 'V', X_VERSION, 0, 0), SP ("help", 0, X_HELP, 0, 0), SP ("info", 0, X_INFO, 0, 1), SP ("debug", 0, X_DEBUG, 0, 1),
    SP ("stderr", 0, X_STDERR, 0, 1), SP ("msgs2stderr", 0, X_MSGS2STDERR, 1, 0), { "motd", 0, A_ON, 2, 0, &o.no_motd, 0 },
    SP ("insecure-links", 0, X_NOT, 0, 0), SP ("confine-root", 0, X_NOT, 0, 1), SP ("server", 0, X_SERVER, 0, 0),
    SP ("sender", 0, X_SENDER, 0, 0), SP ("daemon", 0, X_DAEMON, 0, 0), SP ("config", 0, X_NOT, 0, 1),
    /* of the earlier rsync of this project; its transport is the only one now */
    SP ("native", 0, X_IGNORED, 0, 0), SP ("rsync-protocol", 0, X_IGNORED, 0, 0), SP ("delta", 0, X_DELTA, 1, 0),
    SP ("delete-confirm", 0, X_IGNORED, 0, 0)
};
#define RS_OPTIONS (sizeof rs_options / sizeof *rs_options)
#undef ON
#undef ON1
#undef TEXT
#undef NUM
#undef SP

static int rs_del_given;                /* --delete without a time */
static int rs_del_plain;                /* so it was, when that mattered */
static int rs_dashf;
static const char *rs_del_conflict;
static int rs_chown_set, rs_seen_h;
static rs_words rs_filter_words;        /* kept until --from0 and -0 are known */

static void
rs_dest_dir (int kind, const char *name, const char *v)
{
    static const char *const names[] = { "", "--compare-dest", "--copy-dest", "--link-dest" };
    if (o.dest_kind && o.dest_kind != kind)
        rs_usage_error ("ERROR: the %s option conflicts with the %s option", name, names[o.dest_kind]);
    if (o.dests.n >= 20)
        rs_usage_error ("ERROR: at most 20 %s args may be specified", name);
    o.dest_kind = kind;
    rs_word (&o.dests, rs_dup (v));
}

static time_t
rs_stop_time (const char *v)
{
    struct tm tm, now;
    time_t t = time (NULL);
    int n[5], got = 0, part = 0;
    const char *p = v;
    localtime_r (&t, &now);
    tm = now;
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    tm.tm_hour = tm.tm_min = 0;
    /* [[y-]m-]d, then T or a space, then h[:m]; a part that is missing is the next one to come */
    int date[3], dates = 0, clock[2] = { 0, 0 }, clocks = 0;
    (void) n; (void) got;
    if (strchr (p, '-') || strchr (p, '/') || (strchr (p, 'T') && *p != 'T') || !strchr (p, ':')) {
        while (dates < 3) {
            char *end;
            long k = strtol (p, &end, 10);
            if (end == p || k < 0)
                return 0;
            date[dates++] = (int) k;
            p = end;
            if (*p != '-' && *p != '/')
                break;
            p++;
        }
    }
    if (*p == 'T' || *p == 't' || *p == ' ')
        p++;
    if (*p) {
        while (clocks < 2) {
            char *end;
            long k = strtol (p, &end, 10);
            if (end == p || k < 0 || k > (clocks ? 59 : 23))
                return 0;
            clock[clocks++] = (int) k;
            p = end;
            if (*p != ':')
                break;
            p++;
        }
        if (*p)
            return 0;
    }
    if (dates) {
        int day = date[dates - 1];
        int month = dates > 1 ? date[dates - 2] : now.tm_mon + 1;
        int year = dates > 2 ? date[0] : now.tm_year + 1900;
        if (year < 100)
            year += 2000;
        if (day < 1 || day > 31 || month < 1 || month > 12 || year < 1970 || year > 9999)
            return 0;
        tm.tm_mday = day; tm.tm_mon = month - 1; tm.tm_year = year - 1900;
    }
    tm.tm_hour = clock[0]; tm.tm_min = clock[1];
    part = dates;
    struct tm want = tm;
    time_t r = mktime (&want);
    if (r != (time_t) -1 && r <= t && part < 3) {
        if (part == 0) tm.tm_mday++;
        else if (part == 1) tm.tm_mon++;
        else tm.tm_year++;
        r = mktime (&tm);
    }
    return r == (time_t) -1 ? 0 : r;
}

static void
rs_option_special (const rs_option *opt, const char *name, const char *v, int no)
{
    char *s;
    switch (opt->what) {
        case X_ARCHIVE:
            o.recurse = o.links = o.perms = o.times = o.owner = o.group = o.devices = o.specials = 1;
            break;
        case X_D: o.devices = o.specials = !no; break;
        case X_P: o.partial = 1; o.stats |= 0; rs_info_set ("progress", 0); break;
        case X_PROGRESS: rs_info_set (no ? "progress0" : "progress", 0); break;
        case X_INFO: rs_info_set (v, 0); break;
        case X_DEBUG: rs_debug_set (v); break;
        case X_STATS: o.stats = 1; break;
        case X_STDERR:
            if (*v && !strncmp ("errors", v, strlen (v))) o.stderr_mode = 'e';
            else if (*v && !strncmp ("all", v, strlen (v))) o.stderr_mode = 'a';
            else if (*v && !strncmp ("client", v, strlen (v))) o.stderr_mode = 'c';
            else rs_usage_error ("--stderr mode \"%s\" is not one of errors, all, or client", v);
            break;
        case X_MSGS2STDERR: o.stderr_mode = no ? 'e' : 'a'; break;
        case X_EXCLUDE: case X_INCLUDE: case X_EXCLUDE_FROM: case X_INCLUDE_FROM: case X_FILTER:
            /* one letter for the kind, then the text */
            s = rs_fmt ("%c%s", opt->what == X_EXCLUDE ? '-' : opt->what == X_INCLUDE ? '+'
                        : opt->what == X_EXCLUDE_FROM ? 'x' : opt->what == X_INCLUDE_FROM ? 'i' : 'f', v);
            rs_word (&rs_filter_words, s);
            break;
        case X_F:
            if (++rs_dashf == 1)
                rs_word (&rs_filter_words, rs_dup ("f: /.rsync-filter"));
            else if (rs_dashf == 2)
                rs_word (&rs_filter_words, rs_dup ("f- .rsync-filter"));
            break;
        case X_DELETE: rs_del_given = 1; break;
        case X_DEL_BEFORE: case X_DEL_DURING: case X_DEL_DELAY: case X_DEL_AFTER: {
            int kind = opt->what == X_DEL_BEFORE ? DEL_BEFORE : opt->what == X_DEL_DURING ? DEL_DURING
                       : opt->what == X_DEL_DELAY ? DEL_DELAY : DEL_AFTER;
            /* of during and delay the last one counts; others do not mix */
            int both = (o.del == DEL_DURING || o.del == DEL_DELAY) && (kind == DEL_DURING || kind == DEL_DELAY);
            if (o.del && o.del != kind && !both)
                rs_del_conflict = name;
            o.del = kind;
            break;
        }
        case X_DEL_EXCLUDED: o.del_excluded = 1; rs_del_given = 1; break;
        case X_MAX_SIZE: o.max_size = rs_size (name, v, 'b', 0, INT64_MAX); break;
        case X_MIN_SIZE: o.min_size = rs_size (name, v, 'b', 0, INT64_MAX); break;
        case X_MAX_ALLOC: {
            int64_t k = rs_size (name, v, 'b', 0, INT64_MAX);
            if (k && k < 1024 * 1024)
                rs_usage_error ("%s=%s is too small (min: 1.00M or 0 for unlimited)", name, v);
            break;
        }
        case X_BLOCK: o.block_size = (int) rs_size ("--block-size", v, 'b', 0, RS_BLOCK_MAX); break;
        case X_BWLIMIT: {
            if (no) {
                o.bwlimit = 0;
                break;
            }
            o.bwlimit = rs_size (name, v, 'K', 0, INT64_MAX);
            if (o.bwlimit && o.bwlimit < 512)
                rs_usage_error ("%s=%s is too small (min: 512 or 0 for unlimited)", name, v);
            break;
        }
        case X_CHMOD: {
            rs_chmod *c = rs_chmod_parse (v), **at = &o.chmod;
            while (*at)
                at = &(*at)->next;
            *at = c;
            break;
        }
        case X_CHOWN: case X_USERMAP: case X_GROUPMAP: {
            /* resolved on the receiving side */
            char *colon;
            s = rs_dup (v);
            if (opt->what == X_CHOWN) {
                colon = strchr (s, ':');
                if (colon)
                    *colon++ = 0;
                if (*s) {
                    if (o.usermap)
                        rs_usage_error ("--chown conflicts with prior --usermap.");
                    o.usermap = rs_alloc (sizeof (rs_map));
                    o.usermap->pattern = rs_fmt ("*:%s", s);
                    o.owner = 1;
                    rs_chown_set |= 1;
                }
                if (colon && *colon) {
                    if (o.groupmap)
                        rs_usage_error ("--chown conflicts with prior --groupmap.");
                    o.groupmap = rs_alloc (sizeof (rs_map));
                    o.groupmap->pattern = rs_fmt ("*:%s", colon);
                    o.group = 1;
                    rs_chown_set |= 2;
                }
                free (s);
            } else {
                int g = opt->what == X_GROUPMAP;
                if (rs_chown_set & (g ? 2 : 1))
                    rs_usage_error ("%s conflicts with prior --chown.", name);
                rs_map **m = g ? &o.groupmap : &o.usermap;
                if (*m)
                    rs_usage_error ("You can only specify %s once.", name);
                *m = rs_alloc (sizeof (rs_map));
                (*m)->pattern = s;
                if (g) o.group = 1;
                else o.owner = 1;
            }
            break;
        }
        case X_COMPARE: rs_dest_dir (DEST_COMPARE, name, v); break;
        case X_COPY: rs_dest_dir (DEST_COPY, name, v); break;
        case X_LINK: rs_dest_dir (DEST_LINK, name, v); break;
        case X_REMOTE:
            if (*v != '-')
                rs_usage_error ("Remote option must start with a dash: %s", v);
            rs_word (&o.remote_opts, rs_dup (v));
            break;
        case X_CC: o.checksum_name = v; break;
        case X_ZC:
            o.compress_name = v;
            if (!o.compress)
                o.compress = 1;
            break;
        case X_NEW_Z: o.compress_name = "zlibx"; o.compress = 1; break;
        case X_OLD_Z: o.compress_name = "zlib"; o.compress = 1; break;
        case X_SEED: o.seed = (uint32_t) rs_number (name, v); o.have_seed = 1; break;
        case X_STOP_AFTER: {
            char *end;
            long m = strtol (v, &end, 10);
            if (*end || end == v || m <= 0 || m > 5256000)
                rs_usage_error ("invalid --stop-after value: %s", v);
            o.stop_at = time (NULL) + m * 60;
            break;
        }
        case X_STOP_AT:
            o.stop_at = rs_stop_time (v);
            if (!o.stop_at)
                rs_usage_error ("invalid --stop-at format: %s", v);
            if (o.stop_at <= time (NULL))
                rs_usage_error ("--stop-at time is not in the future: %s", v);
            break;
        case X_OUTBUF:
            switch (toupper ((unsigned char) *v)) {
                case 'N': case 'U': o.outbuf = _IONBF; break;
                case 'L': o.outbuf = _IOLBF; break;
                case 'B': case 'F': o.outbuf = _IOFBF; break;
                default: rs_usage_error ("Invalid --outbuf setting -- specify N, L, or B.");
            }
            setvbuf (stdout, NULL, o.outbuf, BUFSIZ);
            break;
        case X_WRITE: case X_ONLY:
            o.write_batch = v;
            o.only_batch = opt->what == X_ONLY;
            break;
        case X_READ: o.read_batch = v; break;
        case X_ICONV:
            o.iconv = no ? NULL : v;
            break;
        case X_NOT:
            if (!no)
                rs_unsupported (name);
            break;
        case X_CRTIMES:
            if (!no)
                rs_usage_error ("This rsync does not support --crtimes (-N)");
            break;
        case X_VERSION:
            rs_print_version (stdout);
            fflush (stdout);
            rs_exit (0, NULL);
        case X_HELP:
            fputs (rs_help, stdout);
            fflush (stdout);
            rs_exit (0, NULL);
        case X_SERVER: o.server = 1; break;
        case X_SENDER: o.sender = 1; break;
        case X_DAEMON: rs_unsupported ("--daemon");
            break;
        case X_APPEND_VERIFY: o.append = 2; break;
        case X_INC: o.inc_recurse = !no; break;
        case X_H:
            rs_seen_h = !no;
            o.human = no ? 0 : o.human < 3 ? o.human + 1 : 3;
            break;
        case X_ACLS: o.acls = !no; if (!no) o.perms = 1; break;
        case X_XATTRS: o.xattrs = !no; break;
        case X_OLD_D: o.dirs = 3; break;
        case X_PARTIAL_DIR: o.partial_dir = *v ? v : NULL; break;
        case X_DELAY: o.delay_updates = !no; break;
        case X_DELTA: o.whole_file = no; break;
        case X_MUNGE: o.munge = !no; break;
        default: break;
    }
}

static void
rs_option_do (const rs_option *opt, const char *name, const char *v, int no)
{
    switch (opt->kind) {
        case A_ON:
            *(int *) (uintptr_t) opt->to = opt->neg == 2 ? no : no ? 0 : opt->what ? opt->what : 1;
            if (!strcmp (opt->name, "recursive"))
                o.recurse = no ? 0 : 2;
            break;
        case A_COUNT:
            if (no)
                *(int *) (uintptr_t) opt->to = 0;
            else
                ++*(int *) (uintptr_t) opt->to;
            break;
        case A_TEXT: *(const char **) (uintptr_t) opt->to = v; break;
        case A_INT: *(int *) (uintptr_t) opt->to = no ? 0 : rs_number (name, v); break;
        default: rs_option_special (opt, name, v, no);
    }
}

/* Read ARGV; what is no option goes to ARGS. */
static void
rs_parse (char **argv, int argc, rs_words *args)
{
    int only = 0;
    for (int i = 0; i < argc; i++) {
        char *w = argv[i];
        if (only || w[0] != '-' || !w[1]) {
            rs_word (args, w);
            continue;
        }
        if (w[1] == '-') {
            if (!w[2]) {
                only = 1;
                continue;
            }
            const char *name = w + 2, *eq = strchr (name, '=');
            size_t n = eq ? (size_t) (eq - name) : strlen (name);
            const rs_option *opt = NULL;
            int no = 0;
            for (int pass = 0; pass < 2 && !opt; pass++) {
                if (pass) {
                    if (n < 4 || strncmp (name, "no-", 3))
                        break;
                    name += 3;
                    n -= 3;
                    no = 1;
                }
                for (size_t k = 0; k < RS_OPTIONS && !opt; k++) {
                    const rs_option *c = &rs_options[k];
                    if (no ? !c->neg : c->neg == 2)
                        continue;
                    if ((strlen (c->name) == n && !strncmp (c->name, name, n) && (no || n > 1))
                        || (no && n == 1 && c->c && *name == c->c))
                        opt = c;
                }
            }
            if (!opt)
                rs_usage_error ("%s: unknown option", w);
            int takes = opt->arg && !no;
            if (eq && !takes)
                rs_usage_error ("%s: option does not take an argument", w);
            const char *v = eq ? eq + 1 : NULL;
            if (takes && !v) {
                if (i + 1 >= argc)
                    rs_usage_error ("%s: missing argument", w);
                v = argv[++i];
            }
            /* A null entry marks where the replay option belongs. Filter
               rules are expanded separately so the script is self-contained. */
            if (opt->what == X_WRITE || opt->what == X_ONLY)
                rs_word (&o.batch_args, NULL);
            else if ((opt->what < X_EXCLUDE || opt->what > X_FILTER) && strcmp (opt->name, "files-from")) {
                rs_word (&o.batch_args, w);
                if (takes && !eq)
                    rs_word (&o.batch_args, argv[i]);
            }
            char *shown = rs_fmt ("--%s%s", no ? "no-" : "", opt->name);
            rs_option_do (opt, shown, v, no);
            free (shown);
            continue;
        }
        int start = i;
        char *shorts = rs_dup (w), *out = shorts + 1;
        for (char *p = w + 1; *p; p++) {
            const rs_option *opt = NULL;
            for (size_t k = 0; k < RS_OPTIONS && !opt; k++)
                if (rs_options[k].c == *p)
                    opt = &rs_options[k];
            char shown[3] = { '-', *p, 0 };
            if (!opt)
                rs_usage_error ("-%c: unknown option", *p);
            if (!opt->arg) {
                if (*p != 'F')
                    *out++ = *p;
                rs_option_do (opt, shown, NULL, 0);
                continue;
            }
            const char *v = p + 1;
            if (*v == '=')
                v++;
            if (!*v) {
                if (i + 1 >= argc)
                    rs_usage_error ("-%c: missing argument", *p);
                v = argv[++i];
            }
            if (*p != 'f') {
                strcpy (out, p);
                out += strlen (p);
            } else
                start = i;
            if (*p == 'e' && o.server)
                o.client_info = v;
            else {
                char *name = rs_fmt ("--%s", opt->name);
                rs_option_do (opt, name, v, 0);
                free (name);
            }
            break;
        }
        *out = 0;
        if (out > shorts + 1)
            rs_word (&o.batch_args, shorts);
        if (i != start)
            rs_word (&o.batch_args, argv[i]);
    }
}

static void
rs_filters_from_options (void)
{
    for (int i = 0; i < rs_filter_words.n; i++) {
        const char *w = rs_filter_words.v[i], *v = w + 1;
        switch (*w) {
            case '-': rs_rule_old (&rs_filters, v, strlen (v), 0, NULL); break;
            case '+': rs_rule_old (&rs_filters, v, strlen (v), F_INCLUDE, NULL); break;
            case 'x': rs_rules_file (&rs_filters, v, 0, NULL, 1); break;
            case 'i': rs_rules_file (&rs_filters, v, F_INCLUDE, NULL, 1); break;
            default: rs_rule_parse (&rs_filters, v, strlen (v), 0, NULL);
        }
    }
}

/* A checksum list "a" or "a,b": for the blocks and files, and for -c. */
static void
rs_checksum_choice (void)
{
    const char *v = o.checksum_name;
    if (!v)
        return;
    const char *comma = strchr (v, ',');
    size_t n = comma ? (size_t) (comma - v) : strlen (v);
    if (n == 4 && !strncasecmp (v, "auto", 4) && !comma) {
        o.checksum_name = NULL;
        return;
    }
    o.sum_file = rs_hash_find (v, n);
    if (o.sum_file == CS_AUTO) {
        rs_msg (M_ERROR, "unknown checksum name: %.*s\n", (int) n, v);
        rs_exit (RX_UNSUPPORTED, "checksum.c(157)");
    }
    o.sum_flist = o.sum_file;
    if (comma) {
        o.sum_flist = rs_hash_find (comma + 1, strlen (comma + 1));
        if (o.sum_flist == CS_AUTO) {
            rs_msg (M_ERROR, "unknown checksum name: %s\n", comma + 1);
            rs_exit (RX_UNSUPPORTED, "checksum.c(157)");
        }
    }
    if (o.sum_flist == CS_NONE)
        o.checksum = 0;
    if (o.sum_file == CS_NONE)
        o.whole_file = 1;
}

static const struct { const char *name; int kind; } rs_zips[] = {
    { "zstd", ZC_ZSTD }, { "lz4", ZC_LZ4 }, { "zlibx", ZC_ZLIBX }, { "zlib", ZC_ZLIB }, { "none", ZC_NONE }
};

static int
rs_zip_find (const char *name, size_t n)
{
    for (size_t i = 0; i < sizeof rs_zips / sizeof *rs_zips; i++)
        if (strlen (rs_zips[i].name) == n && !strncasecmp (rs_zips[i].name, name, n))
            return rs_zips[i].kind;
    return ZC_AUTO;
}

/* Make sense of the options as a whole. */
static void
rs_settle (void)
{
    if (o.protocol && (o.protocol < RS_PROTOCOL_MIN || o.protocol > RS_PROTOCOL)) {
        if (o.protocol >= 20 && o.protocol < RS_PROTOCOL_MIN)
            rs_usage_error ("--protocol=%d is not supported; this rsync speaks 30 to 32", o.protocol);
        rs_msg (M_ERROR, "protocol version mismatch -- is your shell clean?\n");
        rs_msg (M_ERROR, "(see the rsync manpage for an explanation)\n");
        rs_exit (RX_PROTOCOL, "compat.c(625)");
    }
    if (o.iconv && !strcmp (o.iconv, "-"))
        o.iconv = NULL;
    if (o.read_batch && o.write_batch)
        rs_usage_error ("--write-batch and --read-batch can not be used together");
    if (o.read_batch && o.files_from)
        rs_usage_error ("--read-batch cannot be used with --files-from");
    if (o.server && o.only_batch && !o.sender) {
        o.write_batch = NULL;           /* only the client opens the file */
        o.remove_source = 0;
    }
    if (o.server && (o.read_batch || o.write_batch))
        rs_usage_error ("batch options are client options");
    if (o.dry_run) {
        o.write_batch = NULL;
        o.only_batch = 0;
    }
    if (rs_del_conflict)
        rs_usage_error ("You may not combine multiple --delete-WHEN options.");
    if (rs_del_given && !o.del) {
        o.del = DEL_DURING;
        rs_del_plain = 1;
    }
    if (o.files_from && o.recurse != 2)
        o.recurse = 0;                  /* -a does not bring it then */
    if (o.del && !o.recurse && o.dirs <= 0 && !(o.files_from)) {
        if (!o.server)
            rs_usage_error ("--delete does not work without --recursive (-r) or --dirs (-d).");
    }
    if (o.recurse)
        o.recurse = 1;
    if (o.files_from) {
        if (o.relative < 0) o.relative = 1;
        if (o.dirs < 0) o.dirs = 1;
    }
    if (o.relative < 0) o.relative = 0;
    if (o.dirs < 0) o.dirs = 0;
    if (o.recurse || o.list_only) {
        if (!o.dirs) o.dirs = o.recurse ? 0 : 1;
    }
    if (o.del_missing)
        o.ignore_missing = 1;
    if (o.backup_dir) {
        char *d = rs_dup (*o.backup_dir ? o.backup_dir : ".");
        rs_clean_path (d, 0);
        o.backup_dir = d;
        o.backup = 1;
    }
    if (o.backup && !o.backup_dir)
        o.omit_dir_times = 1;
    if (!o.suffix)
        o.suffix = o.backup_dir ? "" : "~";
    if (strchr (o.suffix, '/'))
        rs_usage_error ("--suffix cannot contain slashes: %s", o.suffix);
    if (!*o.suffix && o.backup_dir && !strcmp (o.backup_dir, "."))
        rs_usage_error ("--suffix cannot be empty when --backup-dir is the same as the dest dir");
    if (!*o.suffix && !o.backup_dir)
        rs_usage_error ("--suffix cannot be empty %s", "without a --backup-dir");
    if (o.append) {
        if (o.whole_file > 0)
            rs_usage_error ("--append cannot be used with --whole-file");
        o.inplace = 1;
        o.whole_file = 0;
    }
    if (o.delay_updates && !o.partial_dir)
        o.partial_dir = ".~tmp~";
    else if (o.partial && !o.partial_dir && !o.inplace) {
        const char *e = getenv ("RSYNC_PARTIAL_DIR");
        if (e && *e)
            o.partial_dir = rs_dup (e);
    }
    if (o.inplace) {
        if (o.partial_dir)
            rs_usage_error ("--%s cannot be used with --%s", o.append ? "append" : "inplace",
                            o.delay_updates ? "delay-updates" : "partial-dir");
        o.partial = 1;                  /* what is written stays written */
    } else if (o.partial_dir) {
        char *d = rs_dup (o.partial_dir);
        rs_clean_path (d, 0);
        if (!strcmp (d, "."))
            o.partial_dir = NULL;
        else {
            o.partial_dir = d;
            if (*d != '/' && !o.server) {
                char *r = rs_fmt ("%s/", d);
                rs_rule_add (&rs_filters, r, strlen (r), F_PERISHABLE, NULL);
                free (r);
            }
        }
        o.partial = 1;
    }
    if (o.compress_name) {
        size_t n = strlen (o.compress_name);
        if (strcasecmp (o.compress_name, "auto")) {
            o.compress_kind = rs_zip_find (o.compress_name, n);
            if (o.compress_kind == ZC_AUTO) {
                rs_msg (M_ERROR, "unknown compress name: %s\n", o.compress_name);
                rs_exit (RX_UNSUPPORTED, "compat.c(190)");
            }
            if (o.compress_kind == ZC_NONE)
                o.compress = 0;
        }
    } else if (o.compress > 1)
        o.compress_kind = ZC_ZLIBX;
    if (o.compress && o.compress_kind == ZC_AUTO && o.compress_level != INT_MIN && o.compress_level == 0)
        o.compress = 0;
    rs_checksum_choice ();
    if (o.write_batch && ((o.sum_file != CS_AUTO && o.sum_file != CS_MD5)
        || (o.sum_flist != CS_AUTO && o.sum_flist != CS_MD5)
        || (o.compress && o.compress_kind != ZC_AUTO && o.compress_kind != ZC_ZLIB)))
        rs_unsupported ("the selected checksum or compression for batch files");
    if (o.super < 0)
        o.super = rs_am_root;
    if (o.links < 0) o.links = 0;
    if (o.max_delete < 0 && o.max_delete != INT_MIN)
        o.max_delete = 0;
    if (o.timeout < 0) o.timeout = 0;
    if (o.itemize && !o.server)
        o.out_format = o.out_format ? o.out_format : "%i %n%L";
    /* the levels that -v brings, unless --info says otherwise */
    int level = o.quiet ? 0 : o.verbose;
    if (!o.server || !o.info_said[I_NONREG]) {
        char *s = NULL;
        rs_info_set ("nonreg", 1);
        if (level >= 1) rs_info_set ("copy,del,flist,misc,name,stats,symsafe", 1);
        if (level >= 2) rs_info_set ("backup,misc2,mount,name2,remove,skip", 1);
        free (s);
    }
    if (o.info[I_PROGRESS] == 1) {
        rs_info_set (o.out_format ? "flist2" : "flist2,name", 1);
    }
    if (o.stats && !o.info_said[I_STATS])
        rs_info_set (o.verbose > 1 ? "stats3" : "stats2", 0);
    if (o.info[I_NAME] && !o.out_format && !o.server)
        o.out_format = "%n%L";
    if (o.quiet)
        memset (o.info, 0, sizeof o.info);
    if (!o.server && (o.info[I_PROGRESS]))
        setvbuf (stdout, NULL, _IOLBF, BUFSIZ);
}

static void
rs_defaults (void)
{
    memset (&o, 0, sizeof o);
    o.iconv = getenv ("RSYNC_ICONV");
    o.relative = o.dirs = -1;
    o.implied_dirs = 1;
    o.super = -1;
    o.whole_file = -1;
    o.max_size = o.min_size = -1;
    o.max_delete = INT_MIN;
    o.compress_level = INT_MIN;
    o.compress_kind = ZC_AUTO;
    o.sum_file = o.sum_flist = CS_AUTO;
    o.inc_recurse = 1;
    o.human = 1;
    o.blocking_io = -1;
    o.old_args = -1;
    o.secluded = -1;
    o.stderr_mode = 'e';
}

/* ----- the command line of the other side ----- */

/* Quote a word for the remote shell. Names keep their wildcards, which that
   shell is meant to expand; values of options do not. */
static char *
rs_quote (const char *prefix, const char *s, int is_name)
{
    rs_buf b = { 0 };
    rs_adds (&b, prefix);
    if (o.old_args > 0 && is_name) {
        rs_adds (&b, s);
        return b.d;
    }
    if (is_name && *s == '-')
        rs_adds (&b, "./");
    if (is_name == 2 && *s == '~' && (!s[1] || s[1] == '/') && !strpbrk (s, "/"))
        rs_adds (&b, "");
    for (; *s; s++) {
        if (strchr ("!#$&;|<>(){}\"'` \t\n\r\\", *s) || (!is_name && strchr ("*?[]", *s)))
            rs_adds (&b, "\\");
        rs_add (&b, s, 1);
    }
    if (!b.d)
        rs_adds (&b, "");
    return b.d;
}

static int rs_ask_inc;                  /* the list may come in pieces */

/* The options for the server, unquoted: those that matter to its side. */
static void
rs_server_args (rs_words *w)
{
    rs_buf b = { 0 };
    int send = rs_role == ROLE_SENDER;  /* what this side is */
    rs_word (w, rs_dup ("--server"));
    if (!send)
        rs_word (w, rs_dup ("--sender"));
#define L(cond, c) do { if (cond) rs_adds (&b, c); } while (0)
    rs_adds (&b, "-");
    L (o.secluded > 0, "s");
    for (int i = 0; i < o.verbose; i++)
        rs_adds (&b, "v");
    L (o.quiet, "q");
    L (o.backup, "b");
    L (o.update, "u");
    L (o.dry_run && !o.only_batch, "n");
    L (o.links, "l");
    L (o.prune && send, "m");
    L (o.omit_dir_times && send && !(o.backup && !o.backup_dir), "O");
    L (o.omit_link_times && send, "J");
    for (int i = 0; i < o.fuzzy && send && i < (o.dests.n ? 2 : 1); i++)
        rs_adds (&b, "y");
    L (o.copy_links && !send, "L");
    L (o.copy_dirlinks && !send, "k");
    L (o.keep_dirlinks && send, "K");
    L (o.whole_file > 0, "W");
    L (o.hard_links, "H");
    L (o.owner, "o");
    L (o.group, "g");
    L (o.devices, "D");
    L (o.times, "t");
    for (int i = 0; i < o.atimes && i < 2; i++)
        rs_adds (&b, "U");
    L (o.perms, "p");
    L (o.executability && !o.perms && send, "E");
    L (o.acls, "A");
    L (o.xattrs, "X");
    L (o.recurse, "r");
    L (o.dirs && !o.recurse && !o.files_from, "d");
    L (o.checksum, "c");
    L (o.cvs, "C");
    L (o.ignore_times, "I");
    L (o.relative, "R");
    for (int i = 0; i < o.one_fs && i < 2; i++)
        rs_adds (&b, "x");
    L (o.sparse, "S");
    L (o.compress && (o.compress_kind == ZC_AUTO || o.compress_kind == ZC_ZLIB), "z");
    rs_adds (&b, "e.");
    if (rs_ask_inc)
        rs_adds (&b, "i");
    rs_adds (&b, "LsfxCIvu");
#undef L
    rs_word (w, b.d);
#define A(cond, ...) do { if (cond) rs_word (w, rs_fmt (__VA_ARGS__)); } while (0)
    if (o.iconv) {
        const char *comma = strchr (o.iconv, ',');
        A (1, "--iconv=%s", comma ? comma + 1 : o.iconv);
    }
    if (send) {
        /* what the server has to tell this side about each file */
        const char *i = o.out_format ? strstr (o.out_format, "%i") : NULL;
        A (i && (o.itemize > 1 || strstr (o.out_format, "%i%I")), "--log-format=%%i%%I");
        A (i && !(o.itemize > 1 || strstr (o.out_format, "%i%I")), "--log-format=%%i");
        A (!i && o.out_format && !(o.verbose && !strcmp (o.out_format, "%n%L")), "--log-format=X");
    }
    A (o.only_batch && send, "--only-write-batch=X");
    A (o.block_size, "-B%d", o.block_size);
    A (o.timeout, "--timeout=%d", o.timeout);
    A (o.bwlimit, "--bwlimit=%lld", (long long) ((o.bwlimit + 512) / 1024));
    A (o.backup && (o.backup_dir ? *o.suffix : strcmp (o.suffix, "~")), "--suffix=%s", o.suffix);
    if (o.backup_dir) {
        A (1, "--backup-dir");
        A (1, "%s", o.backup_dir);
    }
    if (send) {
        static const char *const when[] = { "", "before", "during", "delay", "after" };
        A (o.stats, "--stats");
        A (o.max_delete != INT_MIN, "--max-delete=%d", o.max_delete > 0 ? o.max_delete : -1);
        A (o.min_size >= 0, "--min-size=%lld", (long long) o.min_size);
        A (o.max_size >= 0, "--max-size=%lld", (long long) o.max_size);
        if (o.partial_dir && !(o.delay_updates && !strcmp (o.partial_dir, ".~tmp~"))) {
            A (1, "--partial-dir");
            A (1, "%s", o.partial_dir);
        }
        A (o.delay_updates, "--delay-updates");
        A (o.partial && !o.partial_dir && !o.inplace, "--partial");
        A (o.del && !o.recurse, "--no-r");
        A (o.del && rs_del_plain && !o.del_excluded, "--delete");
        A (o.del && !rs_del_plain, "--delete-%s", when[o.del]);
        A (o.del_excluded, "--delete-excluded");
        A (o.force, "--force");
        A (o.super && !rs_am_root, "--super");
        A (o.size_only, "--size-only");
        A (o.existing, "--existing");
        A (o.ignore_existing, "--ignore-existing");
        A (o.modify_window, "--modify-window=%d", o.modify_window);
        if (o.usermap) A (1, "--usermap=%s", o.usermap->pattern);
        if (o.groupmap) A (1, "--groupmap=%s", o.groupmap->pattern);
        if (o.temp_dir) {
            A (1, "--temp-dir");
            A (1, "%s", o.temp_dir);
        }
        for (int i = 0; i < o.dests.n; i++) {
            A (1, "%s", o.dest_kind == DEST_COMPARE ? "--compare-dest" : o.dest_kind == DEST_COPY ? "--copy-dest" : "--link-dest");
            A (1, "%s", o.dests.v[i]);
        }
        A (o.mkpath, "--mkpath");
        A (o.fsync, "--fsync");
        A (o.preallocate, "--preallocate");
        A (o.drop_devices, "--drop-D");
    } else {
        A (o.skip_compress, "--skip-compress=%s", o.skip_compress ? o.skip_compress : "");
        A (o.ignore_missing && !o.del_missing, "--ignore-missing-args");
    }
    A (o.del_missing, "--delete-missing-args");
    A (o.ignore_errors, "--ignore-errors");
    A (o.devices && !o.specials, "--no-specials");
    A (o.specials && !o.devices, "--specials");
    A (o.numeric_ids, "--numeric-ids");
    A (o.copy_unsafe, "--copy-unsafe-links");
    A (o.safe_links, "--safe-links");
    A (o.open_noatime, "--open-noatime");
    A (o.compress_level != INT_MIN, "--compress-level=%d", o.compress_level);
    A (o.compress && o.compress_kind == ZC_ZLIBX, "--new-compress");
    A (o.compress && o.compress_kind == ZC_ZLIB, "--old-compress");
    A (o.compress && o.compress_kind != ZC_AUTO && o.compress_kind != ZC_ZLIB && o.compress_kind != ZC_ZLIBX,
       "--compress-choice=%s", o.compress_name);
    A (o.checksum_name, "--checksum-choice=%s", o.checksum_name ? o.checksum_name : "");
    A (o.have_seed, "--checksum-seed=%d", (int) o.seed);
    A (o.inplace && !o.append, "--inplace");
    A (o.append, "--append");
    A (o.append > 1, "--append");
    A (o.remove_source, "--remove-source-files");
    A (o.list_only, "--list-only");
    A (o.stderr_mode == 'a', "--msgs2stderr");
    /* --info words that the other side has output for */
    b = (rs_buf) { 0 };
    int all = 1;
    for (int i = 0; i < I_COUNT; i++)
        all &= o.info_said[i];
    A (all, "--info=ALL%s", o.info[I_NAME] == 1 ? "" : o.info[I_NAME] ? "2" : "0");
    for (int i = 0; i < I_COUNT; i++) {
        int theirs = i == I_MISC || i == I_NAME || i == I_FLIST ? 1
                     : i == I_REMOVE || i == I_NONREG || i == I_MOUNT ? !send
                     : i == I_BACKUP || i == I_COPY || i == I_DEL || i == I_SKIP || i == I_SYMSAFE ? send : 0;
        if (i == I_SYMSAFE || i == I_MOUNT || i == I_NONREG)
            theirs = !send;
        theirs |= i == I_STATS && !o.stats;
        if (theirs && o.info_said[i] && !all) {
            rs_adds (&b, b.n ? "," : "--info=");
            rs_adds (&b, rs_info_words[i].name);
            char t[8];
            snprintf (t, sizeof t, "%s", o.info[i] == 1 ? "" : o.info[i] > 2 ? "3" : o.info[i] ? "2" : "0");
            rs_adds (&b, t);
        }
    }
    if (b.n)
        rs_word (w, b.d);
    if (o.files_from && !send) {
        const char *colon = strchr (o.files_from, ':');
        const char *slash = strchr (o.files_from, '/');
        if (colon && (!slash || colon < slash)) {
            A (1, "--files-from");
            A (1, "%s", colon + 1);
            A (o.from0, "--from0");
        } else {
            A (1, "--files-from=-");
            A (1, "--from0");
        }
    } else if (o.files_from) {
        const char *colon = strchr (o.files_from, ':'), *slash = strchr (o.files_from, '/');
        if (colon && (!slash || colon < slash)) {
            A (1, "--files-from");
            A (1, "%s", colon + 1);
            A (o.from0, "--from0");
        }
    }
    A (o.files_from && !o.relative && (!send || strchr (o.files_from, ':')), "--no-relative");
    A (o.relative && !o.implied_dirs, "--no-implied-dirs");
    for (int i = 0; i < o.remote_opts.n; i++)
        rs_word (w, rs_dup (o.remote_opts.v[i]));
#undef A
}

#endif
