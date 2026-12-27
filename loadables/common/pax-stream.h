/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_PAX_STREAM_H
#define BASHOS_PAX_STREAM_H
#include <stdio.h>
#include <time.h>
#include <sys/stat.h>
/* tar --transform=s/REGEX/REPLACEMENT/[FLAGS][;s/...]: GNU tar's sed-style
   rewrite of member names (flag r), symlink targets (s) and hardlink
   targets (h), applied in order. bashos_pax_xform_add reports a bad
   expression with GNU's message and returns -1. */
struct bashos_pax_xform;
int bashos_pax_xform_add(struct bashos_pax_xform **, const char *expr);
void bashos_pax_xform_free(struct bashos_pax_xform **);
struct pax_owner_filter;
/* tar's -C directories on -t, -x and -d, when one comes after a member
   operand. v[0] is the starting directory (fd open); each other one is
   relative to the one before and is opened (fd, -1 until then) when a member
   is first read there, as GNU tar does. top_fd: the --one-top-level
   directory made in it, or -1. The caller closes the descriptors. */
struct bashos_pax_dir { const char *name; int fd, top_fd; };
struct bashos_pax_dirs { struct bashos_pax_dir *v; size_t current; };
/* Per-pattern flags for an exclusion list. */
#define BASHOS_PAX_EXCLUDE_ANCHORED 1
#define BASHOS_PAX_EXCLUDE_LITERAL 2

/* A validated pass over a seekable tar archive. END follows the last
   complete member. For --delete, copy the intervals between removed
   members to KEEP, including any extension headers that belong to them. */
struct bashos_pax_scan {
    FILE *keep;
    struct bashos_pax_write_context *update;
    off_t size, end, copied, first_drop;
    int dropped, missing, extended;
    int format, posix;
};
int bashos_pax_copy_span(FILE *, FILE *, off_t, off_t);

/* tar: how its listings and questions look, for reading and writing alike;
   bashos_pax_style is NULL for pax. */
struct bashos_pax_style {
    FILE *out;                  /* the listing: stdout, stderr or --index-file */
    int full_time, utc;         /* --full-time, --utc */
    int date_width;
    int block_number;           /* -R: "block N: " before each line */
    long long base;             /* blocks before the ones read now (-W) */
    const unsigned long long *written;   /* bytes archived, when ftello cannot say */
    unsigned char quote[32];    /* --quote-chars, a bit for each byte */
    int confirm;                /* -w */
    int tty;                    /* where the answers come from */
    const char *label;          /* -V when reading: the label asked for */
    const char *start;          /* -K: the member to begin at */
    int label_only;             /* --test-label: stop at the first member */
    int seek_fd;                /* the archive's descriptor when it is counted, or 0 */
    void (*touch)(long long block);      /* a scan has read this block */
    void (*closing)(void);      /* before the line that ends a failed run */
    int backup;                 /* --backup: BOS_BACKUP_..., 0 for none */
    const char *backup_suffix;
    char *backup_from, *backup_to;      /* the last file renamed */
    int aborted;                /* the reason has been given: no more messages */
    int volumes;                /* -M: labels end in " Volume N" */
    int fatal;                  /* the archive could not be read to its end */
    char *found_label;          /* the archive's label, malloc'd */
};
extern struct bashos_pax_style *bashos_pax_style;
/* -w: whether to do ACTION ("add", "extract") to NAME. */
/* tar --backup: rename NAME, unless it is absent or a directory. SHOW: say
   so on the listing. Returns -1 (reported) when it cannot be renamed. */
int bashos_pax_backup(const char *name, int show);
int bashos_pax_confirm(const char *action, const char *name);

struct bashos_pax_read_options {
    const struct pax_owner_filter *owners;
    /* stream: read as from a pipe, though it is a file. fatal: set when the
       archive is cut short, which ends tar. */
    int stream, *fatal;
    int quiet_end;              /* leave the closing line to the caller */
    int extract, verbose, tar_mode, to_stdout, preserve;
    /* same_owner: chown each extracted member to the archived owner (GNU
       tar's default for root, --same-owner; pax -p o). numeric_owner: use
       the archived uid/gid even when the archived user/group names exist. */
    int same_owner, numeric_owner;
    unsigned strip;
    const char *top_level;
    const char **members;
    size_t count;
    /* Parallel to members. 1 when that name followed --no-anchored.
       NULL means every name is anchored. */
    const unsigned char *member_unanchored;
    /* Parallel to members. 1 when that name followed --wildcards.
       NULL means every name uses the wildcards flag. */
    const unsigned char *member_wildcards;
    /* NULL, or the -C directories, with member_dirs (parallel to members)
       the index of the one that each operand's members are read in. */
    struct bashos_pax_dirs *dirs;
    const size_t *member_dirs;
    /* When set, counts members that could not be created while the rest of
       the archive was still extracted. */
    int *member_errors;
    /* --exclude=PATTERN skips matching members (as on create); with
       wildcards, member operands are fnmatch patterns (tar --wildcards). */
    const char **excludes;
    size_t nexcludes;
    /* Parallel to excludes (NULL: none): 1 for a pattern given after
       tar --anchored, which matches only from the start of the name. */
    const unsigned char *exclude_anchored;
    int wildcards, no_match_slash, no_recurse, ignore_case;
    /* absolute_names (tar -P): extract absolute names as they are;
       otherwise a leading '/' is removed, with GNU's warning. */
    int absolute_names;
    struct bashos_pax_xform *xforms;
    /* acls (tar --acls): restore SCHILY.acl.access/default records. */
    int acls, xattrs;
    /* to_command (tar --to-command): pipe each regular member to this
       /bin/sh command with GNU's TAR_* variables; archive is TAR_ARCHIVE. */
    const char *to_command, *archive;
    int ignore_command_error;
    /* compare (tar -d/--diff): compare each member with the file system
       instead of extracting it, printing GNU tar's "NAME: Mode differs"
       lines on stdout and counting them in *differences (a missing file
       counts too, after its warning). dereference (tar -h) compares what
       a symlink points to. */
    int compare, verify, dereference;
    int *differences;
    struct bashos_pax_scan *scan;
    /* incremental (tar -G, or -g on list/extract): a directory member's
       dumpdir (GNU 'D' members, GNU.dumpdir records) is printed by a
       listing with verbose > 1; extraction applies its renames (R/T/X)
       and deletes what the directory holds that the dumpdir does not name
       ("Deleting 'NAME'" when verbose). */
    int incremental;
    /* newer_set (tar -N/--newer-mtime on list/extract): only members whose
       modification time is not older than newer_sec.newer_nsec. */
    int newer_set;
    time_t newer_sec;
    long newer_nsec;
    /* pax_mode (the pax command): member operands are fnmatch patterns
       matched before -s; complement (-c) selects what they do not match;
       first_match (-n) lets each pattern select one member (and, for a
       directory, what lies under it); keep_old (-k) keeps existing files;
       update (-u) keeps existing files at least as new as the member;
       verbose lists in ls -l form, and on extract names each member on
       stderr; both end with pax's summary line. */
    int pax_mode, complement, first_match, keep_old, update, fresh_mtime;
    /* occurrence (tar --occurrence=N): a member operand selects only the
       Nth member it matches; 0 selects them all. */
    unsigned long long occurrence;
    /* For that summary: the format's name (ustar when NULL), the bytes
       read when the caller knows them, and the archive's size plus one
       (0 when unknown). */
    const char *format_name;
    unsigned long long read_bytes, archive_size;
    /* tar -i/--ignore-zeros: zero blocks do not end the archive. */
    int ignore_zeros;
    int quiet_lone_zero;
    /* tar --overwrite: write into an existing regular file (its other hard
       links keep seeing the same data) instead of replacing it. */
    int overwrite;
    /* tar --keep-directory-symlink: a directory member whose name is an
       existing symlink follows it rather than replacing it. */
    int keep_directory_symlink;
    /* tar: what happens to a name that is there already (BASHOS_TAR_OLD_*;
       0 replaces it). recursive_unlink: a directory in the way goes with
       all it holds. warn_existing: name each file that is passed over;
       quiet_newer: say nothing of one that is newer than the member. */
    int old_files, recursive_unlink, warn_existing, quiet_newer;
    const struct pax_keyword *keywords;   /* tar --pax-option */
    int quiet_keyword;   /* tar: say nothing of unknown records in a pax header */
    /* pax -T: only members whose modification time lies in [trange_lo,
       trange_hi] (each bound only when its _set flag is on). */
    int trange_lo_set, trange_hi_set;
    time_t trange_lo, trange_hi;
    /* tar --quoting-style: how listed names are written
       (BASHOS_QUOTE_*; literal for pax). */
    int quoting;
    /* tar --show-transformed-names: -xv shows names after the rewrite. */
    int show_transformed_names;
    /* tar --show-omitted-dirs: "NAME: Omitting" on stderr for each
       directory member that is not selected. */
    int show_omitted_dirs;
    /* pax -i: ask on /dev/tty before each selected member. */
    int interactive;
    /* tar --xattrs-include / --xattrs-exclude (globs on the attribute name). */
    const char **xattr_include, **xattr_exclude;
    size_t nxattr_include, nxattr_exclude;
};
enum { BASHOS_TAR_OLD_REPLACE = 0, BASHOS_TAR_OLD_KEEP, BASHOS_TAR_OLD_SKIP, BASHOS_TAR_OLD_KEEP_NEWER,
       BASHOS_TAR_OLD_UNLINK_FIRST, BASHOS_TAR_OLD_KEEP_DIR };
/* The shell styles come last: tar_quote takes every style from
   BASHOS_QUOTE_SHELL on as one of them. */
enum { BASHOS_QUOTE_LITERAL = 0, BASHOS_QUOTE_ESCAPE, BASHOS_QUOTE_C, BASHOS_QUOTE_C_MAYBE,
       BASHOS_QUOTE_LOCALE, BASHOS_QUOTE_CLOCALE, BASHOS_QUOTE_SHELL, BASHOS_QUOTE_SHELL_ALWAYS, BASHOS_QUOTE_SHELL_ESCAPE, BASHOS_QUOTE_SHELL_ESCAPE_ALWAYS };
/* NAME as GNU tar shows it at the start of a message, in QUOTING style.
   Good until the next call but three. */
const char *bashos_pax_tar_name(const char *name, int quoting);
int bashos_pax_read(FILE *, const struct bashos_pax_read_options *);
struct pax_exclude_rule;
struct bashos_pax_archived;
struct bashos_pax_hardlink;
#define PAX_LINK_BUCKETS 4096
/* Archive formats a writer can produce (tar --format, pax -x). DEFAULT is
   ustar with pax extended headers only for what ustar cannot hold (also
   tar --format=ustar|posix|pax); GNU and OLDGNU use GNU tar's magic and
   ././@LongLink records for long names; V7 has no magic, owner names or
   special files, and names of at most 99 bytes. */
enum { BASHOS_PAX_FMT_DEFAULT = 0, BASHOS_PAX_FMT_GNU, BASHOS_PAX_FMT_OLDGNU, BASHOS_PAX_FMT_V7 };
/* Zero-initialize once per output archive and clear on every exit path. */
struct bashos_pax_write_context {
    const struct pax_owner_filter *owners;
    struct bashos_pax_hardlink **links;   /* by inode, PAX_LINK_BUCKETS lists */
    int many_names;
    int omit_dirs, no_recurse, hard_dereference, override_mtime, clamp_mtime, reset_atime;
    time_t mtime;
    long mtime_nsec;
    /* -o uid:= gid:= uname:= gname:= (tar --owner/--group/--numeric-owner) */
    struct pax_keyword *keywords;
    int global_written;
    /* --pax-option exthdr.name= / globexthdr.name=: the names given to
       extended header blocks (%d %f %p %n %% expanded); NULL: built in. */
    char *exthdr_name, *globexthdr_name;
    time_t exthdr_mtime, globexthdr_mtime;   /* when has_* is set */
    int has_exthdr_mtime, has_globexthdr_mtime;
    int failed_option;   /* an option was wrong; the work goes on, the status is 2 */
    unsigned long long global_seq;
    struct pax_owner_map *owner_map, *group_map;
    int override_uid, override_gid, set_uname, set_gname, numeric_owner;
    unsigned long long uid, gid;
    const struct bos_mode_change *mode_changes;   /* tar --mode, or NULL */
    mode_t mode_umask;
    char uname[256], gname[256];
    /* -o exclude:=PATTERN (tar --exclude): unanchored fnmatch on member
       names; exclude_anchored (parallel, NULL: none) marks the ones given
       as -o exclude-anchored:=PATTERN (after tar --anchored), matched only
       from the start of the name. */
    const char **excludes;
    size_t nexcludes;
    const unsigned char *exclude_anchored;
    /* -o sort:=name: directory entries in byte order */
    int sort_names, show_transformed_names;
    struct pax_exclude_rule *rule_files, *local_patterns;
    struct bashos_pax_xform *xforms;
    /* strip_slash (tar without -P): store names without their leading '/' */
    int strip_slash;
    /* sparse (tar -S): files with holes become GNU PAX 1.0 sparse members */
    int sparse;
    /* tar --sparse-version=MAJOR.MINOR for posix archives */
    int sparse_set;
    unsigned long long sparse_major, sparse_minor;
    /* acls (tar --acls): store POSIX ACLs as SCHILY.acl.* records */
    int acls, xattrs;
    /* update (pax -u, tar -u): skip files no newer than their archived copy */
    int update;
    /* dereference (pax -L, tar -h): archive what symlinks point to;
       dereference_operands (pax -H): only for the named operands */
    int dereference, dereference_operands;
    /* format: BASHOS_PAX_FMT_* */
    int format;
    struct bashos_pax_archived **archived;
    /* newer_set (tar -N/--newer/--newer-mtime): a non-directory whose
       modification time (or, with newer_ctime, status-change time) is
       older than newer_sec.newer_nsec is left out; directories are kept. */
    int newer_set, newer_ctime;
    time_t newer_sec;
    long newer_nsec;
    /* verbose_out (tar -v): each member's name, as archived, is printed
       there; a member -N leaves out is reported "file is unchanged; not
       dumped" on stderr. */
    FILE *verbose_out;
    /* tar: -v count (2 gives the long line), --quoting-style for the
       names, and the listing's owner/size column width. */
    int verbose_level, quoting, ugswidth;
    /* incremental (tar -g/-G): GNU headers also carry atime and ctime. */
    int incremental;
    /* tar_words (tar): GNU tar's diagnostics ("NAME: Cannot stat: ..."). */
    int tar_words;
    /* pax -v: verbose_out names without tar's '/' after directories;
       written counts the members archived. */
    int pax_words;
    unsigned long long written;
    /* tar --format=ustar: a name or link target ustar cannot hold is an
       error (GNU's "not dumped") rather than a pax extended record.
       tar --format=posix: every member gets mtime, atime and ctime records
       with their fractions, as GNU tar writes them. */
    int strict_ustar, posix;
    /* tar: the archive being written, which is never stored in itself. */
    int self_set;
    const struct stat *stage;  /* sibling file holding a pending tar edit */
    /* tar: a file shrank or changed while it was read (status 1). */
    unsigned changed;
    /* tar --ignore-failed-read: an unreadable file is a warning only;
       quiet_failed_read (--warning=no-failed-read) leaves the warning out.
       quiet_cachedir (--warning=no-cachedir): no notice with -v for a
       directory that --exclude-tag-all leaves out. */
    int ignore_failed_read, quiet_failed_read, quiet_cachedir, quiet_xdev;
    /* tar: an ignore file could not be read; nothing more is stored. */
    int fatal;
    unsigned rule_groups;      /* ignore files read so far */
    /* tar --no-wildcards-match-slash: '*' in an --exclude stops at '/'. */
    int no_match_slash;
    /* strip_slash: the ".." prefixes already reported, as "M" or "H"
       (member names, hard link targets) then the prefix, NUL-separated. */
    char *dotdot_seen;
    size_t dotdot_len;
    /* pax -X: do not descend into a directory on another file system
       than the operand's; pax -T: the time range, on mtime or (trange_ctime)
       ctime, or both (trange_mtime too). */
    int one_fs, one_fs_have, trange_lo_set, trange_hi_set, trange_ctime, trange_mtime;
    dev_t one_fs_dev;
    time_t trange_lo, trange_hi;
    dev_t self_dev;
    ino_t self_ino;
    /* tar --xattrs-include / --xattrs-exclude. */
    const char *xattr_include[32];
    const char *xattr_exclude[32];
    size_t nxattr_include, nxattr_exclude;
    /* pax -i on -w. */
    int interactive;
    /* tar --remove-files: what has been stored, taken away by
       bashos_pax_remove_stored() once the archive is safe. cwd_moved: the
       working directory is another one than at the last member. */
    int remove_files, cwd_moved;
    struct bashos_pax_stored *stored;
    size_t nstored, cstored;
    int *stored_dirs;
    size_t nstored_dirs;
};
/* tar -j: copy IN to OUT through libbz2. Returns 0, or -1 (reported). */
int bashos_pax_bzip2(int in, int out, int encode);
/* tar -J: copy IN to OUT through liblzma. Returns 0, or -1 (reported). */
int bashos_pax_xz(int in, int out, int encode);
/* tar --zstd: copy IN to OUT through libzstd. Returns 0, or -1 (reported). */
int bashos_pax_zstd(int in, int out, int encode);
/* tar --use-compress-program: copy IN to OUT through PROGRAM. decode
   runs it with -d. Returns 0, or -1 (reported). */
int bashos_pax_program(int in, int out, const char *program, int decode);
/* The script ignores SIGPIPE: a closed pipe is then an error to report. */
int bashos_pax_pipe_ignored(void);
/* Position OUT (opened r+) at the end-of-archive marker for appending; with
   ctx->update also remember each member's name and time. Returns 0, -1, or
   -2 when the last member is cut short (reported; nothing may be added). */
int bashos_pax_seek_end(FILE *out, const char *archive, struct bashos_pax_write_context *ctx);
int bashos_pax_keywords(struct bashos_pax_write_context *, const char *spec);
int bashos_pax_owner_map(struct bashos_pax_write_context *, const char *path);
int bashos_pax_group_map(struct bashos_pax_write_context *, const char *path);
int bashos_pax_set_mtime(struct bashos_pax_write_context *, const char *seconds);
/* tar --format / pax -x NAME: BASHOS_PAX_FMT_*, or -1 for an unknown name. */
int bashos_pax_format(const char *name);
/* What a file named by --exclude-ignore, --exclude-vcs-ignores or
   --exclude-tag means. TAG_*: a directory that holds it is left out (ALL),
   or stored without its entries (UNDER) or with that file alone
   (CONTENTS); CACHEDIR: only if it starts with the cache signature. */
enum { BASHOS_PAX_IGNORE = 0, BASHOS_PAX_IGNORE_CVS, BASHOS_PAX_IGNORE_GIT, BASHOS_PAX_IGNORE_BZR,
       BASHOS_PAX_IGNORE_HG, BASHOS_PAX_TAG_ALL, BASHOS_PAX_TAG_CONTENTS, BASHOS_PAX_TAG_UNDER,
       BASHOS_PAX_TAG_CACHEDIR = 16 };
int bashos_pax_add_rule_file(struct bashos_pax_write_context *, const char *, int kind);
/* For directory PATH: BASHOS_PAX_TAG_CONTENTS or _UNDER with the tag's name
   in *TAG, after the notice of tar -v; else 0. */
int bashos_pax_tagged(const struct bashos_pax_write_context *, const char *path, const char **tag);
int bashos_pax_enter_dir(struct bashos_pax_write_context *, int dirfd);
void bashos_pax_leave_dir(struct bashos_pax_write_context *, struct pax_exclude_rule *previous);
/* tar -V: the archive's label, before its first member. */
int bashos_pax_write_label(FILE *, const char *label, struct bashos_pax_write_context *);
/* tar -l: name each stored file that has links which are not stored. */
void bashos_pax_missing_links(const struct bashos_pax_write_context *);
/* Remove the files stored so far, those that are still the same ones.
   Returns 0, or -1 when something is left (reported). */
int bashos_pax_remove_stored(struct bashos_pax_write_context *);
void bashos_pax_write_clear(struct bashos_pax_write_context *);
int bashos_pax_write_member_context(FILE *, const char *, struct bashos_pax_write_context *);
int bashos_pax_write_member(FILE *, const char *, int no_recurse);
/* tar -g/-G: directory PATH (ST from lstat) as a dumpdir member, DUMPDIR
   being LEN bytes of "Cname\0" records and their final NUL: a GNU 'D'
   member, or with the default (posix) format a directory with a
   GNU.dumpdir record. Returns 0, or 1 after a diagnostic. */
int bashos_pax_write_dumpdir(FILE *, const char *path, const struct stat *st,
                             const char *dumpdir, size_t len, struct bashos_pax_write_context *);
/* Whether --exclude patterns skip PATH; the member name PATH is stored
   under (transforms, leading '/' removed), malloc'd. */
int bashos_pax_excluded(const struct bashos_pax_write_context *, const char *path);
char *bashos_pax_member_name(const struct bashos_pax_write_context *, const char *path);
#endif
