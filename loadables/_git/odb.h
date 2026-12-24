/* SPDX-License-Identifier: MIT */
/* _git/odb.h — git objects: hashing, loose storage, and the object store.
 *
 * The lower half is the loose object format and the hashing that names an
 * object. The upper half is the store: one lookup across a repository's own
 * objects directory, its alternates, and every pack in them.
 *
 * Unless a function is marked silent, it reports its own failures with
 * builtin_error, in git's wording, so a caller only has to choose an exit
 * status.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_ODB_H
#define BASH_OS_GIT_ODB_H

#include <zlib.h>
#include <stddef.h>
#include <sys/types.h>
#include <stdint.h>

#include "idset.h"
#include "repo.h"

/* Object types, in the order git's object header names them. */
enum bgit_type { BGIT_BLOB, BGIT_TREE, BGIT_COMMIT, BGIT_TAG, BGIT_UNKNOWN };

/* "blob" / "tree" / "commit" / "tag", or "unknown". */
const char *bgit_type_name (enum bgit_type type);

/* 1 if NAME is one of git's four object types. */
int bgit_type_valid_name (const char *name);

/* 1 if NAME is acceptable as a `hash --literally` type: non-empty, and no
   control characters, spaces or DEL, which the object header cannot hold. */
int bgit_type_printable (const char *name);

/* 1 if S is non-empty and entirely hexadecimal. */
int bgit_all_hex (const char *s);

/* Format a 20-byte object id as 40 hex digits plus NUL. */
void bgit_sha_to_hex (const unsigned char *sha, char *out);

/* Parse 40 hex digits into a 20-byte object id. Returns 0, or -1 if HEX is
   not exactly 40 hexadecimal digits. */
int bgit_hex_to_sha (const char *hex, unsigned char *sha);

/* Parse the "<type> <size>\0" object header. Returns the offset of the
   payload, or -1 if the header is not one git would have written. Silent. */
long bgit_parse_header (const unsigned char *data, size_t len,
                        enum bgit_type *type, size_t *payload_size);

/* Hash through sha1dc. DIGEST always receives the canonical SHA-1; the
   return value is -1 when a collision attack was detected, so a caller can
   refuse to write the object. Silent. */
int bgit_sha1 (const unsigned char *data, size_t n, unsigned char digest[20]);

/* A range of an fd that was read, with the SHA-1 of the bytes the read
   returned. LEN is at most BGIT_FD_SPAN_MAX. */
#define BGIT_FD_SPAN_MAX 65536
struct bgit_fd_span {
    unsigned long long off;
    size_t len;
    unsigned char sha[20];
};

struct bgit_fd_spans {
    struct bgit_fd_span *v;
    size_t n, cap;
};

/* Record that BYTES were read from [OFF, OFF + N), split into spans of at
   most BGIT_FD_SPAN_MAX. Returns 0, or -1 when out of memory or the bytes
   carry a SHA-1 collision attack. Caller frees SPANS->v. Silent. */
int bgit_fd_spans_add (struct bgit_fd_spans *spans, unsigned long long off,
                       const void *bytes, size_t n);

/* Hash the first N bytes of FD, from offset 0. Same digest and collision
   result as bgit_sha1 over those bytes. The same single pass reads every
   recorded span (which may reach past N) and sets *CHANGED when one now
   holds bytes other than the ones recorded. SPANS is reordered. Silent.
   The file position is left where it was. */
int bgit_sha1_fd (int fd, unsigned long long n, unsigned char digest[20],
                  struct bgit_fd_spans *spans, int *changed);

/* The id an object of TYPE with this content has. Returns as bgit_sha1. */
int bgit_object_id (enum bgit_type type, const unsigned char *content,
                    size_t len, unsigned char digest[20]);

/* Deflate DATA into a malloc'd buffer, with LEVEL as in zlib. Caller frees *out.
   Silent. */
int bgit_deflate (const unsigned char *data, size_t n, int level,
                  unsigned char **out, size_t *out_len);

/* Read the loose object SHA (40 hex digits) from one objects directory.
   *out holds the object as stored, header included. Caller frees. Silent,
   since a caller usually tries several directories. */
int bgit_read_loose_at (const char *objects_dir, const char *sha,
                        unsigned char **out, size_t *out_len);

/* Write deflated bytes as a loose object under OBJECTS_DIR, atomically and
   mode 0444 as git does. An object already present is left alone. */
/* Many objects at once: after bgit_loose_hold those written are kept under
   temporary names, and bgit_loose_settle sees all of them onto the disk before
   any gets its own name. That is as safe as one after the other, without the
   wait for each. Until then none of them can be read. Settling returns -1 when
   an object could not be kept; without a hold it does nothing. Holding returns
   whether they were held before. */
int bgit_loose_hold (void);
int bgit_loose_settle (void);

/* The same, and the open file WITH, called NAME, is on the disk as well then: an
   index or a ref, which gets its own name only after this. */
int bgit_loose_settle_with (int with, const char *name);

/* MODE without what the umask takes away, for a file made by mkstemp. */
mode_t bgit_file_mode (mode_t mode);

int bgit_write_loose_at (const char *objects_dir, const char *sha,
                         const unsigned char *deflated, size_t dlen);

/* Build "<type> <len>\0<content>", hash it, and with DO_WRITE store it under
   OBJECTS_DIR. SHA_HEX receives the object id even when nothing is written. */
int bgit_write_object (const char *objects_dir, const char *type,
                       const unsigned char *content, size_t clen, int do_write,
                       char sha_hex[41]);

/* Read all of FD into a malloc'd buffer. Caller frees *out. Silent. */
int bgit_slurp_fd (int fd, unsigned char **out, size_t *out_len);

/* Read all of PATH into a malloc'd buffer. Caller frees *out. */
int bgit_slurp_file (const char *path, unsigned char **out, size_t *out_len);

/* ---- the object store: loose objects, every pack, and alternates ----
 *
 * One lookup over everything a repository can read: its own objects
 * directory, the alternates it names, and every pack in each of them. Packs
 * are memory-mapped, so a large repository costs address space, not copies.
 */

typedef struct bgit_pack_file bgit_pack_file;

/* One objects/xx directory, listed once and kept: naming a commit by an
   abbreviation asks which objects start with two given digits, and a log
   over a long history asks it thousands of times. */
typedef struct {
    char prefix[3];
    size_t dir;               /* which object directory it came from */
    char (*names)[39];        /* the other 38 digits, in order */
    size_t n;
} bgit_loose_dir;

typedef struct {
    char **object_dirs;
    size_t n_object_dirs;
    bgit_pack_file *packs;
    size_t n_packs;
    size_t last_pack;         /* the one that answered last */
    int packs_scanned;
    uint64_t packs_stamp;     /* when their folders had last changed */
    bgit_loose_dir *listed;
    size_t n_listed, cap_listed;
    /* What commits say of themselves, kept by revision.c, and the file that
       lists the ones a shallow history ends with. */
    struct bgit_commit_table *commits;
    char *shallow;
    /* Set by a caller that words its own messages, such as the git builtin,
       which says "fatal: ..." the way git does. */
    int quiet;
    /* The first object that was asked for by its whole id and could not be read,
       for a caller that has to know whether something was left out. */
    char lost[41];
    /* What stands in for objects while a command runs. */
    struct bgit_lent *lent;
    size_t n_lent, lent_sorted;
    /* Of a partial clone: its folder, and what may be missing in it. */
    char *common;
    bgit_idset *promised;
    size_t promised_by;       /* how many packs that was gathered from */
    int far;                  /* another's repository: nothing is fetched for it */
} bgit_odb;

/* ---- partial clones ------------------------------------------------------- */

/* A clone with a filter leaves objects at its far end, the promisor. Each pack
   that came from there has a file NAME.promisor beside it, and what an object of
   such a pack leads to may be missing here: it is promised. */

/* Fetches N objects into the store ODB from its promisors. NULL where nobody
   does. Returns 0 when it did. */
extern int (*bgit_odb_ask) (bgit_odb *odb, const unsigned char (*ids)[20], size_t n);

/* While this is set what is missing is missing, and nothing is fetched. */
extern int bgit_odb_still;

/* 1 when a pack here came from a promisor. */
int bgit_odb_partial (bgit_odb *odb);

/* 1 when such a pack holds the object. */
int bgit_odb_from_promisor (bgit_odb *odb, const unsigned char sha[20]);

/* 1 when the object may be missing here. */
int bgit_odb_promised (bgit_odb *odb, const unsigned char sha[20]);

/* Of N objects that are about to be read, fetch those that are missing in one
   go. Nothing is done outside a partial clone. */
void bgit_odb_gather (bgit_odb *odb, const unsigned char (*ids)[20], size_t n);

/* Have the bytes DATA read as if they were a blob of the store, whose id goes to
   SHA; or under the id already in SHA, when it is NAMED. Nothing is written. */
int bgit_odb_lend (bgit_odb *odb, const unsigned char *data, size_t len, char sha[41],
                   int named);

/* Open the store for REPO. Packs are indexed on first use. */
int bgit_odb_open (const bgit_repo *repo, bgit_odb *odb);

/* Close it, unmapping every pack. */
void bgit_odb_release (bgit_odb *odb);

/* Resolve a full object id or a unique abbreviation of at least 4 digits,
   over loose objects and packs. Writes 40 hex digits plus NUL into FULL.
   Returns 0; -1 with git's message for unknown, ambiguous or malformed. */
int bgit_odb_resolve (bgit_odb *odb, const char *name, char full[41]);

/* The shortest beginning of FULL, of LEN digits or more, that no other object
   has; the object itself need not be there. With LEN below 0 it begins with
   as many as suit the number of packed objects, at least 7. */
void bgit_odb_abbrev (bgit_odb *odb, const char *full, int len, char out[41]);
int bgit_odb_abbrev_auto (bgit_odb *odb);

/* 1 if the full object id can be read: it is present, loose or packed, or is
   the empty tree, which every repository knows without having it. Silent. */
int bgit_odb_has (bgit_odb *odb, const char *sha);

/* 1 only if it is present. Silent. */
int bgit_odb_stored (bgit_odb *odb, const char *sha);

/* 1 if SHA is that empty tree. */
int bgit_odb_built_in (const char *sha);

/* Read an object by id or unique abbreviation. Returns its type and payload
   without the object header; caller frees *data. */
int bgit_odb_read (bgit_odb *odb, const char *name, enum bgit_type *type,
                   unsigned char **data, size_t *len);

/* 1 if a pack in the store holds the full object id. Silent. */
int bgit_odb_packed (bgit_odb *odb, const char *sha);

/* One object in a pack of the store, as the bytes stand there. */
typedef struct {
    size_t which;                /* the pack, by number */
    const unsigned char *pack;
    uint64_t off, end;           /* its header, and where the next one begins */
    uint32_t crc;                /* of all that, as the index has it */
} bgit_packed;

/* Find an object in the packs. Returns 0, or -1 when none has it. Silent. */
int bgit_odb_locate (bgit_odb *odb, const unsigned char sha[20],
                     bgit_packed *at);

/* 1 when a pack has the object and its bytes there, and those of all it is a
   delta of, are the ones the index has the checksums of. Silent. */
int bgit_odb_packed_sound (bgit_odb *odb, const unsigned char sha[20]);

/* The id of the object at OFF in the pack NEXT_TO is in. Returns 0, or -1.
   Silent. */
int bgit_odb_id_at (bgit_odb *odb, const bgit_packed *next_to, uint64_t off,
                    unsigned char sha[20]);

/* 1 when every pack and its index still have the bytes they were written with,
   by the checksums they end in, and belong together. 0 otherwise. Silent. */
int bgit_odb_packs_sound (bgit_odb *odb);

/* What bgit_odb_check_packs has to say. */
enum bgit_pack_fault {
    BGIT_FAULT_INDEX,            /* the index is not as it was written */
    BGIT_FAULT_FOREIGN,          /* pack and index are not of one another */
    BGIT_FAULT_PACK,             /* the pack is not as it was written */
    BGIT_FAULT_CRC,              /* an object's bytes, against the index */
    BGIT_FAULT_UNREADABLE,       /* an object that cannot be unpacked */
    BGIT_FAULT_OTHER             /* one that is not what it is named */
};

struct bgit_pack_check {
    void (*fault) (void *arg, enum bgit_pack_fault what, const char *pack,
                   const char *sha, uint64_t off);
    /* Every object that is what its name says, with its content. */
    void (*object) (void *arg, const char *sha, enum bgit_type type,
                    const unsigned char *data, size_t len);
    void *arg;
};

/* Go through every pack from front to back: checksums, and each object read
   and named anew. */
void bgit_odb_check_packs (bgit_odb *odb, const struct bgit_pack_check *check);

/* What kind of object an id names, without unpacking what is packed; -1 when
   it is not here or cannot be told. Silent. */
int bgit_odb_type (bgit_odb *odb, const unsigned char sha[20]);

/* Every object the store holds, loose and packed, as 40 hex digits plus NUL,
   sorted and without repeats. What a command that has to look at all of them
   starts from. Caller frees *out. Returns 0, or -1. Silent. */
int bgit_odb_list (bgit_odb *odb, char (**out)[41], size_t *n);

/* Where the loose object SHA is kept, in the objects directory that holds
   it. Returns 0 and fills OUT, or -1 when no directory has it. Silent. */
int bgit_odb_loose_path (bgit_odb *odb, const char *sha, char *out,
                         size_t outsz);

#endif /* BASH_OS_GIT_ODB_H */
