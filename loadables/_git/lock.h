/* SPDX-License-Identifier: MIT */
/* _git/lock.h — git's lock files.
 *
 * git writes a file by creating "<path>.lock" exclusively, writing the new
 * content there, and renaming it over the old one. A second writer fails to
 * create the lock and says so instead of corrupting the file.
 *
 * Every held lock is registered, so a fatal error or a signal can remove
 * them all rather than leaving a repository that looks locked.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_LOCK_H
#define BASH_OS_GIT_LOCK_H

#include <stddef.h>
#include <sys/types.h>

typedef struct bgit_lock bgit_lock;

struct bgit_lock {
    char *path;        /* the file being replaced */
    char *lock_path;   /* path + ".lock" */
    int fd;            /* -1 once committed or rolled back */
    bgit_lock *next;   /* registry of held locks */
};

/* core.sharedRepository: 0 leaves the modes of new files to the umask, above 0
   it is what everybody gets on top, below 0 what they have instead. */
extern int bgit_shared;

/* What VALUE of core.sharedRepository stands for, NULL being the name alone.
   Returns 0, 1 for a mode that shuts the owner out, given in OUT, or -1 for what
   is none. */
int bgit_shared_value (const char *value, int *out);

/* Give the new file or folder PATH the mode it has in a shared repository. */
void bgit_share (const char *path);

/* mkdir for a folder of the repository. */
int bgit_mkdir (const char *path);

/* The umask, as it is. */
int bgit_umask (void);

/* Take the lock for PATH. Returns 0, or -1 with git's message, including
   "Unable to create '<path>.lock': File exists." when another writer holds
   it. */
int bgit_lock_acquire (bgit_lock *lock, const char *path);

/* The same without a message: errno says why it is not to be had. Another
   writer gets WAIT milliseconds to be done. */
int bgit_lock_try (bgit_lock *lock, const char *path, int wait);

/* How long to wait for a ref and for packed-refs: core.filesRefLockTimeout and
   core.packedRefsTimeout. Below 0 is for as long as it takes. */
extern int bgit_wait_ref, bgit_wait_packed;

/* Say on stderr why LOCK_PATH is not to be had, WHY being the errno, behind
   BEFORE. */
void bgit_lock_complain (const char *before, const char *lock_path, int why);

/* Let a signal that ends this process take the held locks along. */
void bgit_lock_guard (void);
/* What else a signal that ends git is to undo; it runs in the handler. */
extern void (*bgit_lock_undo) (void);

/* Write into the held lock. */
int bgit_lock_write (bgit_lock *lock, const void *data, size_t n);

/* Close the lock and rename it over its file. The second one first has it on
   the disk if PART is wanted there. */
int bgit_lock_commit (bgit_lock *lock);
int bgit_lock_commit_part (bgit_lock *lock, int part);

/* MODE without what the umask takes away, for a file made by mkstemp. */
mode_t bgit_file_mode (mode_t mode);

/* The parts of a repository that core.fsync tells apart. */
enum { BGIT_SYNC_LOOSE = 1, BGIT_SYNC_PACK = 2, BGIT_SYNC_PACK_INDEX = 4,
       BGIT_SYNC_GRAPH = 8, BGIT_SYNC_REF = 16, BGIT_SYNC_INDEX = 32 };

/* What is to be on the disk before it gets its name. As in git these are the
   packs and their indexes, until a configuration says otherwise. */
int bgit_sync_wanted (int part);

/* Take over core.fsync, core.fsyncMethod and core.fsyncObjectFiles (-1 where
   it is not set), or go back to the default with NULL, NULL, -1. */
void bgit_sync_use (const char *parts, const char *method, int objects);

/* Want PART from now on as well. */
void bgit_sync_more (int part);
/* Do without PART, for what git does not wait for either: what was wanted of
   it, to be given to bgit_sync_more afterwards. */
int bgit_sync_less (int part);

/* Have FD on the disk, if PART is wanted there. 0, or -1 with errno. */
int bgit_sync (int fd, int part);

/* With core.fsyncMethod=batch many loose objects are given to the disk one by
   one, and waited for together: is that so, give it FD, and wait for all that
   it was given, with a file made and removed in the folder DIR. */
int bgit_sync_batch (void);
int bgit_sync_begin (int fd);
int bgit_sync_all (const char *dir);

/* Drop the lock without touching the file. Safe on a committed lock. */
void bgit_lock_rollback (bgit_lock *lock);

/* Remove every lock this process holds: for a fatal path or a signal. */
void bgit_lock_release_all (void);

/* In a child that goes on by itself: the locks held so far are the parent's. */
void bgit_lock_disown (void);

/* Look after the file HELD, which is to become PATH, as after a lock: it goes
   away with a signal or a rollback. Until it is done with. */
void bgit_lock_adopt (bgit_lock *lock, const char *path, const char *held);
void bgit_lock_done (bgit_lock *lock);

#endif /* BASH_OS_GIT_LOCK_H */
