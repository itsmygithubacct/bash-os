/* SPDX-License-Identifier: MIT
 * Closed syscall fixture: includes the production implementation verbatim.
 * Nothing here forwards a syscall to a live keyring, even on invalid input.
 */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/syscall.h>
#include <linux/keyctl.h>
#include <sys/mman.h>
#include <stddef.h>
#include "loadables.h"
#include "run-apart.h"

static long fixture_syscall (long, ...);
static void *fixture_malloc (size_t);
static void *fixture_realloc (void *, size_t);
static void fixture_free (void *);
static ssize_t fixture_read (int, void *, size_t);
#define syscall fixture_syscall
#define malloc fixture_malloc
#define realloc fixture_realloc
#define free fixture_free
#define read fixture_read
#ifndef KEYCTL_SOURCE
#define KEYCTL_SOURCE "../loadables/keyctl.c"
#endif
#include KEYCTL_SOURCE
#undef syscall
#undef malloc
#undef realloc
#undef free
#undef read

/* Commands have their own processes. Keep the simulated kernel and fault
   counters in shared memory, never pointers into a previous child's heap. */
struct fixture_key {
    char type[32], name[4096];
    size_t len;
    int linked, revoked;
    unsigned char data[1048575];
};
struct fixture_state {
    int live_allocs, alloc_attempts, alloc_fail_at, input_error;
    int joined, calls, bad, next_key, read_mode;
    long last_ring, expected_ring;
    char fail_op[16], session_name[4096];
    int session_named, fail_errno, pending;
    struct fixture_key keys[16];
};
static struct fixture_state *state;

static void *fixture_malloc (size_t n)
{
    if (++state->alloc_attempts == state->alloc_fail_at) { errno = ENOMEM; return NULL; }
    void *p = malloc (n);
    if (p) state->live_allocs++;
    return p;
}
static void *fixture_realloc (void *p, size_t n)
{
    if (++state->alloc_attempts == state->alloc_fail_at) { errno = ENOMEM; return NULL; }
    if (p) return realloc (p, n);
    void *q = malloc (n);
    if (q) state->live_allocs++;
    return q;
}
static void fixture_free (void *p)
{
    if (p) state->live_allocs--;
    free (p);
}
static ssize_t fixture_read (int fd, void *p, size_t n)
{
    if (state->input_error) {
        int e = state->input_error;
        state->input_error = 0;
        errno = e;
        return -1;
    }
    return read (fd, p, n);
}

static long error (int e) { errno = e; return -1; }
static int fail (const char *op)
{
    if (!strcmp (op, state->fail_op)) { errno = state->fail_errno; return 1; }
    return 0;
}
static int ring_ok (long ring)
{
    state->last_ring = ring;
    if (!state->joined) { state->bad++; errno = EPERM; return 0; }
    if (ring != state->expected_ring && ring != 9001) {
        state->bad++; errno = EACCES; return 0;
    }
    return 1;
}

static long fixture_syscall (long nr, ...)
{
    va_list ap;
    state->calls++;
    va_start (ap, nr);
    if (nr == SYS_add_key) {
        const char *type = va_arg (ap, const char *);
        const char *name = va_arg (ap, const char *);
        const void *data = va_arg (ap, const void *);
        size_t len = va_arg (ap, size_t);
        long ring = va_arg (ap, long);
        va_end (ap);
        if (!ring_ok (ring) || fail ("add")) return -1;
        if (!*type || strlen (type) > 31 || strlen (name) > 4095 ||
            len > 1048575) { state->bad++; return error (EINVAL); }
        /* Match user key type's independent payload/description limits. */
        if (!strcmp (type, "user") && (!*name || !len || len > 32767))
            return error (EINVAL);
        int i;
        for (i = 0; i < state->next_key; i++)
            if (state->keys[i].linked && !state->keys[i].revoked &&
                !strcmp (type, state->keys[i].type) && !strcmp (name, state->keys[i].name)) break;
        if (i == state->next_key) {
            if (state->next_key == 16) return error (EDQUOT);
            state->next_key++;
        }
        struct fixture_key *k = &state->keys[i];
        if (len) memcpy (k->data, data, len);
        k->len = len; k->linked = 1; k->revoked = 0;
        strcpy (k->type, type); strcpy (k->name, name);
        return 10001 + i;
    }
    if (nr != SYS_keyctl) { va_end (ap); state->bad++; return error (ENOSYS); }
    int cmd = va_arg (ap, int);
    unsigned long a1 = va_arg (ap, unsigned long);
    unsigned long a2 = va_arg (ap, unsigned long);
    unsigned long a3 = va_arg (ap, unsigned long);
    unsigned long a4 = va_arg (ap, unsigned long);
    va_end (ap);
    if (a4) { state->bad++; return error (EINVAL); }
    if (cmd == KEYCTL_JOIN_SESSION_KEYRING) {
        if (a2 || a3) { state->bad++; return error (EINVAL); }
        if (fail ("session")) return -1;
        if (a1 && (strlen ((char *)a1) > 4095 || *(char *)a1 == '.')) {
            state->bad++; return error (EINVAL);
        }
        state->session_named = a1 != 0;
        if (a1) strcpy (state->session_name, (char *)a1);
        state->pending = 1;
        return 9001;
    }
    if (cmd == KEYCTL_SESSION_TO_PARENT) {
        if (!state->pending || a1 || a2 || a3) { state->bad++; return error (EINVAL); }
        state->pending = 0;
        if (fail ("parent")) return -1;
        state->joined = 1;
        return 0;
    }
    if (cmd == KEYCTL_SEARCH) {
        if (!ring_ok ((long)a1) || fail ("search")) return -1;
        for (int i = 0; i < state->next_key; i++)
            if (state->keys[i].linked && !state->keys[i].revoked &&
                !strcmp (state->keys[i].type, (char *)a2) &&
                !strcmp (state->keys[i].name, (char *)a3)) return 10001 + i;
        return error (ENOKEY);
    }
    if (cmd == KEYCTL_CLEAR) {
        if (a2 || a3) { state->bad++; return error (EINVAL); }
        if (!ring_ok ((long)a1) || fail ("clear")) return -1;
        for (int i = 0; i < state->next_key; i++) state->keys[i].linked = 0;
        return 0;
    }
    if (!state->joined) { state->bad++; return error (EPERM); }
    long index = (long)a1 - 10001;
    if (index < 0 || index >= state->next_key) return error (ENOKEY);
    struct fixture_key *k = &state->keys[index];
    if (cmd == KEYCTL_REVOKE) {
        if (a2 || a3) { state->bad++; return error (EINVAL); }
        if (fail ("revoke")) return -1;
        k->revoked = 1;
        return 0;
    }
    if (cmd == KEYCTL_READ) {
        if (fail (a2 ? "read" : "probe")) return -1;
        if (k->revoked) return error (EKEYREVOKED);
        if (!a2) {
            if (state->read_mode == 1 || state->read_mode == 3) return 1;
            if (state->read_mode == 4) return 0;
            return k->len + (state->read_mode == 2 ? 4 : 0);
        }
        if (state->read_mode == 3) return a3 + 1;
        if (state->read_mode == 5) { k->revoked = 1; return error (EKEYREVOKED); }
        if (a3 >= k->len) memcpy ((void *)a2, k->data, k->len);
        return k->len;
    }
    state->bad++;
    return error (EINVAL);
}

int keyctl_fixture_builtin (WORD_LIST *list)
{
    const char *a[4]; int n = 0;
    for (; list && n < 4; list = list->next) a[n++] = list->word->word;
    if (list || !n) return 2;
    if (!strcmp (a[0], "reset") && n == 1) {
        if (!state) {
            state = mmap (NULL, sizeof *state, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            if (state == MAP_FAILED) { state = NULL; return 1; }
        }
        if (state->live_allocs) return 1;
        for (int i = 0; i < state->next_key; i++)
            memset (&state->keys[i], 0, offsetof (struct fixture_key, data));
        memset (state, 0, offsetof (struct fixture_state, keys));
        state->expected_ring = KEY_SPEC_SESSION_KEYRING;
    } else if (!state) {
        return 2;
    } else if (!strcmp (a[0], "fail") && n == 3) {
        snprintf (state->fail_op, sizeof state->fail_op, "%s", a[1]); state->fail_errno = atoi (a[2]);
    } else if (!strcmp (a[0], "mode") && n == 2) {
        state->read_mode = atoi (a[1]);
    } else if (!strcmp (a[0], "ring") && n == 2) {
        state->expected_ring = strtol (a[1], NULL, 10);
    } else if (!strcmp (a[0], "alloc-fail") && n == 2) {
        state->alloc_fail_at = state->alloc_attempts + atoi (a[1]);
    } else if (!strcmp (a[0], "input-error") && n == 2) {
        state->input_error = atoi (a[1]);
    } else if (!strcmp (a[0], "memory") && n == 1) {
        printf ("live=%d\n", state->live_allocs);
    } else if (!strcmp (a[0], "stats") && n == 1) {
        int linked = 0, revoked = 0;
        for (int i = 0; i < state->next_key; i++) {
            linked += state->keys[i].linked; revoked += state->keys[i].revoked;
        }
        printf ("calls=%d bad=%d joined=%d linked=%d revoked=%d ring=%ld\n",
                state->calls, state->bad, state->joined, linked, revoked, state->last_ring);
    } else if (!strcmp (a[0], "session-name") && n == 1) {
        printf ("%s\n", state->session_named ? state->session_name : "<anonymous>");
    } else if (!strcmp (a[0], "check") && n == 1) {
        return state->bad || state->live_allocs ? 1 : 0;
    } else return 2;
    return 0;
}
static char *fixture_doc[] = { "Closed keyring fixture control.", NULL };
struct builtin keyctl_fixture_struct = {
    "keyctl_fixture", keyctl_fixture_builtin, BUILTIN_ENABLED, fixture_doc,
    "keyctl_fixture reset|fail|mode|ring|stats|check", 0
};
