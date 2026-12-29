/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Capability limit search and text grouping adapted from libcap 2.75
   libcap/cap_alloc.c, libcap/cap_text.c.

Copyright (c) 1997-8,2019,2021 Andrew G Morgan <morgan@kernel.org>
Copyright (c) 1997-8,2007-8,2019,2021 Andrew G Morgan <morgan@kernel.org>
Copyright (c) 1997 Andrew Main <zefram@dcs.warwick.ac.uk>

Redistribution and use in source and binary forms of libcap, with
or without modification, are permitted provided that the following
conditions are met:

1. Redistributions of source code must retain any existing copyright
   notice, and this entire permission notice in its entirety,
   including the disclaimer of warranties.

2. Redistributions in binary form must reproduce all prior and current
   copyright notices, this list of conditions, and the following
   disclaimer in the documentation and/or other materials provided
   with the distribution.

3. The name of any author may not be used to endorse or promote
   products derived from this software without their specific prior
   written permission.

THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
*/
#ifndef BASHOS_CAP_TEXT_H
#define BASHOS_CAP_TEXT_H

#include <ctype.h>
#include <errno.h>
#include <endian.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/xattr.h>
#include <linux/capability.h>

/* The number of a capability is its place here. */
static const char cap_names[][32] = {
    "cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid", "cap_kill",
    "cap_setgid", "cap_setuid", "cap_setpcap", "cap_linux_immutable", "cap_net_bind_service",
    "cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner",
    "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace", "cap_sys_pacct",
    "cap_sys_admin", "cap_sys_boot", "cap_sys_nice", "cap_sys_resource", "cap_sys_time",
    "cap_sys_tty_config", "cap_mknod", "cap_lease", "cap_audit_write", "cap_audit_control",
    "cap_setfcap", "cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm",
    "cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf", "cap_checkpoint_restore"
};
#define CAP_NAMED ((int) (sizeof cap_names / sizeof *cap_names))

enum { CAP_E, CAP_I, CAP_P, CAP_SETS };         /* the order they are written in */
typedef struct { uint64_t set[CAP_SETS]; uint32_t owner; } cap_state;

/* How many capabilities the kernel knows. */
static inline int
cap_count (void)
{
    int lo = 0, hi = 64;
    if (prctl (PR_CAPBSET_READ, CAP_NAMED - 1, 0, 0, 0) >= 0) lo = CAP_NAMED;
    else hi = CAP_NAMED - 1;
    if (lo && prctl (PR_CAPBSET_READ, lo, 0, 0, 0) < 0) return lo;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (prctl (PR_CAPBSET_READ, mid, 0, 0, 0) < 0) hi = mid;
        else lo = mid + 1;
    }
    return lo ? lo : CAP_NAMED;
}

static inline uint64_t
cap_mask (int count)
{
    return UINT64_MAX >> (64 - count);
}

static inline const char *
cap_name (int cap, char number[12])
{
    if (cap < CAP_NAMED) return cap_names[cap];
    snprintf (number, 12, "%d", cap);
    return number;
}

/* Each bit occurs at most once, with a separator and at most two operators. */
typedef struct { char str[64 * 40 + 8]; } cap_text;

static inline char *
cap_flags (char *p, int flags)
{
    for (int i = 0; i < CAP_SETS; i++) if (flags >> i & 1) *p++ = "eip"[i];
    return p;
}

/* Group by flag combination. Use the most common as the default, with
   libcap's tie break. Bits above the kernel limit always start empty. */
static inline const char *
cap_to_words (const cap_state *c, cap_text *text, int count)
{
    static const int order[] = { 7, 3, 6, 2, 5, 1, 4, 0 };
    int words = 0;
    char *p = text->str;
    for (int pass = 0; pass < 2; pass++) {
        uint64_t mask = cap_mask (count), group[8];
        int base = 0, most = 0;
        if (pass) mask = ~mask;
        if (pass && !(mask & (c->set[CAP_E] | c->set[CAP_I] | c->set[CAP_P]))) break;
        for (int k = 0; k < 8; k++) {
            int of = order[k];
            uint64_t bits = mask;
            for (int i = 0; i < CAP_SETS; i++) bits &= of >> i & 1 ? c->set[i] : ~c->set[i];
            group[of] = bits;
            int n = __builtin_popcountll (bits);
            if (!pass && n >= most) {
                base = of;
                most = n;
            }
        }
        if (!pass && (base || group[0] == mask)) {
            *p++ = '=';
            p = cap_flags (p, base);
            words = 1;
        }
        for (int k = 0; k < 8; k++) {
            int of = order[k];
            uint64_t bits = group[of];
            if (of == base || !bits) continue;
            if (words) *p++ = ' ';
            while (bits) {
                char number[12];
                const char *name = cap_name (__builtin_ctzll (bits), number);
                size_t size = strlen (name);
                memcpy (p, name, size);
                p += size;
                bits &= bits - 1;
                if (bits) *p++ = ',';
            }
            if (of & ~base) {
                *p++ = words ? '+' : '=';
                p = cap_flags (p, of & ~base);
            }
            if (base & ~of) {
                *p++ = '-';
                p = cap_flags (p, base & ~of);
            }
            words = 1;
        }
    }
    *p = 0;
    return text->str;
}

/* The capability that the N letters at P name, or -1. */
static inline int
cap_find (const char *p, size_t n)
{
    if (!isdigit ((unsigned char) *p)) {
        for (int cap = 0; cap < CAP_NAMED; cap++)
            if (strlen (cap_names[cap]) == n && !strncasecmp (cap_names[cap], p, n)) return cap;
        return -1;
    }
    char *end;
    unsigned long number = strtoul (p, &end, 0);        /* 0x and 0 as in C */
    return end == p + n && number < 64 ? (int) number : -1;
}

/* Read TEXT into C; 0 when it is not well formed. */
static inline int
cap_apply_words (const char *p, cap_state *c, int count)
{
    uint64_t all = cap_mask (count);
    for (;;) {
        uint64_t which = 0;
        p += strspn (p, " \t\n\r\f\v");
        if (!*p) return 1;
        int bare = strchr ("=+-", *p) != NULL, first = 1;
        if (bare) {
            if (*p != '=') return 0;
            which = all;
        }
        while (!bare) {
            size_t n = strcspn (p, ",=+- \t\n\r\f\v");
            int cap = -1;
            if (n == 3 && !strncasecmp (p, "all", 3)) which = all;
            else if ((cap = cap_find (p, n)) < 0) return 0;
            else which |= 1ULL << cap;
            p += n;
            if (*p != ',') break;
            p++;
        }
        if (!*p || !strchr ("=+-", *p)) return 0;
        while (*p && strchr ("=+-", *p)) {
            char op = *p++;
            int letters = 0, sets = 0;
            if (op == '=' && !first) return 0;
            static const char flags[] = "eip";
            for (const char *at; *p && (at = strchr (flags, *p)); p++, letters++) sets |= 1 << (at - flags);
            if (!letters && op != '=') return 0;
            for (int s = 0; s < CAP_SETS; s++) {
                if (op == '=') c->set[s] &= ~which;
                if (sets >> s & 1) c->set[s] = op == '-' ? c->set[s] & ~which : c->set[s] | which;
            }
            first = 0;
            if (bare && *p && !isspace ((unsigned char) *p)) return 0;
        }
        if (*p && !isspace ((unsigned char) *p)) return 0;
    }
}

static inline int
cap_from_words (const char *p, cap_state *c, int count)
{
    memset (c, 0, sizeof *c);
    return cap_apply_words (p, c, count);
}

/* What the file has; -1 with ENODATA when it has none. */
static inline int
cap_get_path (const char *path, cap_state *c)
{
    struct vfs_ns_cap_data raw;
    memset (&raw, 0, sizeof raw);
    memset (c, 0, sizeof *c);
    ssize_t n = getxattr (path, "security.capability", &raw, sizeof raw);
    if (n < 0) return -1;
    uint32_t magic = le32toh (raw.magic_etc), revision = magic & VFS_CAP_REVISION_MASK;
    int parts = revision == VFS_CAP_REVISION_1 && n == XATTR_CAPS_SZ_1 ? 1
                : (revision == VFS_CAP_REVISION_2 && n == XATTR_CAPS_SZ_2)
                  || (revision == VFS_CAP_REVISION_3 && n == XATTR_CAPS_SZ_3) ? 2 : 0;
    if (!parts) {
        errno = EINVAL;
        return -1;
    }
    for (int i = 0; i < parts; i++) {
        c->set[CAP_P] |= (uint64_t) le32toh (raw.data[i].permitted) << 32 * i;
        c->set[CAP_I] |= (uint64_t) le32toh (raw.data[i].inheritable) << 32 * i;
    }
    if (magic & VFS_CAP_FLAGS_EFFECTIVE) c->set[CAP_E] = c->set[CAP_P] | c->set[CAP_I];
    if (revision == VFS_CAP_REVISION_3) c->owner = le32toh (raw.rootid);
    return 0;
}

/* Give the open file FD, or the one that PATH names if it is not empty, C. */
static inline int
cap_set (int fd, const char *path, const cap_state *c)
{
    struct vfs_ns_cap_data raw;
    memset (&raw, 0, sizeof raw);
    raw.magic_etc = htole32 ((c->owner ? VFS_CAP_REVISION_3 : VFS_CAP_REVISION_2)
                             | (c->set[CAP_E] ? VFS_CAP_FLAGS_EFFECTIVE : 0));
    for (int i = 0; i < 2; i++) {
        raw.data[i].permitted = htole32 ((uint32_t) (c->set[CAP_P] >> 32 * i));
        raw.data[i].inheritable = htole32 ((uint32_t) (c->set[CAP_I] >> 32 * i));
    }
    raw.rootid = htole32 (c->owner);
    size_t size = c->owner ? XATTR_CAPS_SZ_3 : XATTR_CAPS_SZ_2;
    return *path ? setxattr (path, "security.capability", &raw, size, 0)
                 : fsetxattr (fd, "security.capability", &raw, size, 0);
}

#endif
