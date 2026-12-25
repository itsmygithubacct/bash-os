/* SPDX-License-Identifier: MIT */
/* Capabilities as text ("cap_chown,cap_kill=ep") and as files hold them.
   Written for bash-os from cap_from_text(3) and capabilities(7). */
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
static const char *const cap_names[] = {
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
static int
cap_count (void)
{
    static int n;
    if (!n)
        for (n = 0; n < 64 && prctl (PR_CAPBSET_READ, n, 0, 0, 0) >= 0; n++)
            ;
    return n ? n : CAP_NAMED;
}

static const char *
cap_name (int cap)
{
    static char number[12];
    if (cap < CAP_NAMED) return cap_names[cap];
    snprintf (number, sizeof number, "%d", cap);
    return number;
}

static int
cap_combination (const cap_state *c, int cap)
{
    int of = 0;
    for (int s = 0; s < CAP_SETS; s++) of |= (int) (c->set[s] >> cap & 1) << s;
    return of;
}

/* The text for C, to be freed: what most capabilities have comes first, then
   the others by what they have more or less. */
static char *
cap_to_words (const cap_state *c)
{
    /* The combinations from the last to the first: i before p before e. */
    static const int order[8] = { 7, 3, 6, 2, 5, 1, 4, 0 };
    int many[8] = { 0 }, n = cap_count (), base = 7;
    char *text = NULL;
    size_t size;
    FILE *out = open_memstream (&text, &size);
    if (!out) return NULL;
    for (int cap = 0; cap < n; cap++) many[cap_combination (c, cap)]++;
    for (int k = 0; k < 8; k++) if (many[order[k]] >= many[base]) base = order[k];
    if (base) {
        putc ('=', out);
        for (int s = 0; s < CAP_SETS; s++) if (base >> s & 1) putc ("eip"[s], out);
    }
    int words = base != 0;
    /* A capability by number is written after an = of its own. */
    if (!words && n < 64 && !((c->set[CAP_E] | c->set[CAP_I] | c->set[CAP_P]) & ((1ULL << n) - 1))) {
        putc ('=', out);
        words = 1;
    }
    for (int pass = 0; pass < 2; pass++)        /* then those the kernel does not know */
        for (int k = 0; k < 8; k++) {
            int of = order[k], from = pass ? n : 0, to = pass ? 64 : n, some = 0;
            int basis = pass ? 0 : base;
            if (of == basis) continue;
            for (int cap = from; cap < to; cap++)
                if (cap_combination (c, cap) == of) fprintf (out, "%s%s", some++ ? "," : words ? " " : "", cap_name (cap));
            if (!some) continue;
            if (of & ~basis) {
                putc (words ? '+' : '=', out);
                for (int s = 0; s < CAP_SETS; s++) if ((of & ~basis) >> s & 1) putc ("eip"[s], out);
            }
            if (basis & ~of) {
                putc ('-', out);
                for (int s = 0; s < CAP_SETS; s++) if ((basis & ~of) >> s & 1) putc ("eip"[s], out);
            }
            words = 1;
        }
    return fclose (out) == 0 ? text : NULL;
}

/* The capability that the N letters at P name, or -1. */
static int
cap_find (const char *p, size_t n)
{
    for (int cap = 0; cap < CAP_NAMED; cap++)
        if (strlen (cap_names[cap]) == n && !strncasecmp (cap_names[cap], p, n)) return cap;
    if (!isdigit ((unsigned char) *p)) return -1;
    char *end;
    unsigned long number = strtoul (p, &end, 0);        /* 0x and 0 as in C */
    return end == p + n && number < 64 ? (int) number : -1;
}

/* Read TEXT into C; 0 when it is not well formed. */
static int
cap_from_words (const char *p, cap_state *c)
{
    memset (c, 0, sizeof *c);
    for (;;) {
        uint64_t all = cap_count () >= 64 ? ~0ULL : (1ULL << cap_count ()) - 1, which = 0;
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
            for (const char *at; *p && (at = strchr ("eip", *p)); p++, letters++) sets |= 1 << (at - "eip");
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

/* What the file has; -1 with ENODATA when it has none. */
static int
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

static int
cap_set_path (const char *path, const cap_state *c)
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
    return setxattr (path, "security.capability", &raw, c->owner ? XATTR_CAPS_SZ_3 : XATTR_CAPS_SZ_2, 0);
}

#endif
