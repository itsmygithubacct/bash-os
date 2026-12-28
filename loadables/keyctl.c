/* SPDX-License-Identifier: MIT */
/* Linux key management. Each invocation has its own thread/process rings,
   just as a separate keyctl program would. */
#include <config.h>
#include "loadables.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <linux/keyctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "run-apart.h"
#include "read-all.h"

#define KC_LIMIT 1048575
#define kc(op,a,b,c,d) syscall (SYS_keyctl, KEYCTL_##op, (long)(a), (long)(b), (long)(c), (long)(d))

static _Noreturn void
kc_fail (const char *what)
{
    perror (what);
    _exit (1);
}

static _Noreturn void
kc_bad (const char *msg, int status)
{
    fprintf (stderr, "%s\n", msg);
    _exit (status);
}

static _Noreturn void
kc_usage (void)
{
    fputs ("Format:\n"
           "  keyctl --version\n"
           "  keyctl show [-x] [RING] | list RING | rlist RING | id KEY\n"
           "  keyctl describe KEY | rdescribe KEY [SEP] | security KEY\n"
           "  keyctl add [-x] TYPE DESC DATA RING | padd [-x] TYPE DESC RING\n"
           "  keyctl update [-x] KEY DATA | pupdate [-x] KEY\n"
           "  keyctl read KEY | print KEY | pipe KEY\n"
           "  keyctl newring NAME RING | new_session [NAME] | session [NAME [COMMAND...]]\n"
           "  keyctl search RING TYPE DESC [DEST] | request TYPE DESC [DEST]\n"
           "  keyctl request2 TYPE DESC INFO [DEST] | prequest2 TYPE DESC [DEST]\n"
           "  keyctl link KEY RING | unlink KEY [RING] | move [-f] KEY FROM TO\n"
           "  keyctl clear RING | revoke KEY | invalidate KEY | timeout KEY SECONDS\n"
           "  keyctl chown KEY UID | chgrp KEY GID | setperm KEY MASK\n"
           "  keyctl get_persistent RING [UID] | restrict_keyring RING [TYPE [RULE]]\n"
           "  keyctl instantiate [-x] KEY DATA RING | pinstantiate [-x] KEY RING\n"
           "  keyctl negate KEY TIME RING | reject KEY TIME ERROR RING\n"
           "  keyctl reap [-v] | purge [-i] [-p] TYPE [DESC] | supports [CAP]\n"
           "  keyctl dh_compute PRIVATE PRIME BASE | dh_compute_kdf[_oi] PRIVATE PRIME BASE LEN HASH\n"
           "  keyctl pkey_query KEY PASS | pkey_encrypt | pkey_decrypt | pkey_sign | pkey_verify\n"
           "  keyctl watch KEY | watch_add FD KEY | watch_rm FD KEY | watch_sync FD | watch_session ...\n"
           "Use a serial or a special ID such as @s, @u, @us, @p, @t, @a or @g.\n", stderr);
    _exit (2);
}

static long
kc_number (const char *s, const char *what)
{
    char *end;
    errno = 0;
    long n = strtol (s, &end, 0);
    if (errno || end == s || *end) {
        fprintf (stderr, "Unparsable %s: '%s'\n", what, s);
        _exit (2);
    }
    return n;
}

static int
kc_id (const char *s)
{
    static const char *const ids[] = {"@t","@p","@s","@u","@us","@g","@a"};
    if (*s == '@') {
        for (int i = 0; i < 7; i++) if (!strcmp (s, ids[i])) return -1-i;
        fprintf (stderr, "Unknown special key: '%s'\n", s);
        _exit (2);
    }
    if (*s == '%') {
        char *type = savestring (s+1), *name = strchr (type, ':');
        if (!name || !name[1]) kc_bad ("Incorrect key-by-name spec", 2);
        *name++ = 0;
        if (!*type) type = "keyring";
        long id = kc (SEARCH, -3, type, name, 0);
        if (id < 0) id = kc (SEARCH, -4, type, name, 0);
        if (id >= 0) return id;
        fprintf (stderr, "Can't find '%s:%s'\n", type, name);
        _exit (1);
    }
    long id = kc_number (s, "key");
    if (id < INT32_MIN || id > INT32_MAX || *s == '+' || isspace ((unsigned char)*s)) {
        fprintf (stderr, "Unparsable key: '%s'\n", s);
        _exit (2);
    }
    return (int)id;
}

static void
kc_check_name (const char *type, const char *name)
{
    if (!*type || *type == '.' || strlen (type) > 31 || strlen (name) > 4095 ||
        (*name == '.' && !strcmp (type, "keyring")))
        kc_bad ("keyctl: invalid key type or description", 2);
}

static unsigned char *
kc_input (const char *file, size_t *len)
{
    unsigned char *p = (unsigned char *)(file ? bos_read_file (file, KC_LIMIT, len)
                                               : bos_read_all (STDIN_FILENO, KC_LIMIT, len));
    if (!p) {
        if (errno == EFBIG) kc_bad ("Input too long", 1);
        kc_fail (file ? file : "read");
    }
    return p;
}

static unsigned char *
kc_data (const char *text, int hex, size_t *len)
{
    unsigned char *p;
    if (text) {
        *len = strlen (text);
        if (*len > KC_LIMIT) kc_bad ("Input too long", 1);
        p = malloc (*len + 1);
        if (!p) kc_fail ("malloc");
        memcpy (p, text, *len + 1);
    } else p = kc_input (NULL, len);
    if (!hex) return p;
    int high = -1;
    size_t out = 0;
    for (size_t i = 0; i < *len; i++) {
        int ch = p[i];
        if (isspace (ch)) continue;
        if (!isxdigit (ch)) kc_bad ("Bad hex doublet", 1);
        int x = isdigit (ch) ? ch-'0' : tolower (ch)-'a'+10;
        if (high < 0) high = x;
        else { p[out++] = high*16+x; high = -1; }
    }
    if (high >= 0) kc_bad ("Short hex doublet", 1);
    *len = out;
    return p;
}

/* A key may change size between the size query and the actual read. */
static void *
kc_fetch (int op, int id, size_t *len)
{
    size_t cap = 0;
    char *buf = NULL;
    for (int i = 0; i < 8; i++) {
        long n = syscall (SYS_keyctl, op, (long)id, buf, cap, 0L);
        if (n < 0 || n > KC_LIMIT+1) {
            if (n >= 0) errno = EOVERFLOW;
            free (buf);
            return NULL;
        }
        if (buf && (size_t)n <= cap) { *len = n; buf[n] = 0; return buf; }
        cap = n;
        char *next = realloc (buf, cap+1);
        if (!next) { free (buf); return NULL; }
        buf = next;
    }
    free (buf);
    errno = EAGAIN;
    return NULL;
}

static void
kc_dump (const unsigned char *data, size_t len, const char *what)
{
    if (!len) { printf ("No data in %s\n", what); return; }
    printf ("%zu bytes of data in %s:\n", len, what);
    for (size_t i = 0; i < len; i++) {
        if (i && !(i % 4)) putchar (i % 32 ? ' ' : '\n');
        printf ("%02x", data[i]);
    }
    putchar ('\n');
}

static void
kc_read (int id, const char *cmd)
{
    size_t len;
    unsigned char *data = kc_fetch (KEYCTL_READ, id, &len);
    if (!data) kc_fail ("keyctl_read_alloc");
    if (!strcmp (cmd, "pipe")) fwrite (data, 1, len, stdout);
    else if (!strcmp (cmd, "print")) {
        size_t i = 0;
        while (i < len && isprint (data[i])) i++;
        if (i == len) puts ((char *)data);
        else {
            fputs (":hex:", stdout);
            for (i = 0; i < len; i++) printf ("%02x", data[i]);
            putchar ('\n');
        }
    } else kc_dump (data, len, "key");
    free (data);
}

struct kc_desc { char *type, *name; unsigned uid, gid, perm; };

static int
kc_describe (int id, struct kc_desc *d)
{
    size_t len;
    char *s = kc_fetch (KEYCTL_DESCRIBE, id, &len);
    if (!s) return -1;
    d->type = strsep (&s, ";");
    int n = 0;
    if (!s || sscanf (s, "%u;%u;%x;%n", &d->uid, &d->gid, &d->perm, &n) != 3 || !n) {
        free (d->type);
        d->type = NULL;
        errno = EINVAL;
        return -1;
    }
    d->name = s+n;
    return 0;
}

static void
kc_perms (unsigned bits)
{
    for (int i = 0; i < 6; i++) putchar (bits & (32 >> i) ? "alswrv"[i] : '-');
}

static void
kc_line (int id, struct kc_desc *d, int tree, int hex, int depth, int detail, unsigned branches)
{
    if (tree) {
        if (hex) printf ("0x%08x ", id);
        else printf ("%10d ", id);
    } else printf ("%9d: ", id);
    if (detail) {
        for (int i = 24; i >= 0; i -= 8) kc_perms (d->perm >> i);
    } else {
        unsigned shift = d->uid == geteuid () ? 16 : d->gid == getegid () ? 8 : 0;
        fputs ("--", stdout);
        kc_perms ((d->perm >> 24) | (d->perm >> shift));
    }
    if (tree) {
        printf (" %6u %5u  ", d->uid, d->gid);
        for (int i = 1; i < depth; i++)
            fputs (branches & (1u << (i-1)) ? " |  " : "    ", stdout);
        if (depth) fputs (" \\_ ", stdout);
    } else printf (" %5u %5u ", d->uid, d->gid);
    printf ("%s: %s\n", d->type, d->name);
}

static void
kc_list (int ring, int tree, int hex, int depth, int raw, unsigned branches)
{
    if (depth > 32) return;
    size_t len;
    int32_t *ids = kc_fetch (KEYCTL_READ, ring, &len);
    if (!ids) {
        if (tree) return;
        kc_fail ("keyctl_read_alloc");
    }
    size_t n = len / sizeof *ids;
    if (!tree && !raw) {
        if (n) printf ("%zu key%s in keyring:\n", n, n == 1 ? "" : "s");
        else puts ("keyring is empty");
    }
    for (size_t i = 0; i < n; i++) {
        if (raw) { printf ("%s%d", i ? " " : "", ids[i]); continue; }
        struct kc_desc d;
        if (kc_describe (ids[i], &d)) {
            printf (tree ? "%d: key inaccessible (%s)\n" : "%9d: key inaccessible (%s)\n",
                    ids[i], strerror (errno));
            continue;
        }
        kc_line (ids[i], &d, tree, hex, depth, 0, branches);
        if (tree && !strcmp (d.type, "keyring")) {
            unsigned more = i+1 < n ? 1u << (depth-1) : 0;
            kc_list (ids[i], 1, hex, depth+1, 0, branches | more);
        }
        free (d.type);
    }
    if (raw) putchar ('\n');
    free (ids);
}

static void
kc_supports (const char *arg)
{
    static const char *const names[] = {"capabilities","persistent_keyrings","dh_compute","public_key",
        "big_key_type","key_invalidate","restrict_keyring","move_key","ns_keyring_name","ns_key_tag","notify"};
    unsigned char caps[32] = {0};
    long n = kc (CAPABILITIES, caps, sizeof caps, 0, 0);
    if (n < 0) kc_fail ("keyctl_capabilities");
    if (arg && !strcmp (arg, "--raw")) {
        for (long i = 0; i < n && i < (long)sizeof caps; i++) printf ("%02x", caps[i]);
        putchar ('\n');
        fflush (stdout);
    }
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        int has = (caps[i/8] >> (i%8)) & 1;
        if (!arg) printf ("have_%s=%d\n", names[i], has);
        else if (!strcmp (arg, names[i])) _exit (!has);
    }
    if (arg) _exit (3);
}

struct kc_filter {
    int target, reap, prefix, insensitive, search, verbose;
    const char *type, *name;
};

static int
kc_walk (int ring, const struct kc_filter *f, int depth)
{
    size_t len;
    if (depth > 32) return 0;
    int32_t *ids = kc_fetch (KEYCTL_READ, ring, &len);
    if (!ids) return 0;
    int count = 0;
    for (size_t i = 0; i < len / sizeof *ids; i++) {
        struct kc_desc d = {0};
        int id = ids[i], match = 0;
        if (kc_describe (id, &d)) {
            match = f->reap && (errno == EKEYREVOKED || errno == EKEYEXPIRED || errno == ENOKEY);
        } else {
            if (!strcmp (d.type, "keyring")) count += kc_walk (id, f, depth+1);
            if (f->type && !strcmp (d.type, f->type)) {
                size_t n = f->prefix ? strlen (f->name) : SIZE_MAX;
                match = !f->name || !(f->insensitive ? strncasecmp (d.name, f->name, n) :
                                                       strncmp (d.name, f->name, n));
                if (f->search) match = kc (SEARCH, ring, f->type, f->name, 0) == id;
            }
        }
        if (!f->type && !f->reap) match = id == f->target;
        if (match && !kc (UNLINK, id, ring, 0, 0)) {
            if (f->name && !f->search) printf ("%s '%s'\n", d.type, d.name);
            if (f->verbose) printf ("Reap %d\n", id);
            count++;
        }
        free (d.type);
    }
    free (ids);
    return count;
}

static void
kc_pkey (const char *cmd, int n, char **a)
{
    int query = !strcmp (cmd, "pkey_query"), verify = !strcmp (cmd, "pkey_verify");
    int op = query ? KEYCTL_PKEY_QUERY : verify ? KEYCTL_PKEY_VERIFY :
             !strcmp (cmd, "pkey_sign") ? KEYCTL_PKEY_SIGN :
             !strcmp (cmd, "pkey_encrypt") ? KEYCTL_PKEY_ENCRYPT : KEYCTL_PKEY_DECRYPT;
    int first = query ? 2 : verify ? 4 : 3;
    if (n < first) kc_usage ();
    int key = kc_id (a[0]);
    if (strcmp (a[1], "0")) kc_bad ("Password passing is not yet supported", 2);
    char info[4096] = "";
    size_t used = 0;
    for (int i = first; i < n; i++) {
        if (!strchr (a[i], '=')) kc_bad ("Option not in key=val form", 2);
        int added = snprintf (info+used, sizeof info-used, "%s%s", used ? " " : "", a[i]);
        if (added < 0 || (size_t)added >= sizeof info-used) kc_bad ("Options too long", 2);
        used += added;
    }
    size_t len = 0, olen = 0;
    unsigned char *in = query ? NULL : kc_input (a[2], &len);
    unsigned char *out = verify ? kc_input (a[3], &olen) : NULL;
    struct keyctl_pkey_query q = {0};
    if (kc (PKEY_QUERY, key, 0, info, &q) < 0) kc_fail ("keyctl_pkey_query");
    if (query) {
        printf ("key_size=%u\nmax_data_size=%u\nmax_sig_size=%u\nmax_enc_size=%u\nmax_dec_size=%u\n",
                q.key_size, q.max_data_size, q.max_sig_size, q.max_enc_size, q.max_dec_size);
        printf ("encrypt=%c\ndecrypt=%c\nsign=%c\nverify=%c\n",
                q.supported_ops & KEYCTL_SUPPORTS_ENCRYPT ? 'y' : 'n',
                q.supported_ops & KEYCTL_SUPPORTS_DECRYPT ? 'y' : 'n',
                q.supported_ops & KEYCTL_SUPPORTS_SIGN ? 'y' : 'n',
                q.supported_ops & KEYCTL_SUPPORTS_VERIFY ? 'y' : 'n');
        return;
    }
    if (!verify) {
        olen = op == KEYCTL_PKEY_SIGN ? q.max_sig_size : op == KEYCTL_PKEY_ENCRYPT ? q.max_enc_size : q.max_dec_size;
        out = xmalloc (olen+1);
    }
    struct keyctl_pkey_params params = { .key_id = key, .in_len = len, .out_len = olen };
    long r = syscall (SYS_keyctl, op, &params, info, in, out);
    if (r < 0) { fprintf (stderr, "keyctl_%s: %s\n", cmd, strerror (errno)); _exit (1); }
    if (!verify && (size_t)r <= olen) fwrite (out, 1, r, stdout);
}

/* Notification pipes use the watch_queue ABI. A record begins with two
   32-bit words, followed by a key serial and an auxiliary serial. */
static void
kc_events (int fd, FILE *events, FILE *gc, unsigned mask, pid_t child)
{
    static const char *const names[] = {"inst","upd","link","unlink","clr","rev","inv","setattr"};
    for (;;) {
        if (child > 0) {
            int status;
            pid_t done = waitpid (child, &status, WNOHANG);
            if (done == child) {
                fflush (events);
                fflush (gc);
                _exit (WIFEXITED (status) ? WEXITSTATUS (status) : 128+WTERMSIG (status));
            }
            if (done < 0 && errno != EINTR) kc_fail ("waitpid");
        }
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int ready = poll (&p, 1, child ? 100 : -1);
        if (!ready || (ready < 0 && errno == EINTR)) continue;
        if (ready < 0) kc_fail ("poll");
        uint32_t words[1024];
        ssize_t n = read (fd, words, sizeof words);
        if (n < 0) kc_fail ("read");
        if (!n) return;
        for (size_t i = 0; i+2 <= (size_t)n/4;) {
            unsigned len = words[i+1] & 127;
            if (len < 8 || len % 4 || i+len/4 > (size_t)n/4) break;
            unsigned type = words[i] & 0xffffff, sub = words[i] >> 24;
            if (type == 0 && sub == 0 && len >= 16) {
                fprintf (gc, "%u gc\n", words[i+2]);
                fflush (gc);
                if (!child) return;
            }
            if (type == 1 && sub < 8 && len >= 16 && (mask & (1u << sub))) {
                fprintf (events, "%u %s", words[i+2], names[sub]);
                if (sub == 2 || sub == 3) fprintf (events, " %u", words[i+3]);
                putc ('\n', events);
                fflush (events);
            }
            i += len/4;
        }
    }
}

static void
kc_watch (int session, int n, char **a)
{
    const char *cmd = session ? "watch_session" : "watch", *name = NULL;
    const char *letters = "iplncrvs";
    unsigned mask = 0;
    while (n && a[0][0] == '-' && a[0][1]) {
        char option = a[0][1];
        const char *value = a[0]+2;
        a++; n--;
        if (option == '-' && !*value) break;
        if (option != 'f' && !(session && option == 'n')) {
            fprintf (stderr, "%s: invalid option -- '%c'\n", cmd, option);
            kc_bad ("Unknown option", 2);
        }
        if (!*value) {
            if (!n) {
                fprintf (stderr, "%s: option requires an argument -- '%c'\n", cmd, option);
                kc_bad ("Unknown option", 2);
            }
            value = *a++; n--;
        }
        if (option == 'n') { name = value; continue; }
        for (; *value; value++) {
            const char *pos = strchr (letters, *value);
            if (!pos) { fprintf (stderr, "Unknown filter character '%c'\n", *value); _exit (2); }
            mask |= 1u << (pos-letters);
        }
    }
    if (session ? n < 4 : n != 1) kc_usage ();
    int dest = session ? atoi (a[2]) : 0;
    if (session && (dest < 3 || dest > 9)) kc_bad ("The target fd must be between 3 and 9", 2);
    int id = session ? -3 : kc_id (a[0]), fds[2];
    if (pipe2 (fds, O_CLOEXEC | O_EXCL)) kc_fail ("pipe2");
    if (ioctl (fds[0], _IO ('W', 0x60), 1)) kc_fail ("ioctl(IOC_WATCH_QUEUE_SET_SIZE)");
    if (session && kc (JOIN_SESSION_KEYRING, name, 0, 0, 0) < 0) kc_fail ("keyctl_join_session_keyring");
    if (kc (WATCH_KEY, id, fds[0], 0, 0) < 0) kc_fail ("keyctl_watch_key");
    if (!session) { kc_events (fds[0], stdout, stdout, mask ? mask : 255, 0); return; }
    FILE *events = fopen (a[0], "we");
    if (!events) kc_fail (a[0]);
    FILE *gc = fopen (a[1], "we");
    if (!gc) kc_fail (a[1]);
    pid_t parent = getpid (), child = fork ();
    if (child < 0) kc_fail ("fork");
    if (!child) {
        if (prctl (PR_SET_PDEATHSIG, SIGTERM) || getppid () != parent) _exit (1);
        if (dup2 (fds[0], dest) < 0 || fcntl (dest, F_SETFD, 0) < 0) kc_fail ("dup2");
        bos_exec_program (a[3], a+3, NULL, 1);
        kc_fail (a[3]);
    }
    kc_events (fds[0], events, gc, mask ? mask : 255, child);
}

#define IS(s) (!strcmp (cmd, s))
#define ARITY(lo,hi) do { if (n < (lo) || n > (hi)) kc_usage (); } while (0)
#define CHECK(call,label) do { result = (call); if (result < 0) kc_fail (label); } while (0)
static void
kc_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    if (argc < 2) kc_usage ();
    const char *cmd = argv[1];
    int n = argc-2;
    char **a = argv+2;
    long result;
    if (IS ("--version")) { puts ("keyctl from keyutils-1.6.3 (Built 2025-04-13)"); return; }
    if (IS ("supports")) { ARITY (0,1); kc_supports (a[0]); return; }
    if (IS ("session") || IS ("new_session")) {
        int join = IS ("session");
        if (!join && n > 1) kc_usage ();
        char *name = n && (!join || strcmp (a[0], "-")) ? a[0] : NULL;
        if (name) kc_check_name ("keyring", name);
        CHECK (kc (JOIN_SESSION_KEYRING, name, 0, 0, 0), "keyctl_join_session_keyring");
        if (!join) {
            long id = result;
            CHECK (kc (SESSION_TO_PARENT, 0, 0, 0, 0), "keyctl_session_to_parent");
            printf ("%ld\n", id);
            return;
        }
        fprintf (stderr, "Joined session keyring: %ld\n", result);
        char *shell[] = {getenv ("SHELL"), NULL};
        if (!shell[0]) shell[0] = "/bin/sh";
        char **args = n > 1 ? a+1 : shell;
        bos_exec_program (args[0], args, NULL, 1);
        kc_fail (args[0]);
    }
    int hex = n && !strcmp (a[0], "-x") &&
        (IS ("show") || IS ("add") || IS ("padd") || IS ("update") || IS ("pupdate") ||
         IS ("instantiate") || IS ("pinstantiate") || IS ("dh_compute_kdf_oi"));
    if (hex) { a++; n--; }
    if (IS ("show")) {
        ARITY (0,1);
        int id = n ? kc_id (a[0]) : -3;
        puts (n ? "Keyring" : "Session Keyring");
        if (id < 0) id = kc (GET_KEYRING_ID, id, 0, 0, 0);
        struct kc_desc d;
        if (id < 0 || kc_describe (id, &d)) { fflush (stdout); kc_fail ("Unable to dump key"); }
        kc_line (id, &d, 1, hex, 0, 0, 0);
        if (!strcmp (d.type, "keyring")) kc_list (id, 1, hex, 1, 0, 0);
        return;
    }
    if (IS ("newring") || IS ("add") || IS ("padd")) {
        int ring = IS ("newring"), count = ring ? 2 : IS ("add") ? 4 : 3;
        ARITY (count,count);
        int dest = kc_id (a[n-1]);
        const char *type = ring ? "keyring" : a[0], *name = a[!ring];
        kc_check_name (type, name);
        size_t len = 0;
        unsigned char *data = ring ? NULL : kc_data (n == 4 ? a[2] : NULL, hex, &len);
        result = syscall (SYS_add_key, type, name, data, len, (long)dest);
        free (data);
        if (result < 0) kc_fail ("add_key");
        printf ("%ld\n", result);
        return;
    }
    if (IS ("request") || IS ("request2") || IS ("prequest2")) {
        int count = IS ("request2") ? 3 : 2;
        ARITY (count,count+1);
        int dest = n > count ? kc_id (a[count]) : 0;
        size_t len;
        char *info = IS ("request") ? NULL : IS ("request2") ? a[2] : (char *)kc_input (NULL, &len);
        CHECK (syscall (SYS_request_key, a[0], a[1], info, dest), "request_key");
        printf ("%ld\n", result);
        return;
    }
    if (IS ("purge") || IS ("reap")) {
        struct kc_filter f = { .reap = IS ("reap") };
        while (n && *a[0] == '-') {
            if (f.reap && !strcmp (a[0], "-v")) f.verbose = 1;
            else if (!f.reap && !strcmp (a[0], "-i")) f.insensitive = 1;
            else if (!f.reap && !strcmp (a[0], "-p")) f.prefix = 1;
            else if (!f.reap && !strcmp (a[0], "-s")) f.search = 1;
            else kc_usage ();
            a++; n--;
        }
        if (f.reap) { ARITY (0,0); }
        else { ARITY ((f.prefix || f.insensitive || f.search) ? 2 : 1,2); f.type = a[0]; f.name = a[1]; }
        printf (f.reap ? "%d keys reaped\n" : "purged %d keys\n", kc_walk (-3, &f, 0));
        return;
    }
    if (IS ("pkey_query") || IS ("pkey_sign") || IS ("pkey_verify") || IS ("pkey_encrypt") || IS ("pkey_decrypt")) {
        kc_pkey (cmd, n, a);
        return;
    }
    if (IS ("dh_compute") || IS ("dh_compute_kdf") || IS ("dh_compute_kdf_oi")) {
        int kdf = !IS ("dh_compute");
        ARITY (kdf ? 5 : 3,kdf ? 5 : 3);
        struct keyctl_dh_params p = { .priv = kc_id (a[0]), .prime = kc_id (a[1]), .base = kc_id (a[2]) };
        struct keyctl_kdf_params k = {0};
        size_t len = 0;
        if (kdf) {
            len = strtoul (a[3], NULL, 0);
            if (len > KC_LIMIT) kc_bad ("Output too long", 2);
            k.hashname = a[4];
            if (IS ("dh_compute_kdf_oi")) {
                size_t size;
                k.otherinfo = (char *)kc_data (NULL, hex, &size);
                k.otherinfolen = size;
            }
        } else {
            CHECK (kc (DH_COMPUTE, &p, NULL, 0, NULL), "keyctl_dh_compute_alloc");
            len = result;
            if (len > KC_LIMIT) kc_bad ("Output too long", 1);
        }
        void *buf = xmalloc (len+1);
        CHECK (kc (DH_COMPUTE, &p, buf, len, kdf ? &k : NULL), kdf ? "keyctl_dh_compute_kdf" : "keyctl_dh_compute_alloc");
        if ((size_t)result <= len) kc_dump (buf, result, "result");
        return;
    }
    if (IS ("watch_add") || IS ("watch_rm")) {
        ARITY (2,2);
        int fd = atoi (a[0]), id = kc_id (a[1]);
        CHECK (kc (WATCH_KEY, id, fd, IS ("watch_rm") ? -1 : 0, 0), "keyctl_watch_key");
        return;
    }
    if (IS ("watch_sync")) {
        ARITY (1,1);
        int avail;
        if (ioctl (atoi (a[0]), FIONREAD, &avail)) kc_fail ("ioctl(FIONREAD)");
        return;
    }
    if (IS ("watch") || IS ("watch_session")) {
        kc_watch (IS ("watch_session"), n, a);
        return;
    }
    if (IS ("--test")) {
        if (!n) kc_usage ();
        kc_bad ("Unknown test command", 2);
    }
    int exclusive = IS ("move") && n && !strcmp (a[0], "-f");
    if (exclusive) { a++; n--; }
    static const struct { const char *name; int lo, hi; } arities[] = {
        {"id",1,1},{"describe",1,1},{"rdescribe",1,2},{"list",1,1},{"rlist",1,1},
        {"read",1,1},{"print",1,1},{"pipe",1,1},{"security",1,1},{"clear",1,1},
        {"invalidate",1,1},{"revoke",1,1},{"get_persistent",1,2},{"search",3,4},
        {"link",2,2},{"unlink",1,2},{"move",3,3},{"timeout",2,2},{"chown",2,2},
        {"chgrp",2,2},{"setperm",2,2},{"update",2,2},{"pupdate",1,1},{"instantiate",3,3},
        {"pinstantiate",2,2},{"negate",3,3},{"reject",4,4},{"restrict_keyring",1,3},{NULL,0,0}
    };
    int i = 0;
    while (arities[i].name && !IS (arities[i].name)) i++;
    if (!arities[i].name) kc_bad ("Unknown command", 2);
    ARITY (arities[i].lo,arities[i].hi);
    int id = kc_id (a[0]);
    if (IS ("id")) {
        CHECK (kc (GET_KEYRING_ID, id, 0, 0, 0), "keyctl_get_keyring_ID");
        printf ("%ld\n", result);
    } else if (IS ("list") || IS ("rlist")) kc_list (id, 0, 0, 0, IS ("rlist"), 0);
    else if (IS ("read") || IS ("print") || IS ("pipe")) kc_read (id, cmd);
    else if (IS ("describe")) {
        struct kc_desc d;
        if (kc_describe (id, &d)) kc_fail ("keyctl_describe_alloc");
        kc_line (id, &d, 0, 0, 0, 1, 0);
    } else if (IS ("rdescribe") || IS ("security")) {
        size_t len;
        char *s = kc_fetch (IS ("security") ? KEYCTL_GET_SECURITY : KEYCTL_DESCRIBE, id, &len);
        if (!s) kc_fail (IS ("security") ? "keyctl_getsecurity" : "keyctl_describe");
        if (n == 2 && !*a[1]) kc_usage ();
        if (n == 2) {
            char *p = s;
            for (int j = 0; j < 4 && (p = strchr (p, ';')); j++) *p++ = *a[1];
        }
        puts (s);
    } else if (IS ("search")) {
        kc_check_name (a[1], a[2]);
        CHECK (kc (SEARCH, id, a[1], a[2], n == 4 ? kc_id (a[3]) : 0), "keyctl_search");
        printf ("%ld\n", result);
    } else if (IS ("get_persistent")) {
        CHECK (kc (GET_PERSISTENT, n == 2 ? kc_number (a[1], "uid") : -1, id, 0, 0), "keyctl_get_persistent");
        printf ("%ld\n", result);
    } else if (IS ("clear")) CHECK (kc (CLEAR, id, 0, 0, 0), "keyctl_clear");
    else if (IS ("revoke")) CHECK (kc (REVOKE, id, 0, 0, 0), "keyctl_revoke");
    else if (IS ("invalidate")) CHECK (kc (INVALIDATE, id, 0, 0, 0), "keyctl_invalidate");
    else if (IS ("link")) CHECK (kc (LINK, id, kc_id (a[1]), 0, 0), "keyctl_link");
    else if (IS ("unlink") && n == 2) CHECK (kc (UNLINK, id, kc_id (a[1]), 0, 0), "keyctl_unlink");
    else if (IS ("unlink")) {
        struct kc_filter f = { .target = id };
        printf ("%d links removed\n", kc_walk (-3, &f, 0));
    } else if (IS ("move")) {
        int from = kc_id (a[1]), to = kc_id (a[2]);
        CHECK (kc (MOVE, id, from, to, exclusive ? 0 : KEYCTL_MOVE_EXCL), "keyctl_move");
    } else if (IS ("timeout")) CHECK (kc (SET_TIMEOUT, id, kc_number (a[1], "timeout"), 0, 0), "keyctl_set_timeout");
    else if (IS ("chown")) CHECK (kc (CHOWN, id, kc_number (a[1], "uid"), -1, 0), "keyctl_chown");
    else if (IS ("chgrp")) CHECK (kc (CHOWN, id, -1, kc_number (a[1], "gid"), 0), "keyctl_chown");
    else if (IS ("setperm")) CHECK (kc (SETPERM, id, kc_number (a[1], "permissions"), 0, 0), "keyctl_setperm");
    else if (IS ("restrict_keyring")) CHECK (kc (RESTRICT_KEYRING, id, a[1], n == 3 ? a[2] : NULL, 0), "keyctl_restrict_keyring");
    else if (IS ("negate") || IS ("reject")) {
        long t = kc_number (a[1], "timeout");
        if (n == 3) CHECK (kc (NEGATE, id, t, kc_id (a[2]), 0), "keyctl_negate");
        else CHECK (kc (REJECT, id, t, kc_number (a[2], "error"), kc_id (a[3])), "keyctl_negate");
    } else {
        size_t len;
        unsigned char *data = kc_data (*cmd == 'p' ? NULL : a[1], hex, &len);
        if (IS ("update") || IS ("pupdate")) CHECK (kc (UPDATE, id, data, len, 0), "keyctl_update");
        else CHECK (kc (INSTANTIATE, id, data, len, kc_id (a[n-1])), "keyctl_instantiate");
    }
}

/* Flush here so a buffered write failure changes this command's status. */
static void
kc_run (int argc, char **argv)
{
    kc_main (argc, argv);
    if (fflush (stdout) || ferror (stdout)) kc_fail ("write stdout");
}

int keyctl_builtin (WORD_LIST *list) { return bos_run_apart (list, kc_run); }

char *keyctl_doc[] = {
    "Manage Linux kernel keys and keyrings.",
    "new_session [NAME] joins a keyring for the calling shell.",
    "session [NAME [COMMAND...]] runs a command in a new session.",
    "add TYPE DESC DATA RING takes a payload argument. Use padd TYPE DESC RING for stdin.",
    "pipe KEY writes raw bytes. print KEY displays text or hexadecimal.",
    "Input is limited to 1048575 bytes. Some key types impose smaller limits.",
    "Names and descriptions may use up to 4095 bytes. Serials are signed 32-bit integers.",
    "Run keyctl without arguments for the full command list.",
    (char *) NULL
};

struct builtin keyctl_struct = {
    "keyctl",
    keyctl_builtin,
    BUILTIN_ENABLED,
    keyctl_doc,
    "keyctl COMMAND [ARG]...",
    0
};
