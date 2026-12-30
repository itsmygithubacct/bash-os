/* SPDX-License-Identifier: MIT */
/* rsync: the command as a whole: which side is where, starting the other one,
   agreeing with it, and the way out. */
#ifndef BASHOS_RSYNC_MAIN_H
#define BASHOS_RSYNC_MAIN_H

#include "rsync/rsync-generate.h"
#include <glob.h>
#include <netdb.h>
#include <netinet/in.h>
#include <termios.h>

static volatile sig_atomic_t rs_signal;
static int rs_exit_code;                /* what the other side's program ended with */
static int rs_text_inc;                 /* what is said about the list */

/* ----- messages that come in ----- */

static void
rs_message (int kind, char *text, size_t n)
{
    int32_t v = n >= 4 ? (int32_t) bos_le32 (text) : 0;
    int half = rs_role == ROLE_RECEIVER && rs_receiver_pid == 0;
    switch (kind) {
        case M_ERROR_XFER: case M_INFO: case M_ERROR: case M_WARNING:
        case M_ERROR_SOCKET: case M_ERROR_UTF8: case M_LOG: case M_CLIENT:
            if (n)
                rs_say (kind == M_ERROR_SOCKET || kind == M_ERROR_UTF8 ? M_ERROR : kind, text, n);
            return;
        case M_NOOP:
            if (rs_role == ROLE_SENDER && o.server)
                rs_keepalive ();
            return;
        case M_IO_ERROR:
            if (n != 4) break;
            if (half)
                rs_frame (M_IO_ERROR, text, 4);
            rs_io_error |= v & 7;
            return;
        case M_IO_TIMEOUT:
            if (n != 4 || o.server) break;
            if (!o.timeout || o.timeout > v)
                o.timeout = v > 0 ? v : 0;
            return;
        case M_ERROR_EXIT:
            if (n != 0 && n != 4) break;
            if (half || (o.server && rs_role == ROLE_GENERATOR && n)) {
                rs_frame (M_ERROR_EXIT, text, n);
                rs_flush ();
            }
            rs_exit (n ? v & 0xff : RX_STREAMIO, NULL);
        case M_DELETED:
            if (rs_role != ROLE_SENDER || o.server || !n) break;
            rs_show_deleted (text, text[n - 1] == 0);
            return;
        case M_SUCCESS:
            if (n != 4 && !(n == 20 && rs_local && rs_role == ROLE_SENDER)) break;
            if (rs_role == ROLE_SENDER) {
                rs_sent_ok (v, n == 20 ? text + 4 : NULL);
                return;
            }
            if (rs_role == ROLE_GENERATOR) {
                rs_file_done (v, 1);
                return;
            }
            break;
        case M_NO_SEND:
            if (n != 4) break;
            if (half) {
                rs_frame (M_NO_SEND, text, 4);
                return;
            }
            if (rs_role == ROLE_GENERATOR) {
                rs_file_done (v, 0);
                return;
            }
            break;
        case M_REDO:
            if (n != 4 || rs_role != ROLE_GENERATOR) break;
            rs_queue_add (&rs_again, v);
            return;
        case M_STATS:
            return;
        default:
            if (rs_role != ROLE_GENERATOR || rs_receiver_pid <= 0)
                break;
            switch (kind) {
                case M_OWN_PART: rs_add (&rs_part, text, n); return;
                case M_OWN_FLIST: rs_own_list (text, n); return;
                case M_OWN_EOF: rs_flist_eof = 1; return;
                case M_OWN_LATE: rs_file_late (v); return;
                case M_OWN_DONE: rs_receiver_done++; return;
                case M_OWN_TOTALS: {
                    int64_t t[17];
                    if (n != sizeof t) break;
                    memcpy (t, text, sizeof t);
                    if (!o.server) {
                        rs_total_in = (uint64_t) t[0];
                        rs_total_out = (uint64_t) t[1];
                        rs_total_size = t[2];
                        rs_flist_make_ms = t[7];
                        rs_flist_send_ms = t[8];
                    }
                    rs_data.literal = t[3];
                    rs_data.matched = t[4];
                    rs_sent.files = t[5];
                    rs_sent.size = t[6];
                    rs_flist_bytes = (uint64_t) t[9];
                    rs_xfer_error |= (int) t[10];
                    rs_io_error |= (int) t[11];
                    if (o.read_batch) {
                        rs_made.reg = t[12];
                        rs_made.dir = t[13];
                        rs_made.link = t[14];
                        rs_made.dev = t[15];
                        rs_made.special = t[16];
                    }
                    return;
                }
            }
    }
    rs_msg (M_ERROR, "invalid message %d:%lu [%s%s]\n", kind, (unsigned long) n, rs_whoami (), o.server ? "" : "/client");
    rs_exit (RX_STREAMIO, "io.c(1700)");
}

static void
rs_stats_read (void)
{
    rs_total_in = (uint64_t) rs_rlong (3);      /* what the server read, this side sent */
    rs_total_out = (uint64_t) rs_rlong (3);
    rs_total_size = rs_rlong (3);
    rs_flist_make_ms = rs_rlong (3);
    rs_flist_send_ms = rs_rlong (3);
    uint64_t t = rs_total_in;
    rs_total_in = rs_total_out;
    rs_total_out = t;
}

/* ----- the way out ----- */

/* Wait for a child, and give its status. */
static int
rs_reap (pid_t pid, int ms)
{
    int st;
    for (int i = 0;; i++) {
        pid_t r = waitpid (pid, &st, ms < 0 ? 0 : WNOHANG);
        if (r == pid)
            return WIFEXITED (st) ? WEXITSTATUS (st) : WTERMSIG (st) == SIGUSR1 ? RX_SIGNAL1 : 128 + WTERMSIG (st);
        if (r < 0 && errno != EINTR)
            return 0;
        if (ms >= 0) {
            if (i * 10 >= ms)
                return -1;
            struct timespec t = { 0, 10000000 };
            nanosleep (&t, NULL);
        }
    }
}

static void
rs_cleanup (int code)
{
    if (rs_role == ROLE_RECEIVER)
        rs_keep_partial ();
    if (rs_role == ROLE_GENERATOR && rs_receiver_pid > 0 && code) {
        kill (rs_receiver_pid, SIGUSR1);
        rs_reap (rs_receiver_pid, 5000);
        rs_receiver_pid = -1;
    }
}

static void
rs_stream_end (void)
{
    int code = RX_STREAMIO;
    if (rs_role == ROLE_GENERATOR && rs_receiver_pid > 0) {
        /* the other half said why it left */
        code = rs_reap (rs_receiver_pid, 2000);
        rs_receiver_pid = -1;
        if (code <= 0) {
            rs_msg (M_ERROR, "the other side ended before all was dealt with [%s]\n", rs_whoami ());
            rs_exit (RX_PROTOCOL, "rsync.c(982)");
        }
        rs_exit (code, NULL);
    }
    if (rs_exiting)
        _exit (code);
    if (rs_child > 0) {
        int st = rs_reap (rs_child, 1000);
        rs_child = -1;
        if (st > 0 && (st == RX_IPC || (st > 100 && st < 128) || st == 255 || (rs_local && st < 128)))
            code = st;
    }
    if (rs_local && !o.server && code == RX_UNSUPPORTED && o.iconv)
        code = RX_STREAMIO;
    if (rs_local && !o.server && code != RX_STREAMIO)
        rs_exit (code, NULL);
    if (o.read_batch && io.got < 4)
        io.got = 0;
    if (!o.server || io.got)
        rs_msg (M_ERROR, "rsync: connection unexpectedly closed (%s bytes received so far) [%s]\n", rs_n ((int64_t) io.got), rs_whoami ());
    rs_exit (code, "io.c(285)");
}

static void
rs_on_signal (int s)
{
    if (rs_signal) {
        if (rs_now.tmp)
            unlink (rs_now.tmp);
        _exit (RX_SIGNAL);
    }
    rs_signal = s;
}

static void
rs_signal_check (void)
{
    if (rs_signal && !rs_exiting)
        rs_exit (rs_signal == SIGUSR1 ? RX_SIGNAL1 : RX_SIGNAL, o.server ? NULL : rs_signal == SIGUSR1 ? "main.c(1660)" : "rsync.c(874)");
}

static void
rs_signals (void)
{
    static const int s[] = { SIGINT, SIGTERM, SIGHUP, SIGUSR1 };
    struct sigaction a;
    memset (&a, 0, sizeof a);
    a.sa_handler = rs_on_signal;
    for (size_t i = 0; i < sizeof s / sizeof *s; i++)
        sigaction (s[i], &a, NULL);
    signal (SIGPIPE, SIG_IGN);
    signal (SIGCHLD, SIG_DFL);
}

/* The end of a whole run: the status, and a line if something was wrong. */
static void
rs_end (const char *where)
{
    int code = rs_exit_code;
    if (code)
        rs_exit (code, o.server ? NULL : where);        /* what the other side says counts */
    if (rs_io_error & IOERR_DEL_LIMIT || rs_del_skipped)
        code = RX_DEL_LIMIT;
    if (rs_io_error & IOERR_VANISHED && !code)
        code = RX_VANISHED;
    if (rs_io_error & IOERR_GENERAL || rs_xfer_error)
        code = RX_PARTIAL;
    rs_exit (code, o.server ? NULL : where);
}

/* ----- agreeing on how to talk ----- */

static void
rs_pick (const char *mine_text, int (*find) (const char *, size_t), int *to)
{
    char *theirs = rs_rstring (4096);
    const char *client = o.server ? theirs : mine_text, *server = o.server ? mine_text : theirs;
    for (const char *c = client; *c; ) {
        size_t n = strcspn (c, " ");
        for (const char *s = server; *s && n; ) {
            size_t m = strcspn (s, " ");
            if (n == m && !strncmp (c, s, n)) {
                *to = find (c, n);
                if (*to != -1) {
                    free (theirs);
                    return;
                }
            }
            s += m;
            s += *s == ' ';
        }
        c += n;
        c += *c == ' ';
    }
    rs_msg (M_ERROR, "Failed to negotiate a choice: the other side has only \"%s\"\n", theirs);
    rs_exit (RX_UNSUPPORTED, "compat.c(422)");
}

static const char rs_sum_list[] = "xxh128 xxh3 xxh64 md5 md4 sha1";
static const char rs_zip_list[] = "zstd lz4 zlibx zlib";

static void
rs_set_flags (unsigned flags)
{
    rs_inc = flags & 1;
    rs_link_times = flags >> 1 & 1;
    rs_xattr_optim = flags >> 4 & 1;
    rs_seed_order = flags >> 5 & 1;
    rs_wide_flags = flags >> 7 & 1;
    rs_id0_names = flags >> 8 & 1;
}

#include "rsync/rsync-batch.h"

static void
rs_handshake (int have_version)
{
    unsigned flags = 0;
    int own = o.protocol ? o.protocol : RS_PROTOCOL;
    io.in_mux = io.out_mux = 0;
    if (!have_version) {
        rs_w32 ((uint32_t) own);
        rs_flush ();
        rs_proto = (int) rs_r32 ();
    }
    if (rs_proto < 20 || rs_proto > 40) {
        rs_msg (M_ERROR, "protocol version mismatch -- is your shell clean?\n");
        rs_msg (M_ERROR, "(see the rsync manpage for an explanation)\n");
        rs_exit (RX_PROTOCOL, "compat.c(625)");
    }
    if (rs_proto > own)
        rs_proto = own;
    if (rs_proto < RS_PROTOCOL_MIN) {
        rs_msg (M_ERROR, "The other side speaks protocol %d; this rsync needs %d or newer.\n", rs_proto, RS_PROTOCOL_MIN);
        rs_exit (RX_PROTOCOL, "compat.c(640)");
    }
    if (o.server) {
        const char *i = o.client_info ? o.client_info : "";
        const char *dot = strchr (i, '.');
        static const char letters[] = "iLsfxCIvu";
        i = dot ? dot + 1 : i;
        for (int k = 0; letters[k]; k++)
            if (strchr (i, letters[k]))
                flags |= 1u << k;
        /* a list in one piece is what these need */
        if (!o.recurse || !o.inc_recurse || o.delay_updates || o.prune
            || o.del == DEL_BEFORE || o.del == DEL_AFTER)
            flags &= ~1u;
        if (flags & 128) rs_wvar (flags);
        else rs_w8 ((int) flags);
    } else {
        rs_flush ();
        flags = (unsigned) rs_rvar ();
    }
    rs_set_flags (flags);
    if (rs_inc && !o.server && !o.recurse)
        rs_protocol_error ("the server sends the list in pieces, but was not asked to");
    int sums = o.sum_file == CS_AUTO, zips = o.compress && o.compress_kind == ZC_AUTO;
    if (rs_wide_flags) {
        /* Batch headers encode a compression bit, but no algorithm names. */
        char *s = rs_fmt ("%s%s", o.write_batch ? "md5" : rs_sum_list, o.server ? " none" : "");
        char *z = rs_fmt ("%s%s", o.write_batch ? "zlib" : rs_zip_list, o.server ? " none" : "");
        if (sums) rs_wstring (s, strlen (s));
        if (zips) rs_wstring (z, strlen (z));
        rs_flush ();
        if (sums) {
            rs_pick (s, rs_hash_find, &o.sum_file);
            o.sum_flist = o.sum_file;
        }
        if (zips)
            rs_pick (z, rs_zip_find, &o.compress_kind);
        free (s);
        free (z);
    } else {
        if (sums) o.sum_file = o.sum_flist = CS_MD5;
        if (zips) o.compress_kind = ZC_ZLIB;
    }
    rs_zip = o.compress ? o.compress_kind : ZC_NONE;
    rs_zip_level = o.compress_level;
    if (rs_zip == ZC_ZSTD) {
        if (rs_zip_level == INT_MIN || rs_zip_level == 0) rs_zip_level = 3;
        if (rs_zip_level > ZSTD_maxCLevel ()) rs_zip_level = ZSTD_maxCLevel ();
    } else if (rs_zip == ZC_ZLIB || rs_zip == ZC_ZLIBX) {
        if (rs_zip_level == INT_MIN || rs_zip_level < 0) rs_zip_level = 6;
        if (rs_zip_level > 9) rs_zip_level = 9;
    }
    if (o.server) {
        rs_seed = o.have_seed ? o.seed : (uint32_t) time (NULL) ^ (uint32_t) getpid () << 6;
        rs_w32 (rs_seed);
        rs_flush ();
    } else
        rs_seed = rs_r32 ();
    if (o.write_batch && !o.server)
        rs_batch_header (flags);
    io.in_mux = io.out_mux = 1;
    io.got = io.sent = 0;
}

/* ----- the receiving side ----- */

static void
rs_enter (const char *dir, const char *what, int code, const char *where)
{
    if (chdir (dir) < 0) {
        rs_fail (M_ERROR, what, dir);
        rs_exit (code, where);
    }
    if (!getcwd (rs_cwd, sizeof rs_cwd))
        strcpy (rs_cwd, "/");
}

/* The list is one folder. Is there something in it? If not, it gets the name
   of the destination, so this has to be known before anything is made. Both
   halves of this side come after it and have the piece already. */
static int
rs_look_inside (void)
{
    if (!rs_inc || rs_flist_eof)
        return 0;
    int32_t ndx = rs_rndx ();
    if (ndx == NDX_FLIST_EOF) {
        rs_flist_eof = 1;
        return 0;
    }
    if (ndx > NDX_FLIST || NDX_FLIST - ndx >= rs_dirs_n) {
        rs_msg (M_ERROR, "Invalid file index: %d (%d - %d) [%s]\n", (int) ndx, -1, NDX_FLIST - rs_dirs_n + 1, rs_whoami ());
        rs_exit (RX_PROTOCOL, "rsync.c(350)");
    }
    rs_list *l = rs_list_receive (NDX_FLIST - ndx);
    rs_groups_note (l);
    return l->n;
}

/* DEST: a folder to go into, or the name of one file. */
static void
rs_enter_dest (const char *dest, const rs_list *l)
{
    struct stat st;
    int files = 0, all_dir = 0;
    if (!dest || !*dest)
        dest = ".";
    for (int i = 0; i < l->n; i++)
        if (!(l->f[i]->flags & FF_GONE))
            all_dir = S_ISDIR (l->f[i]->mode);
    files = l->n;                       /* one that was named twice counts as two */
    if (files == 1 && all_dir)
        files += rs_look_inside ();
    size_t n = strlen (dest);
    int slash = dest[n - 1] == '/', made = 0;
    if (o.mkpath) {
        /* the last part is a folder if it has a slash, or must be one */
        char *way = rs_fmt ("%s%s", dest, slash || files > 1 ? "/" : "");
        char *cut = strrchr (way, '/');
        while (cut && cut > way && cut[-1] == '/')
            *cut-- = 0;
        char *top = cut && cut != way ? rs_fmt ("%.*s", (int) (cut - way), way) : NULL;
        int new = 0;
        if (top && stat (top, &st) < 0 && errno == ENOENT) {
            if (o.dry_run) {
                rs_flist_dry = 2;
                for (char *s = top; *s; s++)
                    if (*s != '/' && (!s[1] || s[1] == '/')) {
                        char keep = s[1];
                        s[1] = 0;
                        new += stat (top, &st) < 0;
                        s[1] = keep;
                    }
            } else if ((new = rs_make_way (way, 0777)) < 0) {
                rs_fail (M_ERROR, "mkpath", top);
                rs_exit (RX_FILEIO, "main.c(750)");
            }
            if (o.info[I_NAME] || rs_want_items)
                rs_msg (M_INFO, "created %d director%s for %s\n", new, new == 1 ? "y" : "ies", files || slash ? top : dest);
        }
        free (top);
        free (way);
    }
    if (rs_flist_dry < 2 && stat (dest, &st) == 0) {
        if (S_ISDIR (st.st_mode)) {
            rs_enter (dest, "change_dir#1", RX_FILESELECT, "main.c(768)");
            return;
        }
        if (files > 1) {
            rs_msg (M_ERROR, "ERROR: destination must be a directory when copying more than 1 file\n");
            rs_exit (RX_FILESELECT, "main.c(777)");
        }
        if (all_dir) {
            rs_msg (M_ERROR, "ERROR: cannot overwrite non-directory with a directory\n");
            rs_exit (RX_FILESELECT, "main.c(783)");
        }
    } else if (rs_flist_dry < 2 && errno != ENOENT) {
        int e = errno;
        char *full = rs_full (dest);
        rs_msg (M_ERROR, "rsync: [%s] ERROR: cannot stat destination \"%s%s\": %s (%d)\n", rs_whoami (), full,
                slash ? "/" : "", strerror (e), e);
        rs_exit (RX_FILESELECT, "main.c(789)");
    } else if (files > 1 || slash || (files && o.relative && strchr (l->f[0]->name, '/')) || (all_dir && !strcmp (l->f[0]->name, ".") && !o.existing)) {
        /* a new folder */
        char *d = rs_dup (dest);
        while (n > 1 && d[n - 1] == '/')
            d[--n] = 0;
        if (o.dry_run)
            rs_flist_dry = 2;
        else if (rs_flist_dry < 2) {
            if (mkdir (d, 0777) < 0) {
                rs_fail (M_ERROR, "mkdir", d);
                rs_exit (RX_FILEIO, "main.c(808)");
            }
            made = rs_dest_new = 1;
        }
        if ((o.info[I_NAME] || rs_want_items) && (files != 1 || slash || strcmp (l->f[0]->name, ".")))
            rs_msg (M_INFO, "created directory %s\n", d);
        if (made)
            rs_enter (d, "change_dir#2", RX_FILESELECT, "main.c(828)");
        else {
            char *full = rs_full (d);
            snprintf (rs_cwd, sizeof rs_cwd, "%s", full);
            free (full);
            /* the folder is not there to go into */
            for (int i = 0; i < o.dests.n; i++)
                o.dests.v[i] = rs_full (o.dests.v[i]);
        }
        /* a dir as the one thing goes in there, by its own name */
        free (d);
        return;
    }
    /* the one file, under a name of its own */
    const char *cut = strrchr (dest, '/');
    if (cut) {
        char *dir = rs_fmt ("%.*s", cut == dest ? 1 : (int) (cut - dest), dest);
        if (rs_flist_dry < 2)
            rs_enter (dir, "change_dir#3", RX_FILESELECT, "main.c(855)");
        free (dir);
        rs_local_name = rs_dup (cut + 1);
    } else
        rs_local_name = rs_dup (dest);
}

/* Folders that options name are seen from the destination. */
static void
rs_check_dirs (void)
{
    struct stat st;
    if (o.temp_dir) {
        if (!*o.temp_dir || stat (o.temp_dir, &st) < 0) {
            rs_msg (M_ERROR, "The temp-dir does not exist: %s\n", o.temp_dir);
            rs_exit (RX_SYNTAX, "main.c(1056)");
        }
        if (!S_ISDIR (st.st_mode)) {
            rs_msg (M_ERROR, "The temp-dir is not a directory: %s\n", o.temp_dir);
            rs_exit (RX_SYNTAX, "main.c(1061)");
        }
    }
    if (o.backup && o.backup_dir && o.info[I_BACKUP])
        rs_msg (M_INFO, "%sbackup_dir is %s\n", rs_flist_dry < 2 && stat (o.backup_dir, &st) == 0 ? "" : "(new) ", o.backup_dir);
    const char *kind = o.dest_kind == DEST_COMPARE ? "compare" : o.dest_kind == DEST_COPY ? "copy" : "link";
    for (int i = 0; i < o.dests.n; i++)
        if (rs_flist_dry < 2 && stat (o.dests.v[i], &st) < 0) {
            char *full = o.dests.v[i][0] == '/' ? rs_dup (o.dests.v[i]) : rs_join (rs_cwd, o.dests.v[i]);
            rs_msg (M_WARNING, "--%s-dest arg does not exist: %s\n", kind, full);
            free (full);
        } else if (rs_flist_dry < 2 && !S_ISDIR (st.st_mode))
            rs_msg (M_WARNING, "--%s-dest arg is not a dir: %s\n", kind, o.dests.v[i]);
}

/* Take in files, in two processes. IN and OUT lead to the sender. */
/* The next word at the end of a run, where counts of deleted files may still
   come first. */
static int32_t
rs_last_ndx (void)
{
    int32_t n;
    while ((n = rs_rndx ()) == NDX_DEL_STATS)
        rs_del_stats_take ();
    return n;
}

static void
rs_said_list (void)
{
    int push = rs_role == ROLE_SENDER;
    if (o.server || !o.info[I_FLIST] || !(o.recurse || o.dirs))
        return;
    if (rs_text_inc)
        rs_msg (M_CLIENT, "%s incremental file list\n", push ? "sending" : "receiving");
    else {
        rs_list_shown = o.info[I_FLIST] > 1;
        rs_msg (M_INFO, "%s file list ... ", push ? "building" : "receiving");
        rs_line_open = push;
    }
    fflush (stdout);
}

/* The list is complete. */
static void
rs_said_all (const rs_list *l)
{
    if (!o.info[I_FLIST] || !(o.recurse || o.dirs))
        return;
    rs_line_open = 0;
    if (rs_list_shown)
        rs_msg (M_INFO, "%d file%s to consider\n", l->n, l->n == 1 ? "" : "s");
    else
        rs_msg (M_INFO, "done\n");
    rs_list_shown = 0;
}

static void
rs_do_receive (const char *dest)
{
    uint64_t before = io.got - (io.raw.n - io.pos);
    rs_msg (M_LOG, "receiving file list\n");
    int pipes[2], requests[2] = { -1, -1 };
    rs_role = ROLE_BEFORE;
    rs_map_parse (0);
    rs_map_parse (1);
    rs_list *l = rs_list_receive (-1);
    rs_flist_bytes = io.got - (io.raw.n - io.pos) - before;
    if (!rs_inc)
        rs_flist_eof = 1;
    if (!o.server && rs_text_inc < 1)
        rs_said_all (l);
    if (!l->n && !o.server) {
        /* nothing at all: neither side has more to say */
        rs_total_in = io.got;
        rs_total_out = io.sent + io.data.n + io.wire.n;
        rs_flush ();
        return;
    }
    if (l->n || o.server || dest) {
        if (!o.list_only)
            rs_enter_dest (dest, l);    /* a new DEST/ is made even for nothing */
        rs_check_dirs ();
    }
    rs_filter_at (rs_cwd);
    if (o.whole_file < 0)
        o.whole_file = rs_local && o.append == 0;
    rs_groups_note (l);
    fflush (stdout);
    fflush (stderr);
    if (pipe (pipes) < 0 || (o.read_batch && socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, requests) < 0)) {
        rs_msg (M_ERROR, "rsync: [%s] pipe failed: %s (%d)\n", rs_whoami (), strerror (errno), errno);
        rs_exit (RX_IPC, "main.c(1120)");
    }
    /* what was read ahead belongs to the receiver, what waits to go to the generator */
    rs_flush ();
    pid_t pid = fork ();
    if (pid < 0) {
        rs_msg (M_ERROR, "rsync: [%s] fork failed: %s (%d)\n", rs_whoami (), strerror (errno), errno);
        rs_exit (RX_IPC, "main.c(1140)");
    }
    if (pid == 0) {
        rs_receiver_pid = 0;
        rs_child = -1;
        rs_role = ROLE_RECEIVER;
        close (pipes[0]);
        if (o.read_batch) {
            close (requests[1]);
            rs_requests = requests[0];
        } else
            close (io.out);
        io.out = pipes[1];
        io.out_mux = 1;
        int64_t was = rs_xfer_error;
        rs_xfer_error = 0;
        rs_receive_files ();
        if (rs_record_in) {
            if (rs_proto >= 31)
                rs_record ("", 1);
            rs_record_in = 0;
            if (fclose (rs_batch))
                rs_exit (RX_FILEIO, "batch.c(271)");
        }
        int64_t t[17] = { (int64_t) rs_total_in, (int64_t) rs_total_out, rs_total_size, rs_data.literal, rs_data.matched,
                          rs_sent.files, rs_sent.size, rs_flist_make_ms, rs_flist_send_ms, (int64_t) rs_flist_bytes,
                          rs_xfer_error | was, rs_io_error, rs_made.reg, rs_made.dir,
                          rs_made.link, rs_made.dev, rs_made.special };
        rs_frame (M_OWN_TOTALS, t, sizeof t);
        rs_tell (M_OWN_DONE, 0);
        rs_flush ();
        fflush (stdout);
        if (rs_proto >= 31 && !o.read_batch) {
            io.ending = 1;
            if (rs_last_ndx () != NDX_DONE)
                rs_protocol_error ("Invalid packet at end of run");
            rs_tell (M_OWN_DONE, 0);
            rs_flush ();
        }
        fflush (stdout);
        _exit (0);
    }
    int nothing = !l->n;                /* the list is gone when all is done */
    rs_receiver_pid = pid;
    rs_role = ROLE_GENERATOR;
    close (pipes[1]);
    rs_record_in = 0;
    if (o.read_batch) {
        close (requests[0]);
        io.out = requests[1];
        fcntl (io.out, F_SETFL, fcntl (io.out, F_GETFL) | O_NONBLOCK);
    }
    close (io.in);
    io.in = pipes[0];
    io.in_mux = 1;
    io.left = 0;
    io.pos = io.raw.n = 0;
    fcntl (io.in, F_SETFL, fcntl (io.in, F_GETFL) | O_NONBLOCK);
    rs_generate_files ();
    rs_wndx (NDX_DONE);
    rs_flush ();
    while (rs_receiver_done < 3)
        rs_generator_wait ();
    if (rs_proto >= 31 && !o.read_batch) {
        while (rs_receiver_done < 4)
            rs_generator_wait ();
        rs_wndx (NDX_DONE);
        rs_flush ();
    }
    int st = rs_reap (rs_receiver_pid, -1);
    rs_receiver_pid = -1;
    if (nothing)
        rs_role = ROLE_BEFORE;          /* there was nothing to generate */
    if (st)
        rs_exit (st, NULL);
}

/* ----- the sending side ----- */

static void
rs_goodbye (void)
{
    io.ending = 1;
    rs_flush ();
    if (rs_last_ndx () != NDX_DONE)
        rs_protocol_error ("Invalid packet at end of run");
    if (rs_proto >= 31) {
        rs_wndx (NDX_DONE);
        rs_flush ();
        if (rs_last_ndx () != NDX_DONE)
            rs_protocol_error ("Invalid packet at end of run");
    }
}

static void
rs_do_send (char **argv, int argc)
{
    rs_role = ROLE_SENDER;
    rs_msg (M_LOG, "building file list\n");
    rs_list *l = rs_list_send (argv, argc);
    if (o.server && !l->n) {
        rs_flush ();
        return;
    }
    if (!o.server && !rs_text_inc)
        rs_said_all (l);
    rs_send_files ();
    if (o.server || rs_record_out) {
        rs_batch_alone = rs_record_out;
        rs_wlong (io.got, 3);
        rs_wlong (io.sent + io.data.n + 4 * (io.data.n != 0), 3);
        rs_wlong ((uint64_t) rs_total_size, 3);
        rs_wlong ((uint64_t) rs_flist_make_ms, 3);
        rs_wlong ((uint64_t) rs_flist_send_ms, 3);
        if (rs_record_out) {
            if (rs_proto >= 31)
                rs_wndx (NDX_DONE);
            rs_batch_alone = rs_record_out = 0;
            if (fclose (rs_batch))
                rs_exit (RX_FILEIO, "batch.c(271)");
        }
    }
    rs_flush ();
    rs_total_in = io.got;
    rs_total_out = io.sent;
    rs_goodbye ();
}

/* Rules that the receiver needs: for deleting, and for -m. */
static int
rs_receiver_wants_rules (void)
{
    return !rs_local && (o.prune || o.del || o.del_excluded);
}

/* Names from --files-from follow the same encoding as secluded arguments. */
static void
rs_pass_name (const char *name)
{
    char utf[PATH_MAX];
    if (o.secluded > 0 && o.iconv) {
        if (!rs_convert (rs_to_utf8, name, utf, "filename"))
            return;
        name = utf;
    }
    rs_write (name, strlen (name) + 1);
}

/* ----- the server ----- */

static void
rs_do_server (rs_words *args)
{
    o.server = 1;
    rs_role = o.sender ? ROLE_SENDER : ROLE_BEFORE;
    if (args->n && !strcmp (args->v[0], ".")) {
        args->v++;
        args->n--;
    }
    if (o.files_from && strcmp (o.files_from, "-") && (rs_files_fd = open (o.files_from, O_RDONLY | O_CLOEXEC)) < 0) {
        rs_msg (M_ERROR, "rsync: failed to open files-from file %s: %s\n", o.files_from, strerror (errno));
        rs_role = ROLE_START;
        rs_exit (RX_SYNTAX, RS_USAGE_AT);
    }
    fcntl (io.in, F_SETFL, fcntl (io.in, F_GETFL) | O_NONBLOCK);
    fcntl (io.out, F_SETFL, fcntl (io.out, F_GETFL) | O_NONBLOCK);
    if (o.secluded <= 0)
        rs_charset ();
    if (o.only_batch)
        o.dry_run = 1;
    rs_handshake (0);
    if (o.sender) {
        rs_filters_receive ();
        if (o.cvs)
            rs_filters_cvs ();
        if (o.files_from) {
            if (!strcmp (o.files_from, "-"))
                rs_files_wire = 1;
        }
        if (!args->n)
            rs_word (args, rs_dup ("."));
        rs_do_send (args->v, args->n);
    } else {
        if (rs_receiver_wants_rules ())
            rs_filters_receive ();
        if (o.files_from) {
            /* the names are here, but the client needs them */
            char *name;
            rs_files_pass = 1;
            while ((name = rs_files_next ()))
                rs_pass_name (name);
            rs_write ("", 1);
            rs_flush ();
        }
        rs_do_receive (args->n ? args->v[0] : NULL);
    }
    rs_log_end ();
    rs_end (NULL);
}

/* ----- the client ----- */

typedef struct { char *user, *host, *path, *port; int daemon; } rs_place;

/* HOST:PATH, HOST::MODULE, rsync://HOST/MODULE, or a local name (0). */
static int
rs_place_parse (const char *s, rs_place *p)
{
    memset (p, 0, sizeof *p);
    int url = !strncasecmp (s, "rsync://", 8);
    const char *h = url ? s + 8 : s, *end, *at;
    size_t span = strcspn (h, "/");
    if (!url && !memchr (h, ':', span))
        return 0;
    at = memchr (h, '@', span);
    if (at && !url && memchr (h, ':', (size_t) (at - h)))
        at = NULL;
    if (at) {
        p->user = rs_fmt ("%.*s", (int) (at - h), h);
        h = at + 1;
    }
    if (*h == '[' && (end = strchr (h, ']')) && (end[1] == ':' || url)) {
        p->host = rs_fmt ("%.*s", (int) (end - h - 1), h + 1);
        end++;
    } else {
        end = h + strcspn (h, ":/");
        p->host = rs_fmt ("%.*s", (int) (end - h), h);
    }
    if (url) {
        p->daemon = 2;
        if (*end == ':') {
            size_t n = strspn (end + 1, "0123456789");
            p->port = rs_fmt ("%.*s", (int) n, end + 1);
            end += 1 + n;
        }
        if (*end && *end != '/')
            return 0;
        p->path = rs_dup (*end ? end + 1 : "");
        return 1;
    }
    if (*end != ':')
        return 0;
    if (end[1] == ':') {
        p->daemon = 1;
        end++;
    }
    p->path = rs_dup (end + 1);
    return 1;
}

/* Split the words of -e; quotes hold spaces together. */
static void
rs_split_rsh (const char *s, rs_words *w)
{
    while (*s) {
        rs_buf b = { 0 };
        while (*s == ' ')
            s++;
        if (!*s)
            break;
        rs_adds (&b, "");
        while (*s && *s != ' ') {
            if (*s == '"' || *s == '\'') {
                char q = *s++;
                for (;; s++) {
                    if (!*s) {
                        rs_msg (M_ERROR, "Missing trailing-%c in remote-shell command.\n", q);
                        rs_exit (RX_SYNTAX, "main.c(547)");
                    }
                    if (*s == q) {
                        if (s[1] != q)
                            break;
                        s++;            /* two of them are one */
                    }
                    rs_add (&b, s, 1);
                }
                s++;
            } else
                rs_add (&b, s++, 1);
        }
        rs_word (w, b.d);
    }
}

/* Start the remote shell, with this program at its other end. */
static void
rs_start_remote (rs_place *p, rs_place *paths, int n, char *const *env)
{
    rs_words w = { 0 }, opts = { 0 };
    int to[2], from[2];
    const char *rsh = o.rsh;
    if (!rsh) {
        const char *e = getenv ("RSYNC_RSH");
        rsh = e && *e ? rs_dup (e) : "ssh";
    }
    rs_split_rsh (rsh, &w);
    if (p->user) {
        rs_word (&w, rs_dup ("-l"));
        rs_word (&w, p->user);
    }
    if (o.ipv && w.n && !strcmp (strrchr (w.v[0], '/') ? strrchr (w.v[0], '/') + 1 : w.v[0], "ssh"))
        rs_word (&w, rs_dup (o.ipv == 4 ? "-4" : "-6"));
    rs_word (&w, p->host);
    rs_word (&w, rs_dup (o.rsync_path ? o.rsync_path : "rsync"));
    rs_server_args (&opts);
    int hidden = 0;
    for (int i = 0; i < opts.n; i++) {
        /* with -s only the letters are for the shell to see */
        const char *a = opts.v[i];
        if (o.secluded > 0 && i > 0 && opts.v[i - 1][0] == '-' && opts.v[i - 1][1] != '-') {
            if (!strncmp (a, "--iconv=", 8)) {
                rs_word (&w, rs_quote ("", a, 0));
                i++;
            }
            hidden = i;
            break;
        }
        rs_word (&w, rs_quote ("", a, 0));
    }
    if (o.secluded <= 0) {
        rs_word (&w, rs_dup ("."));
        for (int i = 0; i < n; i++)
            rs_word (&w, *paths[i].path ? rs_quote ("", paths[i].path, 1) : rs_dup ("."));
    }
    if (o.verbose > 1) {
        rs_buf b = { 0 };
        for (int i = 0; i < w.n; i++) {
            int q = strpbrk (w.v[i], " %*") != NULL || !*w.v[i];
            rs_adds (&b, q ? "\"" : "");
            rs_adds (&b, w.v[i]);
            rs_adds (&b, q ? "\" " : " ");
        }
        rs_msg (M_INFO, "opening connection using: %s (%d args)\n", b.d, w.n);
        free (b.d);
    }
    fflush (stdout);
    if (socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, to) < 0 || socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, from) < 0) {
        rs_msg (M_ERROR, "rsync: [%s] pipe failed: %s (%d)\n", rs_whoami (), strerror (errno), errno);
        rs_exit (RX_IPC, "pipe.c(50)");
    }
    rs_child = fork ();
    if (rs_child < 0) {
        rs_msg (M_ERROR, "rsync: [%s] fork failed: %s (%d)\n", rs_whoami (), strerror (errno), errno);
        rs_exit (RX_IPC, "pipe.c(62)");
    }
    if (rs_child == 0) {
        rs_child = -1;
        for (int s = 1; s < 32; s++)
            if (s != SIGKILL && s != SIGSTOP)
                signal (s, SIG_DFL);
        dup2 (to[0], 0);
        dup2 (from[1], 1);
        if (w.n)
            bos_exec_program (w.v[0], w.v, (char **) env, 1);
        int e = errno;
        io.out = -1;
        rs_msg (M_ERROR, "rsync: [%s] Failed to exec %s: %s (%d)\n", rs_whoami (), w.n ? w.v[0] : "", strerror (e), e);
        rs_exit (RX_IPC, "pipe.c(85)");
    }
    close (to[0]);
    close (from[1]);
    io.out = to[1];
    io.in = from[0];
    if (o.secluded > 0) {
        rs_write ("rsync", 6);
        for (int i = hidden; hidden && i < opts.n; i++)
            rs_write (opts.v[i], strlen (opts.v[i]) + 1);
        rs_write (".", 2);
        for (int i = 0; i < n; i++)
            if (*paths[i].path) {
                const char *name = paths[i].path;
                char utf[PATH_MAX];
                if (o.iconv) {
                    if (!rs_convert (rs_to_utf8, name, utf, "argument"))
                        rs_exit (RX_PARTIAL, "main.c(1394)");
                    name = utf;
                }
                rs_write (name, strlen (name) + 1);
            }
        rs_write ("", 1);
        rs_flush ();
    }
}

/* Local copies: the other side is a child of this process. */
static void
rs_start_local (const char *dest)
{
    int to[2], from[2];
    if (socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, to) < 0 || socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, from) < 0) {
        rs_msg (M_ERROR, "rsync: [%s] pipe failed: %s (%d)\n", rs_whoami (), strerror (errno), errno);
        rs_exit (RX_IPC, "pipe.c(110)");
    }
    fflush (stdout);
    fflush (stderr);
    rs_local = 1;
    rs_child = fork ();
    if (rs_child < 0) {
        rs_msg (M_ERROR, "rsync: [%s] fork failed: %s (%d)\n", rs_whoami (), strerror (errno), errno);
        rs_exit (RX_IPC, "pipe.c(120)");
    }
    if (rs_child == 0) {
        rs_words args = { 0 };
        rs_child = -1;
        close (to[1]);
        close (from[0]);
        io.in = to[0];
        io.out = from[1];
        o.server_format = o.out_format;
        o.sender = 0;
        o.files_from = NULL;
        o.chmod = NULL;
        o.munge = 0;
        o.client_info = o.recurse && o.inc_recurse ? ".iLsfxCIvu" : ".LsfxCIvu";
        rs_log = NULL;
        if (dest)
            rs_word (&args, rs_dup (dest));
        rs_do_server (&args);
    }
    close (to[0]);
    close (from[1]);
    io.out = to[1];
    io.in = from[0];
}

#include "rsync/rsync-daemon.h"

static void
rs_do_client (rs_words *args, char *const *env)
{
    rs_place dest = { 0 }, *src;
    int n = args->n, push, remote = 0;
    char *to = NULL;
    if (!n) {
        rs_print_version (stderr);
        fputs (rs_help, stderr);
        rs_exit (RX_SYNTAX, NULL);
    }
    if (o.read_batch) {
        rs_role = ROLE_BEFORE;
        to = args->v[n - 1];
        if (rs_place_parse (to, &dest)) {
            rs_msg (M_ERROR, "remote destination is not allowed with --read-batch\n");
            rs_exit (RX_SYNTAX, "main.c(1524)");
        }
        rs_batch_read ();
        rs_charset ();
        rs_said_list ();
        rs_do_receive (to);
        rs_summary ();
        rs_end ("main.c(1956)");
    }
    src = rs_alloc ((size_t) n * sizeof *src);
    /* with one name there is nothing to copy to */
    if (n > 1) {
        to = args->v[n - 1];
        if (rs_place_parse (to, &dest))
            remote = 1;
    }
    push = !rs_place_parse (args->v[0], &src[0]);
    rs_role = push ? ROLE_SENDER : ROLE_BEFORE;
    if (to && !*to && o.old_args <= 0) {
        rs_msg (M_ERROR, "Empty destination arg specified (use \".\" or see --old-args).\n");
        rs_exit (RX_SYNTAX, "main.c(685)");
    }
    if (!push) {
        if (remote) {
            rs_msg (M_ERROR, "The source and destination cannot both be remote.\n");
            rs_exit (RX_SYNTAX, "main.c(1471)");
        }
        int srcs = to ? n - 1 : n;
        for (int i = 1; i < srcs; i++) {
            if (!rs_place_parse (args->v[i], &src[i])) {
                rs_msg (M_ERROR, "Unexpected local arg: %s\n", args->v[i]);
                rs_msg (M_ERROR, "If arg is a remote file/dir, prefix it with a colon (:).\n");
                rs_exit (RX_SYNTAX, "main.c(1571)");
            }
            if (src[i].daemon != src[0].daemon && *src[i].host) {
                rs_msg (M_ERROR, "All source args must use the same hostspec format.\n");
                rs_exit (RX_SYNTAX, "main.c(1582)");
            }
            if (*src[i].host && (strcmp (src[i].host, src[0].host)
                                 || strcmp (src[i].user ? src[i].user : "", src[0].user ? src[0].user : ""))) {
                rs_msg (M_ERROR, "All source args must come from the same machine.\n");
                rs_exit (RX_SYNTAX, "main.c(1575)");
            }
        }
        n = srcs;
        if (!to)
            o.list_only |= 1;
    } else {
        rs_role = ROLE_SENDER;
        if (to)
            n--;
        else
            o.list_only |= 1;
        for (int i = 0; i < n; i++) {
            rs_place t;
            if (!*args->v[i] && o.old_args <= 0) {
                rs_msg (M_ERROR, "Empty source arg specified.\n");
                rs_exit (RX_SYNTAX, "main.c(1551)");
            }
            if (rs_place_parse (args->v[i], &t)) {
                rs_msg (M_ERROR, "Unexpected remote arg: %s\n", args->v[i]);
                rs_exit (RX_SYNTAX, "main.c(1555)");
            }
        }
        /* a source without a name is the folder this runs in */
        for (int i = 0; i < n; i++)
            if (!*args->v[i])
                args->v[i] = rs_dup (".");
    }
    if (o.list_only && !o.recurse && !o.dirs)
        o.dirs = 1;
    if (o.files_from && n > 1) {
        rs_print_version (stderr);
        fputs (rs_help, stderr);
        rs_exit (RX_SYNTAX, NULL);
    }
    rs_place *far = push ? remote ? &dest : NULL : &src[0];
    if (o.password_file && !(far && far->daemon)) {
        rs_msg (M_ERROR, "The --password-file option may only be used when accessing an rsync daemon.\n");
        rs_exit (RX_SYNTAX, "main.c(1602)");
    }
    /* the list in pieces, where nothing needs it whole */
    int pieces = o.inc_recurse && o.recurse;
    int whole = o.del == DEL_BEFORE || o.del == DEL_AFTER || o.delay_updates || o.prune;
    rs_ask_inc = pieces && !(push ? o.files_from != NULL : whole);
    rs_text_inc = pieces && !whole;
    if (o.files_from) {
        const char *colon = strchr (o.files_from, ':'), *slash = strchr (o.files_from, '/');
        if (colon && (!slash || colon < slash)) {
            if (!far) {
                rs_msg (M_ERROR, "The --files-from hostname is not the same as the transfer hostname\n");
                rs_exit (RX_SYNTAX, RS_USAGE_AT);
            }
            if (push)
                rs_files_wire = 1;
        } else if (!strcmp (o.files_from, "-"))
            rs_files_fd = 0;
        else if ((rs_files_fd = open (o.files_from, O_RDONLY | O_CLOEXEC)) < 0) {
            rs_msg (M_ERROR, "rsync: failed to open files-from file %s: %s\n", o.files_from, strerror (errno));
            rs_exit (RX_SYNTAX, RS_USAGE_AT);
        }
    }
    if (o.write_batch) {
        rs_role = ROLE_BEFORE;
        rs_batch_open (remote ? dest.path : to ? to : args->v[0]);
        rs_role = push ? ROLE_SENDER : ROLE_BEFORE;
        if (o.only_batch) {
            o.remove_source = 0;
            if (!push)
                o.dry_run = 1;
        }
    }
    rs_charset ();
    /* A local generator inherits these rules at fork. Only remote peers
       exchange a filter list and its terminating length on the wire. */
    if (push) {
        if (o.cvs)
            rs_filters_cvs ();
        if (o.backup && !o.backup_dir && o.del && !o.del_excluded) {
            char *r = rs_fmt ("*%s", o.suffix);
            rs_rule_add (&rs_filters, r, strlen (r), F_RECEIVER, NULL);
            free (r);
        }
    }
    int daemon = far && far->daemon;
    if (daemon && o.rsh)
        rs_unsupported ("a daemon over a remote shell (:: with -e)");
    if (daemon)
        rs_start_daemon (far, push ? &dest : src, push ? 1 : n);
    else if (far)
        rs_start_remote (far, push ? &dest : src, push ? 1 : n, env);
    else
        rs_start_local (to);
    fcntl (io.in, F_SETFL, fcntl (io.in, F_GETFL) | O_NONBLOCK);
    fcntl (io.out, F_SETFL, fcntl (io.out, F_GETFL) | O_NONBLOCK);
    rs_handshake (daemon);
    if (o.checksum && o.sum_flist == CS_NONE) {
        if (push)
            rs_said_list ();
        rs_msg (M_ERROR, "Invalid checksum-choice for --checksum: none (0)\n");
        rs_exit (RX_UNSUPPORTED, "checksum.c(551)");
    }
    if (push) {
        if (rs_receiver_wants_rules ())
            rs_filters_send ();
        rs_said_list ();
        rs_record_out = !!o.write_batch;
        rs_do_send (args->v, n);
    } else {
        rs_filters_send ();
        if (o.cvs)
            rs_filters_cvs ();
        if (o.backup && !o.backup_dir && o.del && !o.del_excluded) {
            char *r = rs_fmt ("*%s", o.suffix);
            rs_rule_add (&rs_filters, r, strlen (r), F_RECEIVER, NULL);
            free (r);
        }
        if (o.files_from && rs_files_fd >= 0) {
            char *name;
            rs_files_pass = 1;
            while ((name = rs_files_next ())) {
                rs_word (&rs_asked, rs_listed_name (name));
                rs_pass_name (name);
            }
            rs_write ("", 1);
            rs_ask_known = 1;
        } else if (!o.files_from) {
            rs_ask_names (src, n, daemon);
        }
        rs_flush ();
        rs_said_list ();
        rs_record_in = !!o.write_batch;
        rs_do_receive (to);
    }
    if (rs_child > 0) {
        close (io.out);
        if (io.in >= 0)
            close (io.in);
        io.out = io.in = -1;
        rs_exit_code = rs_reap (rs_child, -1);
        rs_child = -1;
    }
    rs_summary ();
    rs_end (push ? "main.c(1394)" : "main.c(1956)");
}

/* ----- the start ----- */

static void
rs_main (char **argv, int argc, char *const *env) __attribute__ ((noreturn));

static void
rs_main (char **argv, int argc, char *const *env)
{
    rs_words args = { 0 };
    rs_tx.last = -1;                    /* no block is waiting to be sent */
    rs_start = time (NULL);
    rs_last_io = rs_start;
    rs_uid = geteuid ();
    rs_am_root = rs_uid == 0;
    if (!getcwd (rs_cwd, sizeof rs_cwd))
        strcpy (rs_cwd, "/");
    rs_defaults ();
    rs_signals ();
    if (argc && !strcmp (argv[0], "--server")) {
        o.server = 1;
        if (argc > 1 && !strcmp (argv[1], "--sender"))
            o.sender = 1;
    }
    if (o.server) {
        io.in = 0;
        io.out = 1;
    }
    rs_parse (argv, argc, &args);
    if (o.server && o.secluded > 0) {
        /* the rest of the words come first on the stream */
        rs_words more = { 0 }, rest = { 0 };
        for (;;) {
            rs_buf b = { 0 };
            char c;
            rs_adds (&b, "");
            while (rs_raw (&c, 1), c) {
                if (b.n > 1 << 20)
                    rs_protocol_error ("argument is too long");
                rs_add (&b, &c, 1);
            }
            if (!b.n)
                break;
            if (more.n > 1 << 16)
                rs_protocol_error ("too many arguments");
            rs_word (&more, b.d);
        }
        if (more.n)
            rs_parse (more.v + 1, more.n - 1, &rest);
        args.n = 0;
        if (o.iconv && strcmp (o.iconv, "-"))
            rs_charset ();
        for (int i = 0; i < rest.n; i++) {
            glob_t g;
            if (i && o.iconv && strcmp (o.iconv, "-")) {
                char local[PATH_MAX];
                if (!rs_convert (rs_from_utf8, rest.v[i], local, "argument"))
                    rs_exit (RX_PARTIAL, "main.c(1394)");
                rest.v[i] = rs_dup (local);
            }
            if (i && o.sender && o.old_args <= 0 && strpbrk (rest.v[i], "*?[") && glob (rest.v[i], 0, NULL, &g) == 0) {
                for (size_t k = 0; k < g.gl_pathc; k++)
                    rs_word (&args, rs_dup (g.gl_pathv[k]));
                globfree (&g);
            } else
                rs_word (&args, rest.v[i]);
        }
    }
    rs_settle ();
    rs_filters_from_options ();
    if (o.server)
        o.server_format = o.out_format;
    const char *format = o.out_format;
    rs_want_items = !format || !strstr (format, "%i") ? 0 : strstr (format, "%i%I") || (!o.server && o.itemize > 1) ? 2 : 1;
    if (o.log_file) {
        rs_log = fopen (o.log_file, "ae");
        if (!rs_log) {
            rs_msg (M_INFO, "Ignoring \"log file\" setting.\n");
            rs_msg (M_ERROR, "rsync: [%s] failed to open log-file %s: %s (%d)\n", o.server ? "server" : "client", o.log_file, strerror (errno), errno);
        }
    }
    if (o.server)
        rs_do_server (&args);
    rs_do_client (&args, env);
    rs_exit (0, NULL);
}

#endif
