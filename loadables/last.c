/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Wtmp row validation and time diagnostics adapted from src/wtmpdb.c
   in wtmpdb 0.73.0.

BSD 2-Clause License

Copyright (c) 2023, Thorsten Kukuk

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* last.c: who was logged in when, and when the system was started, as a bash
 * builtin. It reads the database of wtmpdb, as Debian 13's last does, and
 * utmp(5) files. Written for bash-os from wtmpdb(8) and the observed behaviour
 * of wtmpdb 0.73.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include "loadables.h"
#include "bos-gnu-help.h"
#include "login-list.h"
#include "_sqlite_sqlite3.h"

#define LAST_DB "/var/log/wtmp.db"
#define LAST_WTMP "/var/log/wtmp"

/* Open PATH if it holds utmp records: a whole number of them, and the first
   is one. */
static int
last_open_records (const char *path)
{
    struct utmp first;
    struct stat st;
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);

    if (fd < 0)
        return -1;
    if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode) && st.st_size % (off_t) sizeof first == 0
        && pread (fd, &first, sizeof first, 0) == (ssize_t) sizeof first
        && first.ut_type > EMPTY && first.ut_type <= ACCOUNTING)
        return fd;
    close (fd);
    return -1;
}

static const char *
last_text (sqlite3_stmt *row, int column)
{
    const char *s = (const char *) sqlite3_column_text (row, column);
    return s ? s : "";
}

/* Normal logs have integer microseconds. Older, non-strict tables may
   contain text, for which SQLite would silently discard a bad suffix. */
static uint64_t
last_stamp (sqlite3_stmt *row, int column)
{
    if (sqlite3_column_type (row, column) == SQLITE_INTEGER)
        return (uint64_t) sqlite3_column_int64 (row, column);
    if (column == 4 && sqlite3_column_type (row, column) == SQLITE_NULL)
        return 0;
    const char *value = last_text (row, column);
    char *end;
    errno = 0;
    uint64_t stamp = strtoull (value, &end, 10);
    if (errno == ERANGE || end == value || *end) {
        char *plain = ll_plain (value);
        fprintf (stderr, "Invalid numeric time entry for '%s': '%s'\n", column == 3 ? "login" : "logout", plain);
        free (plain);
    }
    return stamp;
}

static int
last_interrupted (void *unused)
{
    (void) unused;
    return interrupt_state != 0;
}

static int
last_database (struct ll *l, const char *path)
{
    sqlite3_stmt *row = NULL;
    sqlite3 *db = NULL;
    struct stat st;

    if (stat (path, &st) == 0 && !S_ISDIR (st.st_mode) && !st.st_size) {
        ll_begin (l);
        ll_finish (l);
        return EXECUTION_SUCCESS;
    }
    int rc = sqlite3_open_v2 (path, &db, SQLITE_OPEN_READONLY, NULL);

    if (rc != SQLITE_OK) {
        fprintf (stderr, "open_database_ro: Cannot open database (%s): %s\n", path, sqlite3_errmsg (db));
        sqlite3_close (db);
        ll_begin (l);
        return EXECUTION_FAILURE;
    }
    sqlite3_busy_timeout (db, 5000);
    sqlite3_limit (db, SQLITE_LIMIT_LENGTH, 8 << 20);
    sqlite3_progress_handler (db, 4096, last_interrupted, NULL);
    rc = sqlite3_prepare_v2 (db, "SELECT * FROM wtmp"
                             " ORDER BY Login DESC, Logout ASC", -1, &row, NULL);
    int begun = 0;
    if (rc == SQLITE_OK)
        while ((rc = sqlite3_step (row)) == SQLITE_ROW) {
            /* The database format fixes both the order and number of fields. */
            if (sqlite3_column_count (row) != 8) {
                fputs ("Mangled entry:", stderr);
                for (int i = 0; i < sqlite3_column_count (row); i++) {
                    char *key = ll_plain (sqlite3_column_name (row, i));
                    char *value = ll_plain (sqlite3_column_type (row, i) == SQLITE_NULL ? "NULL" : last_text (row, i));
                    fprintf (stderr, " %s=%s", key, value);
                    free (key);
                    free (value);
                }
                fputc ('\n', stderr);
                rc = SQLITE_MISMATCH;
                break;
            }
            uint64_t login = last_stamp (row, 3);
            struct ll_row r = {
                .type = sqlite3_column_int (row, 1), .user = last_text (row, 2),
                .login = login, .logout = last_stamp (row, 4),
                .open = sqlite3_column_type (row, 4) == SQLITE_NULL, .tty = last_text (row, 5),
                .host = last_text (row, 6), .service = last_text (row, 7)
            };
            if (sqlite3_column_type (row, 5) == SQLITE_NULL)
                r.tty = "?";
            if (!begun) { ll_begin (l); begun = 1; }
            if (ll_take (l, &r) || interrupt_state) {
                rc = SQLITE_DONE;
                break;
            }
        }
    if (rc != SQLITE_DONE && rc != SQLITE_MISMATCH && !interrupt_state)
        fprintf (stderr, "sqlite_read_all: SQL error: %s\n", sqlite3_errmsg (db));
    if (!begun)
        ll_begin (l);
    sqlite3_finalize (row);
    sqlite3_close (db);
    if (rc != SQLITE_DONE)
        return EXECUTION_FAILURE;
    ll_finish (l);
    return EXECUTION_SUCCESS;
}

int
last_builtin (WORD_LIST *list)
{
    const char *path = NULL;
    struct ll l;
    bos_getopt g;
    int rc;

    if (!ll_options (&l, &g, "last", list, &path, &rc)) {
        int fd = path ? last_open_records (path) : access (LAST_DB, F_OK) ? last_open_records (LAST_WTMP) : -1;
        l.name = path ? path : fd < 0 ? "wtmpdb" : "wtmp";
        if (fd < 0)
            rc = last_database (&l, path ? path : LAST_DB);
        else {
            ll_begin (&l);
            rc = ll_records (&l, fd, 0) < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            if (rc)
                builtin_error ("%s: %s", l.name, strerror (errno));
            else
                ll_finish (&l);
            close (fd);
        }
    }
    bos_getopt_free (&g);
    QUIT;
    return sh_chkwrite (rc);
}

char *last_doc[] = {
    "Show who was logged in when, and when the system was started.",
    "",
    "With USER or TTY only their entries, the newest first.",
    "",
    "Options:",
    "  -n, --limit N, -N        no more than N entries",
    "  -s, --since TIME         logins from TIME on",
    "  -t, --until TIME         logins until TIME",
    "  -p, --present TIME       who was there at TIME",
    "  -x, --system             also when the system was shut down",
    "  -a, --hostlast           the host at the end of the line",
    "  -R, --nohostname         without the host",
    "  -R cannot be combined with -a, -d or -i. Use only one of -d and -i.",
    "  -S, --service            with the service that did the login",
    "  -w, --fullnames          do not cut off users and hosts",
    "  -d, --dns                names instead of addresses",
    "  -i, --ip                 addresses instead of names",
    "  -F, --fulltimes          whole dates and times",
    "      --time-format FORMAT notime, short, full or iso",
    "  -j, --json               write JSON",
    "  -f, --file FILE          read FILE: a database of wtmpdb, or utmp records",
    "      --help               show this help",
    "      --version            show the version",
    "",
    "TIME is now, today, yesterday, tomorrow, HH:MM[:SS], YYYY-MM-DD,",
    "YYYY-MM-DD HH:MM[:SS] or YYYYMMDDHHMMSS. Without -f the source is",
    "/var/log/wtmp.db, or /var/log/wtmp if there is no such file.",
    (char *) NULL
};

struct builtin last_struct = {
    "last",
    last_builtin,
    BUILTIN_ENABLED,
    last_doc,
    "last [OPTION]... [USER|TTY]...",
    0
};
