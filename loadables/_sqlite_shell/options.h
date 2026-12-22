/* SPDX-License-Identifier: MIT */
/* How the shell of SQLite is built into the sqlite3 builtin: main has its
   own name, and the end of the program is the end of the builtin's child. */
#ifndef BASHOS_SQLITE_SHELL_OPTIONS_H
#define BASHOS_SQLITE_SHELL_OPTIONS_H

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "_sqlite_options.h"

int bos_sqlite_shell (int argc, char **argv);
void bos_sqlite_exit (int status) __attribute__ ((noreturn));

#define main bos_sqlite_shell
#define exit bos_sqlite_exit
#define HAVE_READLINE 1
#define SQLITE_HAVE_ZLIB 1
#define SQLITE_DQS 0
#define SQLITE_ENABLE_BYTECODE_VTAB 1
#define SQLITE_ENABLE_EXPLAIN_COMMENTS 1
#define SQLITE_ENABLE_OFFSET_SQL_FUNC 1
#define SQLITE_ENABLE_UNKNOWN_SQL_FUNCTION 1
#endif
