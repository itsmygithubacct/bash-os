/* SPDX-License-Identifier: MIT */
/* proc-stat.h: the fields of /proc/PID/stat, "PID (NAME) STATE NUMBER...".

   NAME is whatever the process calls itself, also with blanks, new lines and
   parentheses, so it goes from the first '(' to the last ')'. The fields count
   from 1 as in proc(5): the state is field 3 and the numbers start at field 4. */
#ifndef BASHOS_PROC_STAT_H
#define BASHOS_PROC_STAT_H

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* End NAME in TEXT. The result is what follows its ')', which can be nothing
   at all, or NULL if there is no name. */
static char * __attribute__ ((unused))
proc_stat_split (char *text, char **name)
{
    char *from = strchr (text, '('), *to = strrchr (text, ')');
    if (!from || !to || to < from)
        return NULL;
    *to = '\0';
    *name = from + 1;
    return to + 1;
}

/* The same for the file PATH, read into TEXT, which has ROOM bytes. */
static char * __attribute__ ((unused))
proc_stat_read (const char *path, char *text, size_t room, char **name)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    ssize_t n = read (fd, text, room - 1);
    close (fd);
    if (n <= 0)
        return NULL;
    text[n] = '\0';
    return proc_stat_split (text, name);
}

/* Read the numbers at *AT, which is behind the state, into FIELD[4] up to
   FIELD[END - 1]. The result is the first field that is not there, or END, and
   *AT is then at what stands in its place. A number too big for its type becomes
   the biggest one, of long long if IS_SIGNED. */
static int __attribute__ ((unused))
proc_stat_numbers (char **at, unsigned long long *field, int end, int is_signed)
{
    int i = 4;
    for (char *stop; i < end; i++, *at = stop) {
        field[i] = is_signed ? (unsigned long long) strtoll (*at, &stop, 10) : strtoull (*at, &stop, 10);
        if (stop == *at)
            break;
    }
    *at += strspn (*at, " ");
    return i;
}

#endif
