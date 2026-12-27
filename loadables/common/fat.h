/* SPDX-License-Identifier: MIT */
/* FAT on-disk fields are little endian and often unaligned. All command
   state lives in the child created by bos_run_apart_output. */
#include <errno.h>
#include <fcntl.h>
#include <iconv.h>
#include <langinfo.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

typedef unsigned char fat_byte;
static WORD_LIST *fat_words;
static const char *fat_prog;
static char fat_cp[24] = "CP850";
#define FAT_NONE "NO NAME    "
#define FAT_VERSION " 4.2 (2021-01-31)"

static inline unsigned fat16 (const fat_byte *p) { return p[0] + 256u*p[1]; }
static inline unsigned fat32 (const fat_byte *p) { return fat16 (p) + (fat16 (p+2)<<16); }
static inline void set16 (fat_byte *p, unsigned v) { p[0] = v; p[1] = v>>8; }
static inline void set32 (fat_byte *p, unsigned v) { set16 (p,v); set16 (p+2,v>>16); }

static void __attribute__((noreturn,format(printf,2,3)))
fat_error (int status, const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    if (!status)
        fprintf (stderr, "%s: ", fat_prog);
    vfprintf (stderr, fmt, ap);
    va_end (ap);
    fputc ('\n', stderr);
    _exit (bos_finish_output (status ? status : 1));
}

static unsigned
fat_serial (void)
{
    struct timeval tv;
    gettimeofday (&tv, NULL);
    return ((unsigned) tv.tv_sec << 20) | tv.tv_usec;
}

static void
fat_write (int fd, uint64_t pos, const void *data, size_t size)
{
    if (pwrite (fd, data, size, pos) != (ssize_t)size)
        fat_error (0, "Write failed");
}

static int
fat_codepage (const char *s)
{
    char *end;
    long page = strtol (s, &end, 10);
    if (*end || page < 0 || page > 65535) {
        fprintf (stderr, "Invalid codepage : %s\n", s);
        return 0;
    }
    snprintf (fat_cp, sizeof fat_cp, "CP%ld", page);
    iconv_t cd = iconv_open (fat_cp, nl_langinfo (CODESET));
    if (cd == (iconv_t)-1) {
        if (page == 850 || page == 437) return 1;
        const char *encoding = nl_langinfo (CODESET);
        fprintf (stderr,"Cannot initialize conversion from codepage %ld to %s: %s\n"
                 "Cannot initialize conversion from %s to codepage %ld: %s\n",
                 page,encoding,strerror (errno),encoding,page,strerror (errno));
        return 0;
    }
    iconv_close (cd);
    return 1;
}

static void
fat_label (fat_byte *out, const char *arg, int mk)
{
    char buf[64] = {0}, *src = (char *)arg, *dest = buf;
    size_t left = strlen (src), space = sizeof buf - 1;
    const char *bad = "*?.,;:/\\|+=<>[]\"";
    iconv_t cd = iconv_open (fat_cp, nl_langinfo (CODESET));
    if (cd != (iconv_t)-1) {
        if (iconv (cd, &src, &left, &dest, &space) == (size_t)-1 && errno != E2BIG) {
            fprintf (stderr, "Cannot convert input sequence '\\x%02X' from codeset '%s' to '%s': %s\n",
                     (unsigned char)*src, nl_langinfo (CODESET), fat_cp, strerror (errno));
            fat_error (0, "Error when processing label");
        }
        iconv_close (cd);
    } else
        snprintf (buf, sizeof buf, "%s", arg);
    size_t n = strlen (buf);
    if (n > 11)
        fat_error (0, mk ? "Label can be no longer than 11 characters" : "labels can be no longer than 11 characters");
    while (n && buf[n-1] == ' ')
        buf[--n] = 0;
    if (!n) {
        if (!mk)
            fat_error (0, "labels can't be empty or white space only");
        memcpy (out, FAT_NONE, 11);
        return;
    }
    if (strpbrk (buf, "abcdefghijklmnopqrstuvwxyz"))
        fprintf (stderr, "%s%s lowercase labels might not work properly on some systems\n",
                 mk ? "mkfs.fat" : fat_prog, mk ? ": Warning:" : ": warning -");
    if (strpbrk (buf, bad))
        fat_error (0, "%s with characters %s are not allowed%s", mk ? "Labels" : "labels", bad, mk ? "\n" : "");
    if (buf[0] == ' ')
        fat_error (0, mk ? "Label can't start with a space character" : "labels can't start with a space character");
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)buf[i] < 32)
            fat_error (0, "%s with characters below 0x20 are not allowed%s", mk ? "Labels" : "labels", mk ? "\n" : "");
    memset (out, ' ', 11);
    memcpy (out, buf, n);
}

static void
fat_entry (fat_byte *p, const fat_byte *label, int invariant)
{
    time_t now = time (NULL);
    struct tm t;
    localtime_r (&now, &t);
    unsigned date = invariant ? 0x466e : ((unsigned)(t.tm_year-80)<<9) | ((t.tm_mon+1)<<5) | t.tm_mday;
    unsigned clock = invariant ? 0x4b5a : (t.tm_hour<<11) | (t.tm_min<<5) | (t.tm_sec/2);
    memset (p, 0, 32);
    memcpy (p, label, 11);
    p[11] = 8;
    set16 (p+14, clock);
    set16 (p+16, date);
    set16 (p+18, date);
    set16 (p+22, clock);
    set16 (p+24, date);
}

/* Two consecutive FAT12 entries share a byte. */
static inline unsigned
fat_get (const fat_byte *table, unsigned bits, unsigned n)
{
    const fat_byte *p = table + (uint64_t)n*bits/8;
    if (bits == 12)
        return (fat16 (p) >> ((n&1)*4)) & 4095;
    return bits == 16 ? fat16 (p) : fat32 (p) & 0xfffffff;
}

static inline void
fat_set (fat_byte *table, unsigned bits, unsigned n, unsigned value)
{
    fat_byte *p = table + (uint64_t)n*bits/8;
    if (bits == 12) {
        unsigned shift = (n&1)*4;
        set16 (p, (fat16 (p) & ~(4095u<<shift)) | ((value&4095)<<shift));
    } else if (bits == 16)
        set16 (p, value);
    else
        set32 (p, (fat32 (p)&0xf0000000) | (value&0xfffffff));
}
