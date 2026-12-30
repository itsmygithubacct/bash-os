/* SPDX-License-Identifier: MIT */
/* LD_PRELOAD: /dev/rfkill becomes the file $RFKILL_IN to read, and what is
   written there goes to $RFKILL_OUT, so no real radio is switched. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int fake = -1;
static int go (const char *p, int f, mode_t m) {
  static int (*real) (const char *, int, ...); if (!real) real = dlsym (RTLD_NEXT, "open");
  const char *d = getenv ("RFKILL_NAMES"); char b[300];
  if (d && !strncmp (p, "/sys/class/rfkill/", 18)) { snprintf (b, sizeof b, "%s/%s", d, p + 18); p = b; }
  if (strcmp (p, "/dev/rfkill")) return real (p, f, m);
  if (getenv ("RFKILL_NONE")) { errno = atoi (getenv ("RFKILL_NONE")); return -1; }
  return fake = real (getenv ("RFKILL_IN"), O_RDONLY); }
int open (const char *p, int f, ...) { va_list a; va_start (a, f); mode_t m = va_arg (a, mode_t); va_end (a); return go (p, f, m); }
int open64 (const char *p, int f, ...) { va_list a; va_start (a, f); mode_t m = va_arg (a, mode_t); va_end (a); return go (p, f, m); }
int __open_2 (const char *p, int f) { return go (p, f, 0); }
int __open64_2 (const char *p, int f) { return go (p, f, 0); }
FILE *fopen (const char *p, const char *mode) {
  static FILE *(*real) (const char *, const char *); char b[300]; const char *d = getenv ("RFKILL_NAMES"); if (!real) real = dlsym (RTLD_NEXT, "fopen");
  if (d && !strncmp (p, "/sys/class/rfkill/", 18)) { snprintf (b, sizeof b, "%s/%s", d, p + 18); p = b; } return real (p, mode); }
ssize_t read (int fd, void *b, size_t n) {
  static ssize_t (*real) (int, void *, size_t); if (!real) real = dlsym (RTLD_NEXT, "read");
  ssize_t r = real (fd, b, fd == fake && n > 8 ? 8 : n);
  if (fd == fake && r == 0) { errno = EAGAIN; return -1; } return r; }
int poll (struct pollfd *p, nfds_t n, int t) {
  static int (*real) (struct pollfd *, nfds_t, int); char c; if (!real) real = dlsym (RTLD_NEXT, "poll");
  if (n && p->fd == fake && pread (fake, &c, 1, lseek (fake, 0, SEEK_CUR)) < 1) { fflush (NULL); _exit (77); } return real (p, n, t); }
ssize_t write (int fd, const void *b, size_t n) {
  static ssize_t (*real) (int, const void *, size_t); if (!real) real = dlsym (RTLD_NEXT, "write");
  if (fd != fake || fd < 0) return real (fd, b, n);
  if (getenv ("RFKILL_REFUSE")) { errno = EPERM; return -1; }
  FILE *f = fopen (getenv ("RFKILL_OUT"), "a"); for (size_t i = 0; i < n; i++) fprintf (f, "%02x", ((const unsigned char *) b)[i]); fputc ('\n', f); fclose (f); return n; }
int access (const char *p, int m) {
  static int (*real) (const char *, int); char b[300]; const char *d = getenv ("RFKILL_NAMES"); if (!real) real = dlsym (RTLD_NEXT, "access");
  if (d && !strncmp (p, "/sys/class/rfkill/", 18)) { snprintf (b, sizeof b, "%s/%s", d, p + 18); p = b; } return real (p, m); }
